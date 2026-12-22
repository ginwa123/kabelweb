const std = @import("std");
const builtin = @import("builtin");
const http_parser = @import("http_parser.zig");
const ws_events = @import("websocket_events.zig");
const ws_queue = @import("ws_queue.zig");
const HttpRequest = http_parser.HttpRequest;
const HttpResponse = http_parser.HttpResponse;
const HttpContext = http_parser.HttpContext;

pub const DispatchMode = enum {
    direct,
    worker_pool,
};

pub const Config = struct {
    max_conns: usize = 1024,
    idle_timeout_ms: i64 = 60_000,
    header_timeout_ms: i64 = 5_000,
    max_request_bytes: usize = 8 * 1024 * 1024,
    max_requests_per_conn: u32 = 1000,
    /// Largest single WebSocket frame accepted on an event-loop connection.
    max_ws_message_bytes: usize = 1024 * 1024,
    /// Per-connection WebSocket outbox cap; a slower peer is closed instead of
    /// letting the outbox grow without bound.
    max_ws_outbox_bytes: usize = 4 * 1024 * 1024,
    /// How many connections one loop writes per broadcast slice. Small enough
    /// that reads interleave with the fan-out; 0 = write the whole tick at once.
    ws_bcast_slice: usize = 64,
    loop_id: usize = 0,
    /// Four event loops: measured best for HTTP and SQLite throughput; PostgreSQL wants one per pooled connection.
    /// Windows serving is single-loop only, so the default there is 1.
    loop_count: usize = if (builtin.os.tag == .windows) 1 else 4,
    tls_enabled: bool = false,
    h2c_enabled: bool = false,
    /// Direct dispatch is the measured default: the worker-pool handoff cost ~1.8x on plain HTTP.
    dispatch_mode: DispatchMode = .direct,
    worker_threads: usize = 0,
    worker_queue_depth: usize = 1024,
};

pub const OnRequestFn = *const fn (
    ctx: *anyopaque,
    alloc: std.mem.Allocator,
    req_bytes: []const u8,
    req: *const HttpRequest,
    http_ctx: HttpContext,
) anyerror!DispatchResult;

// Hijack runners borrow data; the spawner frees it after run returns.
pub const HijackRunFn = *const fn (
    ctx: *anyopaque,
    alloc: std.mem.Allocator,
    io: std.Io,
    fd: i32,
    data: []const u8,
) void;

pub const Hijack = struct {
    ctx: *anyopaque,
    run: HijackRunFn,
};

pub const DispatchResult = union(enum) {
    respond: HttpResponse,
    hijack_static: Hijack,
    hijack_sse: Hijack,
    hijack_ws: Hijack,
    /// Event-driven WebSocket: the loop keeps the fd, answers the handshake,
    /// and delivers frames to `events` on the loop thread.
    ws_events: WsEventsHijack,
};

/// Everything the event loop needs to adopt a WebSocket connection without
/// spawning a thread. Built by the HTTP layer (which owns the manager and the
/// route table) so the loop stays decoupled from both.
pub const WsEventsHijack = struct {
    events: *const ws_events.Events,
    user: ?*anyopaque = null,
    /// Full 101 response, allocated on the dispatch arena (copied by the loop).
    handshake_response: []const u8,
    register_ctx: *anyopaque,
    register_fn: *const fn (ctx: *anyopaque, fd: i32, queue: *ws_queue.Queue) anyerror![16]u8,
    unregister_ctx: *anyopaque,
    unregister_fn: *const fn (ctx: *anyopaque, id: *const [16]u8) void,
};

pub const ConnState = enum {
    reading,
    writing,
    closing,
};

pub const Conn = struct {
    fd: i32,
    id: u64 = 0,
    state: ConnState = .reading,
    read_buf: std.ArrayList(u8) = .empty,
    write_buf: std.ArrayList(u8) = .empty,
    write_off: usize = 0,
    req_start_ms: i64 = 0,
    last_active_ms: i64 = 0,
    keep_alive_count: u32 = 0,
    keep_alive_next: bool = false,
    pending: bool = false,
    h1_confirmed: bool = false,
    closed: bool = false,
    /// Poller registration mask: bit0 = readable (always), bit1 = writable.
    poll_mask: u8 = 1,
    /// Event-driven WebSocket connection: read_buf is the inbound frame
    /// accumulator and write_buf the outbound queue.
    ws: bool = false,
    ws_events: ?*const ws_events.Events = null,
    ws_user: ?*anyopaque = null,
    ws_client_id: [16]u8 = undefined,
    ws_unregister_ctx: ?*anyopaque = null,
    ws_unregister_fn: ?*const fn (ctx: *anyopaque, id: *const [16]u8) void = null,

    pub fn deinit(self: *Conn, alloc: std.mem.Allocator) void {
        self.read_buf.deinit(alloc);
        self.write_buf.deinit(alloc);
    }
};

pub const Stats = struct {
    accepted: u64 = 0,
    served: u64 = 0,
    dropped_backpressure: u64 = 0,
    closed_idle: u64 = 0,
    closed_error: u64 = 0,
    err_413: u64 = 0,
    err_400: u64 = 0,
    err_500: u64 = 0,
    offloaded: u64 = 0,
    inline_fallback: u64 = 0,
    completion_dropped: u64 = 0,
    hijacked: u64 = 0,
    static_dropped: u64 = 0,

    pub fn combine(self: Stats, other: Stats) Stats {
        return .{
            .accepted = self.accepted + other.accepted,
            .served = self.served + other.served,
            .dropped_backpressure = self.dropped_backpressure + other.dropped_backpressure,
            .closed_idle = self.closed_idle + other.closed_idle,
            .closed_error = self.closed_error + other.closed_error,
            .err_413 = self.err_413 + other.err_413,
            .err_400 = self.err_400 + other.err_400,
            .err_500 = self.err_500 + other.err_500,
            .offloaded = self.offloaded + other.offloaded,
            .inline_fallback = self.inline_fallback + other.inline_fallback,
            .completion_dropped = self.completion_dropped + other.completion_dropped,
            .hijacked = self.hijacked + other.hijacked,
            .static_dropped = self.static_dropped + other.static_dropped,
        };
    }
};

pub const Completion = struct {
    conn_id: u64,
    body: ?[]u8 = null,
    keep_alive: bool = false,
    hijacked: bool = false,
};

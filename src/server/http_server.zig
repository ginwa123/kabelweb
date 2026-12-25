const std = @import("std");
const repeat = @import("../repeat.zig");
const posix = std.posix;
const builtin = @import("builtin");
const log = @import("../log.zig");

pub const http_parser = @import("http_parser.zig");
pub const router = @import("router.zig");
const connection_reader = @import("connection_reader.zig");
const http2_server = @import("http2/server.zig");
pub const security = @import("security.zig");
// Response compression (gzip), zero-dependency: std.compress.flate.
pub const compression = @import("compression.zig");
const compression_mod = compression;
pub const CompressionConfig = compression.Config;
pub const rate_limit = @import("rate_limit.zig");
pub const sse_manager = @import("sse_manager.zig");
pub const ws_manager = @import("websocket_manager.zig");
pub const ws_frames = @import("websocket_frames.zig");
pub const ws_handshake = @import("websocket_handshake.zig");
pub const ws_events = @import("websocket_events.zig");
const ws_queue = @import("ws_queue.zig");
pub const cronjob_manager = @import("cronjob_manager.zig");
pub const Template = @import("template.zig");
pub const readHtml = @import("read_html.zig").readHtml;
pub const context = @import("context.zig");
const gserverz_context = context;
pub const HttpRequest = http_parser.HttpRequest;
pub const HttpResponse = http_parser.HttpResponse;
pub const HttpContext = http_parser.HttpContext;
pub const Session = http_parser.Session;
pub const Context = context.Context;
pub const ContextStore = context.ContextStore;
pub const contextFromRequest = context.contextFromRequest;
pub const response = http_parser;
pub const SseManager = sse_manager.SseManager;
pub const WsManager = ws_manager.WsManager;
pub const CronjobManager = cronjob_manager.CronjobManager;
pub const WsOpcode = ws_frames.Opcode;
pub const WsConnection = ws_manager.WsClient;
const event_loop_mod = @import("event_loop.zig");
const nb_socket_mod = @import("nb_socket.zig");
pub const EventLoop = event_loop_mod.EventLoop;
pub const EventLoopConfig = event_loop_mod.Config;
pub const EventLoopStats = event_loop_mod.Stats;
pub const max_multi_loops = 16;
pub const Router = router.Router;
pub const Group = router.Group;
pub const Route = router.Route;
pub const RouteDocs = router.RouteDocs;
pub const RouteSecurity = router.RouteSecurity;
pub const HandlerFn = router.HandlerFn;
pub const MiddlewareFn = router.MiddlewareFn;
pub const MiddlewareChain = router.MiddlewareChain;

const net = @import("socket_platform.zig");
const socket = net.socket;
const winsock = net.winsock;
pub const SocketFd = net.SocketFd;
pub const Address = net.Address;
pub const closeFd = net.closeFd;
const shutdownListenerFd = net.shutdownListenerFd;

const constants_preface = @import("http2/constants.zig");
const stream_mod = @import("stream.zig");
pub const Stream = stream_mod.Stream;
pub const tls = tls_mod;
pub const tls_cert = @import("http2/tls_cert.zig");
const tls_mod = @import("http2/tls.zig");

fn tlsStreamRead(conn: *anyopaque, buf: []u8) anyerror!usize {
    const tc: *tls_mod.Conn = @ptrCast(@alignCast(conn));
    return tc.read(buf);
}
fn tlsStreamWriteAll(conn: *anyopaque, bytes: []const u8) anyerror!void {
    const tc: *tls_mod.Conn = @ptrCast(@alignCast(conn));
    return tc.writeAll(bytes);
}
fn installTlsStreamOps() void {
    stream_mod.Stream.installTlsOps(.{
        .read = tlsStreamRead,
        .write_all = tlsStreamWriteAll,
        .close = tlsStreamClose,
    });
}

// shutdown frees the SSL object; the connection scope frees Conn, so do not free it here.
fn tlsStreamClose(conn: *anyopaque) void {
    const tc: *tls_mod.Conn = @ptrCast(@alignCast(conn));
    tc.shutdown();
}

pub const GinwaServer = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    address: Address,
    router: router.Router,
    sse_manager: SseManager,
    ws_manager: *WsManager,
    cronjob_manager: CronjobManager,
    ctx: ?*anyopaque = null,
    environment: ?*const std.process.Environ.Map = null,
    is_running: bool = false,

    enable_h2c: bool = false,

    tls_ctx: ?*tls_mod.Ctx = null,

    context_store: ?*gserverz_context.ContextStore = null,

    csrf_secret: []const u8 = "dev-only-csrf-secret-change-in-prod",

    cors: CORSConfig = .{},

    /// Response compression (gzip): on by default; see `compression.Config`.
    compression: CompressionConfig = .{},
    /// Encoder workspaces, one per concurrent compression; `capacity` bounds them.
    compression_pool: compression_mod.Pool = .{},

    max_body_bytes: usize = std.math.maxInt(usize),

    security_headers: security.SecurityHeaders = .{},

    enable_security_headers: bool = true,

    // Writes the complete response to stream; the engine does not serialize it again.
    static_dir_handler: ?*const fn (
        cfg: *const anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        request_path: []const u8,
        range_header: ?[]const u8,
        stream: Stream,
    ) anyerror!void = null,

    // Return null for the default 404; custom responses still receive engine framing.
    not_found_handler: ?*const fn (
        allocator: std.mem.Allocator,
        request_path: []const u8,
    ) anyerror!?HttpResponse = null,
    static_dir_cfg: ?*const anyopaque = null,

    el_stats: EventLoopStats = .{},

    el_multi_fds: [max_multi_loops]i32 = @splat(-1),
    el_multi_loops: [max_multi_loops]?*EventLoop = @splat(null),
    /// Guards `el_multi_loops`: a loop thread registers and clears its slot while `shutdown` may read it.
    el_multi_lock: std.atomic.Mutex = .unlocked,
    /// Sticky stop request for multi-loop serving. Checked under `el_multi_lock` at registration, so a
    /// loop that registers after `shutdown` iterated the registry is still stopped.
    el_multi_stop: std.atomic.Value(bool) = .init(false),
    el_multi_count: usize = 0,

    pub fn init(allocator: std.mem.Allocator, io: std.Io, address: Address) !*GinwaServer {
        const gs = try allocator.create(GinwaServer);
        errdefer allocator.destroy(gs);

        const store = try gserverz_context.ContextStore.create(allocator);
        errdefer store.deinit();

        gs.* = .{
            .allocator = allocator,
            .io = io,
            .address = address,
            .router = router.Router.init(allocator),
            .sse_manager = try SseManager.init(allocator, allocator, io),
            .ws_manager = try WsManager.init(allocator, allocator, io),
            .cronjob_manager = CronjobManager.init(allocator, io),
            .ctx = null,
            .environment = null,
            .context_store = store,
        };
        return gs;
    }

    pub fn setStaticDirHandler(
        self: *GinwaServer,
        handler: ?*const fn (
            cfg: *const anyopaque,
            allocator: std.mem.Allocator,
            io: std.Io,
            request_path: []const u8,
            range_header: ?[]const u8,
            stream: Stream,
        ) anyerror!void,
        cfg: ?*const anyopaque,
    ) void {
        self.static_dir_handler = handler;
        self.static_dir_cfg = cfg;
    }

    pub fn enableTls(self: *GinwaServer, cert_pem: []const u8, key_pem: []const u8) !void {
        if (self.tls_ctx) |old| old.deinit();
        installTlsStreamOps();
        self.tls_ctx = try tls_mod.Ctx.init(
            self.allocator,
            cert_pem,
            key_pem,
            &.{ tls_mod.alpn_h2, tls_mod.alpn_http1 },
        );
    }

    // Takes ownership of ctx; deinit frees it.
    pub fn setTlsCtx(self: *GinwaServer, ctx: *tls_mod.Ctx) void {
        if (self.tls_ctx) |old_ctx| old_ctx.deinit();
        installTlsStreamOps();
        self.tls_ctx = ctx;
    }

    pub fn deinit(self: *GinwaServer) void {
        self.compression_pool.deinit(self.allocator);
        self.cronjob_manager.stop();
        self.cronjob_manager.deinit();
        self.sse_manager.gracefulShutdown();
        self.sse_manager.deinit();
        self.ws_manager.destroy();
        self.router.deinit();
        if (self.tls_ctx) |ctx| ctx.deinit();
        if (self.context_store) |store| store.deinit();
    }

    // Frees the GinwaServer struct; deinit only releases its owned resources.
    pub fn destroy(self: *GinwaServer, allocator: std.mem.Allocator) void {
        self.deinit();
        allocator.destroy(self);
    }

    pub fn listenEventLoop(self: *GinwaServer, cfg: event_loop_mod.Config) !void {
        event_loop_mod.EventLoop.setTlsHijackRun(runTlsServe);
        event_loop_mod.EventLoop.setH2HijackRun(runH2Serve);
        var lc = cfg;
        lc.tls_enabled = self.tls_ctx != null;
        lc.h2c_enabled = self.enable_h2c;
        if (lc.loop_count > 1) {
            if (comptime builtin.os.tag == .windows) return error.Unsupported;
            return self.serveMultiLoop(lc);
        }
        return self.serveSingleLoop(lc);
    }

    fn serveSingleLoop(self: *GinwaServer, cfg: event_loop_mod.Config) !void {
        _ = nb_socket_mod.POLL.IN; // keep import live on all POSIX targets

        if (builtin.os.tag == .windows) {
            const rc = winsock.listen(self.address.sock_fd, 4096);
            if (rc != 0) return error.ListenFailed;
        } else {
            const rc = socket.listen(self.address.sock_fd, 4096);
            if (rc < 0) return error.ListenFailed;
        }

        if (self.cronjob_manager.start()) |_| {
            log.info("Cronjob manager running (1s tick)\n", .{});
        } else |err| {
            log.info("HTTP_SERVER: cronjob manager start failed: {s}\n", .{@errorName(err)});
        }

        self.is_running = true;
        var loop = event_loop_mod.EventLoop.init(self.allocator, self.io, cfg);
        defer loop.deinit();
        // Register in the same registry multi-loop serving uses: shutdown() latches
        // the loop instead of closing a fd it may be polling.
        while (!self.el_multi_lock.tryLock()) std.atomic.spinLoopHint();
        self.el_multi_loops[0] = &loop;
        self.el_multi_count = 1;
        if (self.el_multi_stop.load(.monotonic)) loop.requestShutdown();
        self.el_multi_lock.unlock();
        defer {
            while (!self.el_multi_lock.tryLock()) std.atomic.spinLoopHint();
            self.el_multi_loops[0] = null;
            self.el_multi_count = 0;
            self.el_multi_lock.unlock();
            // Nothing polls the listener any more: it is ours to close now.
            if (self.address.sock_fd != -1) {
                closeFd(self.address.sock_fd);
                self.address.sock_fd = -1;
            }
        }
        const template = HttpContext{
            .allocator = self.allocator,
            .io = self.io,
            .allowed_origins = self.cors.allowed_origins,
        };
        loop.run(self.address.sock_fd, dispatchEventLoopRequest, @ptrCast(self), template) catch |err| {
            self.el_stats = loop.stats;
            self.is_running = false;
            return err;
        };
        self.el_stats = loop.stats;
        self.is_running = false;
    }

    fn serveMultiLoop(self: *GinwaServer, cfg: event_loop_mod.Config) !void {
        var bound: socket.sockaddr.in = undefined;
        var bound_len: posix.socklen_t = @sizeOf(socket.sockaddr.in);
        if (socket.getsockname(self.address.sock_fd, @ptrCast(&bound), &bound_len) != 0)
            return error.GetSockNameFailed;
        const host_le: u32 = @bitCast(bound.addr);
        var port: u16 = @byteSwap(bound.port);

        var n: usize = cfg.loop_count;
        if (n > max_multi_loops) {
            log.info("HTTP_SERVER: clamping loops {d} → {d} (max_multi_loops)\n", .{ n, max_multi_loops });
            n = max_multi_loops;
        }

        if (self.cronjob_manager.start()) |_| {
            log.info("Cronjob manager running (1s tick)\n", .{});
        } else |err| {
            log.info("HTTP_SERVER: cronjob manager start failed: {s}\n", .{@errorName(err)});
        }

        if (self.address.sock_fd != -1) {
            closeFd(self.address.sock_fd);
            self.address.sock_fd = -1;
        }
        var fds: [max_multi_loops]i32 = @splat(-1);
        errdefer for (fds[0..n]) |fd| {
            if (fd != -1) closeFd(fd);
        };
        for (0..n) |i| {
            fds[i] = try nb_socket_mod.bindReusePort(host_le, port);
            if (i == 0 and port == 0) {
                var b0: socket.sockaddr.in = undefined;
                var l0: posix.socklen_t = @sizeOf(socket.sockaddr.in);
                if (socket.getsockname(fds[i], @ptrCast(&b0), &l0) != 0) return error.GetSockNameFailed;
                port = @byteSwap(b0.port);
            }
        }

        for (0..n) |i| self.el_multi_fds[i] = fds[i];
        self.el_multi_count = n;
        errdefer {
            for (self.el_multi_fds[0..n]) |*fd| {
                if (fd.* != -1) {
                    closeFd(fd.*);
                    fd.* = -1;
                }
            }
            self.el_multi_count = 0;
        }

        const template = HttpContext{
            .allocator = self.allocator,
            .io = self.io,
            .allowed_origins = self.cors.allowed_origins,
        };
        const Slot = struct {
            server: *GinwaServer,
            fd: i32,
            cfg: event_loop_mod.Config,
            template: HttpContext,
            stats: EventLoopStats = .{},
            err: ?anyerror = null,
            /// Owned here, not on the thread's stack, so `shutdown` can never touch a dead loop.
            loop: event_loop_mod.EventLoop = undefined,
            fn run(s: *@This()) void {
                s.loop = event_loop_mod.EventLoop.init(s.server.allocator, s.server.io, s.cfg);
                defer s.loop.deinit();
                while (!s.server.el_multi_lock.tryLock()) std.atomic.spinLoopHint();
                s.server.el_multi_loops[s.cfg.loop_id] = &s.loop;
                // shutdown() may have run before this loop registered: deliver the stop request
                // here, under the same lock, or the loop polls forever.
                if (s.server.el_multi_stop.load(.monotonic)) s.loop.requestShutdown();
                s.server.el_multi_lock.unlock();
                defer {
                    while (!s.server.el_multi_lock.tryLock()) std.atomic.spinLoopHint();
                    s.server.el_multi_loops[s.cfg.loop_id] = null;
                    s.server.el_multi_lock.unlock();
                }
                s.loop.run(s.fd, dispatchEventLoopRequest, @ptrCast(s.server), s.template) catch |err| {
                    s.err = err;
                    s.stats = s.loop.stats;
                    return;
                };
                s.stats = s.loop.stats;
            }
        };
        var slots: [max_multi_loops]Slot = undefined;
        var threads: [max_multi_loops]std.Thread = undefined;
        var spawned: usize = 0;
        errdefer {
            self.shutdown();
            for (threads[0..spawned]) |t| t.join();
            for (self.el_multi_fds[0..n]) |*fd| {
                if (fd.* != -1) {
                    closeFd(fd.*);
                    fd.* = -1;
                }
            }
            for (self.el_multi_loops[0..n]) |*maybe| maybe.* = null;
            self.el_multi_count = 0;
        }
        for (0..n) |i| {
            var lc = cfg;
            lc.loop_id = i;
            lc.loop_count = n;
            slots[i] = .{
                .server = self,
                .fd = fds[i],
                .cfg = lc,
                .template = template,
            };
            threads[i] = try std.Thread.spawn(.{}, Slot.run, .{&slots[i]});
            spawned += 1;
        }

        self.is_running = true;
        for (threads[0..n]) |t| t.join();
        // The threads are reaped: the errdefer below must not join them again if a loop error is returned.
        spawned = 0;
        self.is_running = false;

        var total = EventLoopStats{};
        var first_err: ?anyerror = null;
        for (0..n) |i| {
            total = total.combine(slots[i].stats);
            if (slots[i].err) |e| {
                if (first_err == null) first_err = e;
            }
            if (self.el_multi_fds[i] != -1) {
                closeFd(self.el_multi_fds[i]);
                self.el_multi_fds[i] = -1;
            }
            self.el_multi_loops[i] = null;
        }
        self.el_multi_count = 0;
        self.el_stats = total;
        log.info(
            "HTTP_SERVER: multi-loop exit loops={d} accepted={d} served={d}\n",
            .{ n, total.accepted, total.served },
        );
        if (first_err) |e| return e;
    }

    pub fn recvFromClient(_: *GinwaServer, fd: SocketFd, buf: []u8) !usize {
        if (builtin.os.tag == .windows) {
            const rc = winsock.recv(fd, buf.ptr, @intCast(buf.len), 0);
            if (rc < 0) return error.RecvFailed;
            return @as(usize, @intCast(rc));
        } else {
            const rc = socket.read(fd, buf.ptr, buf.len);
            if (rc < 0) return error.RecvFailed;
            return @as(usize, @intCast(rc));
        }
    }

    pub fn sendToStream(_: *GinwaServer, stream: stream_mod.Stream, data: []const u8) !usize {
        try stream.writeAll(data);
        return data.len;
    }

    pub fn sendToClient(_: *GinwaServer, fd: SocketFd, data: []const u8) !usize {
        if (builtin.os.tag == .windows) {
            const rc = winsock.send(fd, data.ptr, @intCast(data.len), 0);
            if (rc < 0) return error.SendFailed;
            return @as(usize, @intCast(rc));
        } else {
            const rc = socket.write(fd, data.ptr, data.len);
            if (rc < 0) return error.SendFailed;
            return @as(usize, @intCast(rc));
        }
    }

    pub fn getClientPort(_: *GinwaServer, fd: SocketFd) u16 {
        if (builtin.os.tag == .windows) {
            var addr: socket.sockaddr.in = undefined;
            var addr_len: c_int = @sizeOf(socket.sockaddr.in);
            const rc = winsock.getpeername(fd, @ptrCast(&addr), &addr_len);
            if (rc != 0) return 0;
            return @byteSwap(addr.port);
        } else {
            if (fd < 0) return 0;

            var addr: posix.sockaddr.in = undefined;
            var addr_len: posix.socklen_t = @sizeOf(posix.sockaddr.in);
            const rc = posix.getpeername(fd, @ptrCast(&addr), &addr_len) catch return 0;
            _ = rc;
            return @byteSwap(addr.port);
        }
    }

    pub fn shutdown(self: *GinwaServer) void {
        self.is_running = false;
        self.el_multi_stop.store(true, .monotonic);
        while (!self.el_multi_lock.tryLock()) std.atomic.spinLoopHint();
        defer self.el_multi_lock.unlock();
        for (self.el_multi_loops[0..self.el_multi_count]) |maybe_loop| {
            if (maybe_loop) |lp| lp.requestShutdown();
        }
        // Listener fds are not closed here: closing an fd another thread is polling
        // can let the number be reused under it (or fail the poll on Windows). Loops
        // exit on the stop latch (poll timeout is <= 250 ms) and whoever ran them
        // closes the fds after joining.
    }

    fn applyCORSResponse(self: *GinwaServer, request: *const HttpRequest, resp: *HttpResponse) !void {
        return security.applyCORSResponse(resp, request, self.cors);
    }

    fn clientWantsKeepAlive(_: *GinwaServer, req: *const HttpRequest) bool {
        var it = req.headers.iterator();
        while (it.next()) |entry| {
            if (std.ascii.eqlIgnoreCase(entry.key_ptr.*, "connection")) {
                const v = entry.value_ptr.*;
                if (repeat.indexOfIgnoreCase(v, "close") != null) return false;
                if (repeat.indexOfIgnoreCase(v, "keep-alive") != null) return true;
                break;
            }
        }
        return !std.mem.eql(u8, req.version, "HTTP/1.0");
    }

    pub fn applySecurityHeadersTo(self: *GinwaServer, resp: *HttpResponse) void {
        if (!self.enable_security_headers) return;
        security.applySecurityHeadersWith(resp, self.security_headers);
    }

    /// Compress `resp` in place per `self.compression`; on an OOM it stays identity.
    pub fn compressResponse(self: *GinwaServer, req: *const HttpRequest, resp: *HttpResponse) bool {
        return compression_mod.maybeCompress(
            self.allocator,
            resp,
            compression_mod.acceptEncodingOf(req),
            self.compression,
            &self.compression_pool,
        );
    }

    fn buildCORSPreflight(self: *GinwaServer, request: *const HttpRequest, allocator: std.mem.Allocator) !HttpResponse {
        return security.buildPreflightResponse(allocator, request, self.cors);
    }
};

fn dispatchEventLoopRequest(
    ctx_ptr: *anyopaque,
    alloc: std.mem.Allocator,
    req_bytes: []const u8,
    req_in: *const HttpRequest,
    http_ctx_in: HttpContext,
) anyerror!event_loop_mod.DispatchResult {
    _ = req_bytes;
    const server: *GinwaServer = @ptrCast(@alignCast(ctx_ptr));
    var req = req_in.*;
    var http_ctx = http_ctx_in;
    http_ctx.allocator = alloc;
    http_ctx.allowed_origins = server.cors.allowed_origins;

    const lookup: context.LookupResult = if (server.context_store) |store|
        context.contextFromRequest(req, store)
    else
        .{ .context = null, .id = null };
    var session = Session.init(server.context_store, lookup.context, lookup.id);
    req.session = &session;

    // Every `.respond` leaves through here, so gzip runs last, on the final body.
    const respond = struct {
        fn make(s: *GinwaServer, r: *const HttpRequest, built: HttpResponse) event_loop_mod.DispatchResult {
            var resp = built;
            _ = s.compressResponse(r, &resp);
            return .{ .respond = resp };
        }
    }.make;

    // Engine pre-gate (body cap + origin allowlist).
    {
        const gate = security.preGateCheck(&req, server.cors, server.max_body_bytes) catch .pass;
        if (gate != .pass) {
            const origin: ?[]const u8 = blk: {
                var oit = req.headers.iterator();
                while (oit.next()) |entry| {
                    if (std.ascii.eqlIgnoreCase(entry.key_ptr.*, "origin")) break :blk entry.value_ptr.*;
                }
                break :blk null;
            };
            const host = if (server.cors.allowed_origins.len > 0) server.cors.allowed_origins[0] else "your-domain";
            var page = try security.buildEngineBlockPage(alloc, gate, origin, host);
            server.applySecurityHeadersTo(&page);
            if (origin) |o| {
                security.applyCORSHeaders(
                    &page.headers,
                    o,
                    server.cors.allowed_origins,
                    server.cors.allowed_methods,
                    server.cors.allowed_headers,
                    server.cors.allow_credentials,
                ) catch {};
            }
            page.keep_alive = false;
            return respond(server, &req, page);
        }
    }

    if (server.cors.enabled and std.mem.eql(u8, req.method, "OPTIONS")) {
        var preflight = try server.buildCORSPreflight(&req, alloc);
        preflight.keep_alive = false;
        return respond(server, &req, preflight);
    }

    if (server.router.matchRoute(req.method, req.path, &req, http_ctx)) |result| {
        switch (result) {
            .handler => |h| {
                if (h.max_body_bytes != 0) {
                    const gate = security.preGateCheck(&req, .{ .enabled = false }, h.max_body_bytes) catch .pass;
                    if (gate != .pass) {
                        var page = try security.buildEngineBlockPage(alloc, gate, null, "your-domain");
                        page.keep_alive = false;
                        return respond(server, &req, page);
                    }
                }
                var final = try h.chain.run(h.ctx, h.req, h.res);
                server.applyCORSResponse(&req, &final) catch {};
                server.applySecurityHeadersTo(&final);
                final.keep_alive = server.clientWantsKeepAlive(&req);
                return respond(server, &req, final);
            },
            .websocket => {
                if (server.tls_ctx != null) {
                    var res = HttpResponse.init(501, "Not Implemented", alloc)
                        .withBody("WebSocket is not available over TLS yet.");
                    res.keep_alive = false;
                    return respond(server, &req, res);
                }
                return .{ .hijack_ws = .{ .ctx = ctx_ptr, .run = runWsServe } };
            },
            .websocket_events => |w| {
                if (server.tls_ctx != null) {
                    var res = HttpResponse.init(501, "Not Implemented", alloc)
                        .withBody("WebSocket is not available over TLS yet.");
                    res.keep_alive = false;
                    return respond(server, &req, res);
                }
                if (!ws_handshake.isWebSocketRequest(&req)) {
                    var res = HttpResponse.init(400, "Bad Request", alloc)
                        .withBody("WebSocket upgrade required");
                    res.keep_alive = false;
                    return respond(server, &req, res);
                }
                const key = ws_handshake.extractWebSocketKey(&req) catch {
                    var res = HttpResponse.init(400, "Bad Request", alloc)
                        .withBody("missing Sec-WebSocket-Key");
                    res.keep_alive = false;
                    return respond(server, &req, res);
                };
                const accept_resp = ws_handshake.buildAcceptResponse(alloc, key) catch {
                    var res = HttpResponse.init(500, "Internal Server Error", alloc)
                        .withBody("handshake allocation failed");
                    res.keep_alive = false;
                    return respond(server, &req, res);
                };
                return .{ .ws_events = .{
                    .events = w.events,
                    .user = w.user,
                    .handshake_response = accept_resp,
                    .register_ctx = ctx_ptr,
                    .register_fn = registerLoopWsClient,
                    .unregister_ctx = ctx_ptr,
                    .unregister_fn = unregisterLoopWsClient,
                } };
            },
            .sse => {
                if (server.tls_ctx != null) {
                    var res = HttpResponse.init(501, "Not Implemented", alloc)
                        .withBody("SSE is not available over TLS yet.");
                    res.keep_alive = false;
                    return respond(server, &req, res);
                }
                return .{ .hijack_sse = .{ .ctx = ctx_ptr, .run = runSseServe } };
            },
        }
    }

    if (server.static_dir_handler != null and server.static_dir_cfg != null) {
        return .{ .hijack_static = .{ .ctx = ctx_ptr, .run = runStaticServe } };
    }
    var not_found = try buildNotFoundResponse(server, alloc, req.path);
    server.applyCORSResponse(&req, &not_found) catch {};
    server.applySecurityHeadersTo(&not_found);
    not_found.keep_alive = server.clientWantsKeepAlive(&req);
    return respond(server, &req, not_found);
}

fn wsWriteAdapter(ctx: ?*anyopaque, target_fd: i32, data: []const u8) anyerror!usize {
    const server_ptr: *GinwaServer = @ptrCast(@alignCast(ctx.?));
    return server_ptr.sendToClient(target_fd, data);
}

/// Event-loop WS registration hooks handed to the loop (which owns the fd and
/// the outbox). The manager keeps the client visible to `broadcast` /
/// `clientCount`; frames reach the socket through the loop's queue.
fn registerLoopWsClient(ctx: *anyopaque, fd: i32, queue: *ws_queue.Queue) anyerror![16]u8 {
    const server: *GinwaServer = @ptrCast(@alignCast(ctx));
    return server.ws_manager.registerClientWithQueue(fd, queue);
}

fn unregisterLoopWsClient(ctx: *anyopaque, id: *const [16]u8) void {
    const server: *GinwaServer = @ptrCast(@alignCast(ctx));
    server.ws_manager.removeClient(id, .explicit);
}

fn runStaticServe(ctx_ptr: *anyopaque, alloc: std.mem.Allocator, io: std.Io, fd: SocketFd, req_bytes: []const u8) void {
    const server: *GinwaServer = @ptrCast(@alignCast(ctx_ptr));
    nb_socket_mod.setBlocking(fd) catch {
        closeFd(fd);
        return;
    };
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();
    var req = http_parser.parseRequest(req_bytes, a, io, fd) catch {
        closeFd(fd);
        return;
    };
    const lookup: context.LookupResult = if (server.context_store) |store|
        context.contextFromRequest(req, store)
    else
        .{ .context = null, .id = null };
    var session = Session.init(server.context_store, lookup.context, lookup.id);
    req.session = &session;

    const stream: Stream = .{ .plain = fd };
    const handler = server.static_dir_handler orelse {
        serveNotFound(server, a, stream, req.path);
        closeFd(fd);
        return;
    };
    const cfg = server.static_dir_cfg orelse {
        serveNotFound(server, a, stream, req.path);
        closeFd(fd);
        return;
    };
    var range_hdr: ?[]const u8 = null;
    var h_it = req.headers.iterator();
    while (h_it.next()) |entry| {
        if (std.ascii.eqlIgnoreCase(entry.key_ptr.*, "range")) {
            range_hdr = entry.value_ptr.*;
            break;
        }
    }
    handler(cfg, a, io, req.path, range_hdr, stream) catch {
        serveNotFound(server, a, stream, req.path);
    };
    closeFd(fd);
}

fn buildNotFoundResponse(server: *GinwaServer, alloc: std.mem.Allocator, request_path: []const u8) anyerror!HttpResponse {
    if (server.not_found_handler) |build| {
        if (try build(alloc, request_path)) |custom| return custom;
    }
    return http_parser.notFound(alloc);
}

fn serveNotFound(server: *GinwaServer, alloc: std.mem.Allocator, stream: Stream, request_path: []const u8) void {
    var nf = buildNotFoundResponse(server, alloc, request_path) catch http_parser.notFound(alloc);
    server.applySecurityHeadersTo(&nf);
    const bytes = nf.toBytes() catch return;
    defer alloc.free(bytes);
    stream.writeAll(bytes) catch {};
}

fn sseCorsHeaders(buffer: []u8, server: *GinwaServer, req: *const HttpRequest) []const u8 {
    if (!server.cors.enabled) return "Access-Control-Allow-Origin: *\r\n";
    const origin = security.getRequestOrigin(req) orelse return "";
    const host = security.extractHost(origin);
    for (server.cors.allowed_origins) |candidate| {
        if (!std.ascii.eqlIgnoreCase(host, candidate)) continue;
        return std.fmt.bufPrint(buffer, "Access-Control-Allow-Origin: {s}\r\nVary: Origin\r\n{s}", .{
            origin,
            if (server.cors.allow_credentials) "Access-Control-Allow-Credentials: true\r\n" else "",
        }) catch "";
    }
    return "";
}

fn runSseServe(ctx_ptr: *anyopaque, alloc: std.mem.Allocator, io: std.Io, fd: SocketFd, req_bytes: []const u8) void {
    const server: *GinwaServer = @ptrCast(@alignCast(ctx_ptr));
    // SSE writes stay NON-blocking: one slow peer must never park a whole
    // fan-out round behind SO_SNDTIMEO. A would-block write fails the frame,
    // the client is dropped and reconnects (SSE is lossy by design).
    nb_socket_mod.setNonBlocking(fd) catch {
        closeFd(fd);
        return;
    };
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();
    var req = http_parser.parseRequest(req_bytes, a, io, fd) catch {
        closeFd(fd);
        return;
    };
    const lookup: context.LookupResult = if (server.context_store) |store|
        context.contextFromRequest(req, store)
    else
        .{ .context = null, .id = null };
    var session = Session.init(server.context_store, lookup.context, lookup.id);
    req.session = &session;

    const http_ctx = HttpContext{
        .allocator = a,
        .io = io,
        .allowed_origins = server.cors.allowed_origins,
    };
    const result = server.router.matchRoute(req.method, req.path, &req, http_ctx) orelse {
        closeFd(fd);
        return;
    };
    const sse = switch (result) {
        .sse => |s| s,
        else => {
            closeFd(fd);
            return;
        },
    };
    const stream: Stream = .{ .plain = fd };
    const base_headers = "HTTP/1.1 200 OK\r\n" ++
        "Content-Type: text/event-stream\r\n" ++
        "Cache-Control: no-cache\r\n" ++
        "Connection: close\r\n" ++
        "Transfer-Encoding: chunked\r\n" ++
        "X-Accel-Buffering: no\r\n";
    var cors_buffer: [512]u8 = undefined;
    const cors_headers = sseCorsHeaders(&cors_buffer, server, &req);
    stream.writeAll(base_headers) catch {
        closeFd(fd);
        return;
    };
    if (cors_headers.len > 0) {
        stream.writeAll(cors_headers) catch {
            closeFd(fd);
            return;
        };
    }
    stream.writeAll("\r\n") catch {
        closeFd(fd);
        return;
    };
    const client_id = server.sse_manager.registerClient(fd) catch {
        closeFd(fd);
        return;
    };

    var sse_ctx = sse.ctx;
    sse_ctx.client_id = client_id;
    sse_ctx.allocator = a;
    const res = http_parser.HttpResponse.init(200, "OK", a);
    var manager_owns_conn = false;
    _ = sse.handler(sse_ctx, sse.req, res) catch |err| {
        if (err == error.WouldBlock) {
            manager_owns_conn = true;
        } else {
            log.info("SSE handler error: {s}\n", .{@errorName(err)});
        }
    };

    if (manager_owns_conn) {
        return;
    }

    server.sse_manager.removeClient(client_id, .explicit_shutdown);
}

fn runWsServe(ctx_ptr: *anyopaque, alloc: std.mem.Allocator, io: std.Io, fd: SocketFd, req_bytes: []const u8) void {
    const server: *GinwaServer = @ptrCast(@alignCast(ctx_ptr));
    nb_socket_mod.setBlocking(fd) catch {
        closeFd(fd);
        return;
    };
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const a = arena.allocator();
    var req = http_parser.parseRequest(req_bytes, a, io, fd) catch {
        closeFd(fd);
        return;
    };
    const lookup: context.LookupResult = if (server.context_store) |store|
        context.contextFromRequest(req, store)
    else
        .{ .context = null, .id = null };
    var session = Session.init(server.context_store, lookup.context, lookup.id);
    req.session = &session;

    const http_ctx = HttpContext{
        .allocator = a,
        .io = io,
        .allowed_origins = server.cors.allowed_origins,
    };
    const result = server.router.matchRoute(req.method, req.path, &req, http_ctx) orelse {
        closeFd(fd);
        return;
    };
    var blocking_handler: ?router.WsHandlerFn = null;
    var events: ?*const ws_events.Events = null;
    var events_user: ?*anyopaque = null;
    switch (result) {
        .websocket => |w| blocking_handler = w.handler,
        .websocket_events => |w| {
            events = w.events;
            events_user = w.user;
        },
        else => {
            closeFd(fd);
            return;
        },
    }
    const stream: Stream = .{ .plain = fd };
    if (!ws_handshake.isWebSocketRequest(&req)) {
        const bad = http_parser.badRequest("WebSocket upgrade required", a);
        const bytes = bad.toBytes() catch {
            closeFd(fd);
            return;
        };
        defer a.free(bytes);
        stream.writeAll(bytes) catch {};
        closeFd(fd);
        return;
    }
    const key = ws_handshake.extractWebSocketKey(&req) catch {
        closeFd(fd);
        return;
    };
    const accept_resp = ws_handshake.buildAcceptResponse(a, key) catch {
        closeFd(fd);
        return;
    };
    defer a.free(accept_resp);
    stream.writeAll(accept_resp) catch {
        closeFd(fd);
        return;
    };

    var client_id = server.ws_manager.registerClient(fd, wsWriteAdapter, ctx_ptr) catch {
        closeFd(fd);
        return;
    };
    if (blocking_handler) |h| {
        h(http_ctx, req, ctx_ptr, fd, &client_id) catch |err| {
            log.info("WebSocket handler error: {s}\n", .{@errorName(err)});
        };
    } else if (events) |ev| {
        runBlockingWsEvents(server, stream, a, ev, events_user, fd);
    }

    const close_payload = "\x03\xe8"; // status 1000 normal closure
    const close_frame = ws_frames.encodeFrame(a, .{
        .opcode = .close,
        .payload = close_payload,
    }) catch null;
    if (close_frame) |cf| {
        defer a.free(cf);
        stream.writeAll(cf) catch {};
    }
    server.ws_manager.removeClient(&client_id, .explicit);
    closeFd(fd);
}

const BlockingWsSend = struct {
    stream: Stream,
    alloc: std.mem.Allocator,
};

fn blockingWsSend(ctx: *anyopaque, _: u64, opcode: ws_frames.Opcode, payload: []const u8) anyerror!void {
    const st: *BlockingWsSend = @ptrCast(@alignCast(ctx));
    var stack: [1024]u8 = undefined;
    if (ws_frames.encodeFrameBuf(&stack, .{ .opcode = opcode, .payload = payload })) |frame| {
        return st.stream.writeAll(frame);
    }
    const frame = try ws_frames.encodeFrame(st.alloc, .{ .opcode = opcode, .payload = payload });
    defer st.alloc.free(frame);
    return st.stream.writeAll(frame);
}

/// Blocking adapter for `Router.wsEvents` on the legacy thread-per-connection
/// listener (the event loop has its own zero-thread path). Same callbacks,
/// same frame handling; `send` writes through the blocking stream.
fn runBlockingWsEvents(server: *GinwaServer, stream: Stream, a: std.mem.Allocator, events: *const ws_events.Events, user: ?*anyopaque, fd: i32) void {
    var send_state = BlockingWsSend{ .stream = stream, .alloc = a };
    const conn = ws_events.Conn{
        .user = user,
        .fd = fd,
        .conn_id = 0,
        .allocator = a,
        .send_ctx = @ptrCast(&send_state),
        .send_fn = blockingWsSend,
    };
    if (events.on_open) |f| f(conn);

    var acc: std.ArrayListUnmanaged(u8) = .empty;
    defer acc.deinit(a);
    var tmp: [8192]u8 = undefined;
    var done = false;
    while (!done) {
        const n = server.recvFromClient(fd, &tmp) catch break;
        if (n == 0) break;
        acc.appendSlice(a, tmp[0..n]) catch break;
        var consumed: usize = 0;
        while (ws_frames.frameWireLen(acc.items[consumed..])) |wire| {
            const view = ws_frames.parseFrameView(acc.items[consumed..][0..wire]) catch {
                done = true;
                break;
            } orelse break;
            switch (view.opcode) {
                .text, .binary, .continuation => events.on_message(conn, view.opcode, view.payload),
                .ping => blockingWsSend(conn.send_ctx, 0, .pong, view.payload) catch {},
                .pong => {},
                .close => done = true,
            }
            consumed += wire;
            if (done) break;
        }
        if (consumed > 0 and !done) {
            const rest = acc.items.len - consumed;
            std.mem.copyForwards(u8, acc.items[0..rest], acc.items[consumed..]);
            acc.shrinkRetainingCapacity(rest);
        }
    }
    if (events.on_close) |f| f(conn);
}

fn runH2Serve(ctx_ptr: *anyopaque, alloc: std.mem.Allocator, io: std.Io, fd: SocketFd, data: []const u8) void {
    _ = io;
    const server: *GinwaServer = @ptrCast(@alignCast(ctx_ptr));
    nb_socket_mod.setBlocking(fd) catch {
        closeFd(fd);
        return;
    };
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    var fixed_buffer: [64 * 1024]u8 = undefined;
    var fixed = std.heap.BufferFirstAllocator.init(&fixed_buffer, arena.allocator());
    const stream: Stream = .{ .plain = fd };
    http2_server.serveConnection(server, stream, fixed.allocator(), data, .{}) catch |err| {
        log.info("HTTP_SERVER: h2 connection ended: {s}\n", .{@errorName(err)});
    };
    closeFd(fd);
}

fn runTlsServe(ctx_ptr: *anyopaque, alloc: std.mem.Allocator, io: std.Io, fd: SocketFd, data: []const u8) void {
    _ = data;
    const server: *GinwaServer = @ptrCast(@alignCast(ctx_ptr));
    installTlsStreamOps();
    const tls_ctx = server.tls_ctx orelse {
        closeFd(fd);
        return;
    };
    nb_socket_mod.setBlocking(fd) catch {
        closeFd(fd);
        return;
    };
    var tls_conn = tls_mod.Conn.accept(tls_ctx, fd) catch |err| {
        log.info("HTTP_SERVER: TLS handshake failed: {s}\n", .{@errorName(err)});
        closeFd(fd);
        return;
    };
    defer tls_conn.deinit();
    const stream: Stream = .{ .tls = @ptrCast(tls_conn) };
    const negotiated = tls_conn.selectedAlpn();
    log.info("HTTP_SERVER: TLS ok (alpn='{s}' len={d})\n", .{ negotiated, negotiated.len });
    if (std.mem.eql(u8, negotiated, tls_mod.alpn_h2)) {
        var arena = std.heap.ArenaAllocator.init(alloc);
        defer arena.deinit();
        var fixed_buffer: [64 * 1024]u8 = undefined;
        var fixed = std.heap.BufferFirstAllocator.init(&fixed_buffer, arena.allocator());
        http2_server.serveConnection(server, stream, fixed.allocator(), "", .{}) catch |err| {
            log.info("HTTP_SERVER: h2 (TLS) connection ended: {s}\n", .{@errorName(err)});
        };
        closeFd(fd);
        return;
    }

    var request_arena = std.heap.ArenaAllocator.init(alloc);
    defer request_arena.deinit();
    var request_buffer: [8 * 1024]u8 = undefined;
    var request_fixed = std.heap.BufferFirstAllocator.init(&request_buffer, request_arena.allocator());
    const request_allocator = request_fixed.allocator();
    var keep_alive_count: u32 = 0;
    while (true) {
        keep_alive_count += 1;
        request_fixed.fixed_buffer_allocator.reset();
        _ = request_arena.reset(.retain_capacity);
        const a = request_allocator;
        var rb = RequestBuffer.init(a);
        const request_data = rb.readFullRequestStream(stream) catch break;
        var req = http_parser.parseRequest(request_data, a, io, fd) catch break;
        const http_ctx = HttpContext{
            .allocator = a,
            .io = io,
            .allowed_origins = server.cors.allowed_origins,
        };
        const result = dispatchEventLoopRequest(ctx_ptr, a, request_data, &req, http_ctx) catch break;
        switch (result) {
            .respond => |r| {
                var rr = r;
                rr.keep_alive = rr.keep_alive and keep_alive_count < 1000;
                const bytes = rr.toBytes() catch break;
                defer a.free(bytes);
                stream.writeAll(bytes) catch break;
                if (!rr.keep_alive) break;
            },
            .hijack_static => {
                var sreq = http_parser.parseRequest(request_data, a, io, fd) catch break;
                const slookup: context.LookupResult = if (server.context_store) |store|
                    context.contextFromRequest(sreq, store)
                else
                    .{ .context = null, .id = null };
                var ssession = Session.init(server.context_store, slookup.context, slookup.id);
                sreq.session = &ssession;
                const shandler = server.static_dir_handler orelse break;
                const scfg = server.static_dir_cfg orelse break;
                var range_hdr: ?[]const u8 = null;
                var h_it = sreq.headers.iterator();
                while (h_it.next()) |entry| {
                    if (std.ascii.eqlIgnoreCase(entry.key_ptr.*, "range")) {
                        range_hdr = entry.value_ptr.*;
                        break;
                    }
                }
                shandler(scfg, a, io, sreq.path, range_hdr, stream) catch {};
                break; // static responses are unframed: never reuse
            },
            .hijack_sse, .hijack_ws => break,
            .ws_events => {
                // The TLS loop has no event-loop fd to hand the WS connection
                // to, and the blocking adapter needs the raw fd.
                var res = HttpResponse.init(501, "Not Implemented", a)
                    .withBody("WebSocket is not available over TLS yet.");
                res.keep_alive = false;
                const bytes = res.toBytes() catch break;
                defer a.free(bytes);
                stream.writeAll(bytes) catch {};
                break;
            },
        }
        rb.deinit();
    }
    closeFd(fd);
}

pub const RequestBuffer = @import("request_buffer.zig").RequestBuffer;
pub const SseEvent = struct {
    data: []const u8,
    event_type: ?[]const u8 = null,
};

pub const CORSConfig = security.CORSConfig;

// Tests — moved here from `event_loop_server_test.zig` (file deleted; lives next to the impl).

comptime {
    _ = @import("http_server_event_loop_tests.zig");
    _ = @import("http_server_tests.zig");
}

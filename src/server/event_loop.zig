const std = @import("std");
const builtin = @import("builtin");
const log = @import("../log.zig");

const nb = @import("nb_socket.zig");
const http_parser = @import("http_parser.zig");
const worker_pool_mod = @import("worker_pool.zig");
const connection_reader = @import("connection_reader.zig");
const h2_constants = @import("http2/constants.zig");

pub const HttpRequest = http_parser.HttpRequest;
pub const HttpResponse = http_parser.HttpResponse;
pub const HttpContext = http_parser.HttpContext;

// .direct runs on the loop thread; .worker_pool requires a thread-safe allocator.
const types = @import("event_loop_types.zig");
pub const DispatchMode = types.DispatchMode;
pub const Config = types.Config;
pub const OnRequestFn = types.OnRequestFn;
pub const HijackRunFn = types.HijackRunFn;
pub const Hijack = types.Hijack;
pub const DispatchResult = types.DispatchResult;
pub const ConnState = types.ConnState;
pub const Conn = types.Conn;
pub const Stats = types.Stats;
pub const Completion = types.Completion;
const ServeArgs = struct {
    alloc: std.mem.Allocator,
    io: std.Io,
    run: HijackRunFn,
    ctx: *anyopaque,
    fd: i32,
    req_bytes: ?[]u8,
};

const OffloadJob = struct {
    loop: *EventLoop,
    conn_id: u64,
    req_bytes: []u8,
    ka_count: u32,
    client_fd: i32,
};

const request_storage = @import("request_storage.zig");
const request_storage_bytes = request_storage.request_storage_bytes;
const RequestSlab = request_storage.RequestSlab;
const RequestStoragePool = request_storage.RequestStoragePool;
const RequestStorage = request_storage.RequestStorage;
pub fn findHeaderEnd(buf: []const u8) ?usize {
    const idx = std.mem.indexOf(u8, buf, "\r\n\r\n") orelse return null;
    return idx + 4;
}

pub fn parseContentLength(header_block: []const u8) !usize {
    var lines = std.mem.splitSequence(u8, header_block, "\r\n");
    _ = lines.next(); // request line
    while (lines.next()) |line| {
        if (line.len > 15 and std.ascii.eqlIgnoreCase(line[0..14], "content-length")) {
            const colon = std.mem.indexOf(u8, line, ":") orelse continue;
            const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
            return std.fmt.parseInt(usize, value, 10) catch return error.BadRequest;
        }
    }
    return 0;
}

pub fn extractRequestLen(buf: []const u8, max_request_bytes: usize) !?usize {
    const head_end = findHeaderEnd(buf) orelse {
        if (buf.len > max_request_bytes) return error.RequestTooLarge;
        return null;
    };
    const cl = parseContentLength(buf[0..head_end]) catch return error.BadRequest;
    const total = head_end + cl;
    if (total > max_request_bytes) return error.RequestTooLarge;
    if (buf.len < total) return null;
    return total;
}

fn nowMs(io: std.Io) i64 {
    const ts = std.Io.Timestamp.now(io, .real);
    return @intCast(@divTrunc(ts.nanoseconds, std.time.ns_per_ms));
}

fn closeFd(fd: i32) void {
    nb.closeSocket(fd);
}

// Workers share request_pool/completions; alloc must be thread-safe; other state is loop-thread-only.
pub const EventLoop = struct {
    alloc: std.mem.Allocator,
    io: std.Io,
    cfg: Config,
    listener_fd: i32 = -1,
    conns: std.ArrayList(Conn) = .empty,
    /// id -> position in `conns`. Removals are swapRemove, so an entry is O(1)
    /// to fix up; without this, one hijack did an O(N) shift and a connect
    /// burst was O(N^2) (14 k SSE conns took ~15 s to hand off).
    conn_index: std.AutoHashMapUnmanaged(u64, usize) = .empty,
    /// One-way stop latch: starts true, `requestShutdown` clears it, and `run` NEVER sets it back.
    /// A start-time `store(true)` raced with a shutdown that landed before the loop thread entered
    /// `run` (the false was overwritten and the loop polled forever).
    running: std.atomic.Value(bool) = .init(true),
    stats: Stats = .{},
    on_request: ?OnRequestFn = null,
    on_request_ctx: ?*anyopaque = null,
    http_ctx_template: HttpContext = undefined,
    next_conn_id: u64 = 1,
    pool: ?worker_pool_mod.WorkerPool = null,
    request_pool: ?RequestStoragePool = null,
    static_pool: ?worker_pool_mod.WorkerPool = null,
    static_lock: std.atomic.Mutex = .unlocked,
    hijack_threads: std.ArrayList(std.Thread) = .empty,
    hijacked_fds: std.ArrayList(i32) = .empty,
    hijack_lock: std.atomic.Mutex = .unlocked,
    completions: std.ArrayList(Completion) = .empty,
    compl_lock: std.atomic.Mutex = .unlocked,
    compl_dropped: u64 = 0,
    wake_read: i32 = -1,
    wake_write: i32 = -1,

    pub fn init(alloc: std.mem.Allocator, io: std.Io, cfg: Config) EventLoop {
        return .{ .alloc = alloc, .io = io, .cfg = cfg };
    }

    fn requestStorage(self: *EventLoop) RequestStorage {
        return RequestStorage.init(if (self.request_pool) |*pool| pool else null, self.alloc);
    }

    // Shutdown hijacked fds BEFORE joining: a parked read() deadlocks teardown; the worker owns and closes its fd.
    pub fn deinit(self: *EventLoop) void {
        for (self.hijacked_fds.items) |fd| nb.shutdownSocket(fd);
        self.hijacked_fds.deinit(self.alloc);
        if (self.pool) |*p| {
            p.stop();
            p.deinit();
            self.pool = null;
        }
        if (self.static_pool) |*p| {
            p.stop();
            p.deinit();
            self.static_pool = null;
        }
        if (self.request_pool) |*p| {
            p.deinit();
            self.request_pool = null;
        }
        for (self.hijack_threads.items) |t| t.join();
        self.hijack_threads.deinit(self.alloc);
        self.freeCompletions();
        self.completions.deinit(self.alloc);
        for (self.conns.items) |*c| {
            closeFd(c.fd);
            c.deinit(self.alloc);
        }
        self.conns.deinit(self.alloc);
        self.conn_index.deinit(self.alloc);
        if (self.wake_read != -1) {
            closeFd(self.wake_read);
            self.wake_read = -1;
        }
        if (self.wake_write != -1) {
            closeFd(self.wake_write);
            self.wake_write = -1;
        }
    }

    fn freeCompletions(self: *EventLoop) void {
        while (!self.compl_lock.tryLock()) std.atomic.spinLoopHint();
        defer self.compl_lock.unlock();
        for (self.completions.items) |cm| {
            if (cm.body) |b| self.alloc.free(b);
        }
        self.completions.clearRetainingCapacity();
        self.stats.completion_dropped += self.compl_dropped;
        self.compl_dropped = 0;
    }

    pub fn requestShutdown(self: *EventLoop) void {
        self.running.store(false, .monotonic);
    }

    fn removeAt(self: *EventLoop, idx: usize, reason: enum { idle, err }) void {
        var c = self.swapRemoveConn(idx);
        closeFd(c.fd);
        c.deinit(self.alloc);
        if (reason == .idle) self.stats.closed_idle += 1 else self.stats.closed_error += 1;
    }

    // Transfer fd ownership to the hijack worker without closing it here.
    fn forgetConn(self: *EventLoop, idx: usize) void {
        var c = self.swapRemoveConn(idx);
        while (!self.hijack_lock.tryLock()) std.atomic.spinLoopHint();
        self.hijacked_fds.append(self.alloc, c.fd) catch {};
        self.hijack_lock.unlock();
        c.deinit(self.alloc);
        self.stats.hijacked += 1;
    }

    fn freeHijackData(self: *EventLoop, data: ?[]u8) void {
        if (data) |b| self.alloc.free(b);
    }

    pub fn run(
        self: *EventLoop,
        listener_fd: i32,
        on_request: OnRequestFn,
        on_request_ctx: *anyopaque,
        http_ctx_template: HttpContext,
    ) !void {
        self.listener_fd = listener_fd;
        self.on_request = on_request;
        self.on_request_ctx = on_request_ctx;
        self.http_ctx_template = http_ctx_template;
        try nb.setNonBlocking(listener_fd);

        const use_pool = self.cfg.dispatch_mode == .worker_pool;
        const worker_count = if (self.cfg.worker_threads == 0)
            @max(2, std.Thread.getCpuCount() catch 4)
        else
            self.cfg.worker_threads;
        const request_slabs = if (use_pool) worker_count + 1 else 1;
        self.request_pool = try RequestStoragePool.init(self.alloc, request_slabs);
        defer if (self.request_pool) |*p| {
            p.deinit();
            self.request_pool = null;
        };
        if (use_pool) {
            const pair = try nb.socketPair();
            self.wake_read = pair.read;
            self.wake_write = pair.write;
            errdefer {
                if (self.wake_read != -1) {
                    closeFd(self.wake_read);
                    closeFd(self.wake_write);
                    self.wake_read = -1;
                    self.wake_write = -1;
                }
            }
            self.pool = try worker_pool_mod.WorkerPool.init(self.alloc, self.io, .{
                .thread_count = self.cfg.worker_threads,
                .queue_depth = self.cfg.worker_queue_depth,
            });
            errdefer {
                if (self.pool) |*p| {
                    p.deinit();
                    self.pool = null;
                }
            }
            try self.pool.?.start();
        }
        // Stop and join workers before releasing request slabs.
        defer if (self.static_pool) |*sp| {
            sp.stop();
            sp.deinit();
            self.static_pool = null;
        };
        defer if (self.pool) |*p| {
            p.stop();
            p.deinit();
            self.pool = null;
            self.freeCompletions();
            closeFd(self.wake_read);
            closeFd(self.wake_write);
            self.wake_read = -1;
            self.wake_write = -1;
        };

        // Sized by max_conns: the old fixed 4096-entry stack buffer deadlocked the
        // loop once acceptDrain pushed the conn list past it (the loop slept forever
        // instead of polling a subset).
        const poll_cap: usize = @max(self.cfg.max_conns, 4096) + 2;
        const pollfds_buf = try self.alloc.alloc(nb.PollFd, poll_cap);
        defer self.alloc.free(pollfds_buf);
        const poll_ids_buf = try self.alloc.alloc(u64, poll_cap);
        defer self.alloc.free(poll_ids_buf);

        while (self.running.load(.monotonic)) {
            const extra: usize = if (use_pool) 2 else 1;
            pollfds_buf[0] = nb.pollIn(listener_fd);
            const conn_base: usize = extra;
            if (use_pool) pollfds_buf[1] = nb.pollIn(self.wake_read);
            var n_polled: usize = 0;
            for (self.conns.items) |*c| {
                if (c.pending) continue;
                // Full poll set: serve a subset this round. The rest are served as
                // earlier conns are responded to / hijacked and leave the list.
                if (conn_base + n_polled >= pollfds_buf.len) break;
                poll_ids_buf[n_polled] = c.id;
                pollfds_buf[conn_base + n_polled] = if (c.state == .writing)
                    nb.pollInOut(c.fd)
                else
                    nb.pollIn(c.fd);
                n_polled += 1;
            }
            const timeout = self.pollTimeoutMs();
            const ready = try nb.pollOnce(pollfds_buf[0 .. n_polled + extra], timeout);

            if (!self.running.load(.monotonic)) break;
            _ = ready;

            if ((pollfds_buf[0].revents & nb.POLL.IN) != 0) {
                const before = self.conns.items.len;
                self.acceptDrain();
                if (self.cfg.tls_enabled) self.hijackNewConns(before);
            }
            if (nb.isErrorHungup(pollfds_buf[0].revents)) {
                break;
            }

            if (use_pool and (pollfds_buf[1].revents & nb.POLL.IN) != 0) {
                self.drainCompletions();
                if (!self.running.load(.monotonic)) break;
            }

            var i: usize = n_polled;
            while (i > 0) {
                i -= 1;
                const re = pollfds_buf[conn_base + i].revents;
                if (re == 0) continue;
                const idx = self.findConn(poll_ids_buf[i]) orelse continue;
                if (nb.isErrorHungup(re) and (re & nb.POLL.IN) == 0 and (re & nb.POLL.OUT) == 0) {
                    if (self.conns.items[idx].pending) continue;
                    self.removeAt(idx, .err);
                    continue;
                }
                self.serviceConn(idx, re);
                if (!self.running.load(.monotonic)) break;
            }

            self.sweepTimeouts();
        }

        // Completions that landed after the last poll are still ours to account:
        // a hijacked conn must register its fd (deinit shuts those down before
        // joining the pool) and its stats, and every accepted job must be
        // released exactly once.
        self.drainCompletions();
    }

    fn pollTimeoutMs(self: *EventLoop) i32 {
        if (self.cfg.idle_timeout_ms <= 0 and self.cfg.header_timeout_ms <= 0) return 250;
        const now = nowMs(self.io);
        var min_wait: i64 = 250;
        for (self.conns.items) |*c| {
            if (self.cfg.idle_timeout_ms > 0) {
                const idle_left = (c.last_active_ms + self.cfg.idle_timeout_ms) - now;
                if (idle_left < min_wait) min_wait = idle_left;
            }
            if (self.cfg.header_timeout_ms > 0 and c.read_buf.items.len > 0 and c.state == .reading) {
                const head_left = (c.req_start_ms + self.cfg.header_timeout_ms) - now;
                if (head_left < min_wait) min_wait = head_left;
            }
        }
        if (min_wait < 0) return 0;
        if (min_wait > 250) return 250;
        return @intCast(min_wait);
    }

    fn acceptDrain(self: *EventLoop) void {
        var accepted: usize = 0;
        while (accepted < 64) : (accepted += 1) {
            const fd = nb.acceptNonBlocking(self.listener_fd) catch |err| {
                if (err == error.WouldBlock) return;
                return; // AcceptFailed — try again next tick
            };
            self.stats.accepted += 1;
            if (self.conns.items.len >= self.cfg.max_conns) {
                self.stats.dropped_backpressure += 1;
                closeFd(fd);
                continue;
            }
            nb.setNonBlocking(fd) catch {
                closeFd(fd);
                continue;
            };
            nb.applyTcpTuning(fd);
            const now = nowMs(self.io);
            const id = self.next_conn_id;
            self.next_conn_id += 1;
            self.conns.append(self.alloc, .{
                .fd = fd,
                .id = id,
                .req_start_ms = now,
                .last_active_ms = now,
            }) catch {
                closeFd(fd);
                continue;
            };
            self.conn_index.put(self.alloc, id, self.conns.items.len - 1) catch {
                var drop = self.conns.pop().?;
                drop.deinit(self.alloc);
                closeFd(drop.fd);
                continue;
            };
        }
    }

    fn serviceConn(self: *EventLoop, idx: usize, revents: i16) void {
        if (idx >= self.conns.items.len) return;
        var c = &self.conns.items[idx];

        if (c.pending) return;

        if ((revents & nb.POLL.IN) != 0 and c.state == .reading) {
            self.readAvailable(idx) orelse return; // closed inside
            if (idx >= self.conns.items.len) return;
            c = &self.conns.items[idx];
        }
        if (c.state == .writing and ((revents & nb.POLL.OUT) != 0 or (revents & nb.POLL.IN) != 0)) {
            self.flushWrites(idx) orelse return;
        } else if (c.state == .writing) {}
    }

    fn readAvailable(self: *EventLoop, idx: usize) ?void {
        var c = &self.conns.items[idx];
        var tmp: [8192]u8 = undefined;
        while (true) {
            const r = nb.recvNonBlocking(c.fd, &tmp) catch {
                self.removeAt(idx, .err);
                return null;
            };
            const n = r orelse break; // would block — drained
            if (n == 0) { // EOF
                self.removeAt(idx, .err);
                return null;
            }
            if (c.req_start_ms == 0) c.req_start_ms = nowMs(self.io);
            c.last_active_ms = nowMs(self.io);
            c.read_buf.appendSlice(self.alloc, tmp[0..n]) catch {
                self.removeAt(idx, .err);
                return null;
            };
            if (c.read_buf.items.len > self.cfg.max_request_bytes) {
                self.sendErrorAndClose(idx, 413, "Content Too Large");
                self.stats.err_413 += 1;
                return null;
            }
        }
        self.dispatchBuffered(idx) orelse return null;
    }

    fn dispatchBuffered(self: *EventLoop, idx: usize) ?void {
        var dispatched: usize = 0;
        while (dispatched < 4) {
            if (idx >= self.conns.items.len) return null;
            var c = &self.conns.items[idx];
            if (c.pending) return;
            if (self.cfg.h2c_enabled and !c.h1_confirmed) {
                switch (connection_reader.sniff(c.read_buf.items)) {
                    .h2 => return self.hijackH2(idx),
                    .maybe_h2 => return, // proper prefix, need more bytes
                    .h1 => c.h1_confirmed = true,
                }
                if (idx >= self.conns.items.len) return null;
                c = &self.conns.items[idx];
            }
            const req_len = extractRequestLen(c.read_buf.items, self.cfg.max_request_bytes) catch |err| {
                if (err == error.RequestTooLarge) {
                    self.sendErrorAndClose(idx, 413, "Content Too Large");
                    self.stats.err_413 += 1;
                } else {
                    self.sendErrorAndClose(idx, 400, "Bad Request");
                    self.stats.err_400 += 1;
                }
                return null;
            };
            const len = req_len orelse return; // need more bytes
            if (self.cfg.dispatch_mode == .worker_pool and self.pool != null) {
                self.dispatchOffload(idx, len) orelse return null;
            } else {
                self.dispatchOne(idx, len) orelse return null;
            }
            dispatched += 1;
            if (idx >= self.conns.items.len) return null;
            c = &self.conns.items[idx];
            if (c.pending or c.state != .reading) break;
        }
    }

    fn hijackH2(self: *EventLoop, idx: usize) ?void {
        const c = &self.conns.items[idx];
        const data = self.alloc.dupe(u8, c.read_buf.items) catch {
            return self.sendErrorAndClose(idx, 500, "Internal Server Error");
        };
        const h = Hijack{ .ctx = self.on_request_ctx.?, .run = h2HijackRun };
        if (!self.spawnServeThread(h, c.fd, data)) {
            self.alloc.free(data);
            return self.removeAt(idx, .err);
        }
        self.forgetConn(idx);
        return null;
    }

    var h2_hijack_run: ?HijackRunFn = null;

    pub fn setH2HijackRun(hook: HijackRunFn) void {
        h2_hijack_run = hook;
    }

    fn h2HijackRun(ctx: *anyopaque, alloc: std.mem.Allocator, io: std.Io, fd: i32, data: []const u8) void {
        if (h2_hijack_run) |hook| {
            hook(ctx, alloc, io, fd, data);
        } else {
            nb.closeSocket(fd);
        }
    }

    fn consumeReadBytes(self: *EventLoop, idx: usize, len: usize) void {
        const c = &self.conns.items[idx];
        const remaining = c.read_buf.items.len - len;
        if (remaining > 0) {
            std.mem.copyForwards(u8, c.read_buf.items[0..remaining], c.read_buf.items[len..]);
        }
        c.read_buf.shrinkRetainingCapacity(remaining);
    }

    fn serveThreadMain(raw: *anyopaque) void {
        const args: *ServeArgs = @ptrCast(@alignCast(raw));
        args.run(args.ctx, args.alloc, args.io, args.fd, args.req_bytes orelse &[_]u8{});
        if (args.req_bytes) |b| args.alloc.free(b);
        args.alloc.destroy(args);
    }

    fn spawnServeThread(self: *EventLoop, h: Hijack, fd: i32, req_bytes: ?[]u8) bool {
        const args = self.alloc.create(ServeArgs) catch return false;
        args.* = .{
            .alloc = self.alloc,
            .io = self.io,
            .run = h.run,
            .ctx = h.ctx,
            .fd = fd,
            .req_bytes = req_bytes,
        };
        const t = std.Thread.spawn(.{}, serveThreadMain, .{args}) catch {
            self.alloc.destroy(args);
            return false;
        };
        while (!self.hijack_lock.tryLock()) std.atomic.spinLoopHint();
        self.hijack_threads.append(self.alloc, t) catch {
            self.hijack_lock.unlock();
            t.detach();
            return true;
        };
        self.hijack_lock.unlock();
        return true;
    }

    fn getStaticPool(self: *EventLoop) !*worker_pool_mod.WorkerPool {
        if (self.static_pool == null) {
            self.static_pool = try worker_pool_mod.WorkerPool.init(self.alloc, self.io, .{
                .thread_count = 4,
                .queue_depth = 64,
            });
            errdefer {
                self.static_pool.?.deinit();
                self.static_pool = null;
            }
            try self.static_pool.?.start();
        }
        return &self.static_pool.?;
    }

    fn staticPoolRun(raw: *anyopaque) void {
        const args: *ServeArgs = @ptrCast(@alignCast(raw));
        args.run(args.ctx, args.alloc, args.io, args.fd, args.req_bytes orelse &[_]u8{});
        if (args.req_bytes) |b| args.alloc.free(b);
        args.alloc.destroy(args);
    }

    fn hijackToStaticPool(self: *EventLoop, idx: usize, len: usize, h: Hijack) ?void {
        const c = &self.conns.items[idx];
        const data = self.alloc.dupe(u8, c.read_buf.items[0..len]) catch {
            return self.sendErrorAndClose(idx, 500, "Internal Server Error");
        };
        const args = self.alloc.create(ServeArgs) catch {
            self.alloc.free(data);
            return self.sendErrorAndClose(idx, 500, "Internal Server Error");
        };
        args.* = .{
            .alloc = self.alloc,
            .io = self.io,
            .run = h.run,
            .ctx = h.ctx,
            .fd = c.fd,
            .req_bytes = data,
        };
        const pool = self.getStaticPool() catch {
            self.alloc.destroy(args);
            self.alloc.free(data);
            return self.sendErrorAndClose(idx, 500, "Internal Server Error");
        };
        pool.submit(.{ .run = staticPoolRun, .ctx = @ptrCast(args) }) catch {
            self.alloc.destroy(args);
            self.alloc.free(data);
            self.stats.static_dropped += 1;
            return self.sendErrorAndClose(idx, 503, "Service Unavailable");
        };
        self.forgetConn(idx);
    }

    fn hijackToThread(self: *EventLoop, idx: usize, len: usize, h: Hijack, sync: bool) ?void {
        const c = &self.conns.items[idx];
        const data = self.alloc.dupe(u8, c.read_buf.items[0..len]) catch {
            return self.sendErrorAndClose(idx, 500, "Internal Server Error");
        };
        if (!self.serveHijack(h, c.fd, data, sync)) {
            self.alloc.free(data);
            return self.removeAt(idx, .err);
        }
        self.forgetConn(idx);
    }

    /// `sync` runs the handoff on the caller's thread. SSE uses it: the handoff
    /// is a header write, a registration and the connect-time handler, and a
    /// thread per SSE connection costs a retained stack (~270 KB) until join.
    /// WS/TLS keep a serve thread: they own the fd for the whole connection.
    fn serveHijack(self: *EventLoop, h: Hijack, fd: i32, req_bytes: ?[]u8, sync: bool) bool {
        if (sync) {
            h.run(h.ctx, self.alloc, self.io, fd, req_bytes orelse &[_]u8{});
            if (req_bytes) |b| self.alloc.free(b);
            return true;
        }
        return self.spawnServeThread(h, fd, req_bytes);
    }

    fn hijackNewConns(self: *EventLoop, from: usize) void {
        var i: usize = self.conns.items.len;
        while (i > from) {
            i -= 1;
            const c = &self.conns.items[i];
            const h = Hijack{ .ctx = self.on_request_ctx.?, .run = tlsHijackRun };
            if (!self.spawnServeThread(h, c.fd, null)) {
                self.removeAt(i, .err);
                continue;
            }
            self.forgetConn(i);
        }
    }

    var tls_hijack_run: ?HijackRunFn = null;

    pub fn setTlsHijackRun(hook: HijackRunFn) void {
        tls_hijack_run = hook;
    }

    fn tlsHijackRun(ctx: *anyopaque, alloc: std.mem.Allocator, io: std.Io, fd: i32, data: []const u8) void {
        _ = data;
        if (tls_hijack_run) |hook| {
            hook(ctx, alloc, io, fd, &[_]u8{});
        } else {
            nb.closeSocket(fd);
        }
    }

    fn dispatchOffload(self: *EventLoop, idx: usize, len: usize) ?void {
        const use_inline_fallback = struct {
            fn run(loop: *EventLoop, i: usize, l: usize) ?void {
                loop.stats.inline_fallback += 1;
                return loop.dispatchOne(i, l);
            }
        }.run;
        const c = &self.conns.items[idx];
        const job = self.alloc.create(OffloadJob) catch {
            return use_inline_fallback(self, idx, len);
        };
        const req_copy = self.alloc.dupe(u8, c.read_buf.items[0..len]) catch {
            self.alloc.destroy(job);
            return use_inline_fallback(self, idx, len);
        };
        job.* = .{
            .loop = self,
            .conn_id = c.id,
            .req_bytes = req_copy,
            .ka_count = c.keep_alive_count,
            .client_fd = c.fd,
        };
        self.pool.?.submit(.{ .run = offloadRun, .ctx = @ptrCast(job) }) catch {
            self.alloc.free(job.req_bytes);
            self.alloc.destroy(job);
            return use_inline_fallback(self, idx, len);
        };
        self.consumeReadBytes(idx, len);
        const cc = &self.conns.items[idx];
        cc.pending = true;
        cc.req_start_ms = 0;
        cc.last_active_ms = nowMs(self.io);
        self.stats.offloaded += 1;
    }

    fn dispatchOne(self: *EventLoop, idx: usize, len: usize) ?void {
        var c = &self.conns.items[idx];
        const req_bytes = c.read_buf.items[0..len];

        var storage = self.requestStorage();
        defer storage.deinit();
        const arena_alloc = storage.allocator();

        var req = http_parser.parseRequest(req_bytes, arena_alloc, self.io, c.fd) catch {
            self.sendErrorAndClose(idx, 400, "Bad Request");
            self.stats.err_400 += 1;
            return null;
        };

        var http_ctx = self.http_ctx_template;
        http_ctx.allocator = arena_alloc;

        const on_req = self.on_request orelse {
            self.sendErrorAndClose(idx, 500, "No Handler");
            return null;
        };
        const result = on_req(self.on_request_ctx.?, arena_alloc, req_bytes, &req, http_ctx) catch {
            self.sendErrorAndClose(idx, 500, "Internal Server Error");
            self.stats.err_500 += 1;
            return null;
        };
        switch (result) {
            .respond => |r| {
                var rr = r;
                const want_keep = rr.keep_alive and
                    (c.keep_alive_count + 1 < self.cfg.max_requests_per_conn);
                rr.keep_alive = want_keep;

                const bytes = rr.toBytes() catch {
                    self.sendErrorAndClose(idx, 500, "Internal Server Error");
                    self.stats.err_500 += 1;
                    return null;
                };
                defer arena_alloc.free(bytes);

                c.write_buf.clearRetainingCapacity();
                c.write_buf.appendSlice(self.alloc, bytes) catch {
                    self.removeAt(idx, .err);
                    return null;
                };
                c.write_off = 0;
                const remaining = c.read_buf.items.len - len;
                if (remaining > 0) {
                    std.mem.copyForwards(u8, c.read_buf.items[0..remaining], c.read_buf.items[len..]);
                }
                c.read_buf.shrinkRetainingCapacity(remaining);
                c.keep_alive_count += 1;
                c.req_start_ms = 0;
                c.last_active_ms = nowMs(self.io);
                c.state = .writing;
                c.keep_alive_next = want_keep;
                self.stats.served += 1;

                self.flushWrites(idx) orelse return null;
            },
            .hijack_static => |h| return self.hijackToStaticPool(idx, len, h),
            .hijack_sse => |h| return self.hijackToThread(idx, len, h, true),
            .hijack_ws => |h| return self.hijackToThread(idx, len, h, false),
        }
    }

    fn offloadRun(raw: *anyopaque) void {
        const job: *OffloadJob = @ptrCast(@alignCast(raw));
        const loop = job.loop;
        var job_opt: ?*OffloadJob = job;
        defer if (job_opt) |j| loop.alloc.destroy(j);
        var req_opt: ?[]u8 = job.req_bytes;
        defer if (req_opt) |b| loop.alloc.free(b);

        var storage = loop.requestStorage();
        defer storage.deinit();
        const aa = storage.allocator();

        var req = http_parser.parseRequest(job.req_bytes, aa, loop.io, job.client_fd) catch {
            pushErrorCompletion(loop, job.conn_id, 400, "Bad Request");
            return;
        };
        var hctx = loop.http_ctx_template;
        hctx.allocator = aa;
        const on_req = loop.on_request orelse {
            pushErrorCompletion(loop, job.conn_id, 500, "No Handler");
            return;
        };
        const result = on_req(loop.on_request_ctx.?, aa, job.req_bytes, &req, hctx) catch {
            pushErrorCompletion(loop, job.conn_id, 500, "Internal Server Error");
            return;
        };
        switch (result) {
            .respond => |r| {
                var rr = r;
                const want_keep = rr.keep_alive and
                    (job.ka_count + 1 < loop.cfg.max_requests_per_conn);
                rr.keep_alive = want_keep;
                const bytes = rr.toBytes() catch {
                    pushErrorCompletion(loop, job.conn_id, 500, "Internal Server Error");
                    return;
                };
                defer aa.free(bytes);
                const owned = loop.alloc.dupe(u8, bytes) catch {
                    pushErrorCompletion(loop, job.conn_id, 500, "Internal Server Error");
                    return;
                };
                pushCompletion(loop, .{
                    .conn_id = job.conn_id,
                    .body = owned,
                    .keep_alive = want_keep,
                });
            },
            .hijack_static => |h| {
                const conn_id = job.conn_id;
                const args = loop.alloc.create(ServeArgs) catch {
                    pushErrorCompletion(loop, conn_id, 500, "Internal Server Error");
                    return;
                };
                args.* = .{
                    .alloc = loop.alloc,
                    .io = loop.io,
                    .run = h.run,
                    .ctx = h.ctx,
                    .fd = job.client_fd,
                    .req_bytes = req_opt,
                };
                while (!loop.static_lock.tryLock()) std.atomic.spinLoopHint();
                const pool = loop.getStaticPool() catch {
                    loop.static_lock.unlock();
                    loop.alloc.destroy(args);
                    pushErrorCompletion(loop, conn_id, 500, "Internal Server Error");
                    return;
                };
                pool.submit(.{ .run = staticPoolRun, .ctx = @ptrCast(args) }) catch {
                    loop.static_lock.unlock();
                    loop.alloc.destroy(args);
                    pushErrorCompletion(loop, conn_id, 503, "Service Unavailable");
                    return;
                };
                loop.static_lock.unlock();
                req_opt = null;
                job_opt = null;
                loop.alloc.destroy(job);
                pushCompletion(loop, .{ .conn_id = conn_id, .hijacked = true });
            },
            .hijack_sse, .hijack_ws => |h| {
                const conn_id = job.conn_id;
                const fd = job.client_fd;
                const data = req_opt;
                req_opt = null;
                loop.alloc.destroy(job);
                job_opt = null;
                const sync = std.meta.activeTag(result) == .hijack_sse;
                if (!loop.serveHijack(h, fd, data, sync)) {
                    if (data) |b| loop.alloc.free(b);
                    pushErrorCompletion(loop, conn_id, 500, "Internal Server Error");
                    return;
                }
                pushCompletion(loop, .{ .conn_id = conn_id, .hijacked = true });
            },
        }
    }

    fn pushCompletion(loop: *EventLoop, cm: Completion) void {
        while (!loop.compl_lock.tryLock()) std.atomic.spinLoopHint();
        const ok = blk: {
            loop.completions.append(loop.alloc, cm) catch {
                loop.compl_dropped += 1;
                break :blk false;
            };
            break :blk true;
        };
        loop.compl_lock.unlock();
        if (!ok) {
            if (cm.body) |b| loop.alloc.free(b);
            return;
        }
        _ = nb.sendNonBlocking(loop.wake_write, "x") catch 0;
    }

    fn pushErrorCompletion(loop: *EventLoop, conn_id: u64, code: u16, text: []const u8) void {
        const status_text: []const u8 = switch (code) {
            400 => "Bad Request",
            500 => "Internal Server Error",
            else => "Error",
        };
        const body = std.fmt.allocPrint(loop.alloc, "{d} {s}", .{ code, text }) catch return;
        defer loop.alloc.free(body);
        const raw = std.fmt.allocPrint(
            loop.alloc,
            "HTTP/1.1 {d} {s}\r\nContent-Length: {d}\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n{s}",
            .{ code, status_text, body.len, body },
        ) catch return;
        pushCompletion(loop, .{ .conn_id = conn_id, .body = raw, .keep_alive = false });
    }

    /// O(1) remove that keeps `conn_index` exact: the last conn moves into
    /// `idx` and its index entry is updated.
    fn swapRemoveConn(self: *EventLoop, idx: usize) Conn {
        const removed = self.conns.swapRemove(idx);
        _ = self.conn_index.remove(removed.id);
        if (idx < self.conns.items.len) {
            self.conn_index.put(self.alloc, self.conns.items[idx].id, idx) catch {};
        }
        return removed;
    }

    fn findConn(self: *EventLoop, id: u64) ?usize {
        return self.conn_index.get(id);
    }

    fn drainCompletions(self: *EventLoop) void {
        var tmp: [64]u8 = undefined;
        while (true) {
            const r = nb.recvNonBlocking(self.wake_read, &tmp) catch break;
            const n = r orelse break;
            if (n == 0) break;
        }
        while (!self.compl_lock.tryLock()) std.atomic.spinLoopHint();
        var ready = self.completions;
        self.completions = .empty;
        const dropped = self.compl_dropped;
        self.compl_dropped = 0;
        self.compl_lock.unlock();
        defer ready.deinit(self.alloc);
        self.stats.completion_dropped += dropped;

        for (ready.items) |cm| {
            const idx = self.findConn(cm.conn_id) orelse {
                if (cm.body) |b| self.alloc.free(b);
                self.stats.completion_dropped += 1;
                continue;
            };
            var c = &self.conns.items[idx];
            if (!c.pending) {
                if (cm.body) |b| self.alloc.free(b);
                self.stats.completion_dropped += 1;
                continue;
            }
            if (cm.hijacked) {
                self.forgetConn(idx);
                continue;
            }
            const body = cm.body orelse {
                self.removeAt(idx, .err);
                continue;
            };
            c.write_buf.clearRetainingCapacity();
            c.write_buf.appendSlice(self.alloc, body) catch {
                self.alloc.free(body);
                self.removeAt(idx, .err);
                continue;
            };
            self.alloc.free(body);
            c.write_off = 0;
            c.keep_alive_next = cm.keep_alive;
            c.keep_alive_count += 1;
            c.req_start_ms = 0;
            c.last_active_ms = nowMs(self.io);
            c.pending = false;
            c.state = .writing;
            self.stats.served += 1;
            self.flushWrites(idx) orelse continue;
            if (idx >= self.conns.items.len) continue;
            self.dispatchBuffered(idx) orelse continue;
        }
    }

    fn flushWrites(self: *EventLoop, idx: usize) ?void {
        var c = &self.conns.items[idx];
        while (c.write_off < c.write_buf.items.len) {
            const w = nb.sendNonBlocking(c.fd, c.write_buf.items[c.write_off..]) catch {
                self.removeAt(idx, .err);
                return null;
            };
            if (w == 0) return; // buffer full — wait for POLLOUT
            c.write_off += w;
            c.last_active_ms = nowMs(self.io);
        }
        const reuse = c.keep_alive_next;
        c.write_buf.clearRetainingCapacity();
        c.write_off = 0;
        c.keep_alive_next = false;
        if (!reuse) {
            self.removeAt(idx, .err);
            return null;
        }
        c.state = .reading;
        c.req_start_ms = if (c.read_buf.items.len > 0) nowMs(self.io) else 0;
    }

    fn sendErrorAndClose(self: *EventLoop, idx: usize, code: u16, text: []const u8) void {
        if (idx >= self.conns.items.len) return;
        const c = &self.conns.items[idx];
        var arena = std.heap.ArenaAllocator.init(self.alloc);
        defer arena.deinit();
        const body = std.fmt.allocPrint(arena.allocator(), "{d} {s}", .{ code, text }) catch {
            self.removeAt(idx, .err);
            return;
        };
        const status_text: []const u8 = switch (code) {
            400 => "Bad Request",
            413 => "Content Too Large",
            500 => "Internal Server Error",
            501 => "Not Implemented",
            else => "Error",
        };
        var resp = HttpResponse.init(code, status_text, arena.allocator()).withBody(body);
        resp.keep_alive = false;
        const bytes = resp.toBytes() catch {
            self.removeAt(idx, .err);
            return;
        };
        defer arena.allocator().free(bytes);
        var off: usize = 0;
        var rounds: usize = 0;
        while (off < bytes.len and rounds < 32) : (rounds += 1) {
            const w = nb.sendNonBlocking(c.fd, bytes[off..]) catch break;
            if (w == 0) break;
            off += w;
        }
        self.removeAt(idx, .err);
    }

    fn sweepTimeouts(self: *EventLoop) void {
        if (self.cfg.idle_timeout_ms <= 0 and self.cfg.header_timeout_ms <= 0) return;
        const now = nowMs(self.io);
        var i: usize = self.conns.items.len;
        while (i > 0) {
            i -= 1;
            const c = &self.conns.items[i];
            if (self.cfg.idle_timeout_ms > 0 and
                now - c.last_active_ms > self.cfg.idle_timeout_ms)
            {
                self.removeAt(i, .idle);
                continue;
            }
            if (self.cfg.header_timeout_ms > 0 and
                c.state == .reading and c.read_buf.items.len > 0 and
                c.req_start_ms != 0 and now - c.req_start_ms > self.cfg.header_timeout_ms)
            {
                self.removeAt(i, .idle);
            }
        }
    }
};

comptime {
    _ = @import("event_loop_tests.zig");
}

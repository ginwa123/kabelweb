const std = @import("std");
const repeat = @import("../repeat.zig");
const builtin = @import("builtin");
const log = @import("../log.zig");

const nb = @import("nb_socket.zig");
const http_parser = @import("http_parser.zig");
const worker_pool_mod = @import("worker_pool.zig");
const connection_reader = @import("connection_reader.zig");
const event_loop_tests = struct {
    const event_loop = @import("event_loop.zig");
    const EventLoop = event_loop.EventLoop;
    const RequestStoragePool = @import("request_storage.zig").RequestStoragePool;
    const RequestStorage = @import("request_storage.zig").RequestStorage;
    const request_storage_bytes = @import("request_storage.zig").request_storage_bytes;
    const test_tcp = @import("test_tcp.zig");

    const CountingAllocator = struct {
        backing: std.mem.Allocator,
        allocations: usize = 0,

        fn allocator(self: *CountingAllocator) std.mem.Allocator {
            return .{
                .ptr = self,
                .vtable = &.{
                    .alloc = alloc,
                    .resize = resize,
                    .remap = remap,
                    .free = free,
                },
            };
        }

        fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, return_address: usize) ?[*]u8 {
            const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
            self.allocations += 1;
            return self.backing.rawAlloc(len, alignment, return_address);
        }

        fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, return_address: usize) bool {
            const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
            return self.backing.rawResize(memory, alignment, new_len, return_address);
        }

        fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, return_address: usize) ?[*]u8 {
            const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
            return self.backing.rawRemap(memory, alignment, new_len, return_address);
        }

        fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, return_address: usize) void {
            const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
            self.backing.rawFree(memory, alignment, return_address);
        }
    };

    test "framing: incomplete head needs more bytes" {
        const r = try event_loop.extractRequestLen("GET / HTTP/1.1\r\nHost: x", 1024);
        try std.testing.expect(r == null);
    }

    test "framing: GET without body is complete at header end" {
        const raw = "GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
        const r = try event_loop.extractRequestLen(raw, 1024);
        try std.testing.expect(r != null);
        try std.testing.expectEqual(raw.len, r.?);
    }

    test "framing: POST waits for Content-Length body" {
        const head = "POST /users HTTP/1.1\r\nHost: x\r\nContent-Length: 11\r\n\r\n";
        const partial = try event_loop.extractRequestLen(head ++ "hello", 1024);
        try std.testing.expect(partial == null);
        const full = try event_loop.extractRequestLen(head ++ "hello world", 1024);
        try std.testing.expect(full != null);
        try std.testing.expectEqual(head.len + 11, full.?);
    }

    test "framing: oversize request errors" {
        const raw = "GET /health HTTP/1.1\r\nHost: x\r\n\r\n";
        const r = event_loop.extractRequestLen(raw, 10);
        try std.testing.expectError(error.RequestTooLarge, r);
    }

    test "framing: garbage Content-Length is BadRequest" {
        const raw = "POST /x HTTP/1.1\r\nContent-Length: banana\r\n\r\n";
        const r = event_loop.extractRequestLen(raw, 1024);
        try std.testing.expectError(error.BadRequest, r);
    }

    test "framing: pipelined second request detected after drain" {
        const first = "GET /a HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n";
        const second = "GET /b HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
        var buf: [512]u8 = undefined;
        @memcpy(buf[0..first.len], first);
        @memcpy(buf[first.len .. first.len + second.len], second);
        const total = first.len + second.len;
        const len1 = try event_loop.extractRequestLen(buf[0..total], 4096);
        try std.testing.expect(len1 != null);
        try std.testing.expectEqual(first.len, len1.?);
        const len2 = try event_loop.extractRequestLen(buf[len1.?..total], 4096);
        try std.testing.expect(len2 != null);
        try std.testing.expectEqual(second.len, len2.?);
    }

    test "request storage: repeated small requests do not allocate from the fallback" {
        var counting = CountingAllocator{ .backing = std.testing.allocator };
        var pool = try RequestStoragePool.init(counting.allocator(), 1);
        defer pool.deinit();
        counting.allocations = 0;

        const raw = "GET /hello?name=bench HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n";
        for (0..100) |_| {
            var storage = RequestStorage.init(&pool, counting.allocator());
            defer storage.deinit();
            const alloc = storage.allocator();
            var req = try http_parser.parseRequest(raw, alloc, undefined, -1);
            try std.testing.expectEqualStrings("bench", req.query.get("name").?);
            var res = http_parser.HttpResponse.init(200, "OK", alloc).withBody("OK").withSecurityHeaders();
            const bytes = try res.toBytes();
            try std.testing.expect(std.mem.endsWith(u8, bytes, "\r\n\r\nOK"));
        }

        try std.testing.expectEqual(@as(usize, 0), counting.allocations);
    }

    test "request storage: oversized allocations spill without truncation" {
        var counting = CountingAllocator{ .backing = std.testing.allocator };
        var pool = try RequestStoragePool.init(counting.allocator(), 1);
        defer pool.deinit();
        counting.allocations = 0;

        var storage = RequestStorage.init(&pool, counting.allocator());
        defer storage.deinit();
        const bytes = try storage.allocator().alloc(u8, request_storage_bytes + 1);
        @memset(bytes, 0x5a);
        try std.testing.expectEqual(@as(usize, request_storage_bytes + 1), bytes.len);
        try std.testing.expectEqual(@as(u8, 0x5a), bytes[request_storage_bytes]);
        try std.testing.expect(counting.allocations > 0);
    }

    test "request storage: an exhausted pool falls back without losing data" {
        var pool = try RequestStoragePool.init(std.testing.allocator, 1);
        defer pool.deinit();
        var first = RequestStorage.init(&pool, std.testing.allocator);
        defer first.deinit();
        var second = RequestStorage.init(&pool, std.testing.allocator);
        defer second.deinit();

        try std.testing.expect(first.slab != null);
        try std.testing.expect(second.slab == null);
        const first_bytes = try first.allocator().alloc(u8, 8);
        const second_bytes = try second.allocator().alloc(u8, 8);
        @memset(first_bytes, 0x11);
        @memset(second_bytes, 0x22);
        try std.testing.expectEqual(@as(u8, 0x11), first_bytes[7]);
        try std.testing.expectEqual(@as(u8, 0x22), second_bytes[7]);
    }

    fn stubDispatch(
        _: *anyopaque,
        alloc: std.mem.Allocator,
        req_bytes: []const u8,
        req: *const event_loop.HttpRequest,
        http_ctx: event_loop.HttpContext,
    ) anyerror!event_loop.DispatchResult {
        _ = req_bytes;
        _ = http_ctx;
        var res = event_loop.HttpResponse.init(200, "OK", alloc).withBody("loop-ok");
        var want_close = false;
        var it = req.headers.iterator();
        while (it.next()) |e| {
            if (std.ascii.eqlIgnoreCase(e.key_ptr.*, "connection") and
                repeat.indexOfIgnoreCase(e.value_ptr.*, "close") != null)
            {
                want_close = true;
                break;
            }
        }
        res.keep_alive = !want_close and !std.mem.eql(u8, req.version, "HTTP/1.0");
        return .{ .respond = res };
    }

    fn readHttpResponse(fd: i32, buf: []u8) ![]u8 {
        var len: usize = 0;
        while (true) {
            const head_end = event_loop.findHeaderEnd(buf[0..len]);
            if (head_end) |he| {
                const cl = try event_loop.parseContentLength(buf[0..he]);
                if (len >= he + cl) return buf[0 .. he + cl];
            }
            if (len >= buf.len) return error.TooMuch;
            const n = try test_tcp.read(fd, buf[len..]);
            if (n == 0) return error.Closed;
            len += n;
        }
    }

    fn tcpConnect(port: u16) !i32 {
        return test_tcp.connect(port);
    }

    fn writeAll(fd: i32, data: []const u8) !void {
        return test_tcp.writeAll(fd, data);
    }

    test "event loop serves GET over loopback" {
        const alloc = std.testing.allocator;

        const listener = try test_tcp.listenEphemeral();
        const lfd = listener.fd;
        const port = listener.port;
        defer test_tcp.close(lfd);

        var loop = EventLoop.init(alloc, std.testing.io, .{
            .max_conns = 16,
            .idle_timeout_ms = 5_000,
            .header_timeout_ms = 2_000,
        });
        defer loop.deinit();

        var ctx_dummy: u8 = 0;
        const http_ctx: event_loop.HttpContext = .{ .allocator = alloc, .io = std.testing.io };
        const t = try std.Thread.spawn(.{}, struct {
            fn run(l: *EventLoop, fd: i32, ctxp: *u8, hctx: event_loop.HttpContext) void {
                l.run(fd, stubDispatch, @ptrCast(ctxp), hctx) catch {};
            }
        }.run, .{ &loop, lfd, &ctx_dummy, http_ctx });
        defer {
            loop.requestShutdown();
            if (tcpConnect(port)) |w| {
                test_tcp.close(w);
            } else |_| {}
            t.join();
        }

        std.Io.sleep(std.testing.io, .{ .nanoseconds = 50 * std.time.ns_per_ms }, .real) catch {};

        const cfd = try tcpConnect(port);
        defer test_tcp.close(cfd);

        const req1 = "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n";
        try writeAll(cfd, req1);
        var resp_buf: [4096]u8 = undefined;
        const resp1 = try readHttpResponse(cfd, &resp_buf);
        try std.testing.expect(std.mem.indexOf(u8, resp1, "200 OK") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp1, "loop-ok") != null);

        const req2 = "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        try writeAll(cfd, req2);
        var resp_buf2: [4096]u8 = undefined;
        const resp2 = try readHttpResponse(cfd, &resp_buf2);
        try std.testing.expect(std.mem.indexOf(u8, resp2, "200 OK") != null);

        try std.testing.expect(loop.stats.served >= 2);
    }

    // ---- event-driven WebSocket through the loop ----------------------------
    const ws_frames = @import("websocket_frames.zig");
    const ws_events = @import("websocket_events.zig");
    const ws_queue = @import("ws_queue.zig");

    const WsTestCtx = struct {
        queue: ?*ws_queue.Queue = null,
        id: [16]u8 = @splat(7),
    };

    fn wsRegister(ctx: *anyopaque, _: i32, q: *ws_queue.Queue) anyerror![16]u8 {
        const c: *WsTestCtx = @ptrCast(@alignCast(ctx));
        c.queue = q;
        return c.id;
    }

    fn wsUnregister(_: *anyopaque, _: *const [16]u8) void {}

    fn wsOnMessage(conn: ws_events.Conn, opcode: ws_frames.Opcode, payload: []const u8) void {
        conn.send(opcode, payload) catch {};
    }

    const ws_events_cfg = ws_events.Events{ .on_message = wsOnMessage };

    fn wsDispatch(ctxp: *anyopaque, alloc: std.mem.Allocator, _: []const u8, _: *const event_loop.HttpRequest, _: event_loop.HttpContext) anyerror!event_loop.DispatchResult {
        const resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dGVzdA==\r\n\r\n";
        const owned = try alloc.dupe(u8, resp);
        return .{ .ws_events = .{
            .events = &ws_events_cfg,
            .handshake_response = owned,
            .register_ctx = ctxp,
            .register_fn = wsRegister,
            .unregister_ctx = ctxp,
            .unregister_fn = wsUnregister,
        } };
    }

    fn readHandshakeResponse(fd: i32, buf: []u8) ![]u8 {
        var len: usize = 0;
        while (true) {
            if (std.mem.indexOf(u8, buf[0..len], "\r\n\r\n") != null) return buf[0..len];
            if (len >= buf.len) return error.TooMuch;
            const n = try test_tcp.read(fd, buf[len..]);
            if (n == 0) return error.Closed;
            len += n;
        }
    }

    fn readExact(fd: i32, out: []u8) !void {
        var got: usize = 0;
        while (got < out.len) {
            const n = try test_tcp.read(fd, out[got..]);
            if (n == 0) return error.Closed;
            got += n;
        }
    }

    const ServerFrame = struct { opcode: ws_frames.Opcode, payload: []u8 };

    fn readServerFrame(fd: i32, buf: []u8) !ServerFrame {
        var hdr: [2]u8 = undefined;
        try readExact(fd, &hdr);
        var plen: usize = hdr[1] & 0x7f;
        if (plen == 126) {
            var ext: [2]u8 = undefined;
            try readExact(fd, &ext);
            plen = std.mem.readInt(u16, &ext, .big);
        } else if (plen == 127) {
            var ext: [8]u8 = undefined;
            try readExact(fd, &ext);
            plen = std.math.cast(usize, std.mem.readInt(u64, &ext, .big)) orelse return error.TooBig;
        }
        if (plen > buf.len) return error.TooBig;
        try readExact(fd, buf[0..plen]);
        const opcode: ws_frames.Opcode = switch (hdr[0] & 0x0f) {
            0x1 => .text,
            0x2 => .binary,
            0x8 => .close,
            0x9 => .ping,
            0xA => .pong,
            else => .continuation,
        };
        return .{ .opcode = opcode, .payload = buf[0..plen] };
    }

    fn maskedTextFrame(buf: []u8, payload: []const u8, key: [4]u8) []const u8 {
        buf[0] = 0x81;
        buf[1] = 0x80 | @as(u8, @intCast(payload.len));
        @memcpy(buf[2..6], &key);
        for (payload, 0..) |b, i| buf[6 + i] = b ^ key[i & 3];
        return buf[0 .. 6 + payload.len];
    }

    test "event loop: wsEvents echoes frames and delivers queued broadcasts" {
        const alloc = std.testing.allocator;

        const listener = try test_tcp.listenEphemeral();
        const lfd = listener.fd;
        const port = listener.port;
        defer test_tcp.close(lfd);

        var loop = EventLoop.init(alloc, std.testing.io, .{
            .max_conns = 16,
            .idle_timeout_ms = 5_000,
            .header_timeout_ms = 2_000,
        });
        defer loop.deinit();

        var ws_ctx = WsTestCtx{};
        const http_ctx: event_loop.HttpContext = .{ .allocator = alloc, .io = std.testing.io };
        const t = try std.Thread.spawn(.{}, struct {
            fn run(l: *EventLoop, fd: i32, ctxp: *WsTestCtx, hctx: event_loop.HttpContext) void {
                l.run(fd, wsDispatch, @ptrCast(ctxp), hctx) catch {};
            }
        }.run, .{ &loop, lfd, &ws_ctx, http_ctx });
        defer {
            loop.requestShutdown();
            if (tcpConnect(port)) |w| {
                test_tcp.close(w);
            } else |_| {}
            t.join();
        }

        std.Io.sleep(std.testing.io, .{ .nanoseconds = 50 * std.time.ns_per_ms }, .real) catch {};

        const cfd = try tcpConnect(port);
        defer test_tcp.close(cfd);

        const req = "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        try writeAll(cfd, req);
        var hs_buf: [1024]u8 = undefined;
        const hs = try readHandshakeResponse(cfd, &hs_buf);
        try std.testing.expect(std.mem.indexOf(u8, hs, "101") != null);

        // Echo: a masked client text frame comes back as a server text frame.
        var frame_buf: [64]u8 = undefined;
        try writeAll(cfd, maskedTextFrame(&frame_buf, "hello-ws", .{ 1, 2, 3, 4 }));
        var read_buf: [256]u8 = undefined;
        const echoed = try readServerFrame(cfd, &read_buf);
        try std.testing.expectEqual(ws_frames.Opcode.text, echoed.opcode);
        try std.testing.expectEqualStrings("hello-ws", echoed.payload);

        // Broadcast: enqueue from this thread (as the manager does) and expect
        // the loop to fan it out to the connection.
        const q = ws_ctx.queue.?;
        const bcast = try ws_frames.encodeFrame(alloc, .{ .opcode = .text, .payload = "tick" });
        defer alloc.free(bcast);
        q.enqueue(bcast, -1);
        var read_buf2: [256]u8 = undefined;
        const got = try readServerFrame(cfd, &read_buf2);
        try std.testing.expectEqual(ws_frames.Opcode.text, got.opcode);
        try std.testing.expectEqualStrings("tick", got.payload);
    }

    const HamCtx = struct {
        hijacks: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
        responded: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
        bare_close: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
        bare_close_hijack: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
        requests: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    };

    fn hamHijack(ctx: *anyopaque, alloc: std.mem.Allocator, io: std.Io, fd: i32, data: []const u8) void {
        _ = alloc;
        _ = io;
        _ = data;
        const c: *HamCtx = @ptrCast(@alignCast(ctx));
        _ = c.hijacks.fetchAdd(1, .monotonic);
        nb.setBlocking(fd) catch {
            test_tcp.close(fd);
            return;
        };
        const body = "ham-hijack-ok";
        var buf: [160]u8 = undefined;
        const resp = std.fmt.bufPrint(
            &buf,
            "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ body.len, body },
        ) catch {
            test_tcp.close(fd);
            return;
        };
        test_tcp.writeAll(fd, resp) catch {};
        test_tcp.close(fd);
    }

    fn hamDispatch(
        ctx: *anyopaque,
        alloc: std.mem.Allocator,
        req_bytes: []const u8,
        req: *const event_loop.HttpRequest,
        http_ctx: event_loop.HttpContext,
    ) anyerror!event_loop.DispatchResult {
        _ = req_bytes;
        _ = http_ctx;
        const c: *HamCtx = @ptrCast(@alignCast(ctx));
        if (std.mem.eql(u8, req.path, "/hijack")) {
            return .{ .hijack_static = .{ .ctx = ctx, .run = hamHijack } };
        }
        _ = c.responded.fetchAdd(1, .monotonic);
        var res = event_loop.HttpResponse.init(200, "OK", alloc).withBody("ham-respond-ok");
        res.keep_alive = false;
        return .{ .respond = res };
    }

    fn hamNowMs() i64 {
        const ns = std.Io.Timestamp.now(std.testing.io, .real).nanoseconds;
        return @intCast(@divTrunc(ns, std.time.ns_per_ms));
    }

    const HamArgs = struct {
        port: u16,
        ctx: *HamCtx,
        deadline_ms: i64,
    };

    fn hamOnce(port: u16, want_hijack: bool, ctx: *HamCtx) void {
        const fd = tcpConnect(port) catch return; // refused != the bug
        _ = ctx.requests.fetchAdd(1, .monotonic);
        defer test_tcp.close(fd);
        var req_buf: [160]u8 = undefined;
        const req = std.fmt.bufPrint(
            &req_buf,
            "GET {s} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            .{if (want_hijack) "/hijack" else "/keep"},
        ) catch return;
        writeAll(fd, req) catch return;
        var buf: [1024]u8 = undefined;
        var len: usize = 0;
        var quiet: usize = 0;
        while (len < buf.len) {
            var pfd = [_]nb.PollFd{nb.pollIn(fd)};
            const ready = nb.pollOnce(&pfd, 250) catch break;
            if (ready == 0) {
                quiet += 1;
                if (quiet >= 8) break; // ~2 s of silence: give up + unblock
                continue;
            }
            quiet = 0;
            const n = test_tcp.read(fd, buf[len..]) catch break;
            if (n == 0) break;
            len += n;
        }
        if (len == 0 or std.mem.indexOf(u8, buf[0..len], "200 OK") == null) {
            _ = ctx.bare_close.fetchAdd(1, .monotonic);
            if (want_hijack) _ = ctx.bare_close_hijack.fetchAdd(1, .monotonic);
        }
    }

    fn hamClient(a: HamArgs) void {
        var flip = false;
        while (hamNowMs() < a.deadline_ms) {
            hamOnce(a.port, flip, a.ctx);
            flip = !flip;
        }
    }

    test "event loop: a hijacked conn's closed fd never kills another connection" {
        if (builtin.os.tag == .windows) return error.SkipZigTest;

        const alloc = std.testing.allocator;
        const listener = try test_tcp.listenEphemeral();
        const lfd = listener.fd;
        const port = listener.port;
        defer test_tcp.close(lfd);

        var ctx = HamCtx{};
        var loop = EventLoop.init(alloc, std.testing.io, .{
            .max_conns = 512,
            .idle_timeout_ms = 5_000,
            .header_timeout_ms = 3_000,
        });
        defer loop.deinit();

        const http_ctx: event_loop.HttpContext = .{ .allocator = alloc, .io = std.testing.io };
        const t = try std.Thread.spawn(.{}, struct {
            fn run(l: *EventLoop, fd: i32, ctxp: *HamCtx, hctx: event_loop.HttpContext) void {
                l.run(fd, hamDispatch, @ptrCast(ctxp), hctx) catch {};
            }
        }.run, .{ &loop, lfd, &ctx, http_ctx });
        defer {
            loop.requestShutdown();
            if (tcpConnect(port)) |w| {
                test_tcp.close(w);
            } else |_| {}
            t.join();
        }

        std.Io.sleep(std.testing.io, .{ .nanoseconds = 50 * std.time.ns_per_ms }, .real) catch {};

        const deadline = hamNowMs() + 1_500;
        var threads: [5]std.Thread = undefined;
        for (&threads) |*th| {
            th.* = try std.Thread.spawn(.{}, hamClient, .{HamArgs{
                .port = port,
                .ctx = &ctx,
                .deadline_ms = deadline,
            }});
        }
        for (&threads) |*th| th.join();

        try std.testing.expect(ctx.hijacks.load(.monotonic) > 0);
        try std.testing.expect(ctx.responded.load(.monotonic) > 0);
        try std.testing.expect(ctx.requests.load(.monotonic) > 0);

        const bare = ctx.bare_close.load(.monotonic);
        const total = ctx.requests.load(.monotonic);
        const budget: u64 = if (comptime builtin.os.tag == .windows)
            @max(total / 20, 8)
        else
            0;
        if (bare > budget) {
            log.info(
                "static serve closed {d} of {d} connections with ZERO bytes " ++
                    "({d} of them on the hijack arm) — that is " ++
                    "net::ERR_EMPTY_RESPONSE in a browser, and one lost asset " ++
                    "stops a production bundle from mounting\n",
                .{ bare, total, ctx.bare_close_hijack.load(.monotonic) },
            );
        }
        try std.testing.expect(bare <= budget);
    }
};

comptime {
    _ = event_loop_tests;
}

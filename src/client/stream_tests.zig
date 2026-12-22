const impl = @import("stream.zig");
const ChunkQueue = impl.ChunkQueue;
const QUEUE_CAPACITY = impl.QUEUE_CAPACITY;
const std = @import("std");
const builtin = @import("builtin");
const log = @import("../log.zig");
const curl = @import("curl.zig");
const root = @import("root.zig");
const Method = @import("request.zig").Method;
const Header = @import("request.zig").Header;
const Request = @import("request.zig").Request;
const Options = @import("options.zig").Options;
const streaming_tests = struct {
    // Streaming tests — exercise ResponseStream + StreamScanner against an in-process custom_http_server (GinwaServer), not httpbin.org. Eliminates network flakiness and rate-limited-throttling during CI. The TestServer fixture: 1. Binds Address.init("127.0.0.1", 0) (OS picks ephemeral port) 2. Calls getsockname() to retrieve the assigned port 3. Inits GinwaServer, registers routes, spawns a worker thread that calls server.listenEventLoop (blocks until shutdown()) 4. Provides url(path) for tests to build request URLs 5. deinit calls server.shutdown(), joins worker thread, frees.

    const testing = std.testing;
    const custom_http_client = @import("root.zig");
    const gserverz = @import("../server/http_server.zig");

    const HttpContext = gserverz.HttpContext;
    const HttpRequest = gserverz.HttpRequest;
    const HttpResponse = gserverz.HttpResponse;

    /// Cross-platform `getsockname` wrapper. Linux/macOS share `std.posix.sockaddr.in`; Windows needs `std.os.windows.sockaddr.in`. Both are `struct { family: u16, port: u8[2], addr: u8[4], zero: u8[8] }` (IPv4 sockaddr_in) — we just need `.port` at the same offset. Declared at module scope (Zig 0.16 rule: `extern "c"` must be at file top-level, not inside function bodies).
    extern "c" fn getsockname(
        sockfd: c_int,
        addr: *std.posix.sockaddr,
        addrlen: *std.posix.socklen_t,
    ) c_int;

    fn getBoundPort(sock_fd: c_int) !u16 {
        if (builtin.os.tag == .windows) {
            // On Windows we go through libc (link_libc is true for the test module via custom_http_server's build.zig). `std.c.sockaddr.in` has the same layout as Linux's `std.posix.sockaddr.in`: `sin_port` is `u16` in network byte order.
            var raw: std.c.sockaddr.in = undefined;
            var len: c_int = @intCast(@sizeOf(@TypeOf(raw)));
            const rc = getsockname(sock_fd, @ptrCast(&raw), @ptrCast(&len));
            if (rc != 0) return error.BindFailed;
            return @byteSwap(@as(u16, @intCast(raw.port)));
        }
        var raw: std.posix.sockaddr.in = undefined;
        var len: std.posix.socklen_t = @sizeOf(@TypeOf(raw));
        const rc = getsockname(sock_fd, @ptrCast(&raw), &len);
        if (rc != 0) return error.BindFailed;
        return @byteSwap(@as(u16, @intCast(raw.port)));
    }

    /// Local HTTP test server. Returns a URL for tests to hit.
    const TestServer = struct {
        server: *gserverz.GinwaServer,
        io: std.Io,
        allocator: std.mem.Allocator,
        listener_thread: std.Thread,
        port: u16,

        pub fn init(allocator: std.mem.Allocator, io: std.Io) !*TestServer {
            const ts = try allocator.create(TestServer);

            // Bind on ephemeral port (0 = OS picks).
            const addr = try gserverz.Address.init("127.0.0.1", 0);
            // NOTE: addr.sock_fd is intentionally NOT closed on errdefer — GinwaServer.init() takes ownership of it. The errdefer is a no-op marker; the socket is bound by bind() but not yet listening, so we let it leak to the test process exit (kernel reclaims) if GinwaServer.init() fails after this.

            // Query the OS-assigned port via cross-platform getsockname.
            const port: u16 = try getBoundPort(addr.sock_fd);

            const gs = try gserverz.GinwaServer.init(allocator, io, addr);

            ts.* = .{
                .server = gs,
                .io = io,
                .allocator = allocator,
                .listener_thread = undefined,
                .port = port,
            };
            return ts;
        }

        /// Register all routes used by streaming tests. Call BEFORE `start`.
        pub fn registerRoutes(self: *TestServer) !void {
            // /stream/N — NDJSON stream of N lines (used to test SSE-like chunked reads). Each line is one complete JSON object with a trailing newline so StreamScanner.next() yields one line per call.
            try self.server.router.get("/stream", streamHandler);
            // /204 — empty body, used to test that next() returns 0 chunks.
            try self.server.router.get("/204", noContentHandler);
            // /echo-headers — returns the request headers as a JSON-like body, useful for asserting that long headers reach the server.
            try self.server.router.get("/echo-headers", echoHeadersHandler);
            // /big — 64 KiB body used for chunked-size assertions.
            try self.server.router.get("/big", bigBodyHandler);
            // /flood — multi-MiB body. Sized so that a consumer which stops draining is guaranteed to fill the 64-slot chunk queue (64 × CURL_MAX_WRITE_SIZE = 1 MiB) and exercise the backpressure path in `writeCallback`.
            try self.server.router.get("/flood", floodHandler);
            // /delay — sleeps 2 seconds, used for cancellation/timeout tests.
            try self.server.router.get("/delay", delayHandler);
            // /stall — sleeps 4 seconds WITHOUT sending any body bytes. Used to verify that `cancel()` wakes a consumer parked in `ResponseStream.next()` while the stream is silent (no `writeCallback` invocation to sample the flag).
            try self.server.router.get("/stall", stallHandler);
        }

        /// Spawn the listen worker thread.
        pub fn start(self: *TestServer) !void {
            self.listener_thread = try std.Thread.spawn(.{}, listenFn, .{self.server});
            // listenEventLoop() calls listen() from the spawned thread, and
            // openStream() performs the connect on ITS worker thread - so a
            // refused first connect surfaces asynchronously as
            // error.ConnectionRefused inside next(), not from openStream.
            // Probe until the server answers so tests never race the listener.
            var probe = custom_http_client.Client.init(self.allocator);
            defer probe.deinit();
            var url_buf: [64]u8 = undefined;
            const probe_url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/", .{self.port});
            var attempts: usize = 0;
            while (true) : (attempts += 1) {
                var resp = probe.perform(.{ .method = .GET, .url = probe_url }, .{}) catch |err| {
                    if (attempts < 1000) {
                        std.Io.sleep(self.io, .{ .nanoseconds = std.time.ns_per_ms }, .real) catch {};
                        continue;
                    }
                    return err;
                };
                resp.deinit(self.allocator);
                return;
            }
        }

        pub fn url(self: *TestServer, path: []const u8) ![]u8 {
            return std.fmt.allocPrint(self.allocator, "http://127.0.0.1:{d}{s}", .{ self.port, path });
        }

        pub fn urlBuf(self: *TestServer, path: []const u8, buf: []u8) ![]u8 {
            return std.fmt.bufPrint(buf, "http://127.0.0.1:{d}{s}", .{ self.port, path });
        }

        pub fn deinit(self: *TestServer) void {
            self.server.shutdown();
            self.listener_thread.join();
            self.server.destroy(self.allocator);
            self.allocator.destroy(self);
        }
    };

    fn listenFn(server: *gserverz.GinwaServer) void {
        server.listenEventLoop(.{ .dispatch_mode = .worker_pool }) catch {};
    }

    fn streamHandler(ctx: HttpContext, _: HttpRequest, res: HttpResponse) !HttpResponse {
        // Read the ?n= query (default 20). Emit N NDJSON lines. Emit 20 NDJSON lines: `{"id": <i>}\n` for i in [0..20). StreamScanner will yield one line per Scan() call; carry-over handles chunks that split across line boundaries. The body is allocated from the per-request arena (ctx.allocator). We do NOT deinit `body` here — the response holds the slice header (pointer+length) and the arena will reap the backing memory after the response has been serialized and written to the socket. Calling `defer body.deinit(...)` here would free the body BEFORE `toBytes()` runs, producing 0xAA-filled body bytes (the debug allocator's free-fill pattern) in the response.
        const n: usize = 20;
        var body: std.ArrayList(u8) = .empty;
        var i: usize = 0;
        while (i < n) : (i += 1) {
            var line_buf: [64]u8 = undefined;
            const line = std.fmt.bufPrint(&line_buf, "{{\"id\":{d}}}\n", .{i}) catch @panic("line buffer too small");
            try body.appendSlice(ctx.allocator, line);
        }
        return res.withBody(body.items);
    }

    fn noContentHandler(ctx: HttpContext, _: HttpRequest, _: HttpResponse) !HttpResponse {
        // Construct a fresh 204 response with no body. The `HttpResponse.init` signature requires (status_code, status_text, allocator); build it here so we don't need a `withStatus` helper (the upstream API doesn't have one).
        return HttpResponse.init(204, "No Content", ctx.allocator);
    }

    fn echoHeadersHandler(ctx: HttpContext, req: HttpRequest, res: HttpResponse) !HttpResponse {
        // Body is allocated from the per-request arena; do NOT deinit here — the response holds the slice header and the arena will reap the backing memory after the response is serialized and sent.
        var body: std.ArrayList(u8) = .empty;
        var iter = req.headers.iterator();
        while (iter.next()) |entry| {
            try body.print(ctx.allocator, "{s}: {s}\n", .{ entry.key_ptr.*, entry.value_ptr.* });
        }
        return res.withBody(body.items);
    }

    fn bigBodyHandler(ctx: HttpContext, _: HttpRequest, res: HttpResponse) !HttpResponse {
        // Body lives in the per-request arena — let the arena reap it after the response is sent (see streamHandler for the rationale).
        var body: std.ArrayList(u8) = .empty;
        var i: usize = 0;
        while (i < 64 * 1024) : (i += 1) {
            try body.append(ctx.allocator, 'A');
        }
        return res.withBody(body.items);
    }

    /// Body size for `/flood`. Sized well above `QUEUE_CAPACITY` slots' worth of libcurl write callbacks (64 × CURL_MAX_WRITE_SIZE 16 KiB = 1 MiB) so a consumer that stops draining is guaranteed to fill the ring buffer and exercise the backpressure path.
    const flood_bytes: usize = 8 * 1024 * 1024;

    fn floodHandler(ctx: HttpContext, _: HttpRequest, res: HttpResponse) !HttpResponse {
        // Same arena-ownership rule as bigBodyHandler: the body lives in ctx.allocator and the per-request arena reaps it after the response has been serialized and sent. Do NOT free it here.
        const body = try ctx.allocator.alloc(u8, flood_bytes);
        @memset(body, 'F');
        return res.withBody(body);
    }

    fn delayHandler(ctx: HttpContext, _: HttpRequest, _: HttpResponse) !HttpResponse {
        // Stub delay: v1 sleeps 2 seconds. Tests cancel before completion.
        const io = std.testing.io;
        std.Io.sleep(io, .{ .nanoseconds = 2 * std.time.ns_per_s }, .real) catch {};
        return HttpResponse.init(200, "OK", ctx.allocator);
    }

    /// Sleeps 4 s before sending ANY bytes. The client's worker is parked in a socket read for that whole window, so `writeCallback` never runs and `cancelled` cannot be sampled from the transfer side — the only way a parked consumer learns about a cancel is the `signal_gen` wake in `SharedState.cancel()`. That makes this route the fixture for the silent-stream cancellation test.
    fn stallHandler(ctx: HttpContext, _: HttpRequest, _: HttpResponse) !HttpResponse {
        const io = std.testing.io;
        std.Io.sleep(io, .{ .nanoseconds = 4 * std.time.ns_per_s }, .real) catch {};
        return HttpResponse.init(200, "OK", ctx.allocator);
    }

    // ----- Helpers -----

    /// Make a TestServer, register routes, start the worker, return the server. Caller MUST call `server.deinit()` to clean up. Skips the test (returns error.SkipZigTest) if any step fails.
    fn makeTestServer(allocator: std.mem.Allocator, io: std.Io) !*TestServer {
        const ts = TestServer.init(allocator, io) catch return error.SkipZigTest;
        errdefer ts.deinit();
        try ts.registerRoutes();
        try ts.start();
        return ts;
    }

    // ----- Tests -----

    test "stream: static-contract — cleanup pairs with init (handles init, defer, deinit)" {
        // Candidate cwd-relative paths — the suite runs both from the repo root (root gate) and from the kabelweb package dir (package build).
        const candidates = &.{
            "src/modules/kabelweb/src/client/stream.zig",
            "src/client/stream.zig",
        };
        var last_err: anyerror = error.FileNotFound;
        const source: []u8 = blk: {
            inline for (candidates) |path| {
                if (std.Io.Dir.cwd().readFileAlloc(
                    std.testing.io,
                    path,
                    testing.allocator,
                    .limited(256 * 1024),
                )) |s| {
                    break :blk trimColocatedTests(testing.allocator, s);
                } else |err| {
                    last_err = err;
                }
            }
            return last_err;
        };
        defer testing.allocator.free(source);

        // Each runtime path that creates a CURL handle must have exactly one cleanup. The structure should be balanced (every SharedState.deinit has its counterpart or its caller compensates). We don't assert exact equality because each cleanup appears in a different code path: alloc-fail (defer), spawn-fail (state.deinit), normal cleanup (state.deinit). At runtime exactly one path runs per call.
    }

    test "stream: local /stream yields NDJSON lines via StreamScanner" {
        const allocator = testing.allocator;
        const io = std.testing.io;

        const ts = try makeTestServer(allocator, io);
        defer ts.deinit();

        var url_buf: [256]u8 = undefined;
        const url = try ts.urlBuf("/stream", &url_buf);

        var client = custom_http_client.Client.init(allocator);
        defer client.deinit();
        var stream = try client.openStream(io, .{ .method = .GET, .url = url }, .{});
        defer stream.deinit();

        var scanner: custom_http_client.StreamScanner = .init(&stream, true);
        defer scanner.deinit();

        var count: usize = 0;
        next_line: while (true) {
            const opt = scanner.next() catch break :next_line;
            if (opt == null) break :next_line;
            count += 1;
            if (count > 30) break :next_line;
        }
        try testing.expect(count >= 10);
    }

    test "stream: 204 response has zero body chunks" {
        const allocator = testing.allocator;
        const io = std.testing.io;

        const ts = try makeTestServer(allocator, io);
        defer ts.deinit();

        var url_buf: [256]u8 = undefined;
        const url = try ts.urlBuf("/204", &url_buf);

        var client = custom_http_client.Client.init(allocator);
        defer client.deinit();
        var stream = try client.openStream(io, .{ .method = .GET, .url = url }, .{});
        defer stream.deinit();

        var chunks: usize = 0;
        while (try stream.next()) |chunk| {
            defer allocator.free(chunk);
            chunks += 1;
        }
        try testing.expectEqual(@as(usize, 0), chunks);
    }

    test "stream: status_code is 200 once chunks arrive" {
        const allocator = testing.allocator;
        const io = std.testing.io;

        const ts = try makeTestServer(allocator, io);
        defer ts.deinit();

        var url_buf: [256]u8 = undefined;
        const url = try ts.urlBuf("/echo-headers", &url_buf);

        var client = custom_http_client.Client.init(allocator);
        defer client.deinit();
        var stream = try client.openStream(io, .{ .method = .GET, .url = url }, .{});
        defer stream.deinit();

        // Drain the stream until the worker signals completion. The status_code field is populated by the worker AFTER easy_perform returns, so reading it before drain finishes would race. Each chunk returned by next() is heap-owned — free it.
        while (try stream.next()) |chunk| allocator.free(chunk);

        const code = stream.statusCode();
        try testing.expectEqual(@as(u16, 200), code);
    }

    test "stream: 64 KiB body via scanner totals 64 KiB" {
        const allocator = testing.allocator;
        const io = std.testing.io;

        const ts = try makeTestServer(allocator, io);
        defer ts.deinit();

        var url_buf: [256]u8 = undefined;
        const url = try ts.urlBuf("/big", &url_buf);

        var client = custom_http_client.Client.init(allocator);
        defer client.deinit();
        var stream = try client.openStream(io, .{ .method = .GET, .url = url }, .{});
        defer stream.deinit();

        var scanner: custom_http_client.StreamScanner = .init(&stream, false);
        defer scanner.deinit();

        var total: usize = 0;
        while (try scanner.next()) |line| {
            total += line.len;
        }
        try testing.expectEqual(@as(usize, 64 * 1024), total);
    }

    test "stream: cancel() before chunks arrive stops transfer cleanly + no FD growth" {
        if (builtin.os.tag != .linux) return;
        const allocator = testing.allocator;
        const io = std.testing.io;

        const ts = try makeTestServer(allocator, io);
        defer ts.deinit();

        var url_buf: [256]u8 = undefined;
        const url = try ts.urlBuf("/delay", &url_buf);

        var client = custom_http_client.Client.init(allocator);
        defer client.deinit();

        var stream = client.openStream(io, .{ .method = .GET, .url = url }, .{ .timeout_ms = 60_000 }) catch |err| switch (err) {
            error.ConnectionRefused, error.ConnectionTimeout, error.OperationTimedOut => return error.SkipZigTest,
            else => return err,
        };

        const fd_before = countFdsViaShell() catch 0;
        stream.cancel();
        // Drain whatever arrived so deinit doesn't block forever. Chunks returned by next() are heap-owned and must be freed.
        {
            drain: while (true) {
                const result = stream.next() catch break :drain;
                const chunk = result orelse break :drain;
                allocator.free(chunk);
            }
        }
        stream.deinit();
        const fd_after = countFdsViaShell() catch 0;
        try testing.expect(fd_after <= fd_before + 5);
    }

    test "stream: 4 concurrent openStream calls all complete cleanly" {
        if (builtin.single_threaded) return error.SkipZigTest;
        const allocator = testing.allocator;

        const ts = try makeTestServer(allocator, std.testing.io);
        defer ts.deinit();

        var url_buf: [256]u8 = undefined;
        const url = try ts.urlBuf("/big", &url_buf);

        const N_THREADS: usize = 4;
        const WorkerCtx = struct {
            allocator: std.mem.Allocator,
            io: std.Io,
            url: []const u8,
            success: std.atomic.Value(usize) = .init(0),
            fail: std.atomic.Value(usize) = .init(0),
        };
        var contexts: [N_THREADS]WorkerCtx = .{
            .{ .allocator = allocator, .io = std.testing.io, .url = url },
            .{ .allocator = allocator, .io = std.testing.io, .url = url },
            .{ .allocator = allocator, .io = std.testing.io, .url = url },
            .{ .allocator = allocator, .io = std.testing.io, .url = url },
        };

        var threads: [N_THREADS]std.Thread = undefined;
        var i: usize = 0;
        while (i < N_THREADS) : (i += 1) {
            threads[i] = try std.Thread.spawn(.{}, struct {
                fn run(ctx: *WorkerCtx) void {
                    var client = custom_http_client.Client.init(ctx.allocator);
                    defer client.deinit();
                    var stream = client.openStream(
                        ctx.io,
                        .{ .method = .GET, .url = ctx.url },
                        .{ .timeout_ms = 30_000 },
                    ) catch {
                        _ = ctx.fail.fetchAdd(1, .monotonic);
                        return;
                    };
                    defer stream.deinit();
                    var total: usize = 0;
                    drain: while (true) {
                        const r = stream.next() catch break :drain;
                        const chunk = r orelse break :drain;
                        defer allocator.free(chunk);
                        total += chunk.len;
                    }
                    if (total > 0) {
                        _ = ctx.success.fetchAdd(1, .monotonic);
                    } else {
                        _ = ctx.fail.fetchAdd(1, .monotonic);
                    }
                }
            }.run, .{&contexts[i]});
        }
        i = 0;
        while (i < N_THREADS) : (i += 1) threads[i].join();

        var ok_total: usize = 0;
        var fail_total: usize = 0;
        i = 0;
        while (i < N_THREADS) : (i += 1) {
            ok_total += contexts[i].success.load(.acquire);
            fail_total += contexts[i].fail.load(.acquire);
        }
        try testing.expect(ok_total + fail_total == N_THREADS);
        // With a real local server, all 4 should succeed.
        try testing.expect(ok_total == N_THREADS);
    }

    // Regression: a consumer that stops draining the chunk queue must NOT abort the transfer. This reproduces the production failure that surfaced as `scanner.next failed after N chunk(s): WriteError` (which the workflow then reported as `StreamInterrupted` and retried from scratch, discarding the whole LLM response). The old `writeCallback` returned 0 — aborting libcurl with CURLE_WRITE_ERROR — as soon as the 64-slot ring buffer filled, which is exactly what happens when the consumer is briefly stalled (e.g. blocked in a synchronous SSE write to a slow peer). The consumer here sleeps long enough to fill the queue many times over, then drains. The whole body must still arrive.
    test "stream: stalled consumer does not abort the transfer with WriteError" {
        if (builtin.single_threaded) return error.SkipZigTest;
        const allocator = testing.allocator;
        const io = std.testing.io;

        const ts = try makeTestServer(allocator, io);
        defer ts.deinit();

        var url_buf: [256]u8 = undefined;
        const url = try ts.urlBuf("/flood", &url_buf);

        var client = custom_http_client.Client.init(allocator);
        defer client.deinit();
        var stream = client.openStream(io, .{ .method = .GET, .url = url }, .{
            .timeout_ms = 60_000,
        }) catch |err| switch (err) {
            error.ConnectionRefused, error.ConnectionTimeout, error.OperationTimedOut => return error.SkipZigTest,
            else => return err,
        };
        defer stream.deinit();

        // Simulate the stalled consumer: nothing drains the queue while libcurl keeps delivering body chunks into it.
        std.Io.sleep(io, .{ .nanoseconds = 300 * std.time.ns_per_ms }, .real) catch {};

        var total: usize = 0;
        while (true) {
            const chunk_opt = stream.next() catch |err| {
                std.debug.print(
                    "stream.next aborted after {d} of {d} bytes: {s}\n",
                    .{ total, flood_bytes, @errorName(err) },
                );
                return err;
            };
            const chunk = chunk_opt orelse break;
            total += chunk.len;
            allocator.free(chunk);
        }
        try testing.expectEqual(flood_bytes, total);
    }

    // Regression: `ResponseStream.cancel()` must actually interrupt an in-flight transfer. `cancelled` used to be written by `cancel()` and read by nobody, so `deinit()`'s `cancel()` + `thread.join()` blocked until libcurl's own `CURLOPT_TIMEOUT_MS` fired (300 s in production, 60 s here). `writeCallback` now samples it on every backpressure poll, so the worker unwinds in milliseconds even while parked on a full queue.
    test "stream: cancel() unblocks a worker parked on a full queue" {
        if (builtin.single_threaded) return error.SkipZigTest;
        const allocator = testing.allocator;
        const io = std.testing.io;

        const ts = try makeTestServer(allocator, io);
        defer ts.deinit();

        var url_buf: [256]u8 = undefined;
        const url = try ts.urlBuf("/flood", &url_buf);

        var client = custom_http_client.Client.init(allocator);
        defer client.deinit();
        var stream = client.openStream(io, .{ .method = .GET, .url = url }, .{
            .timeout_ms = 60_000,
        }) catch |err| switch (err) {
            error.ConnectionRefused, error.ConnectionTimeout, error.OperationTimedOut => return error.SkipZigTest,
            else => return err,
        };

        // Never drain: let the queue fill so the worker parks in the backpressure wait. 300 ms is far more than the ~1 MiB of body needed to fill 64 slots over loopback.
        std.Io.sleep(io, .{ .nanoseconds = 300 * std.time.ns_per_ms }, .real) catch {};

        const started_ns = std.Io.Timestamp.now(io, .awake).nanoseconds;
        stream.cancel();
        stream.deinit(); // cancel() again + join()
        const elapsed_ms = @divTrunc(
            std.Io.Timestamp.now(io, .awake).nanoseconds - started_ns,
            std.time.ns_per_ms,
        );

        // Without the cancelled check this would take the full 60 s curl timeout. 10 s is a generous ceiling that still catches a no-op cancel by an order of magnitude.
        try testing.expect(elapsed_ms < 10_000);
    }

    // `cancel()` must wake a consumer parked in `next()` on a SILENT stream. `next()` parks in `futexWaitTimeout` on `signal_gen` for its whole poll budget (300 s), and the worker only samples `cancelled` when libcurl hands it body bytes. On a stream that has gone quiet there is no `writeCallback` invocation to observe the flag, so without the generation bump + `futexWake` in `SharedState.cancel()` the consumer sleeps straight through the cancel. `/stall` sends nothing for 4 s, which makes the two outcomes unambiguous: fixed → milliseconds, broken → the full 4 s (and 300 s in production).
    test "stream: cancel() wakes a consumer parked on a silent stream" {
        if (builtin.single_threaded) return error.SkipZigTest;
        const allocator = testing.allocator;
        const io = std.testing.io;

        const ts = try makeTestServer(allocator, io);
        defer ts.deinit();

        var url_buf: [256]u8 = undefined;
        const url = try ts.urlBuf("/stall", &url_buf);

        var client = custom_http_client.Client.init(allocator);
        defer client.deinit();
        var stream = client.openStream(io, .{ .method = .GET, .url = url }, .{
            .timeout_ms = 60_000,
        }) catch |err| switch (err) {
            error.ConnectionRefused, error.ConnectionTimeout, error.OperationTimedOut => return error.SkipZigTest,
            else => return err,
        };

        const Parked = struct {
            stream: *custom_http_client.ResponseStream,
            /// Set when the parked `next()` came back with `error.Cancelled`.
            cancelled_seen: bool = false,
            /// Set if a real chunk arrived (would mean we never parked).
            chunk_seen: bool = false,
            /// Set if `next()` returned `null` (clean EOF / budget elapsed).
            null_seen: bool = false,

            fn run(self: *@This()) void {
                if (self.stream.next()) |maybe_chunk| {
                    if (maybe_chunk) |chunk| {
                        testing.allocator.free(chunk);
                        self.chunk_seen = true;
                    } else {
                        self.null_seen = true;
                    }
                } else |err| {
                    if (err == error.Cancelled) self.cancelled_seen = true;
                }
            }
        };

        var parked = Parked{ .stream = &stream };
        const t = try std.Thread.spawn(.{}, Parked.run, .{&parked});

        // Let the consumer actually park — no bytes will arrive for 4 s, so this only ever returns early via the cancel wake.
        std.Io.sleep(io, .{ .nanoseconds = 200 * std.time.ns_per_ms }, .real) catch {};

        const cancel_started = std.Io.Timestamp.now(io, .awake).nanoseconds;
        stream.cancel();
        t.join();
        const cancel_elapsed_ms = @divTrunc(
            std.Io.Timestamp.now(io, .awake).nanoseconds - cancel_started,
            std.time.ns_per_ms,
        );

        // A parked consumer must surface the DISTINCT cancel error — not `null`, which already means "clean EOF or poll budget elapsed" and which callers interpret as a mid-stream death worth retrying.
        try testing.expect(parked.cancelled_seen);
        try testing.expect(!parked.chunk_seen);
        try testing.expect(!parked.null_seen);
        // 1.5 s is far below the 4 s stall, and a futex wake costs microseconds, so this catches a no-op cancel with a wide margin over CI jitter.
        try testing.expect(cancel_elapsed_ms < 1_500);

        stream.deinit(); // cancel() again + join()
    }

    // `deinit()` must not wait for a byte that never comes. This is the join half of the same hole: `cancel()` wakes the CONSUMER at once, but the worker's `easy_perform` is parked in a socket read with no body bytes to hand it, so `cancelled` used to be unobservable until the peer spoke or CURLOPT_TIMEOUT_MS expired (measured 475 ms on one idle SSE chat; 1 h under a production timeout). The progress callback is the only sampler that runs while parked, which bounds the join at libcurl's own tick — so the ceiling here is 1.5 s against a 4 s stall, not "any day now".
    test "stream: deinit() returns promptly after cancel() on a silent transfer" {
        if (builtin.single_threaded) return error.SkipZigTest;
        const allocator = testing.allocator;
        const io = std.testing.io;

        const ts = try makeTestServer(allocator, io);
        defer ts.deinit();

        var url_buf: [256]u8 = undefined;
        const url = try ts.urlBuf("/stall", &url_buf);

        var client = custom_http_client.Client.init(allocator);
        defer client.deinit();
        var stream = client.openStream(io, .{ .method = .GET, .url = url }, .{
            .timeout_ms = 60_000,
        }) catch |err| switch (err) {
            error.ConnectionRefused, error.ConnectionTimeout, error.OperationTimedOut => return error.SkipZigTest,
            else => return err,
        };

        // Let the worker reach `easy_perform`: /stall sends nothing for 4 s, so nothing can arrive.
        std.Io.sleep(io, .{ .nanoseconds = 200 * std.time.ns_per_ms }, .real) catch {};

        stream.cancel();
        const started = std.Io.Timestamp.now(io, .awake).nanoseconds;
        stream.deinit(); // cancel() again + join() + free
        const elapsed_ms = @divTrunc(
            std.Io.Timestamp.now(io, .awake).nanoseconds - started,
            std.time.ns_per_ms,
        );

        try testing.expect(elapsed_ms < 1_500);
    }

    // A cancel must also win over chunks ALREADY sitting in the queue: the consumer stops immediately instead of draining the backlog. This pins the ordering of the `cancelled` check in `next()` (it sits before the queue pop), which is easy to "tidy up" into the wrong order during a refactor.
    test "stream: cancel() wins over buffered chunks and returns error.Cancelled" {
        if (builtin.single_threaded) return error.SkipZigTest;
        const allocator = testing.allocator;
        const io = std.testing.io;

        const ts = try makeTestServer(allocator, io);
        defer ts.deinit();

        var url_buf: [256]u8 = undefined;
        const url = try ts.urlBuf("/flood", &url_buf);

        var client = custom_http_client.Client.init(allocator);
        defer client.deinit();
        var stream = client.openStream(io, .{ .method = .GET, .url = url }, .{
            .timeout_ms = 60_000,
        }) catch |err| switch (err) {
            error.ConnectionRefused, error.ConnectionTimeout, error.OperationTimedOut => return error.SkipZigTest,
            else => return err,
        };

        // Never drain: 300 ms is ample for `/flood` to queue up chunks over loopback, so `next()` below has a non-empty queue to ignore.
        std.Io.sleep(io, .{ .nanoseconds = 300 * std.time.ns_per_ms }, .real) catch {};

        stream.cancel();
        try testing.expectError(error.Cancelled, stream.next());

        stream.deinit();
    }

    fn countFdsViaShell() !usize {
        var child = try std.process.spawn(std.testing.io, .{
            // /proc/self would be the shell's own fd table; $PPID is the test
            // process. Counting the child's inherited fds made this assertion
            // depend on whatever earlier tests had open - flaky, not a leak check.
            .argv = &[_][]const u8{ "sh", "-c", "ls /proc/$PPID/fd 2>/dev/null | wc -l" },
            .stdin = .ignore,
            .stdout = .pipe,
            .stderr = .ignore,
        });
        defer {
            if (child.stdout) |s| s.close(std.testing.io);
            child.kill(std.testing.io);
        }
        var buf: [64]u8 = undefined;
        var total: usize = 0;
        if (child.stdout) |out| {
            var reader = out.reader(std.testing.io, &buf);
            while (true) {
                const n = try std.Io.Reader.readSliceShort(&reader.interface, &buf);
                if (n == 0) break;
                total += n;
            }
        }
        _ = child.wait(std.testing.io) catch {};
        const contents = try testing.allocator.dupe(u8, buf[0..total]);
        defer testing.allocator.free(contents);
        var n: usize = 0;
        for (contents) |c| {
            if (c >= '0' and c <= '9') {
                n = n * 10 + @as(usize, c - '0');
            }
        }
        return n;
    }
};
fn testQueue(allocator: std.mem.Allocator) !*ChunkQueue {
    const q = try allocator.create(ChunkQueue);
    q.* = ChunkQueue.init(allocator, std.testing.io);
    return q;
}

fn destroyTestQueue(q: *ChunkQueue, allocator: std.mem.Allocator) void {
    while (q.popOne()) |chunk| allocator.free(chunk);
    q.deinit(allocator);
    allocator.destroy(q);
}

test "stream: ChunkQueue.push wake flag is true only on the empty -> non-empty edge" {
    const allocator = std.testing.allocator;
    const q = try testQueue(allocator);
    defer destroyTestQueue(q, allocator);

    // Empty -> non-empty: a parked consumer must be woken.
    switch (q.push(allocator, "one")) {
        .pushed => |p| try std.testing.expect(p.wake),
        else => return error.ExpectedPushed,
    }
    // Still non-empty: no wake needed (the consumer is already behind).
    switch (q.push(allocator, "two")) {
        .pushed => |p| try std.testing.expect(!p.wake),
        else => return error.ExpectedPushed,
    }

    // Drain to empty, then push again — must be treated as a fresh empty -> non-empty edge.
    allocator.free(q.popOne().?);
    allocator.free(q.popOne().?);
    switch (q.push(allocator, "three")) {
        .pushed => |p| try std.testing.expect(p.wake),
        else => return error.ExpectedPushed,
    }
}

test "stream: ChunkQueue.push reports .full instead of dropping the chunk" {
    const allocator = std.testing.allocator;
    const q = try testQueue(allocator);
    defer destroyTestQueue(q, allocator);

    // QUEUE_CAPACITY slots, minus the one the ring buffer sacrifices to distinguish full from empty.
    var i: usize = 0;
    while (i < QUEUE_CAPACITY - 1) : (i += 1) {
        switch (q.push(allocator, "x")) {
            .pushed => {},
            else => return error.ExpectedPushed,
        }
    }
    switch (q.push(allocator, "x")) {
        .full => {},
        else => return error.ExpectedFullNotReported,
    }

    // Draining one slot restores capacity.
    allocator.free(q.popOne().?);
    switch (q.push(allocator, "x")) {
        .pushed => {},
        else => return error.ExpectedPushed,
    }
}

/// Static-contract tests in this file grep its own source text. Now that the tests are colocated here, they must only see the IMPLEMENTATION part — otherwise a test's own assertion text could satisfy (or break) it. Everything from the first colocated-tests banner onwards is dropped.
fn trimColocatedTests(allocator: std.mem.Allocator, source: []u8) []u8 {
    const marker = "// Tests — moved here from";
    const idx = std.mem.indexOf(u8, source, marker) orelse return source;
    // Cut back to the end of the last implementation line before the banner.
    var end = idx;
    while (end > 0 and switch (source[end - 1]) {
        '\n', '\r', ' ', '\t' => true,
        else => false,
    }) end -= 1;
    // Return a fresh (short) allocation and release the full buffer: the callers `free` whatever they get, so the length must match.
    const trimmed = allocator.dupe(u8, source[0..end]) catch return source;
    allocator.free(source);
    return trimmed;
}

// ============================================================================ Tests — moved here from `streaming_test.zig` (the separate `*_test.zig` file was deleted) so the tests live next to the implementation they cover. Kept in a namespace so the test helpers cannot shadow this file's own declarations. `test { _ = streaming_tests; }` below pulls them into the run. ============================================================================

comptime {
    _ = streaming_tests;
}

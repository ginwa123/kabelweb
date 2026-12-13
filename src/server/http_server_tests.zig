const std = @import("std");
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
pub const cronjob_manager = @import("cronjob_manager.zig");
const http_server_tests = struct {
    const http_server = @import("http_server.zig");
    const winsock = @import("socket_platform.zig").winsock;
    const socket = @import("socket_platform.zig").socket;
    const linux = std.posix.system;
    const helpers = @import("test_helpers.zig");
    const closeI32Fd = helpers.closeI32Fd;
    const writeTestFd = helpers.writeTestFdAll;
    const closeTestFd = helpers.closeTestFd;
    const test_tcp = @import("test_tcp.zig");

    fn freePort() !u16 {
        const probe = try http_server.Address.init("127.0.0.1", 0);
        defer _ = closeI32Fd(probe.sock_fd);
        return test_tcp.boundPort(probe.sock_fd);
    }

    const RequestPump = struct {
        fd: std.c.fd_t,
        headers: []const u8,
        body: []const u8,
        err: ?anyerror = null,

        fn run(self: *RequestPump) void {
            defer closeTestFd(self.fd);
            writeTestFd(self.fd, self.headers) catch |e| {
                self.err = e;
                return;
            };
            writeTestFd(self.fd, self.body) catch |e| {
                self.err = e;
                return;
            };
        }
    };

    test "Address.init creates socket and binds" {
        const port = try freePort();
        const addr = try http_server.Address.init("127.0.0.1", port);
        defer _ = closeI32Fd(addr.sock_fd);

        try std.testing.expect(addr.sock_fd >= 0);
        try std.testing.expectEqual(port, addr.port);
    }

    test "Address.init with different port" {
        const port = try freePort();
        const addr = try http_server.Address.init("127.0.0.1", port);
        defer _ = closeI32Fd(addr.sock_fd);

        try std.testing.expectEqual(port, addr.port);
    }

    fn listenTestFd(fd: i32) !void {
        if (builtin.os.tag == .windows) {
            if (winsock.listen(fd, 8) != 0) return error.ListenFailed;
        } else {
            if (socket.listen(fd, 8) != 0) return error.ListenFailed;
        }
    }

    fn fdInheritableByaChild(fd: i32) !bool {
        if (builtin.os.tag == .windows) {
            var flags: u32 = 0;
            if (kernel32.GetHandleInformation(@ptrFromInt(@as(usize, @intCast(fd))), &flags) == 0) return error.HandleInfoFailed;
            return flags & kernel32.HANDLE_FLAG_INHERIT != 0;
        } else if (builtin.os.tag == .linux) {
            const rc: isize = @bitCast(std.os.linux.fcntl(fd, F_GETFD, 0));
            if (rc < 0) return error.HandleInfoFailed;
            return @as(usize, @bitCast(rc)) & @as(usize, @intCast(FD_CLOEXEC)) == 0;
        } else {
            const rc = std.c.fcntl(fd, F_GETFD);
            if (rc < 0) return error.HandleInfoFailed;
            return @as(u32, @intCast(rc)) & @as(u32, @intCast(FD_CLOEXEC)) == 0;
        }
    }

    const F_GETFD: i32 = 1;
    const FD_CLOEXEC: i32 = 1;

    const kernel32 = if (builtin.os.tag == .windows) struct {
        const HANDLE_FLAG_INHERIT: u32 = 0x1;
        extern "kernel32" fn GetHandleInformation(object: *anyopaque, flags: *u32) callconv(.winapi) i32;
    } else struct {};

    test "a listening socket refuses a second bind on its port" {
        const port = try freePort();
        const first = try http_server.Address.init("127.0.0.1", port);
        defer _ = closeI32Fd(first.sock_fd);
        try listenTestFd(first.sock_fd);

        try std.testing.expectError(error.BindFailed, http_server.Address.init("127.0.0.1", port));
    }

    test "the listening socket is not inheritable by a child process" {
        const port = try freePort();
        const addr = try http_server.Address.init("127.0.0.1", port);
        defer _ = closeI32Fd(addr.sock_fd);

        try std.testing.expect(!try fdInheritableByaChild(addr.sock_fd));
    }

    test "Address.init multiple instances on different ports" {
        const port1 = try freePort();
        const addr1 = try http_server.Address.init("127.0.0.1", port1);
        defer _ = closeI32Fd(addr1.sock_fd);

        const port2 = try freePort();
        const addr2 = try http_server.Address.init("127.0.0.1", port2);
        defer _ = closeI32Fd(addr2.sock_fd);

        try std.testing.expect(addr1.sock_fd >= 0);
        try std.testing.expect(addr2.sock_fd >= 0);
        try std.testing.expect(addr1.sock_fd != addr2.sock_fd);
        try std.testing.expect(addr1.port != addr2.port);
    }

    test "GinwaServer.init creates server instance" {
        const allocator = std.testing.allocator;
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();

        const port = try freePort();
        const addr = try http_server.Address.init("127.0.0.1", port);
        defer _ = closeI32Fd(addr.sock_fd);

        var server = try http_server.GinwaServer.init(allocator, undefined, addr);
        defer server.destroy(allocator);

        try std.testing.expect(server.address.sock_fd == addr.sock_fd);
        try std.testing.expectEqual(port, server.address.port);
    }

    test "GinwaServer.init router is initialized" {
        const allocator = std.testing.allocator;
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();

        const addr = try http_server.Address.init("127.0.0.1", try freePort());
        defer _ = closeI32Fd(addr.sock_fd);

        var server = try http_server.GinwaServer.init(allocator, undefined, addr);
        defer server.destroy(allocator);

        try std.testing.expect(server.router.routes.items.len == 0); // Empty initially
    }

    test "GinwaServer with registered route" {
        const allocator = std.testing.allocator;
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();

        const addr = try http_server.Address.init("127.0.0.1", try freePort());
        defer _ = closeI32Fd(addr.sock_fd);

        var server = try http_server.GinwaServer.init(allocator, undefined, addr);
        defer server.destroy(allocator);

        try server.router.get("/test", struct {
            fn handle(_: http_parser.HttpContext, _: http_parser.HttpRequest, _: http_parser.HttpResponse) anyerror!http_parser.HttpResponse {
                return http_parser.ok("Test Response", std.heap.page_allocator);
            }
        }.handle);

        try std.testing.expect(server.router.routes.items.len == 1);
        try std.testing.expectEqualStrings("/test", server.router.routes.items[0].path);
    }

    test "GinwaServer.security_headers defaults to library baseline" {
        const allocator = std.testing.allocator;
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();

        const addr = try http_server.Address.init("127.0.0.1", 0);
        defer _ = closeI32Fd(addr.sock_fd);

        var server = try http_server.GinwaServer.init(allocator, undefined, addr);
        defer server.destroy(allocator);

        const csp = server.security_headers.content_security_policy;
        try std.testing.expect(std.mem.indexOf(u8, csp, "cdn.tailwindcss.com") == null);
        try std.testing.expect(std.mem.indexOf(u8, csp, "cloudflareinsights") == null);
    }

    test "GinwaServer.applySecurityHeadersTo uses server-level CSP override" {
        const allocator = std.testing.allocator;
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();

        const addr = try http_server.Address.init("127.0.0.1", try freePort());
        defer _ = closeI32Fd(addr.sock_fd);

        var server = try http_server.GinwaServer.init(allocator, undefined, addr);
        defer server.destroy(allocator);

        server.security_headers.content_security_policy =
            "default-src 'self'; script-src 'self' https://cdn.tailwindcss.com https://static.cloudflareinsights.com 'unsafe-inline'";

        var res = http_parser.HttpResponse.init(200, "OK", allocator);
        defer res.deinit();

        server.applySecurityHeadersTo(&res);

        const csp = res.headers.get("Content-Security-Policy") orelse
            return error.ContentSecurityPolicyHeaderMissing;
        try std.testing.expect(std.mem.indexOf(u8, csp, "cdn.tailwindcss.com") != null);
        try std.testing.expect(std.mem.indexOf(u8, csp, "static.cloudflareinsights.com") != null);
        try std.testing.expectEqualStrings("nosniff", res.headers.get("X-Content-Type-Options").?);
    }

    test "HttpContext.allowed_origins defaults to empty slice" {
        const ctx = http_parser.HttpContext{
            .allocator = std.testing.allocator,
            .io = undefined,
        };
        try std.testing.expectEqual(@as(usize, 0), ctx.allowed_origins.len);
    }

    test "handler origin gate: checkOriginInList with ctx origins accepts whitelisted host" {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();

        const security_mod = @import("security.zig");
        const origins = [_][]const u8{ "localhost:4021", "ginwa.site" };
        const ctx = http_parser.HttpContext{
            .allocator = arena.allocator(),
            .io = undefined,
            .allowed_origins = &origins,
        };

        var req = security_mod.HttpRequest{
            .method = "POST",
            .path = "/admin/signin",
            .version = "HTTP/1.1",
            .headers = std.StringHashMap([]const u8).init(arena.allocator()),
            .body = "",
            .raw = "",
            .params = std.StringHashMap([]const u8).init(arena.allocator()),
            .query = std.StringHashMap([]const u8).init(arena.allocator()),
            ._client_fd = -1,
        };
        defer req.headers.deinit();
        defer req.params.deinit();
        defer req.query.deinit();
        try req.headers.put("Origin", "https://ginwa.site");

        try security_mod.checkOriginInList(&req, ctx.allowed_origins);
    }

    test "Address port is correctly stored" {
        const test_port: u16 = try freePort();
        const addr = try http_server.Address.init("127.0.0.1", test_port);
        defer _ = closeI32Fd(addr.sock_fd);

        try std.testing.expectEqual(test_port, addr.port);
        try std.testing.expect(addr.sock_fd >= 0);
    }

    test "Address sock_fd is valid file descriptor" {
        const addr = try http_server.Address.init("127.0.0.1", try freePort());
        defer _ = closeI32Fd(addr.sock_fd);

        try std.testing.expect(addr.sock_fd >= 0);
    }

    test "GinwaServer.getClientPort returns 0 for invalid fd" {
        const allocator = std.testing.allocator;
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();

        const addr = try http_server.Address.init("127.0.0.1", try freePort());
        defer _ = closeI32Fd(addr.sock_fd);

        var server = try http_server.GinwaServer.init(allocator, undefined, addr);
        defer server.destroy(allocator);

        const port = server.getClientPort(-1);
        try std.testing.expectEqual(@as(u16, 0), port);
    }

    test "GinwaServer.recvFromClient fails on invalid fd" {
        const allocator = std.testing.allocator;
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();

        const addr = try http_server.Address.init("127.0.0.1", try freePort());
        defer _ = closeI32Fd(addr.sock_fd);

        var server = try http_server.GinwaServer.init(allocator, undefined, addr);
        defer server.destroy(allocator);

        var buf: [1024]u8 = undefined;
        const result = server.recvFromClient(-1, &buf);
        try std.testing.expectError(error.RecvFailed, result);
    }

    test "GinwaServer.sendToClient fails on invalid fd" {
        const allocator = std.testing.allocator;
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();

        const addr = try http_server.Address.init("127.0.0.1", try freePort());
        defer _ = closeI32Fd(addr.sock_fd);

        var server = try http_server.GinwaServer.init(allocator, undefined, addr);
        defer server.destroy(allocator);

        const result = server.sendToClient(-1, "Hello");
        try std.testing.expectError(error.SendFailed, result);
    }

    test "Server accepts client connection" {
        const allocator = std.testing.allocator;
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();

        const addr = try http_server.Address.init("127.0.0.1", try freePort());
        defer _ = closeI32Fd(addr.sock_fd);

        var server = try http_server.GinwaServer.init(allocator, undefined, addr);
        defer server.destroy(allocator);

        const client_fd_sock = linux.socket(2, 1, 0);
        const client_fd: i32 = @intCast(client_fd_sock);
        defer _ = closeI32Fd(client_fd);

        const addr2 = try http_server.Address.init("127.0.0.1", try freePort());
        defer _ = closeI32Fd(addr2.sock_fd);
    }

    test "RequestBuffer.init creates empty buffer" {
        const allocator = std.testing.allocator;
        var rb = http_server.RequestBuffer.init(allocator);
        defer rb.deinit();

        try std.testing.expect(rb.buf.items.len == 0);
    }

    test "RequestBuffer.readFullRequest with exact POST headers (13248 body)" {
        const allocator = std.testing.allocator;

        var pipe_fds: [2]std.c.fd_t = undefined;
        const rc = if (comptime builtin.os.tag == .windows) blk: {
            const pair = helpers.createSocketPair() catch {
                return;
            };
            pipe_fds = pair;
            break :blk 0;
        } else posix.system.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &pipe_fds);
        if (rc < 0) {
            return;
        }

        const headers =
            "POST /api/llm/session HTTP/1.1\r\n" ++
            "Accept: */*\r\n" ++
            "Accept-Encoding: gzip, deflate, br, zstd\r\n" ++
            "Accept-Language: en-US,en;q=0.9\r\n" ++
            "Connection: keep-alive\r\n" ++
            "Content-Length: 13248\r\n" ++
            "Content-Type: application/json\r\n" ++
            "Host: localhost:5173\r\n" ++
            "Origin: http://localhost:5173\r\n" ++
            "Referer: http://localhost:5173/app?view=task&task=task_1779042417517\r\n" ++
            "Sec-Fetch-Dest: empty\r\n" ++
            "Sec-Fetch-Mode: cors\r\n" ++
            "Sec-Fetch-Site: same-origin\r\n" ++
            "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36\r\n" ++
            "sec-ch-ua: \"Chromium\";v=\"148\", \"Google Chrome\";v=\"148\", \"Not/A)Brand\";v=\"99\"\r\n" ++
            "sec-ch-ua-mobile: ?0\r\n" ++
            "sec-ch-ua-platform: \"Linux\"\r\n" ++
            "\r\n";

        const body_size: usize = 13248;
        const body = try allocator.alloc(u8, body_size);
        defer allocator.free(body);
        for (0..body_size) |i| {
            body[i] = @as(u8, @truncate(i));
        }

        var pump = RequestPump{ .fd = pipe_fds[1], .headers = headers, .body = body };
        const writer = try std.Thread.spawn(.{}, RequestPump.run, .{&pump});
        defer {
            writer.join();
            closeTestFd(pipe_fds[0]);
        }

        var rb = http_server.RequestBuffer.init(allocator);
        defer rb.deinit();

        const result = rb.readFullRequest(if (comptime builtin.os.tag == .windows)
            @intCast(@intFromPtr(pipe_fds[0]))
        else
            @intCast(pipe_fds[0])) catch |err| {
            log.info("readFullRequest failed: {s}\n", .{@errorName(err)});
            return err;
        };
        defer allocator.free(result);

        const expected_len = headers.len + body_size;
        try std.testing.expectEqual(expected_len, result.len);

        const result_body = result[headers.len..];
        try std.testing.expectEqual(@as(u8, 0), result_body[0]);
        try std.testing.expectEqual(@as(u8, 1), result_body[1]);
        try std.testing.expectEqual(@as(u8, 100), result_body[100]);
        try std.testing.expectEqual(@as(u8, @truncate(body_size - 1)), result_body[body_size - 1]);

        if (pump.err) |e| return e;
    }

    test "RequestBuffer.getContentLength with your headers" {
        const data =
            "POST /api/llm/session HTTP/1.1\r\n" ++
            "Accept: */*\r\n" ++
            "Content-Length: 13248\r\n" ++
            "\r\n";

        const content_length = http_server.RequestBuffer.getContentLength(data);
        try std.testing.expect(content_length != null);
        try std.testing.expectEqual(@as(usize, 13248), content_length.?);
    }
};

comptime {
    _ = http_server_tests;
}

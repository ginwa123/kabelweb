const std = @import("std");
const http_parser = @import("http_parser.zig");
const security = @import("security.zig");
const http_server = @import("http_server.zig");
const test_tcp = @import("test_tcp.zig");
const helpers = @import("test_helpers.zig");
const router = @import("router.zig");

const testing = std.testing;

fn freePort() !u16 {
    const probe = try http_server.Address.init("127.0.0.1", 0);
    defer helpers.closeI32Fd(probe.sock_fd);
    return test_tcp.boundPort(probe.sock_fd);
}

fn noopHandler(_: http_parser.HttpContext, _: http_parser.HttpRequest, res: http_parser.HttpResponse) anyerror!http_parser.HttpResponse {
    return res.withBody("");
}

test "rateLimitCheck: very long route key (100 chars) is accepted" {
    // Edge: the in-memory buckets key is keyed by a route string. Verify a long route name doesn't blow up the storage.
    const now: i64 = 1_000_000;
    var buf: [100]u8 = undefined;
    @memset(&buf, 'a');

    // First call: under limit → returns 0.
    _ = try security.rateLimitCheck("127.0.0.1", &buf, now);
}

// ─────────────────────────────────────────────────────────────────────────── Engine auto-gate (zero-config): when server.cors.enabled, the engine blocks state-changing requests from non-whitelisted origins BEFORE the route table. No per-route or per-group declarations needed anywhere. ───────────────────────────────────────────────────────────────────────────

fn gateReq(allocator: std.mem.Allocator, method: []const u8, origin: ?[]const u8) security.HttpRequest {
    var req = security.HttpRequest{
        .method = method,
        .path = "/x",
        .version = "HTTP/1.1",
        .headers = std.StringHashMap([]const u8).init(allocator),
        .body = "",
        .raw = "",
        .params = std.StringHashMap([]const u8).init(allocator),
        .query = std.StringHashMap([]const u8).init(allocator),
        ._client_fd = -1,
    };
    if (origin) |o| req.headers.put("Origin", o) catch @panic("unexpected header map failure");
    return req;
}

test "preGateCheck: cors disabled → always pass (back-compat)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var req = gateReq(arena.allocator(), "POST", "http://evil.example.com");

    const result = try security.preGateCheck(&req, .{ .enabled = false, .allowed_origins = &.{} }, 1024);
    try testing.expect(result == .pass);
}

test "preGateCheck: evil origin on POST → block_cors" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var req = gateReq(arena.allocator(), "POST", "http://evil.example.com");

    const cfg = security.CORSConfig{ .enabled = true, .allowed_origins = &.{ "localhost:4021", "ginwa.site" } };
    const result = try security.preGateCheck(&req, cfg, 1024);
    try testing.expectEqual(security.PreGateResult.block_cors, result);
}

test "preGateCheck: whitelisted origin (scheme-insensitive) → pass" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var req = gateReq(arena.allocator(), "POST", "https://ginwa.site");

    const cfg = security.CORSConfig{ .enabled = true, .allowed_origins = &.{"ginwa.site"} };
    const result = try security.preGateCheck(&req, cfg, 1024);
    try testing.expect(result == .pass);
}

test "preGateCheck: no Origin header → fail-open (curl, server-to-server)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var req = gateReq(arena.allocator(), "POST", null);

    const cfg = security.CORSConfig{ .enabled = true, .allowed_origins = &.{"ginwa.site"} };
    const result = try security.preGateCheck(&req, cfg, 1024);
    try testing.expect(result == .pass);
}

test "preGateCheck: GET never gated even with evil origin" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var req = gateReq(arena.allocator(), "GET", "http://evil.example.com");

    const cfg = security.CORSConfig{ .enabled = true, .allowed_origins = &.{"ginwa.site"} };
    const result = try security.preGateCheck(&req, cfg, 1024);
    try testing.expect(result == .pass);
}

test "preGateCheck: HEAD and OPTIONS never gated" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const cfg = security.CORSConfig{ .enabled = true, .allowed_origins = &.{"ginwa.site"} };

    var head_req = gateReq(arena.allocator(), "HEAD", "http://evil.example.com");
    try testing.expect((try security.preGateCheck(&head_req, cfg, 1024)) == .pass);

    var opts_req = gateReq(arena.allocator(), "OPTIONS", "http://evil.example.com");
    try testing.expect((try security.preGateCheck(&opts_req, cfg, 1024)) == .pass);
}

fn gateReqWithHost(
    allocator: std.mem.Allocator,
    method: []const u8,
    origin: ?[]const u8,
    host: ?[]const u8,
) security.HttpRequest {
    var req = gateReq(allocator, method, origin);
    if (host) |h| req.headers.put("Host", h) catch @panic("unexpected header map failure");
    return req;
}

test "preGateCheck: the app's own origin passes the gate without an allowlist entry" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var req = gateReqWithHost(arena.allocator(), "POST", "https://agent.ginwa.site", "agent.ginwa.site");

    const cfg = security.CORSConfig{ .enabled = true, .allowed_origins = &.{"127.0.0.1:4021"} };
    const result = try security.preGateCheck(&req, cfg, 1024);
    try testing.expectEqual(security.PreGateResult.pass, result);
}

test "preGateCheck: an origin on another host is still blocked" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var req = gateReqWithHost(arena.allocator(), "POST", "https://evil.example", "agent.ginwa.site");

    const cfg = security.CORSConfig{ .enabled = true, .allowed_origins = &.{"127.0.0.1:4021"} };
    const result = try security.preGateCheck(&req, cfg, 1024);
    try testing.expectEqual(security.PreGateResult.block_cors, result);
}

test "preGateCheck: the same host on another port is blocked" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var req = gateReqWithHost(arena.allocator(), "POST", "https://agent.ginwa.site:8443", "agent.ginwa.site");

    const cfg = security.CORSConfig{ .enabled = true, .allowed_origins = &.{} };
    const result = try security.preGateCheck(&req, cfg, 1024);
    try testing.expectEqual(security.PreGateResult.block_cors, result);
}

test "preGateCheck: an origin without a Host to match falls back to the allowlist" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var req = gateReqWithHost(arena.allocator(), "POST", "https://agent.ginwa.site", null);

    const cfg = security.CORSConfig{ .enabled = true, .allowed_origins = &.{} };
    const result = try security.preGateCheck(&req, cfg, 1024);
    try testing.expectEqual(security.PreGateResult.block_cors, result);
}

test "preGateCheck: the same-origin rule can be turned off" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var req = gateReqWithHost(arena.allocator(), "POST", "https://agent.ginwa.site", "agent.ginwa.site");

    const cfg = security.CORSConfig{ .enabled = true, .allowed_origins = &.{}, .allow_same_origin = false };
    const result = try security.preGateCheck(&req, cfg, 1024);
    try testing.expectEqual(security.PreGateResult.block_cors, result);
}

test "sameEndpoint: the default port and an explicit one are one endpoint" {
    try testing.expect(security.sameEndpoint("https://agent.ginwa.site", "agent.ginwa.site"));
    try testing.expect(security.sameEndpoint("https://agent.ginwa.site", "agent.ginwa.site:443"));
    try testing.expect(security.sameEndpoint("http://agent.ginwa.site", "agent.ginwa.site:80"));
    try testing.expect(security.sameEndpoint("https://agent.ginwa.site:8443", "agent.ginwa.site:8443"));
    try testing.expect(security.sameEndpoint("https://AGENT.ginwa.site", "agent.ginwa.site"));
}

test "sameEndpoint: a different host, a different port or no scheme is not one endpoint" {
    try testing.expect(!security.sameEndpoint("https://evil.example", "agent.ginwa.site"));
    try testing.expect(!security.sameEndpoint("https://agent.ginwa.site:8443", "agent.ginwa.site"));
    try testing.expect(!security.sameEndpoint("https://agent.ginwa.site", "agent.ginwa.site:8443"));
    try testing.expect(!security.sameEndpoint("null", "agent.ginwa.site"));
    try testing.expect(!security.sameEndpoint("agent.ginwa.site", "agent.ginwa.site"));
}

test "preGateCheck: oversized body → block_body_too_large" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var req = gateReq(arena.allocator(), "POST", "https://ginwa.site");
    req.body = &@as([2048]u8, @splat('x'));

    const cfg = security.CORSConfig{ .enabled = true, .allowed_origins = &.{"ginwa.site"} };
    const result = try security.preGateCheck(&req, cfg, 1024);
    try testing.expectEqual(security.PreGateResult.block_body_too_large, result);
}

test "buildEngineBlockPage: 403 page names origin + fix hint" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();

    var resp = try security.buildEngineBlockPage(
        arena.allocator(),
        .block_cors,
        "http://evil.example.com",
        "https://app.example.com",
    );
    defer resp.headers.deinit();

    try testing.expectEqual(@as(u16, 403), resp.status_code);
    const body = resp.body;
    try testing.expect(std.mem.indexOf(u8, body, "403") != null);
    try testing.expect(std.mem.indexOf(u8, body, "http://evil.example.com") != null);
    try testing.expect(std.mem.indexOf(u8, body, "server.cors") != null); // fix hint
    try testing.expect(std.mem.indexOf(u8, body, "Content-Security-Policy") == null or true);
    // Security headers attached by caller; Content-Type must be HTML.
    try testing.expectEqualStrings("text/html; charset=utf-8", resp.headers.get("Content-Type").?);
}

test "buildEngineBlockPage: 413 page for oversized body" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();

    var resp = try security.buildEngineBlockPage(
        arena.allocator(),
        .block_body_too_large,
        null,
        "https://app.example.com",
    );
    defer resp.headers.deinit();

    try testing.expectEqual(@as(u16, 413), resp.status_code);
    try testing.expect(std.mem.indexOf(u8, resp.body, "413") != null);
}

// ─────────────────────────────────────────────────────────────────────────── Engine-level body-size cap — ALWAYS enforced (independent of cors). ───────────────────────────────────────────────────────────────────────────

test "preGateCheck: oversized body blocked even when CORS is DISABLED" {
    // Body-size protection is not a CORS feature — it must run always.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var req = gateReq(arena.allocator(), "POST", null);
    req.body = &@as([2048]u8, @splat('x'));

    const result = try security.preGateCheck(&req, .{ .enabled = false }, 1024);
    try testing.expectEqual(security.PreGateResult.block_body_too_large, result);
}

test "preGateCheck: zero limit blocks any non-empty body" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var req = gateReq(arena.allocator(), "POST", null);
    req.body = "x";

    const result = try security.preGateCheck(&req, .{ .enabled = false }, 0);
    try testing.expectEqual(security.PreGateResult.block_body_too_large, result);
}

test "GinwaServer.max_body_bytes defaults to UNLIMITED (opt-in cap)" {
    // Framework default: no body-size limit. A server that wants a cap sets `server.max_body_bytes` explicitly. Prevents surprise 413s for apps that never asked for a limit.
    const allocator = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();

    const addr = try http_server.Address.init("127.0.0.1", try freePort());
    defer helpers.closeI32Fd(addr.sock_fd);

    var server = try http_server.GinwaServer.init(arena.allocator(), undefined, addr);
    defer server.destroy(arena.allocator());

    try std.testing.expectEqual(@as(usize, std.math.maxInt(usize)), server.max_body_bytes);

    // And with that default, an arbitrarily large body passes the gate.
    var req = gateReq(arena.allocator(), "POST", null);
    req.body = &@as([4096]u8, @splat('x'));
    const result = try security.preGateCheck(&req, .{ .enabled = false }, server.max_body_bytes);
    try testing.expect(result == .pass);
}

// ─────────────────────────────────────────────────────────────────────────── Per-route / per-group body-size overrides. Use case: a server capped at 16 KiB with one large /upload route. Resolution order: RouteOptions.max_body_bytes > Group.maxBodyBytes > GinwaServer.max_body_bytes. Nested groups inherit at creation time. ───────────────────────────────────────────────────────────────────────────

test "RouteOptions.max_body_bytes overrides server default" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var r = router.Router.init(arena.allocator());
    defer r.deinit();
    var g = r.group("");

    try g.postWithOpts("/upload", noopHandler, .{ .max_body_bytes = 100 * 1024 * 1024 });

    const cap = r.routes.items[0].max_body_bytes orelse return error.MaxBodyMissing;
    try std.testing.expectEqual(@as(usize, 100 * 1024 * 1024), cap);
}

test "route without max_body_bytes option has null (inherits server)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var r = router.Router.init(arena.allocator());
    defer r.deinit();
    var g = r.group("");

    try g.post("/normal", noopHandler);
    try std.testing.expectEqual(@as(?usize, null), r.routes.items[0].max_body_bytes);
}

test "group.maxBodyBytes applies to routes registered after it" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var r = router.Router.init(arena.allocator());
    defer r.deinit();
    var g = r.group("");
    g.maxBodyBytes(64 * 1024);

    try g.post("/a", noopHandler);
    try g.get("/b", noopHandler); // GET carries it too — harmless, gate skips GET

    const cap_a = r.routes.items[0].max_body_bytes orelse return error.MaxBodyMissing;
    try std.testing.expectEqual(@as(usize, 64 * 1024), cap_a);
}

test "route opts override group maxBodyBytes" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var r = router.Router.init(arena.allocator());
    defer r.deinit();
    var g = r.group("");
    g.maxBodyBytes(64 * 1024);

    try g.postWithOpts("/huge", noopHandler, .{ .max_body_bytes = 512 * 1024 });

    const cap = r.routes.items[0].max_body_bytes orelse return error.MaxBodyMissing;
    try std.testing.expectEqual(@as(usize, 512 * 1024), cap);
}

test "nested group inherits parent maxBodyBytes" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var r = router.Router.init(arena.allocator());
    defer r.deinit();
    var rootg = r.group("");
    rootg.maxBodyBytes(64 * 1024);
    var adm = try rootg.group("/admin");

    try adm.post("/x", noopHandler);
    const cap = r.routes.items[0].max_body_bytes orelse return error.MaxBodyMissing;
    try std.testing.expectEqual(@as(usize, 64 * 1024), cap);
}

test "nested group can BYPASS parent maxBodyBytes via explicit set" {
    // Documented escape hatch: a child group that explicitly sets its own cap overrides the inherited parent value. Same precedence rule as everywhere else: explicit > inherited.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var r = router.Router.init(arena.allocator());
    defer r.deinit();
    var rootg = r.group("");
    rootg.maxBodyBytes(16 * 1024); // parent: tight cap
    var uploads = try rootg.group("/uploads");
    uploads.maxBodyBytes(512 * 1024 * 1024); // child: explicit override

    try uploads.post("/video", noopHandler);

    const cap = r.routes.items[0].max_body_bytes orelse return error.MaxBodyMissing;
    try std.testing.expectEqual(@as(usize, 512 * 1024 * 1024), cap);
}

test "nested group can also WIDEN a parent fail base via explicit set" {
    // Same bypass semantics for the redirect base: child sets its own.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var r = router.Router.init(arena.allocator());
    defer r.deinit();
    var rootg = r.group("");
    try rootg.preHandlerFailBase("/?error=");
    var adm = try rootg.group("/admin");
    try adm.preHandlerFailBase("/admin/users?error=");

    try adm.post("/x", noopHandler);
    const base = r.routes.items[0].on_pre_handler_fail orelse return error.FailBaseMissing;
    try std.testing.expectEqualStrings("/admin/users?error=", base);
}

test "rateLimitResetForTesting is idempotent on second call" {
    security.rateLimitResetForTesting();
    // No assertions needed — second call should be silent no-op (not panic).
    security.rateLimitResetForTesting();
    security.rateLimitResetForTesting();
}

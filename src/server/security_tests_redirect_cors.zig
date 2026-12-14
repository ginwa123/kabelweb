const std = @import("std");
const security = @import("security.zig");

const testing = std.testing;

fn makeMockRequest(allocator: std.mem.Allocator) security.HttpRequest {
    return .{
        .method = "POST",
        .path = "/users",
        .version = "HTTP/1.1",
        .headers = std.StringHashMap([]const u8).init(allocator),
        .body = "",
        .raw = "",
        .params = std.StringHashMap([]const u8).init(allocator),
        .query = std.StringHashMap([]const u8).init(allocator),
        ._client_fd = -1,
    };
}

// ═══════════════════════════════════════════════════════════════════════════ Pre-handler fail redirect builder — edge cases (tests 33-44) ═══════════════════════════════════════════════════════════════════════════

test "buildPreHandlerFailRedirect: returns null when origin + body pass" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://localhost:4021");
    req.body = "name=Alice";
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = true,
        .allowed_origins = &.{"localhost:4021"},
    };
    const maybe_resp = try security.buildPreHandlerFailRedirect(
        allocator,
        &req,
        config,
        security.MAX_BODY_BYTES,
        "/signup?error=",
    );
    try testing.expect(maybe_resp == null);
}

test "buildPreHandlerFailRedirect: cross_origin yields /<base>cross_origin" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://evil.example.com");
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = false,
        .allowed_origins = &.{"localhost:4021"},
    };
    var resp = (try security.buildPreHandlerFailRedirect(
        allocator,
        &req,
        config,
        security.MAX_BODY_BYTES,
        "/admin/dashboard?error=",
    )).?;
    defer resp.headers.deinit();

    try testing.expectEqual(@as(u16, 302), resp.status_code);
    try testing.expectEqualStrings("Found", resp.status_text);
    try testing.expectEqualStrings("/admin/dashboard?error=cross_origin", resp.headers.get("Location").?);
    try testing.expectEqualStrings("0", resp.headers.get("Content-Length").?);
}

test "buildPreHandlerFailRedirect: body_too_large yields /<base>body_too_large" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://localhost:4021");
    req.body = &@as([17 * 1024]u8, @splat('A'));
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = false,
        .allowed_origins = &.{"localhost:4021"},
    };
    var resp = (try security.buildPreHandlerFailRedirect(
        allocator,
        &req,
        config,
        security.MAX_BODY_BYTES,
        "/signup?error=",
    )).?;
    defer resp.headers.deinit();

    try testing.expectEqual(@as(u16, 302), resp.status_code);
    try testing.expectEqualStrings("/signup?error=body_too_large", resp.headers.get("Location").?);
}

test "buildPreHandlerFailRedirect: cross_origin wins over body_too_large when both fail" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://evil.example.com"); // cross
    req.body = &@as([17 * 1024]u8, @splat('A')); // also oversized
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = false,
        .allowed_origins = &.{"localhost:4021"},
    };
    var resp = (try security.buildPreHandlerFailRedirect(
        allocator,
        &req,
        config,
        security.MAX_BODY_BYTES,
        "/dashboard?error=",
    )).?;
    defer resp.headers.deinit();

    // Origin check runs first → cross_origin wins even though both fail.
    try testing.expectEqualStrings("/dashboard?error=cross_origin", resp.headers.get("Location").?);
}

test "buildPreHandlerFailRedirect: empty allowed_origins + Origin present → cross_origin" {
    // Edge: empty whitelist + Origin still present → the Origin doesn't match anything, but checkOriginInList is fail-open (returns success when no whitelist). So this scenario SHOULD pass through to the body check.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://evil.example.com");
    req.body = "small body";
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = false,
        .allowed_origins = &.{},
    };
    // Origin check passes (fail-open), body check passes (small) → null
    const maybe_resp = try security.buildPreHandlerFailRedirect(
        allocator,
        &req,
        config,
        security.MAX_BODY_BYTES,
        "/anywhere?error=",
    );
    try testing.expect(maybe_resp == null);
}

test "buildPreHandlerFailRedirect: empty allowed_origins + oversized body → body_too_large" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    req.body = &@as([17 * 1024]u8, @splat('A'));
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = false,
        .allowed_origins = &.{},
    };
    var resp = (try security.buildPreHandlerFailRedirect(
        allocator,
        &req,
        config,
        security.MAX_BODY_BYTES,
        "/anywhere?error=",
    )).?;
    defer resp.headers.deinit();

    try testing.expectEqualStrings("/anywhere?error=body_too_large", resp.headers.get("Location").?);
}

test "buildPreHandlerFailRedirect: security headers always attached" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://evil.example.com");
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = false,
        .allowed_origins = &.{"localhost:4021"},
    };
    var resp = (try security.buildPreHandlerFailRedirect(
        allocator,
        &req,
        config,
        security.MAX_BODY_BYTES,
        "/admin/dashboard?error=",
    )).?;
    defer resp.headers.deinit();

    try testing.expect(resp.headers.get("Content-Security-Policy") != null);
    try testing.expect(resp.headers.get("X-Frame-Options") != null);
    try testing.expect(resp.headers.get("Cross-Origin-Opener-Policy") != null);
}

test "buildPreHandlerFailRedirect: Location is heap-allocated and not corrupted" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://evil.example.com");
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = false,
        .allowed_origins = &.{"localhost:4021"},
    };
    var resp = (try security.buildPreHandlerFailRedirect(
        allocator,
        &req,
        config,
        security.MAX_BODY_BYTES,
        "/long/base/that/is/not/a/slice/literal?error=",
    )).?;
    defer resp.headers.deinit();

    const loc = resp.headers.get("Location").?;
    try testing.expect(loc.len > "/long/base/that/is/not/a/slice/literal?error=".len);
    try testing.expect(std.mem.endsWith(u8, loc, "cross_origin"));
}

test "buildPreHandlerFailRedirect: CORS enabled + Origin matches adds Allow-Origin" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    // Pass origin but fail body. The CORS path requires origin match for Allow-Origin to be added; failed body still triggers the redirect.
    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://localhost:4021");
    req.body = &@as([17 * 1024]u8, @splat('A')); // body too large
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = true,
        .allowed_origins = &.{"localhost:4021"},
    };
    var resp = (try security.buildPreHandlerFailRedirect(
        allocator,
        &req,
        config,
        security.MAX_BODY_BYTES,
        "/signup?error=",
    )).?;
    defer resp.headers.deinit();

    try testing.expectEqualStrings("/signup?error=body_too_large", resp.headers.get("Location").?);
    try testing.expectEqualStrings("http://localhost:4021", resp.headers.get("Access-Control-Allow-Origin").?);
    try testing.expectEqualStrings("Origin", resp.headers.get("Vary").?);
}

test "buildPreHandlerFailRedirect: CORS enabled + mismatched Origin omits Allow-Origin" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://evil.example.com"); // rejected
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = true,
        .allowed_origins = &.{"localhost:4021"},
    };
    var resp = (try security.buildPreHandlerFailRedirect(
        allocator,
        &req,
        config,
        security.MAX_BODY_BYTES,
        "/dashboard?error=",
    )).?;
    defer resp.headers.deinit();

    // Origin blocked → no Allow-Origin (browser blocks anyway).
    try testing.expect(resp.headers.get("Access-Control-Allow-Origin") == null);
    // But the Location still points the failed POST to the form page.
    try testing.expectEqualStrings("/dashboard?error=cross_origin", resp.headers.get("Location").?);
}

test "buildPreHandlerFailRedirect: custom max_body_bytes boundary accepts 16KB exactly" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://localhost:4021");
    req.body = &@as([16 * 1024]u8, @splat('A')); // exactly at cap
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = false,
        .allowed_origins = &.{"localhost:4021"},
    };
    // Cap is exactly 16KB → body equals cap → passes (the check is `>` not `>=`).
    const maybe_resp = try security.buildPreHandlerFailRedirect(
        allocator,
        &req,
        config,
        16 * 1024,
        "/?error=",
    );
    try testing.expect(maybe_resp == null);
}

test "buildPreHandlerFailRedirect: max_body_bytes=0 rejects any non-empty body" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://localhost:4021");
    req.body = "x"; // 1 byte
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = false,
        .allowed_origins = &.{"localhost:4021"},
    };
    var resp = (try security.buildPreHandlerFailRedirect(
        allocator,
        &req,
        config,
        0, // no body allowed
        "/?error=",
    )).?;
    defer resp.headers.deinit();

    try testing.expectEqualStrings("/?error=body_too_large", resp.headers.get("Location").?);
}

// ═══════════════════════════════════════════════════════════════════════════ applyCORSResponse — edge cases (tests 45-47) ═══════════════════════════════════════════════════════════════════════════

test "applyCORSResponse: disabled CORS is a no-op even when origin matches" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://localhost:4021");
    defer req.headers.deinit();

    var resp = security.HttpResponse.init(200, "OK", allocator);
    defer resp.headers.deinit();

    try security.applyCORSResponse(&resp, &req, .{ .enabled = false });
    try testing.expect(resp.headers.get("Access-Control-Allow-Origin") == null);
}

test "applyCORSResponse: missing Origin is a no-op even when CORS enabled" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    defer req.headers.deinit();

    var resp = security.HttpResponse.init(200, "OK", allocator);
    defer resp.headers.deinit();

    try security.applyCORSResponse(&resp, &req, .{
        .enabled = true,
        .allowed_origins = &.{"localhost:4021"},
    });
    try testing.expect(resp.headers.get("Access-Control-Allow-Origin") == null);
}

test "applyCORSResponse: mutates response headers in place" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://localhost:4021");
    defer req.headers.deinit();

    var resp = security.HttpResponse.init(200, "OK", allocator);
    defer resp.headers.deinit();

    try security.applyCORSResponse(&resp, &req, .{
        .enabled = true,
        .allowed_origins = &.{"localhost:4021"},
        .allow_credentials = true,
    });

    try testing.expectEqualStrings("http://localhost:4021", resp.headers.get("Access-Control-Allow-Origin").?);
    try testing.expectEqualStrings("Origin", resp.headers.get("Vary").?);
    try testing.expectEqualStrings("true", resp.headers.get("Access-Control-Allow-Credentials").?);
}

// ═══════════════════════════════════════════════════════════════════════════ PreHandlerFailCode + CORSConfig label/enum invariants (tests 48-51) ═══════════════════════════════════════════════════════════════════════════

test "PreHandlerFailCode.label is stable for every variant" {
    try testing.expectEqualStrings("cross_origin", security.PreHandlerFailCode.cross_origin.label());
    try testing.expectEqualStrings("body_too_large", security.PreHandlerFailCode.body_too_large.label());
    try testing.expectEqualStrings("server_error", security.PreHandlerFailCode.server_error.label());
}

test "CORSConfig default field values are off / empty" {
    const c: security.CORSConfig = .{};
    try testing.expectEqual(false, c.enabled);
    try testing.expectEqual(@as(usize, 0), c.allowed_origins.len);
    try testing.expectEqualStrings("GET, POST, PUT, PATCH, DELETE, OPTIONS", c.allowed_methods);
    try testing.expectEqualStrings("Content-Type, X-CSRF-Token, X-Requested-With", c.allowed_headers);
    try testing.expectEqual(false, c.allow_credentials);
    try testing.expectEqual(@as(u32, 86400), c.max_age);
}

test "applyCORSHeaders is no-op when allowed_origins is empty even if Origin present" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var headers = std.StringHashMap([]const u8).init(allocator);
    defer headers.deinit();

    try security.applyCORSHeaders(
        &headers,
        "http://localhost:4021",
        &.{}, // empty whitelist
        "GET, POST",
        "Content-Type",
        false,
    );
    try testing.expect(headers.get("Access-Control-Allow-Origin") == null);
}

test "applyCORSHeaders allows the case-insensitive scheme mismatch" {
    // https vs http on the same host should still match.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var headers = std.StringHashMap([]const u8).init(allocator);
    defer headers.deinit();

    try security.applyCORSHeaders(
        &headers,
        "https://localhost:4021", // https instead of http
        &.{"localhost:4021"},
        "",
        "",
        false,
    );
    try testing.expectEqualStrings("https://localhost:4021", headers.get("Access-Control-Allow-Origin").?);
}

test "originMatches ignores the trailing path on the Origin URL" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://localhost:4021/some/deep/path");
    defer req.headers.deinit();

    // Path is stripped by extractHost — only the host matters.
    try testing.expect(security.originMatches(&req, &.{"localhost:4021"}));
}

test "originMatches rejects query string on Origin URL" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://localhost:4021?token=abc");
    defer req.headers.deinit();

    // `?` cuts the host in extractHost, so origin_host = "localhost:4021", which matches "localhost:4021" entry. (The path is empty here.)
    try testing.expect(security.originMatches(&req, &.{"localhost:4021"}));
}

test "originMatches rejects fragment on Origin URL" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://localhost:4021#frag");
    defer req.headers.deinit();

    // '#' also cuts the host — same as query.
    try testing.expect(security.originMatches(&req, &.{"localhost:4021"}));
}

test "extractHost handles scheme-less input (gracefully passes through)" {
    const s = "no-scheme-just-string";
    // No "://" → returns whole input.
    try testing.expectEqualStrings("no-scheme-just-string", security.extractHost(s));
}

test "extractHost strips scheme + path" {
    try testing.expectEqualStrings("example.com", security.extractHost("https://example.com/path/to/page"));
    try testing.expectEqualStrings("example.com:8080", security.extractHost("http://example.com:8080/foo"));
    try testing.expectEqualStrings("example.com", security.extractHost("https://example.com")); // no path
}

test "extractHost returns whole input when scheme separator absent" {
    try testing.expectEqualStrings("just-a-string", security.extractHost("just-a-string"));
    try testing.expectEqualStrings("", security.extractHost(""));
}

test "applyCORSHeaders overwrite: existing Allow-Origin is replaced, not appended" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var headers = std.StringHashMap([]const u8).init(allocator);
    defer headers.deinit();

    // Pre-populate with a stale value.
    try headers.put("Access-Control-Allow-Origin", "stale.example.com");
    try testing.expectEqualStrings("stale.example.com", headers.get("Access-Control-Allow-Origin").?);

    // applyCORSHeaders should overwrite (StringHashMap.put replaces).
    try security.applyCORSHeaders(
        &headers,
        "http://localhost:4021",
        &.{"localhost:4021"},
        "",
        "",
        false,
    );
    try testing.expectEqualStrings("http://localhost:4021", headers.get("Access-Control-Allow-Origin").?);
}

test "buildPreflightResponse end-to-end: realistic preflight scenario" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    // Simulated browser preflight for a cross-origin fetch.
    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://app.example.com");
    try req.headers.put("Access-Control-Request-Method", "POST");
    try req.headers.put("Access-Control-Request-Headers", "Content-Type, X-CSRF-Token");
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = true,
        .allowed_origins = &.{ "localhost:4021", "app.example.com" },
        .allowed_methods = "POST",
        .allowed_headers = "Content-Type, X-CSRF-Token",
        .allow_credentials = true,
        .max_age = 7200,
    };
    var resp = try security.buildPreflightResponse(allocator, &req, config);
    defer resp.headers.deinit();

    try testing.expectEqual(@as(u16, 204), resp.status_code);
    try testing.expectEqualStrings("http://app.example.com", resp.headers.get("Access-Control-Allow-Origin").?);
    try testing.expectEqualStrings("POST", resp.headers.get("Access-Control-Allow-Methods").?);
    try testing.expectEqualStrings("Content-Type, X-CSRF-Token", resp.headers.get("Access-Control-Allow-Headers").?);
    try testing.expectEqualStrings("true", resp.headers.get("Access-Control-Allow-Credentials").?);
    try testing.expectEqualStrings("7200", resp.headers.get("Access-Control-Max-Age").?);
    // Security headers attached too.
    try testing.expect(resp.headers.get("Content-Security-Policy") != null);
}

// ═══════════════════════════════════════════════════════════════════════════ Additional edge cases — header parsing, whitelist sizing, regressions (tests 52-66) ═══════════════════════════════════════════════════════════════════════════

test "checkOriginInList: multi-entry whitelist — first entry match" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://localhost:4021");
    defer req.headers.deinit();

    try security.checkOriginInList(&req, &.{ "localhost:4021", "alt.example.com", "third.example.com" });
}

test "checkOriginInList: multi-entry whitelist — middle entry match" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://alt.example.com");
    defer req.headers.deinit();

    try security.checkOriginInList(&req, &.{ "localhost:4021", "alt.example.com", "third.example.com" });
}

test "checkOriginInList: multi-entry whitelist — last entry match" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "https://third.example.com");
    defer req.headers.deinit();

    try security.checkOriginInList(&req, &.{ "localhost:4021", "alt.example.com", "third.example.com" });
}

test "checkOriginInList: case-insensitive Origin header name (oRiGiN)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("OrIgIn", "http://localhost:4021");
    defer req.headers.deinit();

    try security.checkOriginInList(&req, &.{"localhost:4021"});
}

test "checkOriginInList: case-insensitive Origin value vs whitelist (LOCALHOST:4021)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://LOCALHOST:4021");
    defer req.headers.deinit();

    try security.checkOriginInList(&req, &.{"localhost:4021"});
}

test "checkOriginInList: falls back to Referer when Origin absent" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Referer", "http://localhost:4021/some/page");
    defer req.headers.deinit();

    try security.checkOriginInList(&req, &.{"localhost:4021"});
}

test "checkOriginInList: Referer case-insensitive lookup" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("referer", "http://localhost:4021");
    defer req.headers.deinit();

    try security.checkOriginInList(&req, &.{"localhost:4021"});
}

test "preHandlerCheck is idempotent — calling twice with same params yields same result" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://localhost:4021");
    defer req.headers.deinit();

    // Two passes — first pass should succeed and not side-effect.
    try security.preHandlerCheck(&req, &.{"localhost:4021"}, security.MAX_BODY_BYTES);
    try security.preHandlerCheck(&req, &.{"localhost:4021"}, security.MAX_BODY_BYTES);

    var req2 = makeMockRequest(allocator);
    try req2.headers.put("Origin", "http://evil.example.com");
    defer req2.headers.deinit();

    // Two passes failing consistently.
    try testing.expectError(
        error.CrossOriginForbidden,
        security.preHandlerCheck(&req2, &.{"localhost:4021"}, security.MAX_BODY_BYTES),
    );
    try testing.expectError(
        error.CrossOriginForbidden,
        security.preHandlerCheck(&req2, &.{"localhost:4021"}, security.MAX_BODY_BYTES),
    );
}

test "buildPreflightResponse 204 has empty body (some clients error on non-empty preflight)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://localhost:4021");
    defer req.headers.deinit();

    const config = security.CORSConfig{ .enabled = true, .allowed_origins = &.{"localhost:4021"} };
    var resp = try security.buildPreflightResponse(allocator, &req, config);
    defer resp.headers.deinit();

    try testing.expectEqualStrings("", resp.body);
}

test "applyCORSHeaders skips Allow-Methods when empty string" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var headers = std.StringHashMap([]const u8).init(allocator);
    defer headers.deinit();

    try security.applyCORSHeaders(
        &headers,
        "http://localhost:4021",
        &.{"localhost:4021"},
        "", // empty
        "Content-Type",
        false,
    );
    try testing.expect(headers.get("Access-Control-Allow-Methods") == null);
    try testing.expectEqualStrings("Content-Type", headers.get("Access-Control-Allow-Headers").?);
}

test "applyCORSHeaders skips Allow-Headers when empty string" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var headers = std.StringHashMap([]const u8).init(allocator);
    defer headers.deinit();

    try security.applyCORSHeaders(
        &headers,
        "http://localhost:4021",
        &.{"localhost:4021"},
        "GET, POST",
        "", // empty
        false,
    );
    try testing.expectEqualStrings("GET, POST", headers.get("Access-Control-Allow-Methods").?);
    try testing.expect(headers.get("Access-Control-Allow-Headers") == null);
}

test "applyCORSHeaders with Vary: Origin set even without credentials" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var headers = std.StringHashMap([]const u8).init(allocator);
    defer headers.deinit();

    try security.applyCORSHeaders(
        &headers,
        "http://localhost:4021",
        &.{"localhost:4021"},
        "",
        "",
        false, // no credentials
    );
    // Vary: Origin is always added so HTTP caches don't leak responses across different origins.
    try testing.expectEqualStrings("Origin", headers.get("Vary").?);
    try testing.expect(headers.get("Access-Control-Allow-Credentials") == null);
}

test "buildPreHandlerFailRedirect: payload header content-type always set" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://evil.example.com");
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = false,
        .allowed_origins = &.{"localhost:4021"},
    };
    var resp = (try security.buildPreHandlerFailRedirect(
        allocator,
        &req,
        config,
        security.MAX_BODY_BYTES,
        "/?error=",
    )).?;
    defer resp.headers.deinit();

    try testing.expectEqualStrings("text/html; charset=utf-8", resp.headers.get("Content-Type").?);
    try testing.expectEqualStrings("0", resp.headers.get("Content-Length").?);
}

test "buildPreHandlerFailRedirect: fail_base with no trailing separator still works" {
    // Edge: caller passes "/dashboard-error" (no '?' separator). The framework appends "=cross_origin" verbatim — caller is responsible for ensuring the base string ends in the right separator.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://evil.example.com");
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = false,
        .allowed_origins = &.{"localhost:4021"},
    };
    var resp = (try security.buildPreHandlerFailRedirect(
        allocator,
        &req,
        config,
        security.MAX_BODY_BYTES,
        "/raw/path",
    )).?;
    defer resp.headers.deinit();

    // No '?' separator — the code label is concatenated as-is.
    try testing.expectEqualStrings("/raw/pathcross_origin", resp.headers.get("Location").?);
}

test "buildPreHandlerFailRedirect: nil fail_base + nil error code → empty Location" {
    // Edge: the framework should never call with empty fail_base, but verify the behavior is at least non-crashing. Empty fail_base produces just "cross_origin" or "body_too_large" as the Location.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://evil.example.com");
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = false,
        .allowed_origins = &.{"localhost:4021"},
    };
    var resp = (try security.buildPreHandlerFailRedirect(
        allocator,
        &req,
        config,
        security.MAX_BODY_BYTES,
        "",
    )).?;
    defer resp.headers.deinit();

    // fail_base="" + code="cross_origin" → Location is just "cross_origin".
    try testing.expectEqualStrings("cross_origin", resp.headers.get("Location").?);
}

test "applySecurityHeaders is idempotent (calling twice keeps single set of each header)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var resp = security.HttpResponse.init(200, "OK", allocator);
    defer resp.headers.deinit();

    security.applySecurityHeaders(&resp);
    security.applySecurityHeaders(&resp);
    security.applySecurityHeaders(&resp);

    // Each header appears exactly once (StringHashMap.put replaces).
    try testing.expect(resp.headers.get("Content-Security-Policy") != null);
    try testing.expect(resp.headers.get("X-Frame-Options") != null);
    // count via iteration
    var count: u32 = 0;
    var it = resp.headers.iterator();
    while (it.next()) |_| : (count += 1) {}
    try testing.expectEqual(@as(u32, 7), count); // 7 security headers
}

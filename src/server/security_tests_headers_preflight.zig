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

// ─────────────────────────────────────────────────────────────────────────── HttpResponse.withSecurityHeaders() convenience (test 17) ───────────────────────────────────────────────────────────────────────────

test "HttpResponse.withSecurityHeaders sets all 7 headers" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const chained = security.HttpResponse.init(200, "OK", allocator).withSecurityHeaders();

    try testing.expect(chained.headers.get("Content-Security-Policy") != null);
    try testing.expect(chained.headers.get("X-Content-Type-Options") != null);
    try testing.expect(chained.headers.get("X-Frame-Options") != null);
    try testing.expect(chained.headers.get("Referrer-Policy") != null);
    try testing.expect(chained.headers.get("Permissions-Policy") != null);
    try testing.expect(chained.headers.get("Cross-Origin-Opener-Policy") != null);
    try testing.expect(chained.headers.get("Cross-Origin-Resource-Policy") != null);
}

test "HttpResponse.withSecurityHeaders chains after withBody without dropping Content-Length" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const body = "<html>hello</html>";
    const chained = security.HttpResponse.init(200, "OK", allocator)
        .withBody(body)
        .withSecurityHeaders();

    // Content-Length was set by withBody and must survive withSecurityHeaders.
    try testing.expect(chained.headers.get("Content-Length") != null);
    // CSP was added by withSecurityHeaders.
    try testing.expect(chained.headers.get("Content-Security-Policy") != null);
}

// ═══════════════════════════════════════════════════════════════════════════ CORS preflight response builder — edge cases (tests 22-32) ═══════════════════════════════════════════════════════════════════════════

test "buildPreflightResponse: 204 No Content status with no Origin has no CORS headers" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    defer req.headers.deinit();

    const config = security.CORSConfig{ .enabled = true, .allowed_origins = &.{"localhost:4021"} };
    var resp = try security.buildPreflightResponse(allocator, &req, config);
    defer resp.headers.deinit();

    try testing.expectEqual(@as(u16, 204), resp.status_code);
    try testing.expectEqualStrings("No Content", resp.status_text);
    try testing.expect(resp.headers.get("Access-Control-Allow-Origin") == null);
    try testing.expect(resp.headers.get("Access-Control-Max-Age") == null);
}

test "buildPreflightResponse: 204 with Origin + allowed_origins attached" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://localhost:4021");
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = true,
        .allowed_origins = &.{"localhost:4021"},
        .max_age = 3600,
    };
    var resp = try security.buildPreflightResponse(allocator, &req, config);
    defer resp.headers.deinit();

    try testing.expectEqualStrings("http://localhost:4021", resp.headers.get("Access-Control-Allow-Origin").?);
    try testing.expectEqualStrings("Origin", resp.headers.get("Vary").?);
    try testing.expectEqualStrings("3600", resp.headers.get("Access-Control-Max-Age").?);
}

test "buildPreflightResponse: 204 with mismatched origin omits Allow-Origin" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://evil.example.com");
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = true,
        .allowed_origins = &.{"localhost:4021"},
    };
    var resp = try security.buildPreflightResponse(allocator, &req, config);
    defer resp.headers.deinit();

    // Mismatched origin: still 204 but no Allow-Origin so browser blocks.
    try testing.expectEqual(@as(u16, 204), resp.status_code);
    try testing.expect(resp.headers.get("Access-Control-Allow-Origin") == null);
    // Max-Age IS attached even on rejected origins — browsers cache the "blocked" decision for max_age seconds, matching the W3C Fetch spec recommendation. The wrong header to omit was Access-Control-Allow-Origin (above).
    try testing.expect(resp.headers.get("Access-Control-Max-Age") != null);
    // Allow-Methods also omitted (origin didn't match, no methods to advertise).
    try testing.expect(resp.headers.get("Access-Control-Allow-Methods") == null);
    try testing.expect(resp.headers.get("Access-Control-Allow-Headers") == null);
}

test "buildPreflightResponse: disabled CORS still returns 204 with security headers" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://localhost:4021");
    defer req.headers.deinit();

    const config = security.CORSConfig{ .enabled = false };
    var resp = try security.buildPreflightResponse(allocator, &req, config);
    defer resp.headers.deinit();

    try testing.expectEqual(@as(u16, 204), resp.status_code);
    try testing.expect(resp.headers.get("Access-Control-Allow-Origin") == null);
    // Security headers still attached — CSP must be on every response.
    try testing.expect(resp.headers.get("Content-Security-Policy") != null);
}

test "buildPreflightResponse: case-insensitive origin header lookup" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("origin", "http://localhost:4021"); // lowercase
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = true,
        .allowed_origins = &.{"localhost:4021"},
    };
    var resp = try security.buildPreflightResponse(allocator, &req, config);
    defer resp.headers.deinit();

    try testing.expectEqualStrings("http://localhost:4021", resp.headers.get("Access-Control-Allow-Origin").?);
}

test "buildPreflightResponse: empty allowed_origins list omits Allow-Origin" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://localhost:4021");
    defer req.headers.deinit();

    // Misconfiguration: enabled but no whitelist.
    const config = security.CORSConfig{
        .enabled = true,
        .allowed_origins = &.{},
    };
    var resp = try security.buildPreflightResponse(allocator, &req, config);
    defer resp.headers.deinit();

    try testing.expect(resp.headers.get("Access-Control-Allow-Origin") == null);
}

test "buildPreflightResponse: allow_credentials adds Allow-Credentials" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://localhost:4021");
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = true,
        .allowed_origins = &.{"localhost:4021"},
        .allow_credentials = true,
    };
    var resp = try security.buildPreflightResponse(allocator, &req, config);
    defer resp.headers.deinit();

    try testing.expectEqualStrings("true", resp.headers.get("Access-Control-Allow-Credentials").?);
}

test "buildPreflightResponse: custom methods + headers surface in response" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://localhost:4021");
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = true,
        .allowed_origins = &.{"localhost:4021"},
        .allowed_methods = "GET, POST, OPTIONS",
        .allowed_headers = "Content-Type, X-API-Key",
    };
    var resp = try security.buildPreflightResponse(allocator, &req, config);
    defer resp.headers.deinit();

    try testing.expectEqualStrings("GET, POST, OPTIONS", resp.headers.get("Access-Control-Allow-Methods").?);
    try testing.expectEqualStrings("Content-Type, X-API-Key", resp.headers.get("Access-Control-Allow-Headers").?);
}

test "buildPreflightResponse: zero max_age still emits the header" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req = makeMockRequest(allocator);
    try req.headers.put("Origin", "http://localhost:4021");
    defer req.headers.deinit();

    const config = security.CORSConfig{
        .enabled = true,
        .allowed_origins = &.{"localhost:4021"},
        .max_age = 0,
    };
    var resp = try security.buildPreflightResponse(allocator, &req, config);
    defer resp.headers.deinit();

    try testing.expectEqualStrings("0", resp.headers.get("Access-Control-Max-Age").?);
}

// ─────────────────────────────────────────────────────────────────────────── SecurityHeaders config (library stays app-agnostic) ───────────────────────────────────────────────────────────────────────────

test "default_security_headers CSP is self-only baseline (no third-party hosts)" {
    // The library must NOT hardcode app-specific origins (tailwind CDN, cloudflareinsights, etc). Those belong to the app's config.
    const csp = security.default_security_headers.content_security_policy;
    try testing.expect(std.mem.indexOf(u8, csp, "cdn.tailwindcss.com") == null);
    try testing.expect(std.mem.indexOf(u8, csp, "cloudflareinsights") == null);
    // Baseline still locks things down.
    try testing.expect(std.mem.indexOf(u8, csp, "default-src 'self'") != null);
    try testing.expect(std.mem.indexOf(u8, csp, "frame-ancestors 'none'") != null);
}

test "applySecurityHeadersWith uses custom CSP from config" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var res = security.HttpResponse.init(200, "OK", allocator);
    defer res.deinit();

    const cfg = security.SecurityHeaders{
        .content_security_policy = "script-src 'self' https://static.cloudflareinsights.com",
    };
    security.applySecurityHeadersWith(&res, cfg);

    const csp = res.headers.get("Content-Security-Policy") orelse
        return error.ContentSecurityPolicyHeaderMissing;
    try testing.expectEqualStrings("script-src 'self' https://static.cloudflareinsights.com", csp);
    // Other headers fall back to defaults.
    try testing.expectEqualStrings("nosniff", res.headers.get("X-Content-Type-Options").?);
}

test "applySecurityHeadersWith overrides non-CSP header too" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var res = security.HttpResponse.init(200, "OK", allocator);
    defer res.deinit();

    const cfg = security.SecurityHeaders{ .x_frame_options = "SAMEORIGIN" };
    security.applySecurityHeadersWith(&res, cfg);

    try testing.expectEqualStrings("SAMEORIGIN", res.headers.get("X-Frame-Options").?);
    // Untouched fields keep defaults.
    try testing.expectEqualStrings("nosniff", res.headers.get("X-Content-Type-Options").?);
}

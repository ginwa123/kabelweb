const std = @import("std");
const HttpRequest = @import("security_common.zig").HttpRequest;

/// Extract the host (with optional port) from a URL like `http://example.com:8080/path` or `https://example.com/path`. Returns the slice up to the first `/` after the scheme, or the whole input if no path separator exists. Public so callers (and tests) can use it for host extraction without re-implementing the slice arithmetic.
pub fn extractHost(url: []const u8) []const u8 {
    // Skip "scheme://".
    const scheme_sep = std.mem.indexOf(u8, url, "://") orelse return url;
    var rest = url[scheme_sep + 3 ..];
    // Cut at first '/' (start of path) or '?' or '#'.
    for (rest, 0..) |c, i| {
        if (c == '/' or c == '?' or c == '#') return rest[0..i];
    }
    return rest;
}

/// The `Host` the request was addressed to, if it names one. A request without a Host header cannot be same-origin with anything.
pub fn requestHost(request: *const HttpRequest) ?[]const u8 {
    var it = request.headers.iterator();
    while (it.next()) |entry| {
        if (std.ascii.eqlIgnoreCase(entry.key_ptr.*, "host")) return entry.value_ptr.*;
    }
    return null;
}

/// A `host[:port]` string, split. An IPv6 literal keeps its brackets, so `[::1]:8443` splits into `[::1]` and `8443`; a bare `::1` has no port.
const HostPort = struct {
    name: []const u8,
    port: ?[]const u8,
};

fn splitHostPort(hostport: []const u8) HostPort {
    if (hostport.len == 0) return .{ .name = hostport, .port = null };
    if (hostport[0] == '[') {
        const close = std.mem.indexOfScalar(u8, hostport, ']') orelse return .{ .name = hostport, .port = null };
        if (close + 1 < hostport.len and hostport[close + 1] == ':') {
            return .{ .name = hostport[0 .. close + 1], .port = hostport[close + 2 ..] };
        }
        return .{ .name = hostport[0 .. close + 1], .port = null };
    }
    const colon = std.mem.lastIndexOfScalar(u8, hostport, ':') orelse return .{ .name = hostport, .port = null };
    if (std.mem.indexOfScalar(u8, hostport[0..colon], ':') != null) return .{ .name = hostport, .port = null };
    return .{ .name = hostport[0..colon], .port = hostport[colon + 1 ..] };
}

/// The port a scheme implies when the URL does not spell one out.
fn defaultPort(scheme: []const u8) ?[]const u8 {
    if (std.ascii.eqlIgnoreCase(scheme, "https")) return "443";
    if (std.ascii.eqlIgnoreCase(scheme, "http")) return "80";
    return null;
}

/// True when `origin` names the same endpoint as the `Host` the request arrived with — the browser's own origin, for a same-origin request. The origin's scheme decides what an omitted port means (https → 443), because the `Host` header does not carry the scheme.
pub fn sameEndpoint(origin: []const u8, host: []const u8) bool {
    const sep = std.mem.indexOf(u8, origin, "://") orelse return false;
    const scheme = origin[0..sep];
    const o = splitHostPort(extractHost(origin));
    const h = splitHostPort(host);
    if (!std.ascii.eqlIgnoreCase(o.name, h.name)) return false;
    if (o.port) |op| {
        if (h.port) |hp| return std.ascii.eqlIgnoreCase(op, hp);
        const dp = defaultPort(scheme) orelse return false;
        return std.ascii.eqlIgnoreCase(op, dp);
    }
    if (h.port) |hp| {
        const dp = defaultPort(scheme) orelse return false;
        return std.ascii.eqlIgnoreCase(hp, dp);
    }
    return true;
}

/// Check that the request's Origin or Referer matches the expected host. Returns `error.CrossOriginForbidden` on mismatch. Accepts the request if neither header is present (legitimate for same-origin GETs in some browsers, but handlers should enforce CSRF separately).
pub fn checkOrigin(request: *const HttpRequest, expected_host: []const u8) !void {
    // Look for Origin (case-insensitive per RFC 7230 §3.2).
    var it = request.headers.iterator();
    while (it.next()) |entry| {
        if (std.ascii.eqlIgnoreCase(entry.key_ptr.*, "origin")) {
            const origin_host = extractHost(entry.value_ptr.*);
            if (!std.ascii.eqlIgnoreCase(origin_host, expected_host)) {
                return error.CrossOriginForbidden;
            }
            return;
        }
    }

    // No Origin — fall back to Referer (case-insensitive).
    it = request.headers.iterator();
    while (it.next()) |entry| {
        if (std.ascii.eqlIgnoreCase(entry.key_ptr.*, "referer")) {
            const ref_host = extractHost(entry.value_ptr.*);
            if (!std.ascii.eqlIgnoreCase(ref_host, expected_host)) {
                return error.CrossOriginForbidden;
            }
            return;
        }
    }

    // Neither present — fail open for now (the CSRF + SameSite=Strict cookie provides the primary defense; this is defence in depth). Production deployments may want to flip this to fail-closed.
}

/// Reject request bodies that exceed `max` bytes.
pub fn enforceBodySizeLimit(body_len: usize, max: usize) !void {
    if (body_len > max) return error.PayloadTooLarge;
}

/// Check that the request's Origin OR Referer host matches any entry in `allowed_origins` (case-insensitive host extraction). Mirrors `checkOrigin` but accepts a whitelist instead of a single host. Behaviour identical to `checkOrigin` when both Origin and Referer are absent: returns success (the CSRF cookie + SameSite=Strict handles the strict case). Returns `error.CrossOriginForbidden` when Origin/Referer is present but doesn't match any whitelisted host. `allowed_origins` is a slice of host strings like `"localhost:4021"` or `"api.example.com"`. The comparison ignores scheme and path — `http://localhost:4021/foo` and `https://localhost:4021/bar` both match entry `"localhost:4021"`.
pub fn checkOriginInList(
    request: *const HttpRequest,
    allowed_origins: []const []const u8,
) !void {
    // Allow empty whitelist when callers want to opt-out (matches the single-host checkOrigin contract: nothing to match against, pass).
    if (allowed_origins.len == 0) return;

    var it = request.headers.iterator();
    while (it.next()) |entry| {
        if (std.ascii.eqlIgnoreCase(entry.key_ptr.*, "origin")) {
            const origin_host = extractHost(entry.value_ptr.*);
            for (allowed_origins) |allowed| {
                if (std.ascii.eqlIgnoreCase(origin_host, allowed)) return;
            }
            return error.CrossOriginForbidden;
        }
    }

    // No Origin — fall back to Referer.
    it = request.headers.iterator();
    while (it.next()) |entry| {
        if (std.ascii.eqlIgnoreCase(entry.key_ptr.*, "referer")) {
            const ref_host = extractHost(entry.value_ptr.*);
            for (allowed_origins) |allowed| {
                if (std.ascii.eqlIgnoreCase(ref_host, allowed)) return;
            }
            return error.CrossOriginForbidden;
        }
    }

    // Neither present — fail open (CSRF cookie is the primary defence).
}

/// Combined same-origin + body-size guard. Runs `checkOriginInList` then `enforceBodySizeLimit` and forwards whichever error fires first. Useful as a single helper call at the top of state-changing handlers — replaces the inline two-line repetition: gserverz.security.checkOrigin(&req, "localhost:4021") catch { ... }; gserverz.security.enforceBodySizeLimit(...)         catch { ... }; with: gserverz.security.preHandlerCheck(&req, cors_origins, MAX_BODY_BYTES) catch |err| switch (err) { error.CrossOriginForbidden => return redirect(...), error.PayloadTooLarge      => return redirect(...), }; When the GinwaServer route is configured with `Route.on_pre_handler_fail`, this check runs automatically inside the dispatch loop and handlers don't need to call it at all.
pub fn preHandlerCheck(
    request: *const HttpRequest,
    allowed_origins: []const []const u8,
    max_body_bytes: usize,
) !void {
    try checkOriginInList(request, allowed_origins);
    try enforceBodySizeLimit(request.body.len, max_body_bytes);
}

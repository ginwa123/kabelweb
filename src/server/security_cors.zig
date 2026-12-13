const std = @import("std");
const common = @import("security_common.zig");
const origin_mod = @import("security_origin.zig");
const headers_mod = @import("security_headers.zig");

const CORSConfig = common.CORSConfig;
const PreHandlerFailCode = common.PreHandlerFailCode;
const HttpResponse = common.HttpResponse;
const HttpRequest = common.HttpRequest;
const extractHost = origin_mod.extractHost;
const preHandlerCheck = origin_mod.preHandlerCheck;
const applySecurityHeaders = headers_mod.applySecurityHeaders;

/// Build the canonical CORS response-headers for `origin` against `allowed_origins`. Returns an empty map when CORS is disabled or when the origin isn't whitelisted (caller should still send the origin through a separate validation step if it wants strict enforcement). Headers attached when the origin is whitelisted: * Access-Control-Allow-Origin:  <origin> * Vary: Origin Headers attached when `allowed_methods` is non-empty: * Access-Control-Allow-Methods:  <methods> Headers attached when `allowed_headers` is non-empty: * Access-Control-Allow-Headers:  <headers> `Access-Control-Allow-Credentials: true` is set when `allow_credentials` is true. Mutates `headers` in place; values pointed at are caller-owned (string literals or heap slices).
pub fn applyCORSHeaders(
    headers: *std.StringHashMap([]const u8),
    origin: []const u8,
    allowed_origins: []const []const u8,
    allowed_methods: []const u8,
    allowed_headers: []const u8,
    allow_credentials: bool,
) !void {
    if (allowed_origins.len == 0) return;

    // Compare the extracted host (`localhost:4021`) against the whitelist, NOT the full Origin (`http://localhost:4021`). `extractHost` strips the scheme + path so scheme-agnostic / path-bearing entries work.
    const origin_host = extractHost(origin);
    var origin_allowed = false;
    for (allowed_origins) |allowed| {
        if (std.ascii.eqlIgnoreCase(origin_host, allowed)) {
            origin_allowed = true;
            break;
        }
    }
    if (!origin_allowed) return;

    try headers.put("Access-Control-Allow-Origin", origin);
    try headers.put("Vary", "Origin");
    if (allowed_methods.len > 0) {
        try headers.put("Access-Control-Allow-Methods", allowed_methods);
    }
    if (allowed_headers.len > 0) {
        try headers.put("Access-Control-Allow-Headers", allowed_headers);
    }
    if (allow_credentials) {
        try headers.put("Access-Control-Allow-Credentials", "true");
    }
}

/// Return true when `request` declares an Origin that matches one of the `allowed_origins` (or when no Origin is present and the whitelist is non-empty — we treat missing-Origin the same way `checkOriginInList` does: fail-open, return true; CSRF cookie + SameSite=Strict is the primary defence). When the whitelist is empty, returns true unconditionally (no CORS gate).
pub fn originMatches(
    request: *const HttpRequest,
    allowed_origins: []const []const u8,
) bool {
    if (allowed_origins.len == 0) return true;

    var it = request.headers.iterator();
    while (it.next()) |entry| {
        if (std.ascii.eqlIgnoreCase(entry.key_ptr.*, "origin")) {
            const origin_host = extractHost(entry.value_ptr.*);
            for (allowed_origins) |allowed| {
                if (std.ascii.eqlIgnoreCase(origin_host, allowed)) return true;
            }
            return false;
        }
    }

    // No Origin — same behaviour as checkOriginInList: pass through.
    return true;
}

/// Extract the Origin request header value if present. Returns null when missing. The returned slice is case-preserving — browsers always send `Origin` (not `origin`), but the lookup is case-insensitive to match the standard.
pub fn getRequestOrigin(request: *const HttpRequest) ?[]const u8 {
    var it = request.headers.iterator();
    while (it.next()) |entry| {
        if (std.ascii.eqlIgnoreCase(entry.key_ptr.*, "origin")) {
            return entry.value_ptr.*;
        }
    }
    return null;
}

/// Build a `204 No Content` CORS preflight response for `request`. Behaviour: * Status 204 always (mismatched origins still get a 204 with no CORS headers — the browser blocks the response from JS). * When Origin is present and allowed: sets Allow-Origin, Vary, Allow-Methods, Allow-Headers, Allow-Credentials (if enabled), and Max-Age. * Security headers always attached. `config` may be `.{}` — in that case the response has no CORS headers but is still a well-formed 204 with security headers. `allocator` owns the response's headers map and any heap-allocated header values (Content-Length, Max-Age); the response itself is a stack value.
pub fn buildPreflightResponse(
    allocator: std.mem.Allocator,
    request: *const HttpRequest,
    config: CORSConfig,
) !HttpResponse {
    var preflight = HttpResponse{
        .status_code = 204,
        .status_text = "No Content",
        .headers = std.StringHashMap([]const u8).init(allocator),
        .body = "",
        .allocator = allocator,
    };
    errdefer preflight.headers.deinit();

    if (config.enabled) {
        if (getRequestOrigin(request)) |origin| {
            try applyCORSHeaders(
                &preflight.headers,
                origin,
                config.allowed_origins,
                config.allowed_methods,
                config.allowed_headers,
                config.allow_credentials,
            );
            const max_age_str = try std.fmt.allocPrint(allocator, "{d}", .{config.max_age});
            try preflight.headers.put("Access-Control-Max-Age", max_age_str);
        }
    }
    applySecurityHeaders(&preflight);
    return preflight;
}

/// Run the framework's pre-handler security gate (origin + body-size) and, on failure, build a `302 Found` redirect response to `<fail_base><error_code>`. Returns `null` when the gate passes (the caller should proceed to the user handler). The Location string is heap-allocated onto `allocator`. The response's headers map is also `allocator`-owned. CORS response headers are attached when `config.enabled` is true and the request's Origin matches `config.allowed_origins`. (Currently unused: the per-route `on_pre_handler_fail` mechanism was dropped, so `GinwaServer.runPreHandlerFailRedirect` no longer calls this. Kept as an exportable helper for callers that want to wire the same redirect logic themselves, plus to keep the coverage tests passing.)
pub fn buildPreHandlerFailRedirect(
    allocator: std.mem.Allocator,
    request: *const HttpRequest,
    config: CORSConfig,
    max_body_bytes: usize,
    fail_base: []const u8,
) !?HttpResponse {
    const fail_code: ?PreHandlerFailCode = if (preHandlerCheck(
        request,
        config.allowed_origins,
        max_body_bytes,
    )) |_|
        null // gate passed
    else |err| blk: {
        break :blk switch (err) {
            error.CrossOriginForbidden => PreHandlerFailCode.cross_origin,
            error.PayloadTooLarge => PreHandlerFailCode.body_too_large,
        };
    };

    const code = fail_code orelse return null;

    var fail_response = HttpResponse{
        .status_code = 302,
        .status_text = "Found",
        .headers = std.StringHashMap([]const u8).init(allocator),
        .body = "",
        .allocator = allocator,
    };
    errdefer fail_response.headers.deinit();

    const location = try std.fmt.allocPrint(allocator, "{s}{s}", .{ fail_base, code.label() });
    try fail_response.headers.put("Location", location);
    try fail_response.headers.put("Content-Type", "text/html; charset=utf-8");
    try fail_response.headers.put("Content-Length", "0");
    applySecurityHeaders(&fail_response);

    if (config.enabled) {
        if (getRequestOrigin(request)) |origin| {
            try applyCORSHeaders(
                &fail_response.headers,
                origin,
                config.allowed_origins,
                config.allowed_methods,
                config.allowed_headers,
                config.allow_credentials,
            );
        }
    }
    return fail_response;
}

/// Apply CORS response headers to `response` (in place). Reads the request's Origin header and gates on `config.allowed_origins`. No-op when CORS is disabled.
pub fn applyCORSResponse(
    response: *HttpResponse,
    request: *const HttpRequest,
    config: CORSConfig,
) !void {
    if (!config.enabled) return;
    const origin = getRequestOrigin(request) orelse return;
    return applyCORSHeaders(
        &response.headers,
        origin,
        config.allowed_origins,
        config.allowed_methods,
        config.allowed_headers,
        config.allow_credentials,
    );
}

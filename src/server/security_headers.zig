const HttpResponse = @import("security_common.zig").HttpResponse;

/// Security response headers applied to every response. Security response headers applied to every response. The defaults are a strict, dependency-free baseline (`'self'` + inline styles/scripts). Apps that load third-party assets (CDN scripts, analytics beacons) should override via `GinwaServer.security_headers` — the library itself stays agnostic of any specific origin.
pub const SecurityHeaders = struct {
    content_security_policy: []const u8 = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'",
    x_content_type_options: []const u8 = "nosniff",
    x_frame_options: []const u8 = "DENY",
    referrer_policy: []const u8 = "strict-origin-when-cross-origin",
    permissions_policy: []const u8 = "camera=(), microphone=(), geolocation=()",
    cross_origin_opener_policy: []const u8 = "same-origin",
    cross_origin_resource_policy: []const u8 = "same-origin",
};

/// Back-compat default instance (used by `applySecurityHeaders(response)` and `HttpResponse.withSecurityHeaders()`).
pub const default_security_headers: SecurityHeaders = .{};

const SEC_NOSNIFF = "nosniff";
const SEC_FRAME = "DENY";
const SEC_REFERRER = "strict-origin-when-cross-origin";
const SEC_PERMISSIONS = "camera=(), microphone=(), geolocation=()";
const SEC_COOP = "same-origin";
const SEC_CORP = "same-origin";

/// Apply the seven standard security response headers in-place, using the provided configuration (or the library default when omitted).
pub fn applySecurityHeadersWith(response: *HttpResponse, cfg: SecurityHeaders) void {
    response.headers.put("Content-Security-Policy", cfg.content_security_policy) catch @panic("OOM");
    response.headers.put("X-Content-Type-Options", cfg.x_content_type_options) catch @panic("OOM");
    response.headers.put("X-Frame-Options", cfg.x_frame_options) catch @panic("OOM");
    response.headers.put("Referrer-Policy", cfg.referrer_policy) catch @panic("OOM");
    response.headers.put("Permissions-Policy", cfg.permissions_policy) catch @panic("OOM");
    response.headers.put("Cross-Origin-Opener-Policy", cfg.cross_origin_opener_policy) catch @panic("OOM");
    response.headers.put("Cross-Origin-Resource-Policy", cfg.cross_origin_resource_policy) catch @panic("OOM");
}

/// Apply the seven standard security response headers in-place with the library-default policy. All values are string literals (no allocation).
pub fn applySecurityHeaders(response: *HttpResponse) void {
    applySecurityHeadersWith(response, default_security_headers);
}

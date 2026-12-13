const std = @import("std");
const common = @import("security_common.zig");
const origin_mod = @import("security_origin.zig");

const CORSConfig = common.CORSConfig;
const HttpResponse = common.HttpResponse;
const HttpRequest = common.HttpRequest;
const extractHost = origin_mod.extractHost;
const enforceBodySizeLimit = origin_mod.enforceBodySizeLimit;
const requestHost = origin_mod.requestHost;
const sameEndpoint = origin_mod.sameEndpoint;

// ─────────────────────────────────────────────────────────────────────────── Engine auto-gate (zero-config). When `server.cors.enabled`, the engine itself blocks state-changing requests from non-whitelisted origins — no per-route / per-group declarations anywhere in app code. ───────────────────────────────────────────────────────────────────────────

/// Verdict of `preGateCheck`.
pub const PreGateResult = enum {
    /// Proceed to routing/handler.
    pass,
    /// State-changing request from a non-whitelisted Origin → 403 page.
    block_cors,
    /// Body exceeds the configured cap → 413 page.
    block_body_too_large,
};

/// Methods that can change server state and are therefore auto-gated. GET/HEAD/OPTIONS are never gated (safe / preflight methods).
pub fn isStateChanging(method: []const u8) bool {
    return std.mem.eql(u8, method, "POST") or
        std.mem.eql(u8, method, "PUT") or
        std.mem.eql(u8, method, "PATCH") or
        std.mem.eql(u8, method, "DELETE");
}

/// Engine-level gate. Runs BEFORE route matching on every request: * Method not state-changing (GET/HEAD/OPTIONS) → `.pass`. * Body over `max_body_bytes` → `.block_body_too_large` — ALWAYS enforced, independent of `config.enabled` (body-size protection is not a CORS feature). * CORS disabled → `.pass` for the origin stage (back-compat: servers that never enable CORS see no origin gating). * No Origin header → `.pass` (curl / server-to-server clients don't send one; the CSRF cookie remains the primary defence for forms). * Origin present but not in `config.allowed_origins` → `.block_cors`, unless it names the endpoint the request was addressed to (the app's own pages) and `config.allow_same_origin` says so.
pub fn preGateCheck(
    request: *const HttpRequest,
    config: CORSConfig,
    max_body_bytes: usize,
) !PreGateResult {
    if (!isStateChanging(request.method)) return .pass;

    // Body-size cap: ALWAYS on, independent of CORS.
    enforceBodySizeLimit(request.body.len, max_body_bytes) catch {
        return .block_body_too_large;
    };

    if (!config.enabled) return .pass;

    // Origin check (cheapest signal of a cross-site request).
    var it = request.headers.iterator();
    while (it.next()) |entry| {
        if (std.ascii.eqlIgnoreCase(entry.key_ptr.*, "origin")) {
            const origin = entry.value_ptr.*;
            const origin_host = extractHost(origin);
            var allowed = false;
            for (config.allowed_origins) |candidate| {
                if (std.ascii.eqlIgnoreCase(origin_host, candidate)) {
                    allowed = true;
                    break;
                }
            }
            // The app's own pages: an Origin that names the endpoint the request was addressed to. The browser set the Host header, so a page on another site cannot claim it.
            if (!allowed and config.allow_same_origin) {
                if (requestHost(request)) |host| allowed = sameEndpoint(origin, host);
            }
            if (!allowed) return .block_cors;
            break;
        }
    }

    return .pass;
}

/// Build the engine's built-in explanation page for an auto-gated request. This is a DEVELOPER-facing diagnostic: it names the blocked origin and shows exactly which config line fixes it. Attach security headers + CORS headers at the call site (the engine knows both).
pub fn buildEngineBlockPage(
    allocator: std.mem.Allocator,
    result: PreGateResult,
    origin: ?[]const u8,
    host: []const u8,
) !HttpResponse {
    const status: u16 = switch (result) {
        .block_cors => 403,
        .block_body_too_large => 413,
        .pass => unreachable,
    };
    const status_text = switch (result) {
        .block_cors => "Forbidden",
        .block_body_too_large => "Payload Too Large",
        .pass => unreachable,
    };

    const title = switch (result) {
        .block_cors => "403 — Cross-origin request blocked",
        .block_body_too_large => "413 — Request body too large",
        .pass => unreachable,
    };
    const detail = switch (result) {
        .block_cors => if (origin) |o|
            try std.fmt.allocPrint(allocator, "Origin <code>{s}</code> is not in <code>server.cors.allowed_origins</code>.", .{o})
        else
            try std.fmt.allocPrint(allocator, "Request origin is not allowed.", .{}),
        .block_body_too_large => try std.fmt.allocPrint(allocator, "Request body exceeds the server's size cap.", .{}),
        .pass => unreachable,
    };
    const hint = switch (result) {
        .block_cors => try std.fmt.allocPrint(
            allocator,
            "Fix: add <code>\"{s}\"</code> to <code>server.cors.allowed_origins</code> in your server setup.",
            .{host},
        ),
        .block_body_too_large => try std.fmt.allocPrint(
            allocator,
            "Fix: raise the body-size limit in the server's security configuration.",
            .{},
        ),
        .pass => unreachable,
    };

    const body = try std.fmt.allocPrint(allocator,
        \\<!DOCTYPE html>
        \\<html><head><meta charset="utf-8"><title>{s}</title></head>
        \\<body style="font-family: ui-monospace, monospace; max-width: 42rem; margin: 4rem auto; padding: 0 1rem; line-height: 1.6;">
        \\<h1>{s}</h1>
        \\<p>{s}</p>
        \\<p>{s}</p>
        \\<hr><small>ginwa http server - engine pre-handler gate</small>
        \\</body></html>
    , .{ title, title, detail, hint });

    var resp = HttpResponse{
        .status_code = status,
        .status_text = status_text,
        .headers = std.StringHashMap([]const u8).init(allocator),
        .body = body,
        .allocator = allocator,
    };
    errdefer resp.headers.deinit();
    try resp.headers.put("Content-Type", "text/html; charset=utf-8");
    const len_str = try std.fmt.allocPrint(allocator, "{d}", .{body.len});
    try resp.headers.put("Content-Length", len_str);
    return resp;
}

// Security primitives for the ginwasaas HTTP server, split into cohesive sibling modules and re-exported here.

// Core request/response aliases and shared configuration types.
pub const HttpResponse = @import("security_common.zig").HttpResponse;
pub const HttpRequest = @import("security_common.zig").HttpRequest;
pub const MAX_BODY_BYTES = @import("security_common.zig").MAX_BODY_BYTES;
pub const CORSConfig = @import("security_common.zig").CORSConfig;
pub const PreHandlerFailCode = @import("security_common.zig").PreHandlerFailCode;

// CSRF synchronizer tokens (HMAC-SHA256 signed).
pub const CSRF_TOKEN_TTL_SEC = @import("security_csrf.zig").CSRF_TOKEN_TTL_SEC;
pub const CsrfTokenBundle = @import("security_csrf.zig").CsrfTokenBundle;
pub const csrfTokenIssue = @import("security_csrf.zig").csrfTokenIssue;
pub const csrfTokenValidate = @import("security_csrf.zig").csrfTokenValidate;

// In-memory token-bucket rate limiting per (ip, route).
pub const RATE_LIMIT_MAX = @import("security_rate_limit.zig").RATE_LIMIT_MAX;
pub const RATE_LIMIT_WINDOW_SEC = @import("security_rate_limit.zig").RATE_LIMIT_WINDOW_SEC;
pub const rateLimitCheck = @import("security_rate_limit.zig").rateLimitCheck;
pub const rateLimitResetForTesting = @import("security_rate_limit.zig").rateLimitResetForTesting;

// Standard security response headers.
pub const SecurityHeaders = @import("security_headers.zig").SecurityHeaders;
pub const default_security_headers = @import("security_headers.zig").default_security_headers;
pub const applySecurityHeadersWith = @import("security_headers.zig").applySecurityHeadersWith;
pub const applySecurityHeaders = @import("security_headers.zig").applySecurityHeaders;

// Origin/Host checks and body-size limits.
pub const extractHost = @import("security_origin.zig").extractHost;
pub const requestHost = @import("security_origin.zig").requestHost;
pub const sameEndpoint = @import("security_origin.zig").sameEndpoint;
pub const checkOrigin = @import("security_origin.zig").checkOrigin;
pub const enforceBodySizeLimit = @import("security_origin.zig").enforceBodySizeLimit;
pub const checkOriginInList = @import("security_origin.zig").checkOriginInList;
pub const preHandlerCheck = @import("security_origin.zig").preHandlerCheck;

// CORS headers, preflight responses and pre-handler fail redirects.
pub const applyCORSHeaders = @import("security_cors.zig").applyCORSHeaders;
pub const originMatches = @import("security_cors.zig").originMatches;
pub const getRequestOrigin = @import("security_cors.zig").getRequestOrigin;
pub const buildPreflightResponse = @import("security_cors.zig").buildPreflightResponse;
pub const buildPreHandlerFailRedirect = @import("security_cors.zig").buildPreHandlerFailRedirect;
pub const applyCORSResponse = @import("security_cors.zig").applyCORSResponse;

// Engine auto-gate and its diagnostic block page.
pub const PreGateResult = @import("security_gate.zig").PreGateResult;
pub const isStateChanging = @import("security_gate.zig").isStateChanging;
pub const preGateCheck = @import("security_gate.zig").preGateCheck;
pub const buildEngineBlockPage = @import("security_gate.zig").buildEngineBlockPage;

comptime {
    _ = @import("security_tests_core.zig");
    _ = @import("security_tests_headers_preflight.zig");
    _ = @import("security_tests_redirect_cors.zig");
    _ = @import("security_tests_gate_router.zig");
}

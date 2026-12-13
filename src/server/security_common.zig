const http_parser = @import("http_parser.zig");

pub const HttpResponse = http_parser.HttpResponse;
pub const HttpRequest = http_parser.HttpRequest;

/// Maximum request body size accepted on state-changing endpoints.
pub const MAX_BODY_BYTES: usize = 16 * 1024;

/// CORS configuration used by `buildPreflightResponse` and `buildPreHandlerFailRedirect`. Mirrors the field-by-field shape on `GinwaServer.cors` so the framework can forward the config by value to these pure helpers (no GinwaServer pointer needed at the test site).
pub const CORSConfig = struct {
    enabled: bool = false,
    allowed_origins: []const []const u8 = &.{},
    allowed_methods: []const u8 = "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    allowed_headers: []const u8 = "Content-Type, X-CSRF-Token, X-Requested-With",
    allow_credentials: bool = false,
    max_age: u32 = 86400,
    /// Whether a state-changing request whose `Origin` names the endpoint the request was addressed to is allowed. Default true: with CORS off the engine serves "same-origin only", so turning CORS on must not start refusing the app's own pages.
    allow_same_origin: bool = true,
};

/// Error codes returned by the framework's pre-handler fail redirect. String constants match the `?error=<code>` query keys that `redirectTo*WithError` helpers in the ginwasaas handlers consume.
pub const PreHandlerFailCode = enum {
    cross_origin,
    body_too_large,
    server_error,

    pub fn label(self: PreHandlerFailCode) []const u8 {
        return switch (self) {
            .cross_origin => "cross_origin",
            .body_too_large => "body_too_large",
            .server_error => "server_error",
        };
    }
};

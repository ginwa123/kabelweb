const std = @import("std");
const builtin = @import("builtin");

/// HMAC algorithm used for CSRF token signing. SHA-256 produces 32-byte digests which we then base64url-encode for the token format.
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const HMAC_LEN = HmacSha256.mac_length; // 32

/// CSRF token lifetime (seconds). 1 hour per OWASP recommendation for form-submission tokens; sessions rarely need longer.
pub const CSRF_TOKEN_TTL_SEC: i64 = 60 * 60;

/// Bundle returned by `csrfTokenIssue`. The caller owns `token` (freed via the allocator passed to `csrfTokenIssue`) and is responsible for inserting `cookie` into the `Set-Cookie` response header.
pub const CsrfTokenBundle = struct {
    token: []u8,
    cookie: []u8,
    expires_at: i64,
};

/// Constant-time equality check on two byte slices. Returns true iff they have the same length and identical contents. Avoids timing side-channels when comparing HMAC digests.
fn constantTimeEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var diff: u8 = 0;
    for (a, b) |x, y| {
        diff |= x ^ y;
    }
    return diff == 0;
}

/// Generate a cryptographically-secure random nonce of `len` bytes. Platform CSPRNG dispatch: * Linux    → syscall getrandom(2) (no fd, no /dev/urandom setup). * macOS    → arc4random_buf (declared in std.c private; uses SecRandomCopyBytes under the hood since macOS 10.12, i.e. effectively a CSPRNG — the "arc4" name is stale). * Windows  → BCryptGenRandom from bcrypt.dll with BCRYPT_USE_SYSTEM_PREFERRED_RNG. Built at link time via `linkSystemLibrary("bcrypt")` in build.zig. `std.c.getrandom` exists only on Linux/FreeBSD; on Windows and macOS it resolves to `void` (Zig's c.zig switch), which is why this function is target-aware rather than a single line.
fn generateNonce(allocator: std.mem.Allocator, len: usize) ![]u8 {
    const buf = try allocator.alloc(u8, len);
    errdefer allocator.free(buf);

    switch (builtin.os.tag) {
        .linux, .freebsd, .openbsd, .netbsd => {
            var filled: usize = 0;
            while (filled < len) {
                // std.c.getrandom returns the number of bytes written (isize), or -1 on error. Loop until the buffer is full.
                const slice = buf[filled..];
                const n = std.c.getrandom(slice.ptr, slice.len, 0);
                if (n <= 0) return error.RandomFailed;
                filled += @intCast(n);
            }
        },
        .macos, .ios, .tvos, .watchos => {
            // arc4random_buf is declared in std.c private; available on all Apple targets. The Zig 0.16 std.c exports it as `std.c.arc4random_buf` but only on Darwin-family — gate here.
            std.c.arc4random_buf(buf.ptr, buf.len);
        },
        .windows => {
            // BCrypt.dll → BCRYPT_USE_SYSTEM_PREFERRED_RNG (0x00000002). hAlgorithm = NULL means "use the system-preferred RNG" which the docs guarantee is suitable for cryptographic use and is seeded from the OS entropy pool at boot.
            const status = bcrypt.BCryptGenRandom(
                null,
                buf.ptr,
                @intCast(buf.len),
                0x00000002, // BCRYPT_USE_SYSTEM_PREFERRED_RNG
            );
            if (status != 0) return error.RandomFailed;
        },
        else => return error.UnsupportedPlatform,
    }
    return buf;
}

/// Windows bcrypt.dll bindings. Declared locally because std.c only covers libc; bcrypt is a separate system DLL that build.zig links via `linkSystemLibrary("bcrypt")`. Both functions are stdcall-equivalent (c_long on x86_64) per Microsoft's bcrypt.h.
const bcrypt = struct {
    extern "bcrypt" fn BCryptGenRandom(
        hAlgorithm: ?*const anyopaque,
        pbBuffer: [*]u8,
        cbBuffer: c_ulong,
        dwFlags: c_ulong,
    ) callconv(.c) c_long;
};

/// Generate an HMAC-SHA256 over `msg` keyed by `secret`. Returns a heap buffer of `HMAC_LEN` bytes; caller owns it.
fn hmacSha256(allocator: std.mem.Allocator, secret: []const u8, msg: []const u8) ![]u8 {
    var mac: [HMAC_LEN]u8 = undefined;
    HmacSha256.create(&mac, msg, secret);
    return allocator.dupe(u8, &mac);
}

/// Issue a new CSRF token. `now` is unix seconds (use `std.Io.Clock.now(.real, io).toSeconds()`). The token format is: <timestamp_seconds>.<nonce_b64u>.<hmac_b64u> where hmac = HMAC-SHA256(secret, "<timestamp_seconds>:<nonce_raw>"). All three fields are base64url-no-pad so the token is URL-safe.
pub fn csrfTokenIssue(
    secret: []const u8,
    io: std.Io,
    allocator: std.mem.Allocator,
) !CsrfTokenBundle {
    const now = std.Io.Clock.now(.real, io).toSeconds();
    const expires_at = now + CSRF_TOKEN_TTL_SEC;

    // 16-byte nonce — 128 bits is plenty for CSRF (collision-resistant).
    const nonce_raw = try generateNonce(allocator, 16);
    defer allocator.free(nonce_raw);

    // HMAC over "<timestamp>:<nonce_raw>".
    var msg_buf: [64]u8 = undefined;
    const ts_str = std.fmt.bufPrint(&msg_buf, "{d}:", .{now}) catch @panic("buffer too small");
    var signed_msg: [80]u8 = undefined;
    @memcpy(signed_msg[0..ts_str.len], ts_str);
    @memcpy(signed_msg[ts_str.len..][0..nonce_raw.len], nonce_raw);
    const signed_msg_slice = signed_msg[0 .. ts_str.len + nonce_raw.len];

    const hmac = try hmacSha256(allocator, secret, signed_msg_slice);
    defer allocator.free(hmac);

    // base64url-encode nonce + hmac (no padding).
    const nonce_b64_len = std.base64.url_safe_no_pad.Encoder.calcSize(nonce_raw.len);
    const hmac_b64_len = std.base64.url_safe_no_pad.Encoder.calcSize(hmac.len);
    const nonce_b64 = try allocator.alloc(u8, nonce_b64_len);
    defer allocator.free(nonce_b64);
    const hmac_b64 = try allocator.alloc(u8, hmac_b64_len);
    defer allocator.free(hmac_b64);
    _ = std.base64.url_safe_no_pad.Encoder.encode(nonce_b64, nonce_raw);
    _ = std.base64.url_safe_no_pad.Encoder.encode(hmac_b64, hmac);

    // Token format: "<ts>.<nonce_b64>.<hmac_b64>".
    const token = try std.fmt.allocPrint(
        allocator,
        "{d}.{s}.{s}",
        .{ now, nonce_b64, hmac_b64 },
    );

    // Cookie value: same as token (the cookie value IS the token). The server re-validates by recomputing HMAC, so a forged cookie would fail the HMAC check.
    const cookie = try allocator.dupe(u8, token);

    return .{
        .token = token,
        .cookie = cookie,
        .expires_at = expires_at,
    };
}

/// Validate a CSRF token against the same secret + current time. Returns `error.CsrfMismatch` on any failure (malformed, expired, wrong HMAC).
pub fn csrfTokenValidate(
    token: []const u8,
    secret: []const u8,
    now: i64,
) !void {
    // Parse "<ts>.<nonce_b64>.<hmac_b64>".
    var parts = std.mem.splitScalar(u8, token, '.');
    const ts_str = parts.next() orelse return error.CsrfMismatch;
    const nonce_b64 = parts.next() orelse return error.CsrfMismatch;
    const hmac_b64 = parts.next() orelse return error.CsrfMismatch;
    if (parts.next() != null) return error.CsrfMismatch; // trailing junk

    const ts = std.fmt.parseInt(i64, ts_str, 10) catch return error.CsrfMismatch;

    // Expiry check (reject tokens older than CSRF_TOKEN_TTL_SEC).
    if (now < ts) return error.CsrfMismatch; // clock skew guard
    if (now - ts > CSRF_TOKEN_TTL_SEC) return error.CsrfMismatch;

    // Decode nonce + hmac. url_safe_no_pad uses 4 chars per 3 bytes, so decoded_len = (encoded_len * 3) / 4 (integer division).
    const nonce_len: usize = (nonce_b64.len * 3) / 4;
    var nonce_raw: [64]u8 = undefined;
    if (nonce_len > nonce_raw.len) return error.CsrfMismatch;
    std.base64.url_safe_no_pad.Decoder.decode(nonce_raw[0..nonce_len], nonce_b64) catch return error.CsrfMismatch;

    const hmac_len: usize = (hmac_b64.len * 3) / 4;
    var hmac_raw: [64]u8 = undefined;
    if (hmac_len > HMAC_LEN) return error.CsrfMismatch;
    if (hmac_len > hmac_raw.len) return error.CsrfMismatch;
    std.base64.url_safe_no_pad.Decoder.decode(hmac_raw[0..hmac_len], hmac_b64) catch return error.CsrfMismatch;

    // Recompute HMAC and compare in constant time.
    var msg_buf: [80]u8 = undefined;
    const ts_prefix = std.fmt.bufPrint(&msg_buf, "{d}:", .{ts}) catch @panic("buffer too small");
    @memcpy(msg_buf[ts_prefix.len..][0..nonce_len], nonce_raw[0..nonce_len]);
    const msg = msg_buf[0 .. ts_prefix.len + nonce_len];

    var expected: [HMAC_LEN]u8 = undefined;
    HmacSha256.create(&expected, msg, secret);

    if (!constantTimeEql(expected[0..], hmac_raw[0..hmac_len])) {
        return error.CsrfMismatch;
    }
}

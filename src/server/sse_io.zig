const std = @import("std");
const posix = std.posix;
const builtin = @import("builtin");
const is_windows = builtin.os.tag == .windows;
const is_linux = builtin.os.tag == .linux;

/// Windows-only Winsock 2 externs. `send()` and `setsockopt()` are the functions we actually call from sse_manager.zig on Windows (see `sendAll` / `setFdSendTimeout`), but the surrounding struct mirrors the convention in `http_server.zig` so future Windows-specific call sites can extend it (recv, etc.) without re-declaring the DLL imports. `kernel32.dll` and `ws2_32.dll` import libraries are shipped with Zig's MinGW toolchain, so this just-works without a manual `linkSystemLibrary` call. The struct is empty on non-Windows so non-Windows builds don't link ws2_32.
pub const winsock = if (is_windows) struct {
    pub extern "ws2_32" fn send(
        sockfd: c_int,
        buf: [*]const u8,
        len: c_int,
        flags: c_int,
    ) callconv(.c) c_int;
    pub extern "ws2_32" fn closesocket(sockfd: c_int) callconv(.c) c_int;
    pub extern "ws2_32" fn setsockopt(
        sockfd: c_int,
        level: c_int,
        optname: c_int,
        optval: ?*const anyopaque,
        optlen: c_int,
    ) callconv(.c) c_int;
} else struct {};

/// Upper bound on how long ONE SSE write may block on a single client's socket before that peer is treated as dead and dropped. Why this exists — the agent-stall chain: `SseManager.sendToClient` (below) writes while holding `self.lock`, and SSE emits are SYNCHRONOUS: `event_bus.emit` runs the forwarding callback on the CALLER's thread, which for `llm_chunk` is the agent workflow thread. With an unbounded blocking `send()` on a peer that has stopped reading (closed window, suspended machine, half-open TCP), ONE dead client parks that thread while holding the manager lock — so every other SSE emit in the process queues behind it. The agent's HTTP consumer then stops draining `custom_http_client`'s 64-slot chunk queue, the queue fills, and the LLM stream is aborted with `WriteError` ("scanner.next failed after N chunk(s): WriteError"), discarding the whole response and retrying it from scratch. Bounding the send converts "one dead peer stalls the whole system" into "one dead peer is dropped". Dropping is the intended recovery: the frontend's SseClient has a stall detector plus auto-reconnect, and `sendToClient` already removes any client whose write fails.
pub const SSE_SEND_TIMEOUT_MS: u32 = 5_000;

/// Set `SO_SNDTIMEO` on an SSE client socket (or a test fd) so a single blocked write can't park the emitting thread indefinitely. Best-effort by design: every failure is swallowed, because without the socket option the behaviour is exactly what it was before this helper existed — it can never make things worse. Platform notes: - **POSIX**: `SO_SNDTIMEO` takes a `struct timeval`. The kernel REJECTS `tv_usec >= 1_000_000` with `EDOM` (surfaced by `std.posix.setsockopt` as `error.TimeoutTooBig`), so the whole seconds MUST go in `.sec` — `.sec = 0, .usec = 5_000_000` fails to apply. Also note `std.posix.setsockopt` carries a comptime `@compileError` on Windows, hence the explicit branch. - **Windows**: Winsock's `SO_SNDTIMEO` takes a `DWORD` of milliseconds (not a timeval), at optname `0x1005`, `SOL_SOCKET = 0xffff`.
pub fn setFdSendTimeout(fd: i32, timeout_ms: u32) void {
    if (is_windows) {
        const ms: u32 = timeout_ms;
        _ = winsock.setsockopt(fd, 0xffff, 0x1005, @ptrCast(&ms), @sizeOf(u32));
        return;
    }
    var tv: posix.timeval = .{
        .sec = @intCast(@divTrunc(timeout_ms, 1000)),
        .usec = @intCast((timeout_ms % 1000) * 1000),
    };
    _ = posix.system.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDTIMEO, @ptrCast(&tv), @sizeOf(posix.timeval));
}

/// Write one HTTP/1.1 chunked-transfer-encoding frame to `fd`: `<hex length>\r\n<data>\r\n`. Returns `error.WriteFailed` if the underlying send fails for any reason. This is a free function so both `SseManager.sendChunked` (which looks up the client by id) and `SseClient.sendEvent` (which already has the fd and is inside its per-client lock) can call it without duplicating the 3-write loop.
pub fn writeChunkedFrame(fd: i32, data: []const u8) !void {
    var len_buf: [16]u8 = undefined;
    const len_str = std.fmt.bufPrint(&len_buf, "{x}\r\n", .{data.len}) catch
        return error.WriteFailed;
    const trailer = "\r\n";

    // Fast path: assemble the whole frame on the stack and issue ONE send.
    // The old 3-send version tripled the syscall count on the broadcast hot
    // path (every event, every client).
    var frame: [512]u8 = undefined;
    const total = len_str.len + data.len + trailer.len;
    if (total <= frame.len) {
        @memcpy(frame[0..len_str.len], len_str);
        @memcpy(frame[len_str.len..][0..data.len], data);
        @memcpy(frame[len_str.len + data.len ..][0..trailer.len], trailer);
        if (sendAll(fd, frame[0..total]) < total) return error.WriteFailed;
        return;
    }

    if (sendAll(fd, len_str) < len_str.len) return error.WriteFailed;
    if (sendAll(fd, data) < data.len) return error.WriteFailed;
    if (sendAll(fd, trailer) < trailer.len) return error.WriteFailed;
}

/// Write all of `data` to `fd`, looping on short writes. Returns the number of bytes actually written, or -1 on error. On Linux uses `sendto(fd, buf, len, MSG_NOSIGNAL, null, 0)` so a peer-closed socket returns `EPIPE` instead of killing the process with SIGPIPE. On non-Linux platforms falls back to `posix.system.write` (macOS has SIGPIPE ignored by default in many setups; Windows has no SIGPIPE at all).
pub fn sendAll(fd: i32, data: []const u8) isize {
    if (is_linux) {
        var sent: usize = 0;
        const flags: u32 = std.os.linux.MSG.NOSIGNAL;
        while (sent < data.len) {
            // sendto(fd, buf, len, flags, addr=null, alen=0) is equivalent to send(2) on a connected socket — but unlike send(2), sendto accepts flags so we can pass MSG_NOSIGNAL to suppress SIGPIPE on peer close.
            const rc = std.os.linux.sendto(fd, data[sent..].ptr, data.len - sent, flags, null, 0);
            if (rc > std.math.maxInt(i32)) return -1;
            const n: isize = @intCast(rc);
            if (n < 0) return -1;
            if (n == 0) return -1;
            sent += @as(usize, @intCast(n));
        }
        return @intCast(sent);
    } else if (is_windows) {
        // On Windows, SSE fds are winsock SOCKET values (small positive ints truncated from the pointer-sized handle). MSVCRT's `write()` is for file/console HANDLEs (it calls `WriteFile` which fails on sockets); the only correct way to send on a winsock socket from a fd-shaped value is `winsock.send()` (which corresponds to libc's send(2)). The winsock API takes `c_int` (the same shape as the SOCKET), so we pass the i32 `fd` straight through after the same sign-extension that `http_server.zig`'s `sendToClient` applies.
        var sent: usize = 0;
        while (sent < data.len) {
            const rc = winsock.send(
                fd,
                data[sent..].ptr,
                @intCast(data.len - sent),
                0,
            );
            if (rc < 0) return -1;
            if (rc == 0) return -1;
            sent += @as(usize, @intCast(rc));
        }
        return @intCast(sent);
    } else {
        // macOS / BSD: use posix.system.write. SIGPIPE is a no-op on macOS; the default disposition varies; the SseClient-side `self.alive` flag and the next `sendEvent` call will surface the disconnect.
        var sent: usize = 0;
        while (sent < data.len) {
            const rc = posix.system.write(fd, data[sent..].ptr, data.len - sent);
            if (rc > std.math.maxInt(i32)) return -1;
            const n: isize = @intCast(rc);
            if (n < 0) return -1;
            if (n == 0) return -1;
            sent += @as(usize, @intCast(n));
        }
        return @intCast(sent);
    }
}

pub fn timestamp(io: std.Io) u64 {
    const ts = std.Io.Timestamp.now(io, .real);
    return @intCast(@divTrunc(ts.nanoseconds, std.time.ns_per_ms));
}

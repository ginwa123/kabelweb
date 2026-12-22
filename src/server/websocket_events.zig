//! Event-driven WebSocket handler API.
//!
//! The legacy `Router.ws` handler owns the socket for the whole connection and
//! parks in a blocking read on a dedicated thread. That costs a thread (and its
//! stack) per connection, which is what this API replaces: `Router.wsEvents`
//! keeps the connection in the event loop, parses frames there, and calls these
//! callbacks on the loop thread. Callbacks must not block -- use `Conn.send`
//! (which only appends to the connection's non-blocking outbox) to reply.
const std = @import("std");
pub const Opcode = @import("websocket_frames.zig").Opcode;

/// Handle to one connection, valid only for the duration of the callback that
/// received it. `send` after the callback returned is not supported (the
/// connection may already be gone).
pub const Conn = struct {
    /// The `user` pointer passed to `Router.wsEvents` (per-route app state).
    user: ?*anyopaque = null,
    fd: i32,
    conn_id: u64,
    allocator: std.mem.Allocator,
    send_ctx: *anyopaque,
    send_fn: *const fn (ctx: *anyopaque, conn_id: u64, opcode: Opcode, payload: []const u8) anyerror!void,

    /// Queue one frame on this connection's outbox. Returns an error when the
    /// connection is already closed or its outbox is over the cap.
    pub fn send(self: Conn, opcode: Opcode, payload: []const u8) !void {
        return self.send_fn(self.send_ctx, self.conn_id, opcode, payload);
    }

    pub fn sendText(self: Conn, text: []const u8) !void {
        return self.send(.text, text);
    }
};

pub const Events = struct {
    /// Called once the handshake is answered.
    on_open: ?*const fn (conn: Conn) void = null,
    /// Called for every complete inbound data frame (fragmented messages arrive
    /// as text/binary followed by `continuation` frames; reassemble if needed).
    on_message: *const fn (conn: Conn, opcode: Opcode, payload: []const u8) void,
    /// Called when the connection is closing (peer close, protocol error, or
    /// server-side close). Notification only -- sending is a no-op by then.
    on_close: ?*const fn (conn: Conn) void = null,
};

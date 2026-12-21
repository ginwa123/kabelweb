const std = @import("std");
const sse_io = @import("sse_io.zig");
const socket = std.posix.system;
const is_windows = @import("builtin").os.tag == .windows;
const winsock = sse_io.winsock;
const writeChunkedFrame = sse_io.writeChunkedFrame;
const timestamp = sse_io.timestamp;

pub const SseClient = struct {
    io: std.Io,
    id: [16]u8,
    fd: i32,
    arena: std.heap.ArenaAllocator,
    alive: bool,
    last_heartbeat: u64,
    message_queue: std.ArrayListUnmanaged([]const u8),
    /// Writers snapshot clients outside the manager lock; the map holds one
    /// ref and each in-flight writer one more, so a concurrent remove can
    /// never free (or close the fd of) a client mid-write.
    refs: std.atomic.Value(u32) = .init(1),
    lock: std.Io.Mutex = .init,

    pub fn init(id: [16]u8, fd: i32, parent_allocator: std.mem.Allocator, io: std.Io) SseClient {
        return .{
            .id = id,
            .fd = fd,
            .arena = std.heap.ArenaAllocator.init(parent_allocator),
            .alive = true,
            .last_heartbeat = timestamp(io),
            .message_queue = .empty,
            .lock = .init,
            .io = io,
        };
    }

    pub fn allocator(self: *SseClient) std.mem.Allocator {
        return self.arena.allocator();
    }

    pub fn retain(self: *SseClient) void {
        _ = self.refs.fetchAdd(1, .acquire);
    }

    /// Drop one ref; the last one frees the arena, closes the fd and the struct.
    pub fn release(self: *SseClient, server_allocator: std.mem.Allocator) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            self.deinit();
            server_allocator.destroy(self);
        }
    }

    pub fn deinit(self: *SseClient) void {
        self.message_queue.deinit(self.allocator());
        self.arena.deinit();
        if (is_windows) {
            _ = winsock.closesocket(self.fd);
        } else _ = socket.close(self.fd);
    }

    pub fn forceDestroy(self: *SseClient) void {
        if (is_windows) {
            _ = winsock.closesocket(self.fd);
        } else _ = socket.close(self.fd);
    }

    pub fn markDisconnected(self: *SseClient) void {
        // Zig 0.16 std.Io.Mutex requires the `io` argument for lock/unlock. The previous zero-arg call form compiled under Zig 0.15 but is a compile error in 0.16 (member function expected 1 argument(s), found 0). This function is currently dead code (no callers in the codebase), but fixing it now prevents the next person who wires it up from hitting the same error.
        self.lock.lock(self.io) catch return;
        defer self.lock.unlock(self.io);
        self.alive = false;
    }

    pub fn sendEvent(self: *SseClient, event: []const u8) !void {
        // The lock covers all three writes of the chunked frame so a concurrent sendHeartbeat / sendToClient on the same fd cannot interleave its hex length between our hex length and data.
        self.lock.lock(self.io) catch return error.ClientDisconnected;
        defer self.lock.unlock(self.io);
        if (!self.alive) return error.ClientDisconnected;
        writeChunkedFrame(self.fd, event) catch {
            self.alive = false;
            return error.ClientDisconnected;
        };
    }
};

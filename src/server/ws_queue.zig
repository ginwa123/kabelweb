//! Cross-thread outbound queue for event-loop WebSocket connections.
//!
//! The broadcast thread (and any thread calling `WsManager.sendToClient`)
//! must not touch a connection's socket or write buffer: those belong to the
//! event-loop thread that owns the fd. Instead it dups the encoded frame into
//! this queue and writes one byte to the loop's wake pipe. The loop drains the
//! queue on wake and appends the frame to each matching connection's outbox.
//!
//! One queue per event loop; `target_fd == -1` means "every WebSocket
//! connection on this loop" (broadcast), otherwise only that fd.
const std = @import("std");
const nb = @import("nb_socket.zig");

pub const Item = struct {
    /// Owned encoded frame (the queue allocator owns it until popped).
    data: []u8,
    /// Destination fd, or -1 for every WS connection on the loop.
    target_fd: i32 = -1,
};

pub const Queue = struct {
    alloc: std.mem.Allocator = undefined,
    /// Write end of the loop's wake pipe. -1 disables the wake (tests).
    wake_fd: i32 = -1,
    items: std.ArrayListUnmanaged(Item) = .empty,
    lock: std.atomic.Mutex = .unlocked,

    pub fn init(alloc: std.mem.Allocator, wake_fd: i32) Queue {
        return .{ .alloc = alloc, .wake_fd = wake_fd };
    }

    pub fn deinit(self: *Queue) void {
        while (!self.lock.tryLock()) std.atomic.spinLoopHint();
        for (self.items.items) |item| self.alloc.free(item.data);
        self.items.deinit(self.alloc);
        self.lock.unlock();
    }

    /// Thread-safe: copy `data` into the queue and wake the loop. A failed
    /// allocation drops the frame (the caller is on a best-effort path).
    pub fn enqueue(self: *Queue, data: []const u8, target_fd: i32) void {
        const copy = self.alloc.dupe(u8, data) catch return;
        while (!self.lock.tryLock()) std.atomic.spinLoopHint();
        self.items.append(self.alloc, .{ .data = copy, .target_fd = target_fd }) catch {
            self.lock.unlock();
            self.alloc.free(copy);
            return;
        };
        self.lock.unlock();
        if (self.wake_fd >= 0) {
            const b = [1]u8{0};
            // nb handles the Windows SOCKET vs POSIX fd difference.
            _ = nb.sendNonBlocking(self.wake_fd, &b) catch 0;
        }
    }

    /// Move up to `out.len` items into `out`; returns how many. Loop-thread only.
    pub fn pop(self: *Queue, out: []Item) usize {
        while (!self.lock.tryLock()) std.atomic.spinLoopHint();
        defer self.lock.unlock();
        const n = @min(out.len, self.items.items.len);
        if (n == 0) return 0;
        @memcpy(out[0..n], self.items.items[0..n]);
        const rest = self.items.items.len - n;
        std.mem.copyForwards(Item, self.items.items[0..rest], self.items.items[n..]);
        self.items.shrinkRetainingCapacity(rest);
        return n;
    }

    /// Items currently queued (diagnostics/tests).
    pub fn len(self: *Queue) usize {
        while (!self.lock.tryLock()) std.atomic.spinLoopHint();
        defer self.lock.unlock();
        return self.items.items.len;
    }
};

test "queue: enqueue and pop preserve order, target and ownership" {
    var q = Queue.init(std.testing.allocator, -1);
    defer q.deinit();
    q.enqueue("one", -1);
    q.enqueue("two", 5);
    try std.testing.expectEqual(@as(usize, 2), q.len());

    var items: [4]Item = undefined;
    const n = q.pop(&items);
    try std.testing.expectEqual(@as(usize, 2), n);
    try std.testing.expectEqualStrings("one", items[0].data);
    try std.testing.expectEqual(@as(i32, -1), items[0].target_fd);
    try std.testing.expectEqualStrings("two", items[1].data);
    try std.testing.expectEqual(@as(i32, 5), items[1].target_fd);
    for (items[0..n]) |it| std.testing.allocator.free(it.data);
    try std.testing.expectEqual(@as(usize, 0), q.len());
}

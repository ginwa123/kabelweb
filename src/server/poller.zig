//! Readiness poller for the event loop.
//!
//! Linux uses epoll: registration is O(1) and each wait only walks the ready
//! list. The previous poll(2) path rescanned every connection on every wait
//! (O(conns) per event, measured at ~40% of a core for 4 000 WebSocket
//! connections). Every other target keeps poll(2) through `nb.pollOnce`,
//! preserving the existing Windows/BSD behaviour.
const std = @import("std");
const builtin = @import("builtin");
const nb = @import("nb_socket.zig");

pub const Interest = struct {
    in: bool = true,
    out: bool = false,

    pub fn eql(a: Interest, b: Interest) bool {
        return a.in == b.in and a.out == b.out;
    }
};

pub const Event = struct {
    id: u64,
    readable: bool = false,
    writable: bool = false,
    error_hungup: bool = false,
};

pub const Poller = if (builtin.os.tag == .linux) Epoll else PollSet;

// ---------------------------------------------------------------- epoll (Linux) ----------------------------------------------------------------

pub const Epoll = struct {
    epfd: i32,

    pub fn init(_: std.mem.Allocator) !Epoll {
        const rc = std.os.linux.epoll_create1(std.os.linux.EPOLL.CLOEXEC);
        if (@as(isize, @bitCast(rc)) < 0) return error.EpollCreateFailed;
        return .{ .epfd = @intCast(rc) };
    }

    pub fn deinit(self: *Epoll) void {
        _ = std.posix.system.close(self.epfd);
    }

    fn mask(interest: Interest) u32 {
        var m: u32 = std.os.linux.EPOLL.IN;
        if (interest.out) m |= std.os.linux.EPOLL.OUT;
        return m;
    }

    fn ctl(self: *Epoll, op: u32, fd: i32, id: u64, interest: Interest) !void {
        var ev: std.os.linux.epoll_event = .{
            .events = mask(interest),
            .data = .{ .u64 = id },
        };
        const rc = std.os.linux.epoll_ctl(self.epfd, op, fd, &ev);
        if (@as(isize, @bitCast(rc)) < 0) return error.EpollCtlFailed;
    }

    pub fn add(self: *Epoll, fd: i32, id: u64, interest: Interest) !void {
        return self.ctl(std.os.linux.EPOLL.CTL_ADD, fd, id, interest);
    }

    pub fn mod(self: *Epoll, fd: i32, id: u64, interest: Interest) !void {
        return self.ctl(std.os.linux.EPOLL.CTL_MOD, fd, id, interest);
    }

    pub fn del(self: *Epoll, fd: i32) void {
        _ = std.os.linux.epoll_ctl(self.epfd, std.os.linux.EPOLL.CTL_DEL, fd, null);
    }

    pub fn wait(self: *Epoll, out: []Event, timeout_ms: i32) !usize {
        var raw: [1024]std.os.linux.epoll_event = undefined;
        const cap: u32 = @intCast(@min(out.len, raw.len));
        const rc = std.os.linux.epoll_wait(self.epfd, &raw, cap, timeout_ms);
        if (@as(isize, @bitCast(rc)) < 0) return error.PollFailed;
        const n: usize = @intCast(rc);
        for (raw[0..n], 0..) |ev, i| {
            out[i] = .{
                .id = ev.data.u64,
                .readable = (ev.events & std.os.linux.EPOLL.IN) != 0,
                .writable = (ev.events & std.os.linux.EPOLL.OUT) != 0,
                .error_hungup = (ev.events & (std.os.linux.EPOLL.ERR | std.os.linux.EPOLL.HUP)) != 0,
            };
        }
        return n;
    }
};

// ---------------------------------------------------------------- poll(2) fallback ----------------------------------------------------------------

pub const PollSet = struct {
    alloc: std.mem.Allocator,
    entries: std.ArrayListUnmanaged(Entry) = .empty,
    scratch: std.ArrayListUnmanaged(nb.PollFd) = .empty,

    const Entry = struct {
        fd: i32,
        id: u64,
        interest: Interest,
    };

    pub fn init(alloc: std.mem.Allocator) !PollSet {
        return .{ .alloc = alloc };
    }

    pub fn deinit(self: *PollSet) void {
        self.entries.deinit(self.alloc);
        self.scratch.deinit(self.alloc);
    }

    pub fn add(self: *PollSet, fd: i32, id: u64, interest: Interest) !void {
        try self.entries.append(self.alloc, .{ .fd = fd, .id = id, .interest = interest });
    }

    pub fn mod(self: *PollSet, fd: i32, _: u64, interest: Interest) !void {
        for (self.entries.items) |*e| {
            if (e.fd == fd) {
                e.interest = interest;
                return;
            }
        }
        return error.NotRegistered;
    }

    pub fn del(self: *PollSet, fd: i32) void {
        for (self.entries.items, 0..) |e, i| {
            if (e.fd == fd) {
                _ = self.entries.swapRemove(i);
                return;
            }
        }
    }

    pub fn wait(self: *PollSet, out: []Event, timeout_ms: i32) !usize {
        try self.scratch.resize(self.alloc, self.entries.items.len);
        for (self.entries.items, 0..) |e, i| {
            self.scratch.items[i] = if (e.interest.out) nb.pollInOut(e.fd) else nb.pollIn(e.fd);
        }
        _ = nb.pollOnce(self.scratch.items, timeout_ms) catch return error.PollFailed;
        var k: usize = 0;
        for (self.entries.items, 0..) |e, i| {
            const re = self.scratch.items[i].revents;
            if (re == 0) continue;
            if (k >= out.len) break;
            out[k] = .{
                .id = e.id,
                .readable = (re & nb.POLL.IN) != 0,
                .writable = (re & nb.POLL.OUT) != 0,
                .error_hungup = nb.isErrorHungup(re),
            };
            k += 1;
        }
        return k;
    }
};

test "Interest equality" {
    const plain: Interest = .{};
    const no_in: Interest = .{ .in = false };
    try std.testing.expect(plain.eql(.{ .in = true }));
    try std.testing.expect(!plain.eql(.{ .in = true, .out = true }));
    try std.testing.expect(!no_in.eql(.{ .in = true }));
}

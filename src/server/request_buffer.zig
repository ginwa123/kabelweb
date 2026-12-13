const std = @import("std");
const SocketFd = @import("socket_platform.zig").SocketFd;
const stream_mod = @import("stream.zig");

pub const RequestBuffer = struct {
    allocator: std.mem.Allocator,
    buf: std.ArrayList(u8),
    tmp: [4096]u8,

    pub fn init(allocator: std.mem.Allocator) RequestBuffer {
        return .{
            .allocator = allocator,
            .buf = .empty,
            .tmp = undefined,
        };
    }

    pub fn deinit(self: *RequestBuffer) void {
        self.buf.deinit(self.allocator);
    }

    pub fn getContentLength(data: []const u8) ?usize {
        const header_end = std.mem.indexOf(u8, data, "\r\n\r\n") orelse return null;
        const headers = data[0..header_end];

        var cl_pos: ?usize = null;
        var lines = std.mem.splitSequence(u8, headers, "\r\n");
        while (lines.next()) |line| {
            if (line.len >= 15 and std.ascii.eqlIgnoreCase(line[0..14], "content-length")) {
                cl_pos = @intCast(line.ptr - headers.ptr);
                break;
            }
        }
        if (cl_pos == null) {
            return null;
        }

        const cl_start = cl_pos.? + 14; // skip "content-length"

        var actual_start = cl_start;
        while (actual_start < headers.len and
            (headers[actual_start] == ':' or
                headers[actual_start] == ' ' or
                headers[actual_start] == '\t'))
        {
            actual_start += 1;
        }

        const after_value = headers[actual_start..];

        var end_idx: usize = 0;
        while (end_idx < after_value.len and after_value[end_idx] != '\r' and after_value[end_idx] != '\n') {
            end_idx += 1;
        }

        const cl_str = after_value[0..end_idx];
        return std.fmt.parseInt(usize, cl_str, 10) catch null;
    }

    pub fn readFullRequest(self: *RequestBuffer, fd: SocketFd) ![]u8 {
        return self.readFullRequestStream(.{ .plain = fd });
    }

    fn takeBytes(self: *RequestBuffer) ![]u8 {
        return self.buf.toOwnedSlice(self.allocator);
    }

    pub fn readFullRequestStream(self: *RequestBuffer, stream: stream_mod.Stream) ![]u8 {
        while (std.mem.indexOf(u8, self.buf.items, "\r\n\r\n") == null) {
            const n = stream.read(&self.tmp) catch return error.RecvFailed;
            if (n == 0) break;
            try self.buf.appendSlice(self.allocator, self.tmp[0..n]);
        }

        const header_end_idx = std.mem.indexOf(u8, self.buf.items, "\r\n\r\n") orelse {
            if (self.buf.items.len == 0) return error.ConnectionClosed;
            return self.takeBytes();
        };

        const content_length = blk: {
            const header_section = self.buf.items[0..header_end_idx];
            var lines = std.mem.splitSequence(u8, header_section, "\r\n");
            _ = lines.next(); // skip request line
            while (lines.next()) |line| {
                if (line.len > 15 and std.ascii.eqlIgnoreCase(line[0..14], "content-length")) {
                    const colon_pos = std.mem.indexOf(u8, line, ":") orelse continue;
                    const value = std.mem.trim(u8, line[colon_pos + 1 ..], " \t");
                    break :blk std.fmt.parseInt(usize, value, 10) catch {
                        return error.BadRequest;
                    };
                }
            }
            return self.takeBytes();
        };

        const target_len = header_end_idx + 4 + content_length;

        while (self.buf.items.len < target_len) {
            const remaining_bytes = target_len - self.buf.items.len;
            const to_read = @min(remaining_bytes, self.tmp.len);
            const n = stream.read(self.tmp[0..to_read]) catch return error.RecvFailed;
            if (n == 0) break;
            try self.buf.appendSlice(self.allocator, self.tmp[0..n]);
        }

        return self.takeBytes();
    }
};

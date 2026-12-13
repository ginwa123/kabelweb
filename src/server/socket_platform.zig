const std = @import("std");
const posix = std.posix;
const builtin = @import("builtin");
const log = @import("../log.zig");

pub const socket = posix.system;

pub const winsock = if (builtin.os.tag == .windows) struct {
    pub extern "ws2_32" fn WSAStartup(wVersionRequested: c_ushort, wsaData: *WSADATA) callconv(.c) c_int;
    pub extern "ws2_32" fn WSACleanup() callconv(.c) c_int;
    pub extern "ws2_32" fn WSASocketW(af: c_int, sock_type: c_int, protocol: c_int, protocol_info: ?*anyopaque, group: c_uint, flags: c_uint) callconv(.c) c_int;
    pub extern "ws2_32" fn closesocket(sockfd: c_int) callconv(.c) c_int;
    pub extern "ws2_32" fn shutdown(sockfd: c_int, how: c_int) callconv(.c) c_int;
    pub extern "ws2_32" fn bind(sockfd: c_int, addr: ?*const anyopaque, addrlen: c_int) callconv(.c) c_int;
    pub extern "ws2_32" fn listen(sockfd: c_int, backlog: c_int) callconv(.c) c_int;
    pub extern "ws2_32" fn accept(sockfd: c_int, addr: ?*anyopaque, addrlen: ?*c_int) callconv(.c) c_int;
    pub extern "ws2_32" fn recv(sockfd: c_int, buf: ?*anyopaque, len: c_int, flags: c_int) callconv(.c) c_int;
    pub extern "ws2_32" fn send(sockfd: c_int, buf: ?*const anyopaque, len: c_int, flags: c_int) callconv(.c) c_int;
    pub extern "ws2_32" fn setsockopt(sockfd: c_int, level: c_int, optname: c_int, optval: ?*const anyopaque, optlen: c_int) callconv(.c) c_int;
    pub extern "ws2_32" fn getpeername(sockfd: c_int, addr: ?*anyopaque, addrlen: ?*c_int) callconv(.c) c_int;

    pub const WSADATA = [400]u8;
    pub const SOL_SOCKET: c_int = 0xffff;
    pub const SO_EXCLUSIVEADDRUSE: c_int = -5;
    pub const WSA_FLAG_NO_HANDLE_INHERIT: c_uint = 0x80;
    pub const INVALID_SOCKET: c_int = -1;
} else struct {};

var wsa_init_lock: std.atomic.Mutex = .unlocked;
var wsa_initialized: bool = false;

fn ensureWinsockInitialized() void {
    if (wsa_initialized) return;
    while (!wsa_init_lock.tryLock()) std.atomic.spinLoopHint();
    defer wsa_init_lock.unlock();
    if (wsa_initialized) return;
    var wsa_data: winsock.WSADATA = undefined;
    const version: c_ushort = (2 << 8) | 2;
    const rc = winsock.WSAStartup(version, &wsa_data);
    if (rc != 0) {
        log.err("WSAStartup failed with rc={d}", .{rc});
        return;
    }
    wsa_initialized = true;
}

pub fn closeFd(fd: SocketFd) void {
    if (builtin.os.tag == .windows) {
        _ = winsock.closesocket(fd);
    } else {
        _ = socket.close(fd);
    }
}

// Shutdown wakes blocked accept on POSIX and Windows; close alone does not.
pub fn shutdownListenerFd(fd: SocketFd) void {
    const SHUT_RDWR: c_int = 2;
    if (builtin.os.tag == .windows) {
        _ = winsock.shutdown(fd, SHUT_RDWR);
    } else {
        _ = socket.shutdown(fd, SHUT_RDWR);
    }
}

const c = std.c;

const AF_INET = if (builtin.os.tag == .windows) @as(u32, 2) else posix.AF.INET;
const AF_UNIX = if (builtin.os.tag == .windows) @as(u32, 1) else posix.AF.UNIX;

const SOCK_STREAM = if (builtin.os.tag == .windows) @as(u32, 1) else posix.SOCK.STREAM;
const IPPROTO_TCP = if (builtin.os.tag == .windows) @as(u32, 6) else posix.IPPROTO.TCP;

pub const SocketFd = i32;

pub const Address = struct {
    sock_fd: SocketFd,
    port: u16,

    pub fn parseHostLe(host: []const u8) !u32 {
        var octets: [4]u16 = .{ 0, 0, 0, 0 };
        var idx: usize = 0;
        var it = std.mem.splitScalar(u8, host, '.');
        while (it.next()) |part| {
            if (idx >= 4) return error.InvalidHost;
            if (part.len == 0 or part.len > 3) return error.InvalidHost;
            octets[idx] = std.fmt.parseInt(u16, part, 10) catch return error.InvalidHost;
            if (octets[idx] > 255) return error.InvalidHost;
            idx += 1;
        }
        if (idx != 4) return error.InvalidHost;
        return @as(u32, octets[0]) | (@as(u32, octets[1]) << 8) |
            (@as(u32, octets[2]) << 16) | (@as(u32, octets[3]) << 24);
    }

    pub fn init(host: []const u8, port: u16) !Address {
        const socket_fd = try createSocket();
        errdefer closeFd(socket_fd);

        try applyBindOption(socket_fd);
        try bindPort(try parseHostLe(host), port, socket_fd);

        return .{
            .sock_fd = socket_fd,
            .port = port,
        };
    }

    fn createSocket() !SocketFd {
        if (comptime builtin.os.tag == .windows) {
            ensureWinsockInitialized();
            const fd = winsock.WSASocketW(
                @intCast(AF_INET),
                @intCast(SOCK_STREAM),
                @intCast(IPPROTO_TCP),
                null,
                0,
                winsock.WSA_FLAG_NO_HANDLE_INHERIT,
            );
            if (fd == winsock.INVALID_SOCKET) return error.SocketCreationFailed;
            return fd;
        } else {
            const fd = socket.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (fd < 0) return error.SocketCreationFailed;
            errdefer _ = socket.close(fd);
            try setCloseOnExec(fd);
            return @intCast(fd);
        }
    }

    fn setCloseOnExec(fd: i32) !void {
        if (builtin.os.tag == .linux) {
            const rc: isize = @bitCast(std.os.linux.fcntl(fd, F_SETFD, FD_CLOEXEC));
            if (rc < 0) return error.FcntlFailed;
        } else {
            if (std.c.fcntl(fd, F_SETFD, @as(c_int, FD_CLOEXEC)) < 0) return error.FcntlFailed;
        }
    }

    const F_SETFD: i32 = 2;
    const FD_CLOEXEC: i32 = 1;

    fn applyBindOption(sock_fd: SocketFd) !void {
        if (builtin.os.tag == .windows) {
            const opt: c_int = 1;
            const rc = winsock.setsockopt(sock_fd, winsock.SOL_SOCKET, winsock.SO_EXCLUSIVEADDRUSE, &opt, @sizeOf(c_int));
            if (rc != 0) return error.SetSockOptFailed;
        } else {
            const opt: i32 = 1;
            try posix.setsockopt(
                sock_fd,
                @intCast(posix.SOL.SOCKET),
                @intCast(posix.SO.REUSEADDR),
                std.mem.asBytes(&opt),
            );
        }
    }

    fn bindPort(host_le: u32, port: u16, sock_fd: SocketFd) !void {
        var sockaddr: socket.sockaddr.in = .{
            .family = 2, // AF_INET
            .port = @byteSwap(port), // Convert to network byte order
            .addr = @bitCast(host_le), // e.g. parseHostLe("127.0.0.1") = 0x0100007f
            .zero = undefined,
        };

        if (builtin.os.tag == .windows) {
            const rc = winsock.bind(sock_fd, @ptrCast(&sockaddr), @sizeOf(socket.sockaddr.in));
            if (rc != 0) return error.BindFailed;
        } else {
            const rc = socket.bind(sock_fd, @ptrCast(&sockaddr), @sizeOf(socket.sockaddr.in));
            if (rc < 0) return error.BindFailed;
        }
    }
};

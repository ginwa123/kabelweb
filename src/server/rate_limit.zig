const std = @import("std");
const builtin = @import("builtin");
const http_parser = @import("http_parser.zig");

pub const HttpRequest = http_parser.HttpRequest;
pub const HttpResponse = http_parser.HttpResponse;

pub const Limiter = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    window_seconds: i64,
    max_attempts: u32,
    max_keys: usize = 4096,
    buckets: std.StringHashMapUnmanaged(Bucket) = .empty,
    lock: std.Io.Mutex = .init,

    pub const Bucket = struct { started_at: i64, attempts: u32 };

    pub fn init(allocator: std.mem.Allocator, io: std.Io, window_seconds: i64, max_attempts: u32) Limiter {
        return .{
            .allocator = allocator,
            .io = io,
            .window_seconds = window_seconds,
            .max_attempts = max_attempts,
        };
    }

    pub fn deinit(self: *Limiter) void {
        var iterator = self.buckets.keyIterator();
        while (iterator.next()) |key| self.allocator.free(key.*);
        self.buckets.deinit(self.allocator);
        self.buckets = .empty;
    }

    pub fn allow(self: *Limiter, key: []const u8, now: i64) bool {
        self.lock.lock(self.io) catch @panic("rate limit: the lock cannot be taken");
        defer self.lock.unlock(self.io);
        return self.allowedLocked(key, now);
    }

    pub fn retryAfter(self: *Limiter, key: []const u8, now: i64) i64 {
        self.lock.lock(self.io) catch @panic("rate limit: the lock cannot be taken");
        defer self.lock.unlock(self.io);
        const bucket = self.buckets.get(key) orelse return 1;
        const left = self.window_seconds - (now - bucket.started_at);
        return @max(left, 1);
    }

    pub fn exhausted(self: *Limiter, key: []const u8, now: i64) bool {
        self.lock.lock(self.io) catch @panic("rate limit: the lock cannot be taken");
        defer self.lock.unlock(self.io);
        const bucket = self.buckets.get(key) orelse return false;
        if (now - bucket.started_at >= self.window_seconds) return false;
        return bucket.attempts >= self.max_attempts;
    }

    pub fn note(self: *Limiter, key: []const u8, now: i64) void {
        self.lock.lock(self.io) catch @panic("rate limit: the lock cannot be taken");
        defer self.lock.unlock(self.io);
        if (self.buckets.getPtr(key)) |bucket| {
            if (now - bucket.started_at >= self.window_seconds) {
                bucket.started_at = now;
                bucket.attempts = 1;
                return;
            }
            bucket.attempts += 1;
            return;
        }
        if (!self.makeRoomLocked(now)) return;
        const owned = self.allocator.dupe(u8, key) catch return;
        const entry = self.buckets.getOrPut(self.allocator, owned) catch {
            self.allocator.free(owned);
            return;
        };
        if (entry.found_existing) {
            self.allocator.free(owned);
            entry.value_ptr.attempts += 1;
            return;
        }
        entry.value_ptr.* = .{ .started_at = now, .attempts = 1 };
    }

    pub fn forget(self: *Limiter, key: []const u8) void {
        self.lock.lock(self.io) catch @panic("rate limit: the lock cannot be taken");
        defer self.lock.unlock(self.io);
        if (self.buckets.fetchRemove(key)) |entry| self.allocator.free(entry.key);
    }

    fn allowedLocked(self: *Limiter, key: []const u8, now: i64) bool {
        if (self.buckets.getPtr(key)) |bucket| {
            if (now - bucket.started_at >= self.window_seconds) {
                bucket.started_at = now;
                bucket.attempts = 1;
                return true;
            }
            if (bucket.attempts >= self.max_attempts) return false;
            bucket.attempts += 1;
            return true;
        }
        if (!self.makeRoomLocked(now)) return false;
        const owned = self.allocator.dupe(u8, key) catch return false;
        const entry = self.buckets.getOrPut(self.allocator, owned) catch {
            self.allocator.free(owned);
            return false;
        };
        if (entry.found_existing) {
            self.allocator.free(owned);
            return self.allowedLocked(key, now);
        }
        entry.value_ptr.* = .{ .started_at = now, .attempts = 1 };
        return true;
    }

    fn makeRoomLocked(self: *Limiter, now: i64) bool {
        if (self.buckets.count() < self.max_keys) return true;
        var stale: std.ArrayListUnmanaged([]const u8) = .empty;
        defer stale.deinit(self.allocator);
        var iterator = self.buckets.iterator();
        while (iterator.next()) |entry| {
            if (now - entry.value_ptr.started_at >= self.window_seconds) {
                stale.append(self.allocator, entry.key_ptr.*) catch continue;
            }
        }
        for (stale.items) |key| {
            if (self.buckets.fetchRemove(key)) |removed| self.allocator.free(removed.key);
        }
        return self.buckets.count() < self.max_keys;
    }
};

pub const RefuseFn = *const fn (HttpRequest, HttpResponse, std.mem.Allocator, i64) HttpResponse;

const Problem = struct {
    type: []const u8 = "about:blank",
    title: []const u8,
    status: u16,
    detail: []const u8,
    instance: []const u8,
};

pub fn refuse(req: HttpRequest, res: HttpResponse, allocator: std.mem.Allocator, seconds: i64) HttpResponse {
    const header = std.fmt.allocPrint(allocator, "{d}", .{seconds}) catch "60";
    const body = std.json.Stringify.valueAlloc(allocator, Problem{
        .title = "Too Many Requests",
        .status = 429,
        .detail = "too many attempts; wait before trying again",
        .instance = req.path,
    }, .{}) catch @panic("rate limit: could not render the problem body");
    var copy = res;
    copy.status_code = 429;
    copy.status_text = "Too Many Requests";
    return copy.withBody(body).setContentType("application/problem+json")
        .withHeader("Retry-After", header);
}

pub fn throttle(limiter: *Limiter, req: HttpRequest, res: HttpResponse, allocator: std.mem.Allocator, key: []const u8, now: i64, refuse_fn: RefuseFn) ?HttpResponse {
    if (limiter.allow(key, now)) return null;
    return refuse_fn(req, res, allocator, limiter.retryAfter(key, now));
}

pub const window_max_bytes = 320;

pub fn peerKey(buffer: []u8, fd: i32) []const u8 {
    switch (builtin.os.tag) {
        .windows => return "",
        else => {},
    }
    if (fd < 0 or buffer.len < 3) return "";
    var address: std.posix.sockaddr.storage = std.mem.zeroes(std.posix.sockaddr.storage);
    var length: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.storage);
    std.posix.getpeername(fd, @ptrCast(&address), &length) catch return "";
    const raw = std.mem.asBytes(&address);
    const take = @min(@as(usize, length), raw.len);
    const sockaddr: *const std.posix.sockaddr = @ptrCast(&address);
    const host = switch (sockaddr.family) {
        std.posix.AF.INET => if (take >= 8) raw[4..8] else raw[0..take],
        std.posix.AF.INET6 => if (take >= 24) raw[8..24] else raw[0..take],
        else => raw[0..@min(take, 2)],
    };
    const prefix = "addr:";
    @memcpy(buffer[0..prefix.len], prefix);
    const charset = "0123456789abcdef";
    var written = prefix.len;
    for (host) |byte| {
        if (written + 2 > buffer.len) break;
        buffer[written] = charset[byte >> 4];
        buffer[written + 1] = charset[byte & 15];
        written += 2;
    }
    return buffer[0..written];
}

pub fn attemptKey(buffer: []u8, prefix: []const u8, value: []const u8) []const u8 {
    const room = buffer.len -| prefix.len;
    const trimmed = std.mem.trim(u8, value, " \t\r\n");
    const taken = @min(trimmed.len, room);
    @memcpy(buffer[0..prefix.len], prefix);
    for (trimmed[0..taken], 0..) |byte, index| buffer[prefix.len + index] = std.ascii.toLower(byte);
    return buffer[0 .. prefix.len + taken];
}

pub const login_window_seconds = 300;
pub const login_max_attempts = 10;
pub const register_window_seconds = 600;
pub const register_max_attempts = 5;
pub const signup_window_seconds = 600;
pub const signup_max_attempts = 5;
pub const upload_window_seconds = 300;
pub const upload_max_attempts = 30;
pub const address_window_seconds = 300;
pub const address_max_attempts = 60;

pub const Limits = struct {
    login: Limiter,
    register: Limiter,
    signup: Limiter,
    upload: Limiter,
    address: Limiter,

    pub fn init(allocator: std.mem.Allocator, io: std.Io) Limits {
        return .{
            .login = Limiter.init(allocator, io, login_window_seconds, login_max_attempts),
            .register = Limiter.init(allocator, io, register_window_seconds, register_max_attempts),
            .signup = Limiter.init(allocator, io, signup_window_seconds, signup_max_attempts),
            .upload = Limiter.init(allocator, io, upload_window_seconds, upload_max_attempts),
            .address = Limiter.init(allocator, io, address_window_seconds, address_max_attempts),
        };
    }

    pub fn deinit(self: *Limits) void {
        self.login.deinit();
        self.register.deinit();
        self.signup.deinit();
        self.upload.deinit();
        self.address.deinit();
    }
};

const testing = std.testing;

fn mockRequest(allocator: std.mem.Allocator) HttpRequest {
    return .{
        .method = "POST",
        .path = "/api/auth/login",
        .version = "HTTP/1.1",
        .headers = std.StringHashMap([]const u8).init(allocator),
        .body = "",
        .raw = "",
        .params = std.StringHashMap([]const u8).init(allocator),
        .query = std.StringHashMap([]const u8).init(allocator),
        ._client_fd = -1,
    };
}

fn customRefuse(_: HttpRequest, res: HttpResponse, _: std.mem.Allocator, _: i64) HttpResponse {
    return res.withHeader("X-Custom-Refusal", "yes");
}

fn freeAnswer(answer: HttpResponse) void {
    var copy = answer;
    if (copy.headers.get("Retry-After")) |value| testing.allocator.free(value);
    if (copy.headers.get("Content-Length")) |value| testing.allocator.free(value);
    copy.headers.deinit();
    if (copy.body.len > 0) testing.allocator.free(copy.body);
}

test "a burst is allowed up to the limit and refused after it" {
    var limiter = Limiter.init(testing.allocator, testing.io, 60, 3);
    defer limiter.deinit();

    try testing.expect(limiter.allow("login:ada", 1_000));
    try testing.expect(limiter.allow("login:ada", 1_001));
    try testing.expect(limiter.allow("login:ada", 1_002));
    try testing.expect(!limiter.allow("login:ada", 1_003));
    try testing.expect(limiter.allow("login:grace", 1_003));
}

test "the window rolls over and the caller may try again" {
    var limiter = Limiter.init(testing.allocator, testing.io, 60, 2);
    defer limiter.deinit();

    try testing.expect(limiter.allow("login:ada", 1_000));
    try testing.expect(limiter.allow("login:ada", 1_030));
    try testing.expect(!limiter.allow("login:ada", 1_040));
    try testing.expectEqual(@as(i64, 20), limiter.retryAfter("login:ada", 1_040));
    try testing.expect(limiter.allow("login:ada", 1_061));
    try testing.expectEqual(@as(i64, 1), limiter.retryAfter("login:grace", 1_000));
}

test "a signed-in caller starts a fresh window" {
    var limiter = Limiter.init(testing.allocator, testing.io, 60, 1);
    defer limiter.deinit();

    try testing.expect(limiter.allow("login:ada", 1_000));
    try testing.expect(!limiter.allow("login:ada", 1_001));
    limiter.forget("login:ada");
    try testing.expect(limiter.allow("login:ada", 1_002));
}

test "a full table drops expired windows and refuses a brand new key" {
    var limiter = Limiter.init(testing.allocator, testing.io, 60, 2);
    defer limiter.deinit();
    limiter.max_keys = 2;

    try testing.expect(limiter.allow("a", 1_000));
    try testing.expect(limiter.allow("b", 1_000));
    try testing.expect(!limiter.allow("c", 1_000));
    try testing.expect(limiter.allow("c", 1_100));
}

test "the key is lowercased and bounded" {
    var buffer: [rate_key_buffer_len]u8 = undefined;
    const built = attemptKey(&buffer, "login:", "  ADA@Example.COM  ");
    try testing.expectEqualStrings("login:ada@example.com", built);

    var long_buffer: [24]u8 = undefined;
    const capped = attemptKey(&long_buffer, "login:", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    try testing.expectEqual(@as(usize, 24), capped.len);
}

const rate_key_buffer_len = window_max_bytes + 8;

test "a request without a real peer keys no address bucket" {
    var buffer: [64]u8 = undefined;
    try testing.expectEqualStrings("", peerKey(&buffer, -1));
}

test "a note counts failures without ever gating the attempt itself" {
    var limiter = Limiter.init(testing.allocator, testing.io, 60, 2);
    defer limiter.deinit();

    try testing.expect(!limiter.exhausted("addr:a", 1_000));
    limiter.note("addr:a", 1_000);
    limiter.note("addr:a", 1_001);
    try testing.expect(limiter.exhausted("addr:a", 1_002));
    try testing.expect(!limiter.exhausted("addr:b", 1_002));
    try testing.expect(!limiter.exhausted("addr:a", 1_100));
}

test "a refusal is a problem document with a retry hint" {
    const req = mockRequest(testing.allocator);
    const res = HttpResponse.init(200, "OK", testing.allocator);

    const answer = refuse(req, res, testing.allocator, 42);
    defer freeAnswer(answer);

    try testing.expectEqual(@as(u16, 429), answer.status_code);
    try testing.expectEqualStrings("42", answer.headers.get("Retry-After").?);
    try testing.expectEqualStrings("application/problem+json", answer.headers.get("Content-Type").?);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, answer.body, .{});
    defer parsed.deinit();
    try testing.expectEqual(@as(i64, 429), parsed.value.object.get("status").?.integer);
    try testing.expectEqualStrings("/api/auth/login", parsed.value.object.get("instance").?.string);
    try testing.expect(std.mem.indexOf(u8, answer.body, "too many attempts") != null);
}

test "throttle lets the caller render the refusal" {
    var limiter = Limiter.init(testing.allocator, testing.io, 60, 1);
    defer limiter.deinit();
    const req = mockRequest(testing.allocator);
    const res = HttpResponse.init(200, "OK", testing.allocator);

    try testing.expect(limiter.allow("login:ada", 1_000));
    const answer = throttle(&limiter, req, res, testing.allocator, "login:ada", 1_001, customRefuse).?;
    defer freeAnswer(answer);
    try testing.expectEqualStrings("yes", answer.headers.get("X-Custom-Refusal").?);
}

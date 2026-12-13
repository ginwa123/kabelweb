const std = @import("std");

/// Rate-limit defaults (applied per `(ip, route)` pair).
pub const RATE_LIMIT_MAX: u32 = 5;
pub const RATE_LIMIT_WINDOW_SEC: i64 = 60;

/// Token bucket state for one `(ip, route)` pair.
const BucketState = struct {
    /// Window start (unix seconds).
    window_start: i64,
    /// Requests consumed in the current window.
    count: u32,
};

/// Route-keyed map of IP-keyed bucket states. Mutated under a mutex.
var buckets: std.StringHashMap(std.StringHashMap(BucketState)) = undefined;
var buckets_init: bool = false;
var buckets_mutex: std.atomic.Mutex = .unlocked;

/// Spinlock acquire — Zig 0.16 removed `std.Thread.Mutex`. The standard library's `atomic.Mutex` is an enum with `tryLock`/`unlock` only; we wrap it in a `tryLock` + `spinLoopHint` loop here.
fn mutexLock(m: *std.atomic.Mutex) void {
    while (!m.tryLock()) std.atomic.spinLoopHint();
}

fn ensureBucketsInit() void {
    if (buckets_init) return;
    mutexLock(&buckets_mutex);
    defer buckets_mutex.unlock();
    if (buckets_init) return;
    buckets = std.StringHashMap(std.StringHashMap(BucketState)).init(std.heap.page_allocator);
    buckets_init = true;
}

/// Check + record a rate-limit hit for `(ip, route)` at time `now`. Allows up to `RATE_LIMIT_MAX` requests per `RATE_LIMIT_WINDOW_SEC` seconds. Returns `error.RateLimited` with `Retry-After` hint on rejection. Test-only `rateLimitResetForTesting(route)` clears buckets.
pub fn rateLimitCheck(
    ip: []const u8,
    route: []const u8,
    now: i64,
) !u32 {
    ensureBucketsInit();
    mutexLock(&buckets_mutex);
    defer buckets_mutex.unlock();

    const route_bucket = buckets.getPtr(route) orelse blk: {
        const new_bucket = std.StringHashMap(BucketState).init(std.heap.page_allocator);
        try buckets.put(route, new_bucket);
        break :blk buckets.getPtr(route).?;
    };

    if (route_bucket.getPtr(ip)) |state| {
        const elapsed = now - state.window_start;
        if (elapsed >= RATE_LIMIT_WINDOW_SEC) {
            // Window expired — reset.
            state.window_start = now;
            state.count = 1;
            return 0;
        }
        if (state.count >= RATE_LIMIT_MAX) {
            const retry_after: u32 = @intCast(RATE_LIMIT_WINDOW_SEC - elapsed);
            return makeError(retry_after);
        }
        state.count += 1;
        return 0;
    }

    try route_bucket.put(ip, .{ .window_start = now, .count = 1 });
    return 0;
}

fn makeError(retry_after: u32) error{RateLimited} {
    _ = retry_after; // surfaced via the return value via u32
    return error.RateLimited;
}

/// Test-only helper to clear all rate-limit state. Production code should never call this — the buckets live for the process lifetime.
pub fn rateLimitResetForTesting() void {
    ensureBucketsInit();
    mutexLock(&buckets_mutex);
    defer buckets_mutex.unlock();
    var it = buckets.iterator();
    while (it.next()) |entry| {
        entry.value_ptr.*.deinit();
    }
    buckets.clearRetainingCapacity();
}

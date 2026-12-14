const std = @import("std");

pub const request_storage_bytes = 2 * 1024;

// Each slab owns a standard fixed-buffer allocator with arena spill.
pub const RequestSlab = struct {
    fallback: std.heap.ArenaAllocator,
    buffer: [request_storage_bytes]u8 = undefined,
    fixed: std.heap.BufferFirstAllocator,
    request_allocator: std.mem.Allocator,
    in_use: bool = false,

    pub fn init(self: *RequestSlab, alloc: std.mem.Allocator) void {
        self.fallback = std.heap.ArenaAllocator.init(alloc);
        self.fixed = std.heap.BufferFirstAllocator.init(&self.buffer, self.fallback.allocator());
        self.request_allocator = self.fixed.allocator();
        self.in_use = false;
    }

    pub fn reset(self: *RequestSlab) void {
        self.fixed.fixed_buffer_allocator.reset();
        _ = self.fallback.reset(.retain_capacity);
    }

    pub fn deinit(self: *RequestSlab) void {
        self.fallback.deinit();
    }
};

// Fixed slabs are reused; exhaustion falls back to a request arena.
pub const RequestStoragePool = struct {
    alloc: std.mem.Allocator,
    slabs: []RequestSlab,
    lock: std.atomic.Mutex = .unlocked,

    pub fn init(alloc: std.mem.Allocator, count: usize) !RequestStoragePool {
        const slabs = try alloc.alloc(RequestSlab, @max(1, count));
        for (slabs) |*slab| slab.init(alloc);
        return .{ .alloc = alloc, .slabs = slabs };
    }

    pub fn acquire(self: *RequestStoragePool) ?*RequestSlab {
        while (!self.lock.tryLock()) std.atomic.spinLoopHint();
        defer self.lock.unlock();
        for (self.slabs) |*slab| {
            if (slab.in_use) continue;
            slab.in_use = true;
            slab.reset();
            return slab;
        }
        return null;
    }

    pub fn release(self: *RequestStoragePool, slab: *RequestSlab) void {
        while (!self.lock.tryLock()) std.atomic.spinLoopHint();
        defer self.lock.unlock();
        std.debug.assert(slab.in_use);
        slab.in_use = false;
    }

    pub fn deinit(self: *RequestStoragePool) void {
        for (self.slabs) |*slab| {
            std.debug.assert(!slab.in_use);
            slab.deinit();
        }
        self.alloc.free(self.slabs);
        self.slabs = &.{};
    }
};

// Uses a pooled slab when available, otherwise a private request arena.
pub const RequestStorage = struct {
    pool: ?*RequestStoragePool,
    fallback: std.heap.ArenaAllocator,
    slab: ?*RequestSlab = null,

    pub fn init(pool: ?*RequestStoragePool, alloc: std.mem.Allocator) RequestStorage {
        return .{
            .pool = pool,
            .fallback = std.heap.ArenaAllocator.init(alloc),
            .slab = if (pool) |p| p.acquire() else null,
        };
    }

    pub fn allocator(self: *RequestStorage) std.mem.Allocator {
        if (self.slab) |slab| return slab.request_allocator;
        return self.fallback.allocator();
    }

    pub fn deinit(self: *RequestStorage) void {
        if (self.slab) |slab| self.pool.?.release(slab);
        self.fallback.deinit();
    }
};

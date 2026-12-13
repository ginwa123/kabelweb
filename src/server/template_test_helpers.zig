const std = @import("std");
const testing = std.testing;
const Template = @import("template.zig");

pub fn tokenizeChecked(alloc: std.mem.Allocator, source: []const u8) ![]Template.Token {
    return try Template.tokenize(alloc, source);
}

pub fn parseChecked(alloc: std.mem.Allocator, source: []const u8) ![]Template.Node {
    // Use parseSource so the returned AST is self-contained (every string is heap-owned by the allocator). parse() returns ASTs whose text/condition/etc. point INTO the caller's token slice — freeNodes on those would be a use-after-free. parseSource copies everything safely.
    return try Template.parseSource(alloc, source);
}

/// Test-scoped arena. Each test that allocates templated data wraps itself in this arena so we don't have to free nodes one-by-one — the arena reaps every allocation when `defer arena.deinit()` runs (matches what production handlers do, where per-request arenas reap template state implicitly).
pub const TestArena = struct {
    backing: std.heap.ArenaAllocator,
    allocator: std.mem.Allocator,

    pub fn init() TestArena {
        var backing = std.heap.ArenaAllocator.init(testing.allocator);
        return .{ .backing = backing, .allocator = backing.allocator() };
    }

    pub fn deinit(self: *TestArena) void {
        self.backing.deinit();
    }
};

/// Render `source` with a fresh context. Parses + renders in one step; the AST is freed via `freeNodes` before return. The output buffer is allocated from `alloc` (caller frees via `testing.allocator.free` or, in arena-based tests, lets the arena reap it).
pub fn renderChecked(
    alloc: std.mem.Allocator,
    source: []const u8,
    context: *Template.Context,
) ![]u8 {
    const nodes = try Template.parseSource(alloc, source);
    defer Template.freeNodes(alloc, nodes);
    return try Template.render(alloc, nodes, context, .{});
}

/// Render `source` with a fresh context populated from `kvs`. Uses the caller's allocator (typically arena-backed) for the AST, context, and output — the caller manages lifetime. Tests wrap this in `std.heap.ArenaAllocator` so the per-test allocations are reaped together at the end of each test, sidestepping DebugAllocator's per-allocation leak accounting. Usage: ```zig var arena = std.heap.ArenaAllocator.init(testing.allocator); defer arena.deinit(); const out = try renderWith(arena_allocator(), "...", &.{}); ```
pub fn renderWith(alloc: std.mem.Allocator, source: []const u8, kvs: []const struct { key: []const u8, value: Template.Value }) ![]u8 {
    var ctx = Template.Context.init(alloc);
    for (kvs) |kv| try ctx.put(kv.key, kv.value);
    const nodes = try Template.parseSource(alloc, source);
    return try Template.render(alloc, nodes, &ctx, .{});
}

pub const TestLoader = struct {
    files: std.StringHashMap([]const u8),

    pub fn load(ctx: *anyopaque, allocator: std.mem.Allocator, path: []const u8) ![]u8 {
        const self: *TestLoader = @ptrCast(@alignCast(ctx));
        const source = self.files.get(path) orelse return error.TemplateNotFound;
        // Return a heap-allocated copy so the caller can own it.
        return try allocator.dupe(u8, source);
    }

    pub fn deinit(self: *TestLoader) void {
        self.files.deinit();
    }
};

pub fn compileWithParent_template(
    alloc: std.mem.Allocator,
    source: []const u8,
    loader_ctx: *anyopaque,
    loader_fn: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, path: []const u8) anyerror![]u8,
) ![]Template.Node {
    return Template.compileWithParent(alloc, source, loader_ctx, loader_fn);
}

pub fn renderInherit(alloc: std.mem.Allocator, source: []const u8, ctx: *Template.Context, loader_ctx: *anyopaque, loader_fn: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, path: []const u8) anyerror![]u8) ![]u8 {
    const nodes = try compileWithParent_template(alloc, source, loader_ctx, loader_fn);
    defer Template.freeNodes(alloc, nodes);
    return try Template.render(alloc, nodes, ctx, .{});
}

pub const StringLoaderCtx = struct {
    files: std.StringHashMap([]const u8),
};

pub fn stringLoaderFn(ctx: *anyopaque, allocator: std.mem.Allocator, path: []const u8) anyerror![]u8 {
    const lc: *StringLoaderCtx = @ptrCast(@alignCast(ctx));
    const source = lc.files.get(path) orelse return error.TemplateNotFound;
    return try allocator.dupe(u8, source);
}

pub fn renderWithLoader(
    arena_allocator: std.mem.Allocator,
    source: []const u8,
    kvs: []const struct { key: []const u8, value: Template.Value },
    files: std.StringHashMap([]const u8),
) ![]u8 {
    var lc = StringLoaderCtx{ .files = files };
    const nodes = try Template.parseSource(arena_allocator, source);
    var ctx = Template.Context.init(arena_allocator);
    for (kvs) |kv| try ctx.put(kv.key, kv.value);
    return try Template.render(arena_allocator, nodes, &ctx, .{
        .loader_ctx = @ptrCast(&lc),
        .loader_fn = &stringLoaderFn,
        .base_dir = "",
    });
}

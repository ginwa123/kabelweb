const std = @import("std");
const Macro = @import("template_ast.zig").Macro;

// ============================================================================= Context — defined up front so the renderer can be added in Task 3. =============================================================================

/// A value passed into the template. Strings are slices — not owned by the Value. Maps and arrays are owned; freeing them is the caller's responsibility (use `Context.deinit`).
pub const Value = union(enum) {
    null,
    bool: bool,
    int: i64,
    string: []const u8,
    array: []const Value,
    map: std.StringHashMap(Value),
    /// A callable macro. Stored by name in the context when the macro is defined; looked up by the expression evaluator when the user writes `{{ macro_name(args) }}`. The macro AST slices point INTO the surrounding template's owned AST — the Value does NOT own them. (Cleanup happens via the AST's `freeNodes`.)
    macro: Macro,

    /// Extract the integer value. Strings are NOT auto-parsed — callers that want numeric coercion handle it themselves.
    pub fn asInt(self: Value) ?i64 {
        return switch (self) {
            .int => |v| v,
            else => null,
        };
    }
};
/// The runtime context. Backed by a HashMap; supports dotted-path lookups (`user.name`) and bracket index (`items[0]`) at render time. A context may have a parent (used for loop variable scoping) — lookups walk up the chain until a value is found.
pub const Context = struct {
    allocator: std.mem.Allocator,
    values: std.StringHashMap(Value),
    parent: ?*const Context = null,

    pub fn init(allocator: std.mem.Allocator) Context {
        return .{
            .allocator = allocator,
            .values = std.StringHashMap(Value).init(allocator),
            .parent = null,
        };
    }

    /// Create a child context that falls back to `parent` for lookups. Use this for `{% for x in items %}` — the loop body sees both `x` and the parent's variables.
    pub fn child(parent: *const Context) Context {
        return .{
            .allocator = parent.allocator,
            .values = std.StringHashMap(Value).init(parent.allocator),
            .parent = parent,
        };
    }

    /// Insert a value into THIS context (not the parent).
    pub fn put(self: *Context, key: []const u8, value: Value) !void {
        try self.values.put(key, value);
    }

    pub fn deinit(self: *Context) void {
        self.values.deinit();
    }

    /// Look up a dotted path like "user.name" or "items[0].name". Walks the parent chain until a value is found. Returns null if any segment is missing or the wrong type.
    pub fn getPath(self: *const Context, path: []const u8) ?Value {
        return lookupPath(self, path);
    }
};

/// Path resolution. Supports three segment types: * dotted       — `user.name`        → .name on a map * bracket      — `items[0]`         → [0] on an array * mixed        — `items[0].name`    → [0] then .name First, try to look up the whole path as a key in the context chain. If that misses, walk segment-by-segment starting with the first dotted/bracket-prefixed part.
fn lookupPath(ctx_opt: ?*const Context, path: []const u8) ?Value {
    // Step 1: try the whole path as a top-level key.
    {
        var c = ctx_opt;
        while (c) |cc| {
            if (cc.values.get(path)) |v| {
                if (v != .null) return v;
            }
            c = cc.parent;
        }
    }

    // Step 2: walk segment-by-segment. Start by looking up the first identifier (everything before the first `.` or `[`).
    const first_end = std.mem.indexOfAny(u8, path, ".[") orelse path.len;
    const first = path[0..first_end];

    var current: ?Value = null;
    {
        var c = ctx_opt;
        while (c) |cc| {
            if (cc.values.get(first)) |v| {
                if (v != .null) {
                    current = v;
                    break;
                }
            }
            c = cc.parent;
        }
    }
    if (current == null) return null;

    // Step 3: walk the remaining segments.
    var rest: []const u8 = path[first_end..];
    while (rest.len > 0) {
        const v = current orelse return null;
        if (rest[0] == '.') {
            // dotted: .name
            rest = rest[1..];
            const end = std.mem.indexOfAny(u8, rest, ".[") orelse rest.len;
            const key = rest[0..end];
            if (v != .map) return null;
            current = v.map.get(key);
            rest = rest[end..];
        } else if (rest[0] == '[') {
            // bracket: [N]
            const close = std.mem.indexOfPos(u8, rest, 1, "]") orelse return null;
            const idx_str = rest[1..close];
            const idx = std.fmt.parseInt(usize, idx_str, 10) catch return null;
            if (v != .array) return null;
            if (idx >= v.array.len) return null;
            current = v.array[idx];
            rest = rest[close + 1 ..];
        } else {
            return null;
        }
    }

    return current;
}

/// Compare two values according to an operator string. Implements Python-like ordering: ints compare against ints, strings against strings, etc. — and incomparable types compare as false (rather than erroring) so `{% if 5 == "foo" %}` is just false instead of a template crash.
pub fn compareValues(op: []const u8, l: Value, r: Value) bool {
    if (std.mem.eql(u8, op, "==")) return valuesEqual(l, r);
    if (std.mem.eql(u8, op, "!=")) return !valuesEqual(l, r);
    // Ordering operators — only defined for ints (for now). Strings, bools, etc. fall through to `false`.
    const li = l.asInt() orelse return false;
    const ri = r.asInt() orelse return false;
    if (std.mem.eql(u8, op, "<")) return li < ri;
    if (std.mem.eql(u8, op, "<=")) return li <= ri;
    if (std.mem.eql(u8, op, ">")) return li > ri;
    if (std.mem.eql(u8, op, ">=")) return li >= ri;
    return false;
}

/// Equality for two values. Same-type values use their natural comparison; cross-type comparisons are always false. Null equals null; ints/strings/bools compare within their type.
fn valuesEqual(l: Value, r: Value) bool {
    return switch (l) {
        .null => r == .null,
        .bool => |lb| switch (r) {
            .bool => |rb| lb == rb,
            else => false,
        },
        .int => |li| switch (r) {
            .int => |ri| li == ri,
            else => false,
        },
        .string => |ls| switch (r) {
            .string => |rs| std.mem.eql(u8, ls, rs),
            else => false,
        },
        // Arrays / maps / macros aren't compared — return false (consistent with "incomparable types compare as false").
        else => false,
    };
}

/// Truthy check for `{% if %}` conditions. Mirrors Python/Jinja semantics: null/false/0/empty-string/empty-array = falsy; everything else truthy.
pub fn isTruthy(v: Value) bool {
    return switch (v) {
        .null => false,
        .bool => |b| b,
        .int => |i| i != 0,
        .string => |s| s.len > 0,
        .array => |a| a.len > 0,
        .map => |m| m.count() > 0,
        // Macros are truthy by existence — they're not "values" that can be empty. (This matters for `{% if macro_name %}` checks.)
        .macro => true,
    };
}

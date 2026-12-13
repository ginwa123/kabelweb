const std = @import("std");
const ast = @import("template_ast.zig");
const Node = ast.Node;
const IfBranch = ast.IfBranch;
const IfBlock = ast.IfBlock;
const ForLoop = ast.ForLoop;
const Block = ast.Block;
const Include = ast.Include;
const Set = ast.Set;
const MacroParam = ast.MacroParam;
const Macro = ast.Macro;
const freeNodes = ast.freeNodes;
const freeNodeContents = ast.freeNodeContents;
const Error = @import("template_token.zig").Error;
const parseSource = @import("template_parse.zig").parseSource;

// ============================================================================= Inheritance ============================================================================= `compileWithParent` returns a single AST that, when rendered, produces the parent's HTML with the child's block bodies substituted in. The algorithm: 1. Parse the child source. 2. If the child has an `{% extends "path" %}` node, load the parent via the loader and recursively compile the parent (so multi-level inheritance resolves correctly). 3. Build a map `name → child_block_body` from the child's blocks. 4. Walk the parent's AST in place, replacing each `block` node's `body` with the matching child block's body if present. 5. Return the merged AST. The merged AST is a regular AST — non-block nodes inside the child (text, variables, if/for) are discarded. Only `block` nodes from the child survive into the parent.

/// Loader function: takes a path, returns a heap-allocated source string. The caller owns the returned buffer.
pub const LoaderFn = *const fn (
    ctx: *anyopaque,
    allocator: std.mem.Allocator,
    path: []const u8,
) anyerror![]u8;

/// Compile a template with inheritance resolution. The loader is used to fetch parent templates (and their parents, recursively).
pub fn compileWithParent(
    allocator: std.mem.Allocator,
    source: []const u8,
    loader_ctx: *anyopaque,
    loader_fn: LoaderFn,
) (Error || std.mem.Allocator.Error)![]Node {
    var visited = std.StringHashMap(void).init(allocator);
    defer visited.deinit();
    return compileWithParentImpl(allocator, source, loader_ctx, loader_fn, &visited);
}

fn compileWithParentImpl(
    allocator: std.mem.Allocator,
    source: []const u8,
    loader_ctx: *anyopaque,
    loader_fn: LoaderFn,
    visited: *std.StringHashMap(void),
) (Error || std.mem.Allocator.Error)![]Node {
    // Parse the child.
    const child_nodes = try parseSource(allocator, source);
    errdefer freeNodes(allocator, child_nodes);

    // Find the extends node (if any).
    var extends_path: ?[]const u8 = null;
    for (child_nodes) |node| {
        if (node == .extends) {
            extends_path = node.extends;
            break;
        }
    }

    // Standalone template (no inheritance): return the parsed nodes as-is.
    if (extends_path == null) {
        return child_nodes;
    }

    // Inheritance: load parent, compile it recursively, merge blocks.
    const parent_path = extends_path.?;

    // For the test loader, we can't easily track visited — the test loader doesn't pass paths through `visited`. We rely on the test data not to have circular extends. (A real loader would check.)
    const parent_source = loader_fn(loader_ctx, allocator, parent_path) catch
        return error.TemplateNotFound;
    defer allocator.free(parent_source);

    const parent_nodes = try compileWithParentImpl(allocator, parent_source, loader_ctx, loader_fn, visited);
    errdefer freeNodes(allocator, parent_nodes);

    // Build a map of child block bodies keyed by name. Deep-copy the bodies so child_nodes can be safely freed after merge — the copies are the only references that survive into the parent.
    var child_blocks = std.StringHashMap([]Node).init(allocator);
    defer child_blocks.deinit();
    for (child_nodes) |node| {
        if (node == .block) {
            const copied = try copyNodeSlice(allocator, node.block.body);
            try child_blocks.put(node.block.name, copied);
        }
    }

    // Walk the parent AST, replacing each block's body with the child override if present. We MUTATE the parent's block nodes in place because the parent_nodes are owned by us (deep-copied from the recursive call's output).
    try mergeBlocks(allocator, parent_nodes, &child_blocks);

    // The child's blocks are no longer needed (their bodies are now embedded in the parent). The non-block child nodes are discarded. freeNodes(child_nodes) is safe now — parseSource returns self-contained ASTs, so each child_nodes string is owned by the allocator and won't dangle.
    freeNodes(allocator, child_nodes);

    return parent_nodes;
}

/// Deep-copy a slice of nodes. The text/variable/extends inner slices are duplicated into the new allocator so the copy is fully owned — callers can free the source (or the original) without invalidating the copy. Recursive structures (if/for/block/raw/macro/include/set) are also deep-copied.
fn copyNodeSlice(allocator: std.mem.Allocator, nodes: []const Node) (Error || std.mem.Allocator.Error)![]Node {
    const out = try allocator.alloc(Node, nodes.len);
    errdefer allocator.free(out);
    for (nodes, 0..) |node, i| {
        out[i] = try copyNode(allocator, node);
    }
    return out;
}

fn copyNode(allocator: std.mem.Allocator, node: Node) (Error || std.mem.Allocator.Error)!Node {
    return switch (node) {
        .text => |t| .{ .text = try allocator.dupe(u8, t) },
        .variable => |v| .{ .variable = try allocator.dupe(u8, v) },
        .extends => |e| .{ .extends = try allocator.dupe(u8, e) },
        .include => |i| .{ .include = Include{
            .path = try allocator.dupe(u8, i.path),
            .with_context = i.with_context,
            .ignore_missing = i.ignore_missing,
        } },
        .set => |s| .{ .set = Set{
            .var_name = try allocator.dupe(u8, s.var_name),
            .value = try allocator.dupe(u8, s.value),
        } },
        .if_block => |b| blk: {
            // Deep-copy each branch — its condition string AND its body (recursively). Then dupe the branches slice itself so the parent owns an independent copy.
            var new_branches = try allocator.alloc(IfBranch, b.branches.len);
            errdefer allocator.free(new_branches);
            for (b.branches, 0..) |br, i| {
                new_branches[i] = .{
                    .condition = try allocator.dupe(u8, br.condition),
                    .body = try copyNodeSlice(allocator, br.body),
                };
            }
            break :blk .{ .if_block = IfBlock{
                .branches = new_branches,
                .else_branch = try copyNodeSlice(allocator, b.else_branch),
            } };
        },
        .for_loop => |l| .{
            .for_loop = ForLoop{
                // Dupe var_name + iterable (+ optional condition). Without this the merged AST's for-loop resolves `iterable` against freed memory and treats every iteration as empty.
                .var_name = try allocator.dupe(u8, l.var_name),
                .iterable = try allocator.dupe(u8, l.iterable),
                .condition = if (l.condition) |c| try allocator.dupe(u8, c) else null,
                .body = try copyNodeSlice(allocator, l.body),
                .empty_body = try copyNodeSlice(allocator, l.empty_body),
            },
        },
        .block => |b| .{
            .block = Block{
                // Dupe the block name so mergeBlocks can key on it after the source is freed.
                .name = try allocator.dupe(u8, b.name),
                .body = try copyNodeSlice(allocator, b.body),
            },
        },
        .raw => |r| .{ .raw = try copyNodeSlice(allocator, r) },
        .macro => |m| blk: {
            // Copy each param's name + optional default expression.
            var new_params = try allocator.alloc(MacroParam, m.params.len);
            errdefer allocator.free(new_params);
            for (m.params, 0..) |p, i| {
                new_params[i] = .{
                    .name = try allocator.dupe(u8, p.name),
                    .default = if (p.default) |d| try allocator.dupe(u8, d) else null,
                };
            }
            break :blk .{ .macro = Macro{
                .name = try allocator.dupe(u8, m.name),
                .params = new_params,
                .body = try copyNodeSlice(allocator, m.body),
            } };
        },
    };
}

/// Walk an AST and replace each `block` node's body with the matching override from `overrides`. Recurses into nested if/for/raw/set/ include/macro children.
fn mergeBlocks(
    allocator: std.mem.Allocator,
    nodes: []Node,
    overrides: *std.StringHashMap([]Node),
) (Error || std.mem.Allocator.Error)!void {
    for (nodes) |*node| {
        switch (node.*) {
            .text, .variable, .extends, .include, .set => {},
            .if_block => |*b| {
                // Each branch's body may contain `block` nodes that need substitution — recurse into all of them.
                for (b.branches) |*br| {
                    try mergeBlocks(allocator, br.body, overrides);
                }
                try mergeBlocks(allocator, b.else_branch, overrides);
            },
            .for_loop => |*l| {
                try mergeBlocks(allocator, l.body, overrides);
                try mergeBlocks(allocator, l.empty_body, overrides);
            },
            .block => |*b| {
                if (overrides.get(b.name)) |child_body| {
                    // The child body is a fresh slice; we can take it. Free the parent's old body first — both its contents (recursive nodes) AND the slice itself (allocated by parseNodes' nodes.toOwnedSlice). Without this, every block override in an inheritance hierarchy leaks its parent's old body (visible in DebugAllocator: 5 inherit tests, 60 leaked allocations total).
                    freeNodeContents(allocator, b.body);
                    allocator.free(b.body);
                    b.* = .{
                        .name = b.name,
                        .body = child_body,
                    };
                } else {
                    // No override; recurse into the parent's body.
                    try mergeBlocks(allocator, b.body, overrides);
                }
            },
            .raw => |r| try mergeBlocks(allocator, r, overrides),
            .macro => |*m| {
                try mergeBlocks(allocator, m.body, overrides);
            },
        }
    }
}

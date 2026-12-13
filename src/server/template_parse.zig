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
const token = @import("template_token.zig");
const Error = token.Error;
const Token = token.Token;
const tokenize = token.tokenize;
const parseNodes = @import("template_parse_nodes.zig").parseNodes;

// ============================================================================= Parser ============================================================================= Recursive descent. `parse` walks tokens[start..end] and returns its AST. The recursive helpers (`parseIf`, `parseFor`, `parseBlock`, `parseRaw`) find their matching closer using `findMatchingTag` so nested constructs resolve correctly. The helper returns the position of the closer; the caller skips past it.

/// Parse a token stream into an AST. The caller owns the AST and must free it with `freeNodes`. `source` is required so `ParseError` sites can emit a line:column diagnostic pointing at the offending token. If the caller doesn't have the source (only the tokens — e.g. from `tokenize` alone), pass an empty `&[_]u8` and the diagnostic will fall back to reporting just the description without a location.
pub fn parse(
    allocator: std.mem.Allocator,
    source: []const u8,
    tokens: []const Token,
) (Error || std.mem.Allocator.Error)![]Node {
    return parseNodes(allocator, source, tokens, 0, tokens.len);
}

/// Convenience: tokenize then parse.
pub fn parseSource(allocator: std.mem.Allocator, source: []const u8) (Error || std.mem.Allocator.Error)![]Node {
    const tokens = try tokenize(allocator, source);
    defer allocator.free(tokens);
    const nodes = try parseNodes(allocator, source, tokens, 0, tokens.len);
    // After parseNodes returns, every Node.text/variable/extends/condition/ var_name/iterable/name field is a slice INTO the freed tokens buffer. Duplicate them into the allocator so the AST is self-contained — `freeNodes` then correctly frees them, and the caller doesn't have to keep `source` alive. This is the single biggest source of memory bugs in this module; without it, any AST that crosses a `defer allocator.free(tokens)` boundary holds dangling pointers.
    errdefer freeNodes(allocator, nodes);
    try copyAllStrings(allocator, nodes);
    return nodes;
}

/// Walk an AST and deep-copy every string slice into the given allocator. Covers text/variable/extends/include/set IN EVERY NODE, plus the metadata strings (condition/var_name/iterable/name/path) on structured nodes. Recursive children are also copied. The result is self-contained: freeing the original source doesn't invalidate the AST.
fn copyAllStrings(allocator: std.mem.Allocator, nodes: []Node) (Error || std.mem.Allocator.Error)!void {
    for (nodes) |*node| {
        switch (node.*) {
            .text => |*t| t.* = try allocator.dupe(u8, t.*),
            .variable => |*v| v.* = try allocator.dupe(u8, v.*),
            .extends => |*e| e.* = try allocator.dupe(u8, e.*),
            .include => |*i| i.path = try allocator.dupe(u8, i.path),
            .set => |*s| {
                s.var_name = try allocator.dupe(u8, s.var_name);
                s.value = try allocator.dupe(u8, s.value);
            },
            .if_block => |*b| {
                // Copy each branch's condition string and recurse into each branch's body. The branches slice itself is heap-allocated (by `parseIf`'s toOwnedSlice), so we dupe it AND free the original — otherwise the original heap slice leaks (caught by DebugAllocator tests).
                for (b.branches) |*br| {
                    br.condition = try allocator.dupe(u8, br.condition);
                    try copyAllStrings(allocator, br.body);
                }
                const old_branches = b.branches;
                b.branches = try allocator.dupe(IfBranch, old_branches);
                allocator.free(old_branches);
                try copyAllStrings(allocator, b.else_branch);
            },
            .for_loop => |*l| {
                l.var_name = try allocator.dupe(u8, l.var_name);
                l.iterable = try allocator.dupe(u8, l.iterable);
                if (l.condition) |cond| {
                    l.condition = try allocator.dupe(u8, cond);
                }
                try copyAllStrings(allocator, l.body);
                try copyAllStrings(allocator, l.empty_body);
            },
            .block => |*b| {
                b.name = try allocator.dupe(u8, b.name);
                try copyAllStrings(allocator, b.body);
            },
            .raw => |r| {
                // Raw nodes' text children are ALREADY heap-allocated by parseRaw (concat of token slices via body.toOwnedSlice) — re-duping them here would leak the original parseRaw allocation. A well-formed raw body contains only text children, so there's nothing else to dup. The recursive call frees the child text (which is owned by us) and the inner nodes slice.
                try copyAllStringsOwned(allocator, r);
            },
            .macro => |*m| {
                m.name = try allocator.dupe(u8, m.name);
                for (m.params) |*p| {
                    p.name = try allocator.dupe(u8, p.name);
                    if (p.default) |d| {
                        p.default = try allocator.dupe(u8, d);
                    }
                }
                const old_params = m.params;
                m.params = try allocator.dupe(MacroParam, old_params);
                allocator.free(old_params);
                try copyAllStrings(allocator, m.body);
            },
        }
    }
}

/// Walk a RAW subtree and copy every string slice into the allocator, but skip text children of raw nodes (which are already heap-owned by parseRaw). Used by `copyAllStrings` for the `.raw` arm.
fn copyAllStringsOwned(allocator: std.mem.Allocator, nodes: []Node) (Error || std.mem.Allocator.Error)!void {
    for (nodes) |*node| {
        switch (node.*) {
            .text => {},
            .variable => |*v| v.* = try allocator.dupe(u8, v.*),
            .extends => |*e| e.* = try allocator.dupe(u8, e.*),
            .include => |*i| i.path = try allocator.dupe(u8, i.path),
            .set => |*s| {
                s.var_name = try allocator.dupe(u8, s.var_name);
                s.value = try allocator.dupe(u8, s.value);
            },
            .if_block => |*b| {
                for (b.branches) |*br| {
                    br.condition = try allocator.dupe(u8, br.condition);
                    try copyAllStrings(allocator, br.body);
                }
                const old_branches = b.branches;
                b.branches = try allocator.dupe(IfBranch, old_branches);
                allocator.free(old_branches);
                try copyAllStrings(allocator, b.else_branch);
            },
            .for_loop => |*l| {
                l.var_name = try allocator.dupe(u8, l.var_name);
                l.iterable = try allocator.dupe(u8, l.iterable);
                if (l.condition) |cond| {
                    l.condition = try allocator.dupe(u8, cond);
                }
                try copyAllStrings(allocator, l.body);
                try copyAllStrings(allocator, l.empty_body);
            },
            .block => |*b| {
                b.name = try allocator.dupe(u8, b.name);
                try copyAllStrings(allocator, b.body);
            },
            .raw => |r| try copyAllStringsOwned(allocator, r),
            .macro => |*m| {
                m.name = try allocator.dupe(u8, m.name);
                for (m.params) |*p| {
                    p.name = try allocator.dupe(u8, p.name);
                    if (p.default) |d| {
                        p.default = try allocator.dupe(u8, d);
                    }
                }
                const old_params = m.params;
                m.params = try allocator.dupe(MacroParam, old_params);
                allocator.free(old_params);
                try copyAllStrings(allocator, m.body);
            },
        }
    }
}

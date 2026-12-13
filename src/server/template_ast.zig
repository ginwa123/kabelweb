const std = @import("std");

// ============================================================================= AST — defined up front so the parser and renderer can be added in subsequent tasks without restructuring this file. =============================================================================

/// A node in the parsed template AST. The parser builds these from tokens; the renderer walks them to produce output.
pub const Node = union(enum) {
    /// Raw text — emitted verbatim.
    text: []const u8,
    /// `{{ var }}` — resolved against the context, HTML-escaped.
    variable: []const u8,
    /// `{% if c1 %} A {% elif c2 %} B {% else %} C {% endif %}`.
    if_block: IfBlock,
    /// `{% for x in items [if cond] %} A {% empty %} B {% endfor %}`. The optional `if cond` filter skips items where `cond` is falsy.
    for_loop: ForLoop,
    /// `{% block name %}...{% endblock %}` — overridable slot.
    block: Block,
    /// `{% extends "parent.jinja" %}` — must be the first node.
    extends: []const u8,
    /// `{% raw %}...{% endraw %}` — content emitted unescaped.
    raw: []Node,
    /// `{% include "partial.html" %}` — render another template inline.
    include: Include,
    /// `{% set var = expr %}` — assign a context variable.
    set: Set,
    /// `{% macro name(p1, p2=default) %}...{% endmacro %}` — define a callable macro. Rendered into the context at top level; called via `{{ name(arg1, arg2) }}`.
    macro: Macro,
};

/// One branch of an `{% if %}` / `{% elif %}` chain. The first branch is the `if` itself; subsequent branches are `elif`. The renderer picks the first truthy branch and renders its body.
pub const IfBranch = struct {
    /// Dotted path / expression to evaluate (e.g. "user.is_admin").
    condition: []const u8,
    body: []Node,
};

pub const IfBlock = struct {
    /// Ordered list of condition → body pairs. Length is always ≥ 1 (the leading `{% if %}` is branches[0]). The parser flattens `{% if %} / {% elif %} / {% elif %}` into this list.
    branches: []IfBranch,
    /// Final `{% else %}` body, or empty when there is no else.
    else_branch: []Node,
};

pub const ForLoop = struct {
    /// Loop variable name (e.g. "x").
    var_name: []const u8,
    /// Dotted path to the iterable (e.g. "items").
    iterable: []const u8,
    /// Optional filter expression. When set, items where the expression evaluates to a falsy value are skipped (and don't increment `loop.index`). When null, all items iterate (legacy behavior).
    condition: ?[]const u8 = null,
    body: []Node,
    /// `{% empty %}` branch — rendered when the iterable is empty (after filtering, when `condition` is set).
    empty_body: []Node,
};

pub const Block = struct {
    name: []const u8,
    body: []Node,
};

/// `{% include "path.html" %}` — render another template inline. The path is resolved at render time via the loader; relative paths are resolved against the including template's base directory.
pub const Include = struct {
    path: []const u8,
    /// `with context` (default true) — the included template sees the current context's variables. `without context` sets this to false and the included template starts with an empty context.
    with_context: bool = true,
    /// `ignore missing` — when true, a missing file silently emits nothing instead of erroring. Useful for optional partials.
    ignore_missing: bool = false,
};

/// `{% set var = expr %}` — assign a value into the current context. Scoping: assignments inside a `{% for %}` are confined to the loop body (the loop creates a child context). Assignments inside a `{% if %}` are visible after the block (Jinja's if-doesn't-introduce- scope rule, kept here for parity).
pub const Set = struct {
    var_name: []const u8,
    /// Expression to evaluate. The result is the assigned value.
    value: []const u8,
};

/// One parameter of a macro. Mirrors the Jinja signature `{% macro foo(a, b='default', c=None) %}` — required parameters have `default = null`; optional ones carry the default expression.
pub const MacroParam = struct {
    name: []const u8,
    default: ?[]const u8 = null,
};

/// `{% macro name(p1, p2=default) %}body{% endmacro %}` — define a reusable rendering function. The body executes in a fresh child context populated with the arguments, plus the macro's enclosing scope (Jinja exposes closure-like capture, but we keep it simple here: arguments only).
pub const Macro = struct {
    name: []const u8,
    params: []MacroParam,
    body: []Node,
};

/// Free a node tree recursively. Safe to call on partially-constructed trees (handles nested children). Ownership contract: by default, `text`, `variable`, and `extends` slices point into the source (NOT heap-allocated) — the caller must keep the source alive while the AST is in use. The exception is the `raw` node, whose text is a fresh heap allocation (reconstructed from multiple tokens); we free it explicitly before recursing.
pub fn freeNodes(allocator: std.mem.Allocator, nodes: []Node) void {
    for (nodes) |node| {
        switch (node) {
            .text, .variable, .extends => |s| allocator.free(s),
            .include => |i| allocator.free(i.path),
            .set => |s| {
                allocator.free(s.var_name);
                allocator.free(s.value);
            },
            .if_block => |b| {
                // Each branch has a heap-allocated condition string (duplicated from the token slice by `copyAllStrings`) plus its own body slice. We free the conditions and recurse into the bodies. `branches` itself is a heap-allocated slice (allocated by `parseIf`).
                for (b.branches) |br| {
                    allocator.free(br.condition);
                    freeNodes(allocator, br.body);
                }
                allocator.free(b.branches);
                freeNodes(allocator, b.else_branch);
            },
            .for_loop => |l| {
                allocator.free(l.var_name);
                allocator.free(l.iterable);
                if (l.condition) |cond| allocator.free(cond);
                freeNodes(allocator, l.body);
                freeNodes(allocator, l.empty_body);
            },
            .block => |b| {
                allocator.free(b.name);
                freeNodes(allocator, b.body);
            },
            .raw => |r| freeNodes(allocator, r),
            .macro => |m| {
                allocator.free(m.name);
                for (m.params) |p| {
                    allocator.free(p.name);
                    if (p.default) |d| allocator.free(d);
                }
                allocator.free(m.params);
                freeNodes(allocator, m.body);
            },
        }
    }
    allocator.free(nodes);
}

/// Free the contents of every Node in `nodes` WITHOUT freeing the outer `nodes` slice itself. Use this when the outer slice is owned by something else (e.g. a parent AST that we're merging into and will eventually free as a whole). `freeNodes` frees BOTH contents and the slice — they aren't the same. `mergeBlocks` was leaking the parent's old block body when an override was applied because it called `b.* = ...` and replaced the body's slice pointer without freeing the original; this helper is the missing "free just the contents" piece.
pub fn freeNodeContents(allocator: std.mem.Allocator, nodes: []const Node) void {
    for (nodes) |node| {
        switch (node) {
            .text, .variable, .extends, .include, .set => {},
            .if_block => |b| {
                for (b.branches) |br| {
                    freeNodeContents(allocator, br.body);
                }
                freeNodeContents(allocator, b.else_branch);
            },
            .for_loop => |l| {
                freeNodeContents(allocator, l.body);
                freeNodeContents(allocator, l.empty_body);
            },
            .block => |b| {
                allocator.free(b.name);
                freeNodeContents(allocator, b.body);
            },
            .raw => |r| freeNodeContents(allocator, r),
            .macro => |m| {
                for (m.params) |p| {
                    allocator.free(p.name);
                }
                allocator.free(m.params);
                freeNodeContents(allocator, m.body);
            },
        }
    }
}

const std = @import("std");
const ast = @import("template_ast.zig");
const Node = ast.Node;
const IfBranch = ast.IfBranch;
const IfBlock = ast.IfBlock;
const ForLoop = ast.ForLoop;
const Block = ast.Block;
const MacroParam = ast.MacroParam;
const Macro = ast.Macro;
const freeNodes = ast.freeNodes;
const token = @import("template_token.zig");
const Error = token.Error;
const Token = token.Token;
const tokenOffset = token.tokenOffset;
const reportParseError = token.reportParseError;

/// Parse `{% include "path" [ignore missing] [with context|without context] %}`. Modifiers are space-separated and order-insensitive (Jinja accepts both orderings). The path may be single- or double-quoted.
fn parseIncludeTag(
    allocator: std.mem.Allocator,
    trimmed: []const u8,
    source: []const u8,
    tok: Token,
    nodes: *std.ArrayListUnmanaged(Node),
) (Error || std.mem.Allocator.Error)!void {
    // Strip the `include ` prefix; the rest is the path + modifiers.
    var rest = std.mem.trim(u8, trimmed[8..], " \t");
    if (rest.len == 0) {
        reportParseError(source, tokenOffset(source, tok), "empty path in 'include' tag (expected {% include \"path.html\" %})");
        return error.ParseError;
    }

    // The path is the first whitespace-separated token. Path may be quoted (single or double); stripQuotes handles both.
    const path_end = std.mem.indexOfAny(u8, rest, " \t") orelse rest.len;
    const path = stripQuotes(std.mem.trim(u8, rest[0..path_end], " \t"));
    rest = std.mem.trim(u8, rest[path_end..], " \t");

    var with_context = true;
    var ignore_missing = false;

    // Parse modifiers. Order-insensitive — we just check which keywords appear.
    while (rest.len > 0) {
        const tok_end = std.mem.indexOfAny(u8, rest, " \t") orelse rest.len;
        const kw = rest[0..tok_end];
        if (std.mem.eql(u8, kw, "ignore") and rest.len > tok_end + 6) {
            // Could be `ignore missing` — peek ahead.
            const after = std.mem.trim(u8, rest[tok_end..], " \t");
            const next_end = std.mem.indexOfAny(u8, after, " \t") orelse after.len;
            if (std.mem.eql(u8, after[0..next_end], "missing")) {
                ignore_missing = true;
                rest = std.mem.trim(u8, after[next_end..], " \t");
                continue;
            }
        } else if (std.mem.eql(u8, kw, "with")) {
            // `with context`
            const after = std.mem.trim(u8, rest[tok_end..], " \t");
            const next_end = std.mem.indexOfAny(u8, after, " \t") orelse after.len;
            if (std.mem.eql(u8, after[0..next_end], "context")) {
                with_context = true;
                rest = std.mem.trim(u8, after[next_end..], " \t");
                continue;
            }
        } else if (std.mem.eql(u8, kw, "without")) {
            // `without context`
            const after = std.mem.trim(u8, rest[tok_end..], " \t");
            const next_end = std.mem.indexOfAny(u8, after, " \t") orelse after.len;
            if (std.mem.eql(u8, after[0..next_end], "context")) {
                with_context = false;
                rest = std.mem.trim(u8, after[next_end..], " \t");
                continue;
            }
        }
        // Unknown modifier — surface as a parse error so typos are caught at template-load time rather than silently ignored. Format the runtime `kw` into a stack buffer (Zig disallows `++` with runtime strings).
        var buf: [256]u8 = undefined;
        const desc = std.fmt.bufPrint(
            &buf,
            "unknown modifier in 'include' tag: '{s}' " ++
                "(supported: ignore missing, with context, without context)",
            .{kw},
        ) catch "unknown modifier in 'include' tag";
        reportParseError(source, tokenOffset(source, tok), desc);
        return error.ParseError;
    }

    if (path.len == 0) {
        reportParseError(source, tokenOffset(source, tok), "empty path in 'include' tag (expected {% include \"path.html\" %})");
        return error.ParseError;
    }

    try nodes.append(allocator, .{
        .include = .{
            .path = path,
            .with_context = with_context,
            .ignore_missing = ignore_missing,
        },
    });
}

/// Parse `{% set VAR = EXPR %}`. The `EXPR` is stored as a string and evaluated at render time (using the same evaluator as `{{ }}`). Block-set (`{% set VAR %}body{% endset %}`) is NOT supported.
fn parseSetTag(
    allocator: std.mem.Allocator,
    trimmed: []const u8,
    source: []const u8,
    tok: Token,
    nodes: *std.ArrayListUnmanaged(Node),
) (Error || std.mem.Allocator.Error)!void {
    // "set VAR = EXPR"
    const after_set = std.mem.trim(u8, trimmed[4..], " \t");
    const eq_idx = std.mem.indexOf(u8, after_set, "=") orelse {
        // Format the unparseable tag content into a buffer for the error description (runtime strings can't use `++`).
        var buf: [256]u8 = undefined;
        const desc = std.fmt.bufPrint(
            &buf,
            "expected '=' in 'set' tag (got: '{s}')",
            .{after_set},
        ) catch "expected '=' in 'set' tag";
        reportParseError(source, tokenOffset(source, tok), desc);
        return error.ParseError;
    };
    const var_name = std.mem.trim(u8, after_set[0..eq_idx], " \t");
    if (var_name.len == 0) {
        reportParseError(source, tokenOffset(source, tok), "missing variable name in 'set' tag");
        return error.ParseError;
    }
    // Variable names must be simple identifiers — no dots, brackets, operators, etc. Reject anything else so path-style assignments (which would need a different AST shape) don't silently break.
    for (var_name) |c| {
        const ok = (c >= 'a' and c <= 'z') or
            (c >= 'A' and c <= 'Z') or
            (c >= '0' and c <= '9') or
            c == '_';
        if (!ok) {
            // Format the invalid identifier into a buffer.
            var buf: [256]u8 = undefined;
            const desc = std.fmt.bufPrint(
                &buf,
                "invalid variable name in 'set' tag: '{s}' " ++
                    "(must be a plain identifier — no dots or operators)",
                .{var_name},
            ) catch "invalid variable name in 'set' tag";
            reportParseError(source, tokenOffset(source, tok), desc);
            return error.ParseError;
        }
    }
    const expr = std.mem.trim(u8, after_set[eq_idx + 1 ..], " \t");
    if (expr.len == 0) {
        reportParseError(source, tokenOffset(source, tok), "missing expression in 'set' tag (expected {% set VAR = EXPR %})");
        return error.ParseError;
    }
    try nodes.append(allocator, .{
        .set = .{
            .var_name = var_name,
            .value = expr,
        },
    });
}

/// Parse `{% macro NAME(P1, P2=DEFAULT, ...) %}body{% endmacro %}`. The tag portion (e.g. `macro input(name, value='', type='text')`) is pre-trimmed; we extract the macro name + parameter list from it.
fn parseMacro(
    allocator: std.mem.Allocator,
    source: []const u8,
    tokens: []const Token,
    start: usize,
    end: usize,
    trimmed: []const u8,
) (Error || std.mem.Allocator.Error)!ParseResult {
    // "macro NAME(P1, P2=DEFAULT, ...)"
    const after_macro = std.mem.trim(u8, trimmed[6..], " \t");

    // Macro name ends at the first `(`.
    const paren_idx = std.mem.indexOfScalar(u8, after_macro, '(') orelse {
        reportParseError(source, tokenOffset(source, tokens[start - 1]), "missing parameter list in 'macro' tag (expected {% macro NAME(...) %})");
        return error.ParseError;
    };
    const name = std.mem.trim(u8, after_macro[0..paren_idx], " \t");
    if (name.len == 0) {
        reportParseError(source, tokenOffset(source, tokens[start - 1]), "missing macro name in 'macro' tag");
        return error.ParseError;
    }
    // Find matching `)`. We scan forward allowing nested parens (for expression-style defaults) — but Jinja doesn't support nested parens in default expressions, so we just look for the first unmatched `)` after the opening one.
    var depth: i32 = 1;
    var close_idx: ?usize = null;
    var k: usize = paren_idx + 1;
    while (k < after_macro.len) : (k += 1) {
        switch (after_macro[k]) {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if (depth == 0) {
                    close_idx = k;
                    break;
                }
            },
            else => {},
        }
    }
    const close = close_idx orelse {
        reportParseError(source, tokenOffset(source, tokens[start - 1]), "unclosed parameter list in 'macro' tag");
        return error.ParseError;
    };
    const params_str = after_macro[paren_idx + 1 .. close];

    // Parse the parameter list — split on commas, then split each on `=` to separate name from optional default expression.
    var params = std.ArrayListUnmanaged(MacroParam).empty;
    errdefer {
        for (params.items) |p| {
            if (p.default) |d| allocator.free(d);
        }
        params.deinit(allocator);
    }
    var idx: usize = 0;
    while (idx < params_str.len) {
        // Find the next comma at depth 0.
        var pd: i32 = 0;
        var comma: ?usize = null;
        var j: usize = idx;
        while (j < params_str.len) : (j += 1) {
            switch (params_str[j]) {
                '(' => pd += 1,
                ')' => pd -= 1,
                ',' => {
                    if (pd == 0) {
                        comma = j;
                        break;
                    }
                },
                else => {},
            }
        }
        const seg_end = comma orelse params_str.len;
        const seg = std.mem.trim(u8, params_str[idx..seg_end], " \t");
        if (seg.len > 0) {
            // Split on `=` to find optional default.
            const eq = std.mem.indexOfScalar(u8, seg, '=');
            const pname = if (eq) |e|
                std.mem.trim(u8, seg[0..e], " \t")
            else
                seg;
            const default = if (eq) |e|
                std.mem.trim(u8, seg[e + 1 ..], " \t")
            else
                null;
            try params.append(allocator, .{
                .name = pname,
                .default = default,
            });
        }
        if (comma == null) break;
        idx = seg_end + 1;
    }

    // Find `endmacro` matching this depth-1 macro.
    var depth_m: i32 = 1;
    var m: usize = start;
    var endmacro_pos: ?usize = null;
    while (m < end) : (m += 1) {
        if (tokens[m] == .tag) {
            const t = std.mem.trim(u8, tokens[m].tag, " \t");
            if (std.mem.startsWith(u8, t, "macro ")) {
                depth_m += 1;
            } else if (std.mem.eql(u8, t, "endmacro")) {
                depth_m -= 1;
                if (depth_m == 0) {
                    endmacro_pos = m;
                    break;
                }
            }
        }
    }
    const closer = endmacro_pos orelse {
        reportParseError(source, tokenOffset(source, tokens[start - 1]), "unclosed 'macro' block (expected '{% endmacro %}' before end of input)");
        return error.ParseError;
    };
    const body = try parseNodes(allocator, source, tokens, start, closer);

    // Move params out — they were heap-allocated; transfer ownership.
    const out_params = try params.toOwnedSlice(allocator);
    return .{
        .node = .{ .macro = .{
            .name = name,
            .params = out_params,
            .body = body,
        } },
        .next = closer + 1,
    };
}

pub fn parseNodes(
    allocator: std.mem.Allocator,
    source: []const u8,
    tokens: []const Token,
    start: usize,
    end: usize,
) (Error || std.mem.Allocator.Error)![]Node {
    var nodes = std.ArrayListUnmanaged(Node).empty;
    errdefer {
        for (nodes.items) |n| {
            // Free any children we already appended.
            switch (n) {
                .if_block => |b| {
                    for (b.branches) |br| freeNodes(allocator, br.body);
                    freeNodes(allocator, b.else_branch);
                },
                .for_loop => |l| {
                    freeNodes(allocator, l.body);
                    freeNodes(allocator, l.empty_body);
                },
                .block => |b| freeNodes(allocator, b.body),
                .raw => |r| freeNodes(allocator, r),
                .macro => |m| freeNodes(allocator, m.body),
                .include, .set, .text, .variable, .extends => {},
            }
        }
        nodes.deinit(allocator);
    }

    var i: usize = start;
    while (i < end) : (i += 1) {
        const tok = tokens[i];
        switch (tok) {
            .text => try nodes.append(allocator, .{ .text = tok.text }),
            .var_expr => {
                const trimmed = std.mem.trim(u8, tok.var_expr, " \t");
                try nodes.append(allocator, .{ .variable = trimmed });
            },
            .tag => {
                const trimmed = std.mem.trim(u8, tok.tag, " \t");
                if (std.mem.startsWith(u8, trimmed, "if ")) {
                    const cond = std.mem.trim(u8, trimmed[3..], " \t");
                    const after = try parseIf(allocator, source, tokens, i + 1, end, cond);
                    try nodes.append(allocator, after.node);
                    // after.next is the position AFTER the closer (endif); the while loop's `i += 1` will then move past it.
                    i = after.next - 1;
                } else if (std.mem.startsWith(u8, trimmed, "for ")) {
                    // "for VAR in EXPR [if COND]". The optional `if COND` filter (Jinja extension) skips items where the condition is falsy.
                    const rest = trimmed[4..];
                    const in_idx = std.mem.indexOf(u8, rest, " in ") orelse {
                        // No " in " separator in the for tag — common typo is "{% for x items %}" (missing the word "in"). The caret + source line printed by reportParseError shows the offending tag verbatim, so we don't splice the tag string into the description (that would require runtime string concatenation, which Zig disallows for `++`).
                        reportParseError(source, tokenOffset(source, tok), "expected ' in ' in 'for' tag");
                        return error.ParseError;
                    };
                    const var_name = std.mem.trim(u8, rest[0..in_idx], " \t");
                    const after_in = rest[in_idx + 4 ..];
                    // Look for an optional ` if COND` suffix. We don't accept `if` as the start of an identifier (e.g. "items if foo" wouldn't match), so the search needs to be at a word boundary.
                    var iter_part: []const u8 = after_in;
                    var condition: ?[]const u8 = null;
                    if (std.mem.indexOf(u8, after_in, " if ")) |if_idx| {
                        iter_part = std.mem.trim(u8, after_in[0..if_idx], " \t");
                        condition = std.mem.trim(u8, after_in[if_idx + 4 ..], " \t");
                    } else {
                        iter_part = std.mem.trim(u8, after_in, " \t");
                    }
                    const after = try parseFor(allocator, source, tokens, i + 1, end, var_name, iter_part, condition);
                    try nodes.append(allocator, after.node);
                    i = after.next - 1;
                } else if (std.mem.startsWith(u8, trimmed, "block ")) {
                    const name = std.mem.trim(u8, trimmed[6..], " \t");
                    const after = try parseBlock(allocator, source, tokens, i + 1, end, name);
                    try nodes.append(allocator, after.node);
                    i = after.next - 1;
                } else if (std.mem.startsWith(u8, trimmed, "extends ")) {
                    const path = std.mem.trim(u8, trimmed[8..], " \t");
                    // Strip quotes if present (single or double).
                    const stripped = stripQuotes(path);
                    try nodes.append(allocator, .{ .extends = stripped });
                } else if (std.mem.eql(u8, trimmed, "raw")) {
                    const after = try parseRaw(allocator, source, tokens, i + 1, end);
                    try nodes.append(allocator, after.node);
                    i = after.next - 1;
                } else if (std.mem.startsWith(u8, trimmed, "include ")) {
                    // `include "path" [ignore missing] [with context|without context]`
                    try parseIncludeTag(allocator, trimmed, source, tok, &nodes);
                } else if (std.mem.startsWith(u8, trimmed, "set ")) {
                    // `set VAR = EXPR` (block-set `{% set VAR %}body{% endset %}` is NOT supported — Jinja 2.8+ adds it; we keep the simpler line-only form for now).
                    try parseSetTag(allocator, trimmed, source, tok, &nodes);
                } else if (std.mem.startsWith(u8, trimmed, "macro ")) {
                    // `macro NAME(P1, P2=DEFAULT, ...) ... endmacro`
                    const after = try parseMacro(allocator, source, tokens, i + 1, end, trimmed);
                    try nodes.append(allocator, after.node);
                    i = after.next - 1;
                } else {
                    // Unexpected tag at top level: `else`, `endif`, `endfor`, `endblock`, `endraw`, etc. The user either dropped the opening keyword (so the closer is dangling) or mistyped a tag name.
                    reportParseError(source, tokenOffset(source, tok), "unexpected tag at top level " ++
                        "(closer tags like 'endif' / 'endfor' / 'endblock' " ++
                        "/ 'endraw' must match a corresponding opener)");
                    return error.ParseError;
                }
            },
        }
    }

    return nodes.toOwnedSlice(allocator);
}

const ParseResult = struct {
    node: Node,
    /// Token index immediately AFTER the closer (so the caller can `i = next`).
    next: usize,
};

fn parseIf(
    allocator: std.mem.Allocator,
    source: []const u8,
    tokens: []const Token,
    start: usize,
    end: usize,
    condition: []const u8,
) (Error || std.mem.Allocator.Error)!ParseResult {
    // Walk the if/elif/else chain, building a flat branches list. Each iteration finds the next `elif`, `else`, or `endif` at depth 1; we accumulate a (condition, body) pair until we hit `else` (which closes the chain with the optional else body) or `endif` (no else).
    var branches = std.ArrayListUnmanaged(IfBranch).empty;
    errdefer {
        // On error, free the bodies we've appended so far.
        for (branches.items) |br| {
            freeNodes(allocator, br.body);
        }
        branches.deinit(allocator);
    }

    var current_cond = condition;
    var current_start: usize = start;
    var endif_pos: usize = end; // sentinel — overwritten below

    while (true) {
        const split = try findIfSplit(source, tokens, current_start, end);
        const body = try parseNodes(allocator, source, tokens, current_start, split.marker);

        // Append this branch (condition + body). The condition is a slice into the source/tokens — `copyAllStrings` will dupe it later into the allocator.
        try branches.append(allocator, .{
            .condition = current_cond,
            .body = body,
        });

        switch (split.kind) {
            .endif => {
                endif_pos = split.marker;
                break;
            },
            .else_branch => {
                // The else body is everything between `else` and its matching `endif`. The else body's body is appended BELOW the branches list, not as a branch.
                const else_body = try parseNodes(
                    allocator,
                    source,
                    tokens,
                    split.marker + 1,
                    split.endif_pos,
                );
                // Move the branches out so we don't double-free in the errdefer (we're about to return success).
                const out_branches = try branches.toOwnedSlice(allocator);
                return .{
                    .node = .{ .if_block = IfBlock{
                        .branches = out_branches,
                        .else_branch = else_body,
                    } },
                    .next = split.endif_pos + 1,
                };
            },
            .elif => {
                // Continue the loop with the elif's condition as the next branch's condition. The body of the elif runs from the token AFTER the elif tag up to the next split point.
                current_cond = split.condition;
                current_start = split.marker + 1;
                continue;
            },
        }
    }

    // Reached the `endif` (no else body).
    const out_branches = try branches.toOwnedSlice(allocator);
    return .{
        .node = .{ .if_block = IfBlock{
            .branches = out_branches,
            .else_branch = &[_]Node{},
        } },
        .next = endif_pos + 1, // skip past endif
    };
}

/// What `findIfSplit` returns at the position where the next branch transition happens. Three shapes — the parser loops on this until it sees `else_branch` or `endif`.
const IfSplitKind = enum { elif, else_branch, endif };

const IfSplit = struct {
    kind: IfSplitKind,
    /// Token index of the `elif` / `else` / `endif` tag itself.
    marker: usize,
    /// For `elif`: the trimmed condition expression (everything after `elif ` up to the next tag boundary).
    condition: []const u8 = "",
    /// For `else_branch`: the position of the matching `endif` (so the caller can parse the body between `else` and `endif`). For `endif` and `elif`, this equals `marker`.
    endif_pos: usize = 0,
};

fn findIfSplit(source: []const u8, tokens: []const Token, start: usize, end: usize) Error!IfSplit {
    var depth: i32 = 1;
    var i: usize = start;
    while (i < end) : (i += 1) {
        if (tokens[i] == .tag) {
            const t = std.mem.trim(u8, tokens[i].tag, " \t");
            if (std.mem.startsWith(u8, t, "if ")) {
                depth += 1;
            } else if (std.mem.startsWith(u8, t, "elif") and depth == 1) {
                // `elif COND` — extract the condition. The `t` slice includes the trailing whitespace the tokenizer preserved; `trim` strips it.
                const condition = if (t.len > 4)
                    std.mem.trim(u8, t[4..], " \t")
                else
                    "";
                return .{
                    .kind = .elif,
                    .marker = i,
                    .condition = condition,
                    .endif_pos = i,
                };
            } else if (std.mem.eql(u8, t, "else") and depth == 1) {
                // Found the else at depth 1. Now find the matching endif.
                const closer = findMatchingTag(tokens, i + 1, end, "endif") orelse {
                    // `{% else %}` without a closing `{% endif %}` — the body kept going past EOF.
                    reportParseError(source, tokenOffset(source, tokens[i]), "'else' with no matching 'endif' (the if-block was never closed)");
                    return error.ParseError;
                };
                return .{
                    .kind = .else_branch,
                    .marker = i,
                    .endif_pos = closer,
                };
            } else if (std.mem.eql(u8, t, "endif")) {
                depth -= 1;
                if (depth == 0) {
                    return .{ .kind = .endif, .marker = i, .endif_pos = i };
                }
            }
        }
    }
    // Reached EOF without an `endif` at depth 0. Report at the open tag's location — that's where the developer needs to add the closer. We scan back from `start - 1` (the opener is the token immediately before the call site) to find the tag; falls back to the last token we saw if we can't reconstruct it.
    const opener_offset: usize = if (start > 0 and tokens[start - 1] == .tag)
        tokenOffset(source, tokens[start - 1])
    else
        @min(start, source.len);
    reportParseError(source, opener_offset, "unclosed 'if' block (expected '{% endif %}' before end of input)");
    return error.ParseError;
}

fn parseFor(
    allocator: std.mem.Allocator,
    source: []const u8,
    tokens: []const Token,
    start: usize,
    end: usize,
    var_name: []const u8,
    iter: []const u8,
    condition: ?[]const u8,
) (Error || std.mem.Allocator.Error)!ParseResult {
    const split = try findForSplit(source, tokens, start, end);
    const body = try parseNodes(allocator, source, tokens, start, split.marker);

    var empty_body: []Node = &[_]Node{};
    const next = split.closer;

    if (split.has_empty) {
        empty_body = try parseNodes(allocator, source, tokens, split.marker + 1, split.closer);
    }
    return .{
        .node = .{ .for_loop = ForLoop{
            .var_name = var_name,
            .iterable = iter,
            .condition = condition,
            .body = body,
            .empty_body = empty_body,
        } },
        .next = next + 1,
    };
}

const ForSplit = struct {
    marker: usize,
    closer: usize,
    has_empty: bool,
};

fn findForSplit(source: []const u8, tokens: []const Token, start: usize, end: usize) Error!ForSplit {
    var depth: i32 = 1;
    var i: usize = start;
    while (i < end) : (i += 1) {
        if (tokens[i] == .tag) {
            const t = std.mem.trim(u8, tokens[i].tag, " \t");
            if (std.mem.startsWith(u8, t, "for ")) {
                depth += 1;
            } else if (std.mem.eql(u8, t, "empty") and depth == 1) {
                // Found the empty at depth 1. Find the matching endfor.
                const closer = findMatchingTag(tokens, i + 1, end, "endfor") orelse {
                    // `{% empty %}` without `{% endfor %}` — the body kept going past EOF.
                    reportParseError(source, tokenOffset(source, tokens[i]), "'empty' with no matching 'endfor' (the for-loop was never closed)");
                    return error.ParseError;
                };
                return .{ .marker = i, .closer = closer, .has_empty = true };
            } else if (std.mem.eql(u8, t, "endfor")) {
                depth -= 1;
                if (depth == 0) {
                    return .{ .marker = i, .closer = i, .has_empty = false };
                }
            }
        }
    }
    // Reached EOF without an `endfor` at depth 0. Report at the open tag's location (the token immediately before `start`).
    const opener_offset: usize = if (start > 0 and tokens[start - 1] == .tag)
        tokenOffset(source, tokens[start - 1])
    else
        @min(start, source.len);
    reportParseError(source, opener_offset, "unclosed 'for' block (expected '{% endfor %}' before end of input)");
    return error.ParseError;
}

fn parseBlock(
    allocator: std.mem.Allocator,
    source: []const u8,
    tokens: []const Token,
    start: usize,
    end: usize,
    name: []const u8,
) (Error || std.mem.Allocator.Error)!ParseResult {
    const closer = findMatchingTag(tokens, start, end, "endblock") orelse {
        // Point the diagnostic at the opener (the token just before `start`), since that's where the missing `{% endblock %}` should be added. Fall back to `start` if the opener can't be located (shouldn't happen — `parseNodes` always calls `parseBlock` with `start = opener_index + 1`).
        const opener_offset: usize = if (start > 0 and tokens[start - 1] == .tag)
            tokenOffset(source, tokens[start - 1])
        else
            @min(start, source.len);
        reportParseError(source, opener_offset, "unclosed 'block' (expected '{% endblock %}' before end of input)");
        return error.ParseError;
    };
    const body = try parseNodes(allocator, source, tokens, start, closer);
    return .{
        .node = .{ .block = Block{
            .name = name,
            .body = body,
        } },
        .next = closer + 1,
    };
}

fn parseRaw(
    allocator: std.mem.Allocator,
    source: []const u8,
    tokens: []const Token,
    start: usize,
    end: usize,
) (Error || std.mem.Allocator.Error)!ParseResult {
    const closer = findMatchingTag(tokens, start, end, "endraw") orelse {
        // Point the diagnostic at the opener (token just before `start`).
        const opener_offset: usize = if (start > 0 and tokens[start - 1] == .tag)
            tokenOffset(source, tokens[start - 1])
        else
            @min(start, source.len);
        reportParseError(source, opener_offset, "unclosed 'raw' block (expected '{% endraw %}' before end of input)");
        return error.ParseError;
    };
    // Reconstruct the original source verbatim. The tokenizer strips the `{{`, `}}`, `{%`, `%}` delimiters from each token — we put them back so the raw body matches what the user wrote exactly.
    var body = std.ArrayListUnmanaged(u8).empty;
    errdefer body.deinit(allocator);
    var i: usize = start;
    while (i < closer) : (i += 1) {
        switch (tokens[i]) {
            .text => |t| try body.appendSlice(allocator, t),
            .var_expr => |v| {
                try body.appendSlice(allocator, "{{");
                try body.appendSlice(allocator, v);
                try body.appendSlice(allocator, "}}");
            },
            .tag => |t| {
                try body.appendSlice(allocator, "{%");
                try body.appendSlice(allocator, t);
                try body.appendSlice(allocator, "%}");
            },
        }
    }
    const text = try body.toOwnedSlice(allocator);
    var nodes_slice = try allocator.alloc(Node, 1);
    nodes_slice[0] = .{ .text = text };
    return .{
        .node = .{ .raw = nodes_slice },
        .next = closer + 1,
    };
}

fn findMatchingTag(tokens: []const Token, start: usize, end: usize, closer_cmd: []const u8) ?usize {
    var depth: i32 = 1;
    var i: usize = start;
    while (i < end) : (i += 1) {
        if (tokens[i] == .tag) {
            const t = std.mem.trim(u8, tokens[i].tag, " \t");
            // When searching for the outer block's closer (e.g. "endif"), nested IFs bump the depth so their inner ENDIFs don't satisfy the outer search prematurely. Without this, an inline `{% if X %}A{% else %}B{% endif %}` inside the outer if's else branch would close the outer if early.
            if (std.mem.startsWith(u8, t, "if ") and std.mem.eql(u8, closer_cmd, "endif")) {
                depth += 1;
            }
            if (std.mem.eql(u8, t, closer_cmd)) {
                depth -= 1;
                if (depth == 0) return i;
            }
            // For raw, nested raw/endraw does NOT count (no nesting semantics). For block, nested block/endblock DO count.
            if (std.mem.startsWith(u8, t, "block ") and std.mem.eql(u8, closer_cmd, "endblock")) {
                depth += 1;
            }
        }
    }
    return null;
}

fn stripQuotes(s: []const u8) []const u8 {
    if (s.len >= 2) {
        const first = s[0];
        const last = s[s.len - 1];
        if ((first == '"' or first == '\'') and first == last) {
            return s[1 .. s.len - 1];
        }
    }
    return s;
}

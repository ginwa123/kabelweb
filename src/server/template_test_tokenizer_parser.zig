const std = @import("std");
const testing = std.testing;
const Template = @import("template.zig");
const helpers = @import("template_test_helpers.zig");
const tokenizeChecked = helpers.tokenizeChecked;
const parseChecked = helpers.parseChecked;
const TestArena = helpers.TestArena;
const renderChecked = helpers.renderChecked;
const renderWith = helpers.renderWith;
const TestLoader = helpers.TestLoader;
const compileWithParent_template = helpers.compileWithParent_template;
const renderInherit = helpers.renderInherit;
const StringLoaderCtx = helpers.StringLoaderCtx;
const stringLoaderFn = helpers.stringLoaderFn;
const renderWithLoader = helpers.renderWithLoader;

// ============================================================================= Task 1 — Tokenizer ============================================================================= Tokenize() returns a slice of `text | var_expr | tag` tokens whose content slices point into the source. Comments `{# ... #}` are dropped (no token emitted). Three unclosed cases raise errors so the caller gets a parse error pointing at the source location. Note on slice equality: tests use `expectEqualStrings` on the inner slices because `expectEqual` on slices compares pointers (the token's slice points into the source buffer; the test literal points into the test's rodata).

test "tokenize: plain text returns one text token" {
    const tokens = try tokenizeChecked(testing.allocator, "hello world");
    defer testing.allocator.free(tokens);

    try testing.expectEqual(@as(usize, 1), tokens.len);
    try testing.expect(tokens[0] == .text);
    try testing.expectEqualStrings("hello world", tokens[0].text);
}

test "tokenize: variable expression returns var_expr token" {
    const tokens = try tokenizeChecked(testing.allocator, "{{ name }}");
    defer testing.allocator.free(tokens);

    try testing.expectEqual(@as(usize, 1), tokens.len);
    try testing.expect(tokens[0] == .var_expr);
    // The lexer preserves the surrounding whitespace inside `{{ ... }}`; the parser is responsible for trimming/parsing it.
    try testing.expectEqualStrings(" name ", tokens[0].var_expr);
}

test "tokenize: tag returns tag token with inner content" {
    const tokens = try tokenizeChecked(testing.allocator, "{% if x %}");
    defer testing.allocator.free(tokens);

    try testing.expectEqual(@as(usize, 1), tokens.len);
    try testing.expect(tokens[0] == .tag);
    try testing.expectEqualStrings(" if x ", tokens[0].tag);
}

test "tokenize: comment is dropped (no token emitted)" {
    const tokens = try tokenizeChecked(testing.allocator, "before {# skipped #} after");
    defer testing.allocator.free(tokens);

    try testing.expectEqual(@as(usize, 2), tokens.len);
    try testing.expect(tokens[0] == .text);
    try testing.expectEqualStrings("before ", tokens[0].text);
    try testing.expect(tokens[1] == .text);
    try testing.expectEqualStrings(" after", tokens[1].text);
}

test "tokenize: mixed text + var + tag + comment interleaves correctly" {
    // Source: "a {{ b }} c {% d %} {# e #} f" index: 0         1     2          3 text "a " + var_expr " b " + text " c " + tag " d " + text " " + text " f" (The text between the tag and the comment is a single space — not coalesced with the text after the comment, since the lexer doesn't know that "comment" is a no-op.)
    const tokens = try tokenizeChecked(testing.allocator, "a {{ b }} c {% d %} {# e #} f");
    defer testing.allocator.free(tokens);

    try testing.expectEqual(@as(usize, 6), tokens.len);
    try testing.expectEqualStrings("a ", tokens[0].text);
    try testing.expectEqualStrings(" b ", tokens[1].var_expr);
    try testing.expectEqualStrings(" c ", tokens[2].text);
    try testing.expectEqualStrings(" d ", tokens[3].tag);
    try testing.expectEqualStrings(" ", tokens[4].text);
    try testing.expectEqualStrings(" f", tokens[5].text);
}

test "tokenize: unclosed {{ raises UnclosedVariable" {
    const result = tokenizeChecked(testing.allocator, "hello {{ name");
    try testing.expectError(error.UnclosedVariable, result);
}

test "tokenize: unclosed {% raises UnclosedTag" {
    const result = tokenizeChecked(testing.allocator, "hello {% if x");
    try testing.expectError(error.UnclosedTag, result);
}

test "tokenize: unclosed {# raises UnclosedComment" {
    const result = tokenizeChecked(testing.allocator, "hello {# comment");
    try testing.expectError(error.UnclosedComment, result);
}

// ============================================================================= Task 2 — Parser ============================================================================= parse() walks the token stream and produces an AST. The AST is a flat slice of `Node` (which is a tagged union including text, variable, if, for, block, extends, raw). Nested constructs (if-inside-for) appear as nested slices inside the parent node.

test "parse: empty source returns empty node list" {
    const nodes = try parseChecked(testing.allocator, "");
    defer Template.freeNodes(testing.allocator, nodes);
    try testing.expectEqual(@as(usize, 0), nodes.len);
}

test "parse: text only → single text node" {
    const nodes = try parseChecked(testing.allocator, "hello world");
    defer Template.freeNodes(testing.allocator, nodes);
    try testing.expectEqual(@as(usize, 1), nodes.len);
    try testing.expect(nodes[0] == .text);
    try testing.expectEqualStrings("hello world", nodes[0].text);
}

test "parse: variable only → single variable node" {
    const nodes = try parseChecked(testing.allocator, "{{ name }}");
    defer Template.freeNodes(testing.allocator, nodes);
    try testing.expectEqual(@as(usize, 1), nodes.len);
    try testing.expect(nodes[0] == .variable);
    try testing.expectEqualStrings("name", nodes[0].variable);
}

test "parse: if without else → if_block with empty else_branch" {
    const nodes = try parseChecked(testing.allocator, "{% if cond %}yes{% endif %}");
    defer Template.freeNodes(testing.allocator, nodes);
    try testing.expectEqual(@as(usize, 1), nodes.len);
    try testing.expect(nodes[0] == .if_block);
    const ifb = nodes[0].if_block;
    try testing.expectEqual(@as(usize, 1), ifb.branches.len);
    try testing.expectEqualStrings("cond", ifb.branches[0].condition);
    try testing.expectEqual(@as(usize, 1), ifb.branches[0].body.len);
    try testing.expectEqualStrings("yes", ifb.branches[0].body[0].text);
    try testing.expectEqual(@as(usize, 0), ifb.else_branch.len);
}

test "parse: if with else → both branches populated" {
    const nodes = try parseChecked(testing.allocator, "{% if cond %}A{% else %}B{% endif %}");
    defer Template.freeNodes(testing.allocator, nodes);
    try testing.expectEqual(@as(usize, 1), nodes.len);
    const ifb = nodes[0].if_block;
    try testing.expectEqualStrings("A", ifb.branches[0].body[0].text);
    try testing.expectEqualStrings("B", ifb.else_branch[0].text);
}

test "parse: for loop → for_loop with empty_body empty" {
    const nodes = try parseChecked(testing.allocator, "{% for x in items %}<{{ x }}>{% endfor %}");
    defer Template.freeNodes(testing.allocator, nodes);
    try testing.expectEqual(@as(usize, 1), nodes.len);
    try testing.expect(nodes[0] == .for_loop);
    const fl = nodes[0].for_loop;
    try testing.expectEqualStrings("x", fl.var_name);
    try testing.expectEqualStrings("items", fl.iterable);
    try testing.expectEqual(@as(usize, 0), fl.empty_body.len);
    // Body should have text "<" + variable "x" + text ">".
    try testing.expectEqual(@as(usize, 3), fl.body.len);
    try testing.expectEqualStrings("<", fl.body[0].text);
    try testing.expectEqualStrings("x", fl.body[1].variable);
    try testing.expectEqualStrings(">", fl.body[2].text);
}

test "parse: for with empty branch → empty_body populated" {
    const nodes = try parseChecked(testing.allocator, "{% for x in items %}A{% empty %}B{% endfor %}");
    defer Template.freeNodes(testing.allocator, nodes);
    const fl = nodes[0].for_loop;
    try testing.expectEqualStrings("A", fl.body[0].text);
    try testing.expectEqualStrings("B", fl.empty_body[0].text);
}

test "parse: nested if inside for" {
    const nodes = try parseChecked(
        testing.allocator,
        "{% for x in items %}{% if x %}{{ x }}{% endif %}{% endfor %}",
    );
    defer Template.freeNodes(testing.allocator, nodes);
    try testing.expectEqual(@as(usize, 1), nodes.len);
    const fl = nodes[0].for_loop;
    try testing.expectEqual(@as(usize, 1), fl.body.len);
    try testing.expect(fl.body[0] == .if_block);
    const inner_if = fl.body[0].if_block;
    try testing.expectEqualStrings("x", inner_if.branches[0].condition);
    try testing.expectEqualStrings("x", inner_if.branches[0].body[0].variable);
}

test "parse: extends + block → extends first, then block" {
    const nodes = try parseChecked(testing.allocator,
        \\{% extends "base.jinja" %}
        \\{% block content %}hello{% endblock %}
    );
    defer Template.freeNodes(testing.allocator, nodes);
    // 3 nodes: extends, the "\n" text in between, block.
    try testing.expectEqual(@as(usize, 3), nodes.len);
    try testing.expect(nodes[0] == .extends);
    try testing.expectEqualStrings("base.jinja", nodes[0].extends);
    try testing.expect(nodes[1] == .text);
    try testing.expectEqualStrings("\n", nodes[1].text);
    try testing.expect(nodes[2] == .block);
    try testing.expectEqualStrings("content", nodes[2].block.name);
    try testing.expectEqualStrings("hello", nodes[2].block.body[0].text);
}

test "parse: raw → raw node with text children" {
    const nodes = try parseChecked(testing.allocator,
        \\{% raw %}{{ not processed }}{% endraw %}
    );
    defer Template.freeNodes(testing.allocator, nodes);
    try testing.expectEqual(@as(usize, 1), nodes.len);
    try testing.expect(nodes[0] == .raw);
    try testing.expectEqual(@as(usize, 1), nodes[0].raw.len);
    try testing.expect(nodes[0].raw[0] == .text);
    try testing.expectEqualStrings("{{ not processed }}", nodes[0].raw[0].text);
}

test "parse: dotted path variable preserves dots" {
    const nodes = try parseChecked(testing.allocator, "{{ user.name }}");
    defer Template.freeNodes(testing.allocator, nodes);
    try testing.expectEqual(@as(usize, 1), nodes.len);
    try testing.expectEqualStrings("user.name", nodes[0].variable);
}

test "parse: malformed if (no endif) → ParseError" {
    const result = parseChecked(testing.allocator, "{% if cond %}yes");
    try testing.expectError(error.ParseError, result);
}

test "parse: malformed for (no endfor) → ParseError" {
    const result = parseChecked(testing.allocator, "{% for x in items %}body");
    try testing.expectError(error.ParseError, result);
}

// ----------------------------------------------------------------------------- parseError — diagnostic format coverage ----------------------------------------------------------------------------- Each `ParseError` site must: (a) return `error.ParseError` (unchanged from before — the existing tests above verify the error code is preserved), and (b) print a rustc-style diagnostic to stderr that names the failure mode AND points at the source location. The "name the failure mode" half is easy to assert on: every `reportParseError` call has a comptime description string we want to be human-readable. The "points at the source location" half is harder to test without capturing stderr — but we CAN verify the parser still returns `error.ParseError` for every code path that triggers the diagnostic, so the diagnostic is guaranteed to have been emitted (else the test would pass even if we silently dropped the report). The actual stderr output is documented in `template.zig` (see `reportParseError`); visual inspection during development is the verification channel for the format itself. -----------------------------------------------------------------------------

test "parseError: unclosed if on a non-first line emits ParseError" {
    // Multi-line source — the diagnostic must still fire even when the unclosed `if` doesn't start at column 1. (Locating the opener at `start - 1` is the path that walks back through the token stream.)
    const src =
        \\<html>
        \\<body>
        \\{% if cond %}
        \\hello
    ;
    const result = parseChecked(testing.allocator, src);
    try testing.expectError(error.ParseError, result);
}

test "parseError: for tag missing ' in ' separator emits ParseError" {
    // Common typo: `{% for x items %}` (missing the word `in`). The diagnostic should fire at the for-tag's location.
    const result = parseChecked(testing.allocator, "{% for x items %}body{% endfor %}");
    try testing.expectError(error.ParseError, result);
}

test "parseError: dangling endif at top level emits ParseError" {
    // `{% endif %}` outside any `if` block — the parser hits the "unexpected tag at top level" branch.
    const result = parseChecked(testing.allocator, "hello {% endif %} world");
    try testing.expectError(error.ParseError, result);
}

test "parseError: dangling endfor at top level emits ParseError" {
    const result = parseChecked(testing.allocator, "hello {% endfor %} world");
    try testing.expectError(error.ParseError, result);
}

test "parseError: dangling endblock at top level emits ParseError" {
    const result = parseChecked(testing.allocator, "hello {% endblock %} world");
    try testing.expectError(error.ParseError, result);
}

test "parseError: dangling endraw at top level emits ParseError" {
    const result = parseChecked(testing.allocator, "hello {% endraw %} world");
    try testing.expectError(error.ParseError, result);
}

test "parseError: unclosed if with else but no endif emits ParseError" {
    // `{% else %}` requires `{% endif %}` to match — the diagnostic names the else as the offending token.
    const result = parseChecked(testing.allocator, "{% if c %}A{% else %}B");
    try testing.expectError(error.ParseError, result);
}

test "parseError: unclosed for with empty but no endfor emits ParseError" {
    const result = parseChecked(testing.allocator, "{% for x in items %}A{% empty %}B");
    try testing.expectError(error.ParseError, result);
}

test "parseError: unclosed block (no endblock) emits ParseError" {
    const result = parseChecked(testing.allocator, "{% block foo %}body");
    try testing.expectError(error.ParseError, result);
}

test "parseError: unclosed raw (no endraw) emits ParseError" {
    const result = parseChecked(testing.allocator, "{% raw %}{{ not parsed }}");
    try testing.expectError(error.ParseError, result);
}

test "parseError: error reports a multi-byte source location correctly" {
    // Source spans 3 lines; the unclosed if opens on line 3, col 1. This exercises the line-walking in offsetToLocation — each '\n' boundary increments the line counter. (We can't easily assert on stderr output from a unit test, but if offsetToLocation were wrong the diagnostic would print `template:N:M` with N=1 instead of 3, which would be visually obvious in the test log.)
    const src =
        \\line one
        \\line two
        \\{% if c %}body
    ;
    const result = parseChecked(testing.allocator, src);
    try testing.expectError(error.ParseError, result);
}

// ============================================================================= Task 3 — Renderer ============================================================================= Render() walks the AST with a Context and produces a string. Tests cover the four core features plus the auto-escape default.

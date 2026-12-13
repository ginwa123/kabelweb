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

test "render: plain text passes through verbatim" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const out = try renderWith(arena.allocator(), "hello world", &.{});
    try testing.expectEqualStrings("hello world", out);
}

test "render: variable substitution with string value" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const out = try renderWith(arena.allocator(), "{{ name }}", &.{
        .{ .key = "name", .value = .{ .string = "World" } },
    });
    try testing.expectEqualStrings("World", out);
}

test "render: dotted path resolves nested map" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var ctx = Template.Context.init(a);
    var user = std.StringHashMap(Template.Value).init(a);
    try user.put("name", .{ .string = "Alice" });
    try ctx.put("user", .{ .map = user });

    const out = try renderChecked(a, "Hello, {{ user.name }}!", &ctx);
    try testing.expectEqualStrings("Hello, Alice!", out);
}

test "render: missing variable resolves to empty string" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const out = try renderWith(arena.allocator(), "[{{ undef }}]", &.{});
    try testing.expectEqualStrings("[]", out);
}

test "render: missing variable in arithmetic resolves to empty string" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    // Regression: aec9136 added `evaluateExpr` which fell back to `Value{ .int = 0 }` for unknown paths. That made `{{ undef + 1 }}` render as the literal string "0" (then "1" added — wait, it became 0 + 1 = 1 → rendered as "1"). Either way, it's wrong — undefined must render as empty, matching Jinja's default `Undefined` semantics. Both no-op arithmetic and a real operator are covered here.
    {
        const out = try renderWith(arena.allocator(), "[{{ undef }}]", &.{});
        try testing.expectEqualStrings("[]", out);
    }
    {
        const out = try renderWith(arena.allocator(), "[{{ undef + 1 }}]", &.{});
        try testing.expectEqualStrings("[]", out);
    }
    {
        const out = try renderWith(arena.allocator(), "[{{ undef * 2 }}]", &.{});
        try testing.expectEqualStrings("[]", out);
    }
    {
        const out = try renderWith(arena.allocator(), "[{{ -undef }}]", &.{});
        try testing.expectEqualStrings("[]", out);
    }
    {
        // Mixed: one operand defined, one not — should also be empty (any undefined operand poisons the arithmetic).
        const out = try renderWith(arena.allocator(), "{{ x + undef }}", &.{
            .{ .key = "x", .value = .{ .int = 41 } },
        });
        try testing.expectEqualStrings("", out);
    }
}

test "render: if true branch renders" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const out = try renderWith(arena.allocator(), "{% if cond %}A{% endif %}", &.{
        .{ .key = "cond", .value = .{ .bool = true } },
    });
    try testing.expectEqualStrings("A", out);
}

test "render: if false branch with else renders else" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const out = try renderWith(arena.allocator(), "{% if cond %}A{% else %}B{% endif %}", &.{
        .{ .key = "cond", .value = .{ .bool = false } },
    });
    try testing.expectEqualStrings("B", out);
}

test "render: if false without else renders empty" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const out = try renderWith(arena.allocator(), "[{% if cond %}A{% endif %}]", &.{
        .{ .key = "cond", .value = .{ .bool = false } },
    });
    try testing.expectEqualStrings("[]", out);
}

test "render: for loop iterates array" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const items = [_]Template.Value{
        .{ .string = "a" },
        .{ .string = "b" },
        .{ .string = "c" },
    };
    const out = try renderWith(arena.allocator(), "{% for x in items %}<{{ x }}>{% endfor %}", &.{
        .{ .key = "items", .value = .{ .array = &items } },
    });
    try testing.expectEqualStrings("<a><b><c>", out);
}

test "render: for empty array renders empty branch" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const items = [_]Template.Value{};
    const out = try renderWith(arena.allocator(), "{% for x in items %}A{% empty %}B{% endfor %}", &.{
        .{ .key = "items", .value = .{ .array = &items } },
    });
    try testing.expectEqualStrings("B", out);
}

test "render: nested if inside for runs per iteration" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const items = [_]Template.Value{
        .{ .bool = true },
        .{ .bool = false },
        .{ .bool = true },
    };
    const out = try renderWith(arena.allocator(), "{% for x in items %}{% if x %}Y{% else %}N{% endif %}{% endfor %}", &.{
        .{ .key = "items", .value = .{ .array = &items } },
    });
    try testing.expectEqualStrings("YNY", out);
}

test "render: {{ var }} HTML-escapes by default" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const out = try renderWith(arena.allocator(), "{{ v }}", &.{
        .{ .key = "v", .value = .{ .string = "<script>alert(1)</script>" } },
    });
    try testing.expectEqualStrings("&lt;script&gt;alert(1)&lt;/script&gt;", out);
}

test "render: {% raw %} passes through verbatim without escaping" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const out = try renderWith(arena.allocator(), "{% raw %}<b>{{ not parsed }}</b>{% endraw %}", &.{});
    try testing.expectEqualStrings("<b>{{ not parsed }}</b>", out);
}

test "render: for over non-array (missing key) renders empty branch" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const out = try renderWith(arena.allocator(), "{% for x in items %}A{% empty %}B{% endfor %}", &.{});
    try testing.expectEqualStrings("B", out);
}

test "render: index access via bracket notation" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const items = [_]Template.Value{
        .{ .string = "first" },
        .{ .string = "second" },
    };
    const out = try renderWith(arena.allocator(), "{{ items[0] }}", &.{
        .{ .key = "items", .value = .{ .array = &items } },
    });
    try testing.expectEqualStrings("first", out);
}

test "render: {{ var + int }} evaluates arithmetic" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const out = try renderWith(arena.allocator(), "{{ x + 1 }}", &.{
        .{ .key = "x", .value = .{ .int = 41 } },
    });
    try testing.expectEqualStrings("42", out);
}

test "render: {{ var - int }} evaluates subtraction" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const out = try renderWith(arena.allocator(), "{{ x - 1 }}", &.{
        .{ .key = "x", .value = .{ .int = 41 } },
    });
    try testing.expectEqualStrings("40", out);
}

test "render: {{ var * int }} and {{ var / int }} evaluate mul/div" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const mul = try renderWith(arena.allocator(), "{{ x * 3 }}", &.{
        .{ .key = "x", .value = .{ .int = 7 } },
    });
    try testing.expectEqualStrings("21", mul);

    const div = try renderWith(arena.allocator(), "{{ x / 4 }}", &.{
        .{ .key = "x", .value = .{ .int = 20 } },
    });
    try testing.expectEqualStrings("5", div);
}

test "render: arithmetic respects precedence (* before +)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    // 1 + 2 * 3 = 7, not (1 + 2) * 3 = 9
    const out = try renderWith(arena.allocator(), "{{ 1 + 2 * 3 }}", &.{});
    try testing.expectEqualStrings("7", out);
}

test "render: parentheses override precedence" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const out = try renderWith(arena.allocator(), "{{ (1 + 2) * 3 }}", &.{});
    try testing.expectEqualStrings("9", out);
}

test "render: integer literal works without any identifier" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const out = try renderWith(arena.allocator(), "{{ 42 }}", &.{});
    try testing.expectEqualStrings("42", out);
}

test "render: nested {{ if }} inside else branch finds the correct closer" {
    // Regression test: prior findMatchingTag counted inner ENDIFs as outer closers when the else branch contained inline {{ if X }}...{{ endif }}. After the fix, the AST is built correctly with two separate if/else blocks nested in the outer.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const out = try renderWith(
        arena.allocator(),
        "{% if x %}OUTER-A{% else %}OUTER-B{% if y %}INNER{% endif %}END-B{% endif %}",
        &.{
            .{ .key = "x", .value = .{ .bool = false } },
            .{ .key = "y", .value = .{ .bool = true } },
        },
    );
    try testing.expectEqualStrings("OUTER-BINNEREND-B", out);
}

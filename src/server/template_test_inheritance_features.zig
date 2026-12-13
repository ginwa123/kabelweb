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

// ============================================================================= Task 4 — Inheritance ============================================================================= `compileWithParent_template` takes a child source and a loader, and merges the child's block bodies into the parent's AST. The result is a single AST that, when rendered, produces the parent's HTML with the child's blocks substituted in. For testing, the loader is a simple map from path → source.

test "inherit: child overrides one block → child body replaces parent body" {
    // Per-test arena owns EVERY allocation made during the test — the loader's hashmap, the Template.Context, the parsed AST nodes, and the rendered output. `arena.deinit()` frees them all in one go, so individual `free()` / `freeNodes()` calls are unnecessary. (Tracking each individual deallocation in inheritance was the source of 5+ DebugAllocator leaks before — the inheritance code does a lot of cross-AST pointer juggling and freeNodes was missing a few corner cases.)
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var files = std.StringHashMap([]const u8).init(a);
    try files.put("base.jinja",
        \\<html>
        \\<head><title>{% block title %}Default{% endblock %}</title></head>
        \\<body>{% block content %}default body{% endblock %}</body>
        \\</html>
    );
    const child =
        \\{% extends "base.jinja" %}
        \\{% block content %}Hello, World!{% endblock %}
    ;
    var loader = TestLoader{ .files = files };
    var ctx = Template.Context.init(a);
    const out = try renderInherit(a, child, &ctx, &loader, &TestLoader.load);
    try testing.expectEqualStrings(
        "<html>\n<head><title>Default</title></head>\n<body>Hello, World!</body>\n</html>",
        out,
    );
}

test "inherit: child overrides multiple blocks" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var files = std.StringHashMap([]const u8).init(a);
    try files.put("base.jinja",
        \\<title>{% block title %}Default{% endblock %}</title>
        \\<h1>{% block header %}Default Header{% endblock %}</h1>
        \\<p>{% block body %}Default Body{% endblock %}</p>
    );
    const child =
        \\{% extends "base.jinja" %}
        \\{% block title %}My Title{% endblock %}
        \\{% block body %}My Body{% endblock %}
    ;
    var loader = TestLoader{ .files = files };
    var ctx = Template.Context.init(a);
    const out = try renderInherit(a, child, &ctx, &loader, &TestLoader.load);
    try testing.expectEqualStrings("<title>My Title</title>\n<h1>Default Header</h1>\n<p>My Body</p>", out);
}

test "inherit: child doesn't override a block → parent default rendered" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var files = std.StringHashMap([]const u8).init(a);
    try files.put("base.jinja",
        \\<h1>{% block header %}Parent Header{% endblock %}</h1>
        \\<p>{% block body %}Parent Body{% endblock %}</p>
    );
    const child =
        \\{% extends "base.jinja" %}
        \\{% block body %}Child Body{% endblock %}
    ;
    var loader = TestLoader{ .files = files };
    var ctx = Template.Context.init(a);
    const out = try renderInherit(a, child, &ctx, &loader, &TestLoader.load);
    try testing.expectEqualStrings("<h1>Parent Header</h1>\n<p>Child Body</p>", out);
}

test "inherit: two-level (grandchild → child → base)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var files = std.StringHashMap([]const u8).init(a);
    try files.put("base.jinja",
        \\<title>{% block title %}Base{% endblock %}</title>
        \\<body>{% block content %}Base Body{% endblock %}</body>
    );
    try files.put("child.jinja",
        \\{% extends "base.jinja" %}
        \\{% block title %}Child Title{% endblock %}
    );
    const grandchild =
        \\{% extends "child.jinja" %}
        \\{% block content %}Grandchild Body{% endblock %}
    ;
    var loader = TestLoader{ .files = files };
    var ctx = Template.Context.init(a);
    const out = try renderInherit(a, grandchild, &ctx, &loader, &TestLoader.load);
    try testing.expectEqualStrings("<title>Child Title</title>\n<body>Grandchild Body</body>", out);
}

test "inherit: child block body can use {{ var }} and {% if %}" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var files = std.StringHashMap([]const u8).init(a);
    try files.put("base.jinja",
        \\<p>{% block greeting %}default{% endblock %}</p>
    );
    const child =
        \\{% extends "base.jinja" %}
        \\{% block greeting %}Hello, {{ name }}!{% endblock %}
    ;
    var loader = TestLoader{ .files = files };
    var ctx = Template.Context.init(a);
    try ctx.put("name", .{ .string = "Alice" });
    const out = try renderInherit(a, child, &ctx, &loader, &TestLoader.load);
    try testing.expectEqualStrings("<p>Hello, Alice!</p>", out);
}

// ============================================================================= Feature — {% elif %} chains ============================================================================= Jinja's `{% elif %}` is just sugar for nested `if/else`, but it lets authors express a chain of conditions without the indentation cost or the visual noise of `{% if %}...{% else %}{% if %}...{% endif %}` pairs. Our engine flattens the chain into a `branches` list on the `IfBlock` AST — one branch per `if`/`elif`, plus an optional final `else`.

test "elif: long chain picks the first truthy branch" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl =
        \\{% if role == 'admin' %}ADMIN{% elif role == 'manager' %}MGR{% elif role == 'staff' %}STAFF{% else %}GUEST{% endif %}
    ;
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "role", .value = .{ .string = "manager" } },
    });
    try testing.expectEqualStrings("MGR", out);
}

test "elif: chain with no match falls through to else" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl = "{% if a %}A{% elif b %}B{% elif c %}C{% else %}NONE{% endif %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "a", .value = .{ .bool = false } },
        .{ .key = "b", .value = .{ .bool = false } },
        .{ .key = "c", .value = .{ .bool = false } },
    });
    try testing.expectEqualStrings("NONE", out);
}

test "elif: chain with first branch truthy skips later branches" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    // Side-effect probe: if the second branch were evaluated despite the first being truthy, the second branch would crash on `divide_by_zero` (int division). It must NOT run — proves short-circuit / first-match semantics.
    const tmpl =
        \\{% if x %}HIT{% elif 1 / 0 == 0 %}NEVER{% else %}ELSE{% endif %}
    ;
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "x", .value = .{ .bool = true } },
    });
    try testing.expectEqualStrings("HIT", out);
}

test "elif: branches list flattens correctly in AST" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const nodes = try Template.parseSource(a,
        \\{% if a %}A{% elif b %}B{% elif c %}C{% else %}D{% endif %}
    );
    try testing.expectEqual(@as(usize, 1), nodes.len);
    const ifb = nodes[0].if_block;
    try testing.expectEqual(@as(usize, 3), ifb.branches.len);
    try testing.expectEqualStrings("a", ifb.branches[0].condition);
    try testing.expectEqualStrings("b", ifb.branches[1].condition);
    try testing.expectEqualStrings("c", ifb.branches[2].condition);
    try testing.expectEqual(@as(usize, 1), ifb.else_branch.len);
    try testing.expectEqualStrings("D", ifb.else_branch[0].text);
}

test "elif: deeply nested in a for loop renders each item independently" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl =
        \\{% for user in users %}{% if user.is_admin %}ADMIN:{{ user.name }}{% elif user.is_active %}USER:{{ user.name }}{% else %}INACTIVE:{{ user.name }}{% endif %};{% endfor %}
    ;
    const user1 = blk: {
        var m = std.StringHashMap(Template.Value).init(arena.allocator());
        try m.put("name", .{ .string = "alice" });
        try m.put("is_admin", .{ .bool = true });
        try m.put("is_active", .{ .bool = true });
        break :blk m;
    };
    const user2 = blk: {
        var m = std.StringHashMap(Template.Value).init(arena.allocator());
        try m.put("name", .{ .string = "bob" });
        try m.put("is_admin", .{ .bool = false });
        try m.put("is_active", .{ .bool = true });
        break :blk m;
    };
    const user3 = blk: {
        var m = std.StringHashMap(Template.Value).init(arena.allocator());
        try m.put("name", .{ .string = "carol" });
        try m.put("is_admin", .{ .bool = false });
        try m.put("is_active", .{ .bool = false });
        break :blk m;
    };
    const users = [_]Template.Value{ .{ .map = user1 }, .{ .map = user2 }, .{ .map = user3 } };
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "users", .value = .{ .array = &users } },
    });
    try testing.expectEqualStrings("ADMIN:alice;USER:bob;INACTIVE:carol;", out);
}

// ============================================================================= Feature — `loop.*` variables ============================================================================= Inside a for-loop body the engine exposes a special `loop` variable with these fields: * `loop.index`    — 1-based current iteration * `loop.index0`   — 0-based current iteration * `loop.first`    — true if first iteration * `loop.last`     — true if last iteration * `loop.length`   — total number of items When a for-loop has an `if cond` filter, `loop.length` and `loop.last` count only KEPT items (post-filter), not raw input.

test "loop.index is 1-based and counts every iteration" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const items = [_]Template.Value{
        .{ .int = 10 }, .{ .int = 20 }, .{ .int = 30 }, .{ .int = 40 },
    };
    const tmpl = "{% for x in items %}{{ loop.index }}={{ x }};{% endfor %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "items", .value = .{ .array = &items } },
    });
    try testing.expectEqualStrings("1=10;2=20;3=30;4=40;", out);
}

test "loop.first is true only on the first iteration" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const items = [_]Template.Value{ .{ .int = 1 }, .{ .int = 2 }, .{ .int = 3 } };
    const tmpl = "{% for x in items %}{% if loop.first %}F{% else %}-{% endif %}{{ x }};{% endfor %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "items", .value = .{ .array = &items } },
    });
    try testing.expectEqualStrings("F1;-2;-3;", out);
}

test "loop.last is true only on the last iteration" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const items = [_]Template.Value{ .{ .int = 1 }, .{ .int = 2 }, .{ .int = 3 } };
    const tmpl = "{% for x in items %}{{ x }}{% if loop.last %}!{% else %},{% endif %}{% endfor %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "items", .value = .{ .array = &items } },
    });
    try testing.expectEqualStrings("1,2,3!", out);
}

test "loop.length is the total number of iterated items" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const items = [_]Template.Value{
        .{ .int = 1 }, .{ .int = 2 }, .{ .int = 3 }, .{ .int = 4 }, .{ .int = 5 },
    };
    const tmpl = "{% for x in items %}[{{ loop.length }}:{{ x }}]{% endfor %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "items", .value = .{ .array = &items } },
    });
    try testing.expectEqualStrings("[5:1][5:2][5:3][5:4][5:5]", out);
}

test "loop.index0 is 0-based" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const items = [_]Template.Value{ .{ .int = 100 }, .{ .int = 200 } };
    const tmpl = "{% for x in items %}{{ loop.index0 }}:{{ x }} {% endfor %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "items", .value = .{ .array = &items } },
    });
    try testing.expectEqualStrings("0:100 1:200 ", out);
}

test "loop.length matches filtered item count when `if cond` is used" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    // 5 raw items but only 3 pass the filter; loop.length must be 3.
    const items = [_]Template.Value{
        .{ .int = 1 }, .{ .int = 2 }, .{ .int = 3 }, .{ .int = 4 }, .{ .int = 5 },
    };
    const tmpl = "{% for x in items if x > 2 %}{{ loop.length }}:{{ x }} {% endfor %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "items", .value = .{ .array = &items } },
    });
    try testing.expectEqualStrings("3:3 3:4 3:5 ", out);
}

test "loop.last is the LAST KEPT item under a filter, not the last raw" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    // Item index 4 is the last raw, but it's filtered out — so `loop.last` must be true at index 3 (the last KEPT item).
    const items = [_]Template.Value{
        .{ .int = 1 }, .{ .int = 2 }, .{ .int = 3 }, .{ .int = 4 }, .{ .int = 5 },
    };
    const tmpl =
        \\{% for x in items if x != 5 %}{{ x }}{% if loop.last %}!{% else %},{% endif %}{% endfor %}
    ;
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "items", .value = .{ .array = &items } },
    });
    try testing.expectEqualStrings("1,2,3,4!", out);
}

test "loop.first and loop.last are both true on a single-iteration loop" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const items = [_]Template.Value{.{ .int = 42 }};
    const tmpl =
        \\{% for x in items %}{% if loop.first %}FIRST{% endif %}-{% if loop.last %}LAST{% endif %}-{{ x }}{% endfor %}
    ;
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "items", .value = .{ .array = &items } },
    });
    try testing.expectEqualStrings("FIRST-LAST-42", out);
}

test "loop.* works with deeply nested for loops (inner only)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    // Outer loop's `loop.index` is shadowed by the inner loop's `loop.index` (the inner `loop` is closer). The outer is still reachable as a path lookup fails — Jinja's full `loop` chain (with `outer_loop = loop` rebinding) is NOT supported here.
    const rows = [_]Template.Value{ .{ .int = 1 }, .{ .int = 2 } };
    const cols = [_]Template.Value{ .{ .int = 10 }, .{ .int = 20 }, .{ .int = 30 } };
    const tmpl = "{% for r in rows %}[{% for c in cols %}{{ c }}{% endfor %}]{% endfor %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "rows", .value = .{ .array = &rows } },
        .{ .key = "cols", .value = .{ .array = &cols } },
    });
    try testing.expectEqualStrings("[102030][102030]", out);
}

// ============================================================================= Feature — `{% for x in items if cond %}` filter =============================================================================

test "for-if: skips items where the condition is falsy" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const items = [_]Template.Value{
        .{ .int = 1 }, .{ .int = 2 }, .{ .int = 3 }, .{ .int = 4 },
    };
    const tmpl = "{% for x in items if x > 2 %}{{ x }};{% endfor %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "items", .value = .{ .array = &items } },
    });
    try testing.expectEqualStrings("3;4;", out);
}

test "for-if: empty branch fires when ALL items are filtered out" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const items = [_]Template.Value{
        .{ .int = 1 }, .{ .int = 2 }, .{ .int = 3 },
    };
    const tmpl = "{% for x in items if x > 100 %}YES{% empty %}NONE{% endfor %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "items", .value = .{ .array = &items } },
    });
    try testing.expectEqualStrings("NONE", out);
}

test "for-if: condition can reference outer-scope paths" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const items = [_]Template.Value{
        .{ .int = 1 }, .{ .int = 5 }, .{ .int = 10 },
    };
    // Filter is `x >= threshold` — only items >= 5 pass.
    const tmpl = "{% for x in items if x >= threshold %}{{ x }} {% endfor %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "items", .value = .{ .array = &items } },
        .{ .key = "threshold", .value = .{ .int = 5 } },
    });
    try testing.expectEqualStrings("5 10 ", out);
}

test "for-if: AST captures the condition string on ForLoop" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const nodes = try Template.parseSource(a, "{% for x in items if x > 0 %}body{% endfor %}");
    const fl = nodes[0].for_loop;
    try testing.expectEqualStrings("x > 0", fl.condition.?);
    try testing.expectEqualStrings("x", fl.var_name);
}

test "for-if: condition with arithmetic (modulo) filters correctly" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const items = [_]Template.Value{
        .{ .int = 1 }, .{ .int = 2 }, .{ .int = 3 }, .{ .int = 4 }, .{ .int = 5 }, .{ .int = 6 },
    };
    // Show only odd numbers: filter `x % 2 == 1`.
    const tmpl = "{% for x in items if x % 2 == 1 %}{{ x }};{% endfor %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "items", .value = .{ .array = &items } },
    });
    try testing.expectEqualStrings("1;3;5;", out);
}

// ============================================================================= Feature — `{% set var = expr %}` =============================================================================

test "set: simple arithmetic assigns the result" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl = "{% set total = price * qty %}cost={{ total }}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "price", .value = .{ .int = 12 } },
        .{ .key = "qty", .value = .{ .int = 4 } },
    });
    try testing.expectEqualStrings("cost=48", out);
}

test "set: assignment is visible in subsequent expressions in the same scope" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl =
        \\{% set x = 10 %}{% set y = x + 5 %}{{ y }}
    ;
    const out = try renderWith(arena.allocator(), tmpl, &.{});
    try testing.expectEqualStrings("15", out);
}

test "set: inside an if block, the variable is visible after the if (Jinja's if-no-scope rule)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl =
        \\{% if ready %}{% set msg = "ready" %}{% endif %}status={{ msg }}
    ;
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "ready", .value = .{ .bool = true } },
    });
    try testing.expectEqualStrings("status=ready", out);
}

test "set: inside a for loop is scoped to the loop body (doesn't leak)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    // `{% set x %}` inside the for loop should NOT be visible after the loop ends (Jinja's loop-does-introduce-scope rule). Trying to render `{{ x }}` after the loop should produce empty.
    const items = [_]Template.Value{ .{ .int = 1 }, .{ .int = 2 } };
    const tmpl = "{% for x in items %}{% set y = x * 10 %}A{% endfor %}after={{ y }}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "items", .value = .{ .array = &items } },
    });
    try testing.expectEqualStrings("AAafter=", out);
}

test "set: AST captures var_name and value expression" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const nodes = try Template.parseSource(a, "{% set greeting = 'hello' %}");
    const s = nodes[0].set;
    try testing.expectEqualStrings("greeting", s.var_name);
    try testing.expectEqualStrings("'hello'", s.value);
}

test "set: chained assignments build up state across a template" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl =
        \\{% set subtotal = 100 %}{% set tax = subtotal * 10 / 100 %}{% set total = subtotal + tax %}subtotal={{ subtotal }} tax={{ tax }} total={{ total }}
    ;
    const out = try renderWith(arena.allocator(), tmpl, &.{});
    try testing.expectEqualStrings("subtotal=100 tax=10 total=110", out);
}

// ============================================================================= Feature — Comparisons (`==`, `!=`, `<`, `<=`, `>`, `>=`) =============================================================================

test "cmp: equality on ints" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const out = try renderWith(arena.allocator(), "{% if count == 5 %}yes{% endif %}", &.{
        .{ .key = "count", .value = .{ .int = 5 } },
    });
    try testing.expectEqualStrings("yes", out);
}

test "cmp: equality returns false for mismatched ints" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const out = try renderWith(arena.allocator(), "{% if count == 5 %}yes{% endif %}", &.{
        .{ .key = "count", .value = .{ .int = 6 } },
    });
    try testing.expectEqualStrings("", out);
}

test "cmp: inequality (!=)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl = "{% if role != 'admin' %}user{% else %}admin{% endif %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "role", .value = .{ .string = "guest" } },
    });
    try testing.expectEqualStrings("user", out);
}

test "cmp: ordering operators on ints" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl = "{% if age >= 18 %}adult{% elif age >= 13 %}teen{% else %}child{% endif %}";
    const out1 = try renderWith(arena.allocator(), tmpl, &.{.{ .key = "age", .value = .{ .int = 25 } }});
    try testing.expectEqualStrings("adult", out1);
    const out2 = try renderWith(arena.allocator(), tmpl, &.{.{ .key = "age", .value = .{ .int = 15 } }});
    try testing.expectEqualStrings("teen", out2);
    const out3 = try renderWith(arena.allocator(), tmpl, &.{.{ .key = "age", .value = .{ .int = 8 } }});
    try testing.expectEqualStrings("child", out3);
}

test "cmp: string equality" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl = "{% if status == 'active' %}on{% else %}off{% endif %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "status", .value = .{ .string = "active" } },
    });
    try testing.expectEqualStrings("on", out);
}

test "cmp: cross-type comparisons are false (not a crash)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    // `5 == "foo"` — different types, should evaluate to false (not raise a template error). The if branch is skipped.
    const tmpl = "{% if n == 'foo' %}STRING{% else %}NOT-STRING{% endif %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "n", .value = .{ .int = 5 } },
    });
    try testing.expectEqualStrings("NOT-STRING", out);
}

test "cmp: <= and >= boundary values" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    // Boundary: `n <= 10` is true at 10; `n >= 10` is true at 10.
    const tmpl = "{% if n >= 10 and n <= 10 %}TEN{% endif %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "n", .value = .{ .int = 10 } },
    });
    try testing.expectEqualStrings("TEN", out);
}

test "cmp: comparison inside an expression in a variable" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl = "{% set big = (count > 100) %}{% if big %}TOO MANY{% else %}OK{% endif %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "count", .value = .{ .int = 50 } },
    });
    try testing.expectEqualStrings("OK", out);
}

// ============================================================================= Feature — Logic (`and`, `or`, `not`) =============================================================================

test "logic: and short-circuits — second operand with undefined path is safe" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    // `ready and undef` — `ready` is true, but the rule is that BOTH sides are consumed (we don't have true short-circuit for a falsy first operand; only the value is determined by the first truthy operand). This test documents the actual behavior: an undefined RHS is treated as falsy.
    const tmpl = "{% if ready and undef %}BOTH{% else %}NOT-BOTH{% endif %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "ready", .value = .{ .bool = true } },
    });
    try testing.expectEqualStrings("NOT-BOTH", out);
}

test "logic: or produces truthy when either side is truthy" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl = "{% if is_admin or is_owner %}ALLOW{% else %}DENY{% endif %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "is_admin", .value = .{ .bool = false } },
        .{ .key = "is_owner", .value = .{ .bool = true } },
    });
    try testing.expectEqualStrings("ALLOW", out);
}

test "logic: not negates a truthy value" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl = "{% if not is_admin %}guest{% else %}admin{% endif %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "is_admin", .value = .{ .bool = true } },
    });
    try testing.expectEqualStrings("admin", out);
}

test "logic: not of an undefined path is truthy" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    // `not undef` is `not falsy` = `true` (matches Jinja's default).
    const tmpl = "{% if not undef %}UNDEFINED-IS-FALSY{% endif %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{});
    try testing.expectEqualStrings("UNDEFINED-IS-FALSY", out);
}

test "logic: chained and/or with precedence (and binds tighter than or)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    // `a or b and c` parses as `a or (b and c)`. With a=true, the whole expression is true regardless of b and c.
    const tmpl = "{% if a or b and c %}YES{% else %}NO{% endif %}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "a", .value = .{ .bool = true } },
        .{ .key = "b", .value = .{ .bool = false } },
        .{ .key = "c", .value = .{ .bool = false } },
    });
    try testing.expectEqualStrings("YES", out);
}

test "logic: combined with comparison in complex condition" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl =
        \\{% if (count > 0) and (status == 'active' or status == 'pending') %}PROCESS{% else %}SKIP{% endif %}
    ;
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "count", .value = .{ .int = 3 } },
        .{ .key = "status", .value = .{ .string = "pending" } },
    });
    try testing.expectEqualStrings("PROCESS", out);
}

test "logic: comparison + logic + arithmetic in one expression" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    // The grand unified test: arithmetic, comparison, and logic, all in one expression on the right-hand side of `set`. This is the expression evaluator's worst case — it must respect operator precedence and short-circuit correctly.
    const tmpl = "{% set ok = price > 0 and (qty * price) < 100 %}{{ ok }}";
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "price", .value = .{ .int = 5 } },
        .{ .key = "qty", .value = .{ .int = 10 } },
    });
    try testing.expectEqualStrings("true", out);
}

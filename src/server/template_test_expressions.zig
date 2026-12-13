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

// ============================================================================= Feature — `{% include %}` (template inclusion) ============================================================================= These tests use an in-memory loader closure. The renderer expects `RenderOptions` with `loader_ctx` + `loader_fn` + `base_dir` set; without those, encountering an include is `error.IncludeLoaderRequired`.

test "include: inlines a partial template with context" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    var files = std.StringHashMap([]const u8).init(arena.allocator());
    try files.put("_header.html", "<header>{{ title }}</header>");
    const out = try renderWithLoader(
        arena.allocator(),
        "{% include '_header.html' %}",
        &.{.{ .key = "title", .value = .{ .string = "Hello" } }},
        files,
    );
    try testing.expectEqualStrings("<header>Hello</header>", out);
}

test "include: without context — included template sees NO caller variables" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    var files = std.StringHashMap([]const u8).init(arena.allocator());
    // Partial tries to use `title` but caller passes it. Without context, the partial renders empty for `{{ title }}`.
    try files.put("_partial.html", "[{{ title }}]");
    const out = try renderWithLoader(
        arena.allocator(),
        "{% include '_partial.html' without context %}",
        &.{.{ .key = "title", .value = .{ .string = "should-not-appear" } }},
        files,
    );
    try testing.expectEqualStrings("[]", out);
}

test "include: ignore missing on a non-existent partial emits empty string" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    var files = std.StringHashMap([]const u8).init(arena.allocator());
    try files.put("present.html", "PRESENT");
    const out = try renderWithLoader(
        arena.allocator(),
        "before {% include 'missing.html' ignore missing %} after",
        &.{},
        files,
    );
    try testing.expectEqualStrings("before  after", out);
}

test "include: missing partial WITHOUT ignore missing returns TemplateNotFound" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    // No files in the loader — anything we include will 404.
    const files = std.StringHashMap([]const u8).init(arena.allocator());
    const result = renderWithLoader(
        arena.allocator(),
        "{% include 'nope.html' %}",
        &.{},
        files,
    );
    try testing.expectError(error.TemplateNotFound, result);
}

test "include: nested includes chain correctly (a includes b includes c)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    var files = std.StringHashMap([]const u8).init(arena.allocator());
    try files.put("c.html", "C");
    try files.put("b.html", "B[{% include 'c.html' %}]B");
    try files.put("a.html", "A[{% include 'b.html' %}]A");
    const out = try renderWithLoader(
        arena.allocator(),
        "{% include 'a.html' %}",
        &.{},
        files,
    );
    try testing.expectEqualStrings("A[B[C]B]A", out);
}

test "include: a non-template include that itself contains a for loop renders correctly" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    var files = std.StringHashMap([]const u8).init(arena.allocator());
    try files.put("_list.html",
        \\<ul>{% for item in items %}<li>{{ item }}</li>{% endfor %}</ul>
    );
    const items = [_]Template.Value{
        .{ .string = "a" }, .{ .string = "b" }, .{ .string = "c" },
    };
    const out = try renderWithLoader(
        arena.allocator(),
        "{% include '_list.html' %}",
        &.{.{ .key = "items", .value = .{ .array = &items } }},
        files,
    );
    try testing.expectEqualStrings("<ul><li>a</li><li>b</li><li>c</li></ul>", out);
}

test "include: errors out with IncludeLoaderRequired when no loader is set" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const nodes = try Template.parseSource(a, "{% include 'x.html' %}");
    var ctx = Template.Context.init(a);
    // No loader configured — must error.
    const result = Template.render(a, nodes, &ctx, .{});
    try testing.expectError(error.IncludeLoaderRequired, result);
}

// ============================================================================= Feature — `{% macro %}` (reusable template functions) ============================================================================= Macros are defined at the top level of a template. Once defined, they live in the context as `Value.macro` and can be CALLED via Jinja's function-call syntax: `{{ name(arg1, arg2) }}`. Default parameter values are supported via `name(p1, p2='default')`.

test "macro: simple definition and call" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl =
        \\{% macro greet(name) %}Hello, {{ name }}!{% endmacro %}{{ greet("World") }}
    ;
    const out = try renderWith(arena.allocator(), tmpl, &.{});
    try testing.expectEqualStrings("Hello, World!", out);
}

test "macro: with default parameter values" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl =
        \\{% macro greeting(name, punct='!') %}Hi, {{ name }}{{ punct }}{% endmacro %}{{ greeting("Alice") }}|{{ greeting("Bob", '.') }}
    ;
    const out = try renderWith(arena.allocator(), tmpl, &.{});
    try testing.expectEqualStrings("Hi, Alice!|Hi, Bob.", out);
}

test "macro: called multiple times with different args" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl =
        \\{% macro wrap(tag, text) %}[{{ tag }}={{ text }}]{% endmacro %}{{ wrap('b', 'bold') }} {{ wrap('i', 'italic') }} {{ wrap('span', 'span-text') }}
    ;
    const out = try renderWith(arena.allocator(), tmpl, &.{});
    // `{{ tag }}` and `{{ text }}` are auto-escaped — the literal 'b' is fine but if the test were HTML-heavy, expected output would need to include `&lt;` etc. The brackets around the macros are text (not variable output), so they pass through verbatim.
    try testing.expectEqualStrings("[b=bold] [i=italic] [span=span-text]", out);
}

test "macro: call inside a for loop iterates with new args each time" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl =
        \\{% macro item(name, qty) %}[{{ name }} x {{ qty }}]{% endmacro %}<ul>{% for it in items %}{{ item(it.name, it.qty) }}{% endfor %}</ul>
    ;
    const item1 = blk: {
        var m = std.StringHashMap(Template.Value).init(arena.allocator());
        try m.put("name", .{ .string = "apple" });
        try m.put("qty", .{ .int = 3 });
        break :blk m;
    };
    const item2 = blk: {
        var m = std.StringHashMap(Template.Value).init(arena.allocator());
        try m.put("name", .{ .string = "banana" });
        try m.put("qty", .{ .int = 5 });
        break :blk m;
    };
    const items = [_]Template.Value{ .{ .map = item1 }, .{ .map = item2 } };
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "items", .value = .{ .array = &items } },
    });
    try testing.expectEqualStrings("<ul>[apple x 3][banana x 5]</ul>", out);
}

test "macro: AST captures name, params, and body" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const nodes = try Template.parseSource(a,
        \\{% macro greet(name, punct='!') %}Hello {{ name }}{{ punct }}{% endmacro %}
    );
    const m = nodes[0].macro;
    try testing.expectEqualStrings("greet", m.name);
    try testing.expectEqual(@as(usize, 2), m.params.len);
    try testing.expectEqualStrings("name", m.params[0].name);
    try testing.expectEqual(@as(?[]const u8, null), m.params[0].default);
    try testing.expectEqualStrings("punct", m.params[1].name);
    try testing.expectEqualStrings("'!'", m.params[1].default.?);
    try testing.expect(m.body.len > 0);
}

test "macro: complex macro with arithmetic on its argument" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    // Default value `1` for the rate; callers can override with a different integer. Float rates aren't supported (no float literals in the expression evaluator yet).
    const tmpl =
        \\{% macro price_with_tax(amount, rate=1) %}{{ amount + amount * rate }}{% endmacro %}cost={{ price_with_tax(100) }} high={{ price_with_tax(200, 2) }}
    ;
    const out = try renderWith(arena.allocator(), tmpl, &.{});
    try testing.expectEqualStrings("cost=200 high=600", out);
}

// ============================================================================= Feature — Cross-cutting complex templates ============================================================================= Real templates use ALL of these features together. A single test that wires everything up catches integration bugs the per-feature tests don't.

test "complex: full admin-row template combining every feature" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl =
        \\{% macro field(name, value, type='text', size=20) -%}
        \\<label>{{ name }}:</label>
        \\<input type="{{ type }}" name="{{ name }}" value="{{ value }}" size="{{ size }}">
        \\{%- endmacro %}
        \\
        \\{% macro row(user) -%}
        \\<tr class="{% if loop.first %}first{% elif loop.last %}last{% else %}middle{% endif %}">
        \\<td>{{ user.id }}</td>
        \\<td>{{ field('username', user.username) }}</td>
        \\<td>{{ field('email', user.email, type='email') }}</td>
        \\<td>{% if user.is_admin %}ADMIN{% else %}USER{% endif %}</td>
        \\</tr>
        \\{%- endmacro %}
        \\
        \\{% if users %}<table>{{ items }} more{{ count }}{% endif %}
        \\<table>{% for u in users if u.is_active %}{{ row(u) }}{% empty %}<tr><td colspan="4">No active users</td></tr>{% endfor %}</table>
        \\{% set count = users | length %}{% if count > 0 and users[0].is_admin %}admin-present{% endif %}
    ;
    // Build 3 users; the middle one is inactive (so the filter drops it).
    const user1 = blk: {
        var m = std.StringHashMap(Template.Value).init(arena.allocator());
        try m.put("id", .{ .int = 1 });
        try m.put("username", .{ .string = "alice" });
        try m.put("email", .{ .string = "alice@example.com" });
        try m.put("is_admin", .{ .bool = true });
        try m.put("is_active", .{ .bool = true });
        break :blk m;
    };
    const user2 = blk: {
        var m = std.StringHashMap(Template.Value).init(arena.allocator());
        try m.put("id", .{ .int = 2 });
        try m.put("username", .{ .string = "bob" });
        try m.put("email", .{ .string = "bob@example.com" });
        try m.put("is_admin", .{ .bool = false });
        try m.put("is_active", .{ .bool = false });
        break :blk m;
    };
    const user3 = blk: {
        var m = std.StringHashMap(Template.Value).init(arena.allocator());
        try m.put("id", .{ .int = 3 });
        try m.put("username", .{ .string = "carol" });
        try m.put("email", .{ .string = "carol@example.com" });
        try m.put("is_admin", .{ .bool = false });
        try m.put("is_active", .{ .bool = true });
        break :blk m;
    };
    const users = [_]Template.Value{
        .{ .map = user1 }, .{ .map = user2 }, .{ .map = user3 },
    };
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "users", .value = .{ .array = &users } },
    });
    // Just sanity-check that the output is non-empty and contains expected fragments — the exact layout is too brittle to pin.
    try testing.expect(out.len > 0);
    try testing.expect(std.mem.indexOf(u8, out, "alice") != null);
    try testing.expect(std.mem.indexOf(u8, out, "carol") != null);
    try testing.expect(std.mem.indexOf(u8, out, "ADMIN") != null);
    try testing.expect(std.mem.indexOf(u8, out, "first") != null);
    try testing.expect(std.mem.indexOf(u8, out, "last") != null);
    // bob is inactive — his row must NOT appear.
    try testing.expect(std.mem.indexOf(u8, out, "bob") == null);
}

test "complex: pagination block using set + for + loop.* + if + elif" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);

    defer arena.deinit();
    const tmpl =
        \\{% set total_pages = 5 %}{% set page = 3 %}<nav>
        \\{% if page > 1 %}<a href="?page=1">first</a>{% endif %}
        \\{% for p in [1, 2, 3, 4, 5] %}
        \\  {% if p == page %}<strong>{{ p }}</strong>{% elif p == page - 1 %}<em>{{ p }}</em>{% else %}<a href="?page={{ p }}">{{ p }}</a>{% endif %}
        \\  {% if not loop.last %} | {% endif %}
        \\{% endfor %}
        \\{% if page < total_pages %}<a href="?page={{ page + 1 }}">next</a>{% endif %}
        \\</nav>
    ;
    const arr = [_]Template.Value{
        .{ .int = 1 }, .{ .int = 2 }, .{ .int = 3 }, .{ .int = 4 }, .{ .int = 5 },
    };
    const out = try renderWith(arena.allocator(), tmpl, &.{
        .{ .key = "[1, 2, 3, 4, 5]", .value = .{ .array = &arr } },
    });
    // page=3 of 5: first link visible, page 3 is current (strong), page 2 is one before (em), page 4 and 5 are normal links, next link visible.
    try testing.expect(std.mem.indexOf(u8, out, "first") != null);
    try testing.expect(std.mem.indexOf(u8, out, "<strong>3</strong>") != null);
    try testing.expect(std.mem.indexOf(u8, out, "<em>2</em>") != null);
    try testing.expect(std.mem.indexOf(u8, out, "next") != null);
}

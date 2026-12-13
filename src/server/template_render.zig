const std = @import("std");
const ast = @import("template_ast.zig");
const Node = ast.Node;
const Include = ast.Include;
const Macro = ast.Macro;
const freeNodes = ast.freeNodes;
const value = @import("template_value.zig");
const Value = value.Value;
const Context = value.Context;
const compareValues = value.compareValues;
const isTruthy = value.isTruthy;
const Error = @import("template_token.zig").Error;
const LoaderFn = @import("template_inherit.zig").LoaderFn;
const parseSource = @import("template_parse.zig").parseSource;

/// Compiled template — ready to render. Owns its AST nodes; the caller must call `deinit` to free the node tree and the loader-borrowed source strings.
pub const Compiled = struct {
    nodes: []Node,

    pub fn deinit(self: *Compiled, allocator: std.mem.Allocator) void {
        freeNodes(allocator, self.nodes);
        self.nodes = &[_]Node{};
    }

    /// Render the template with the given context. Output is allocated into `out_alloc`. (Renderer is implemented in Task 3.)
    pub fn render(
        self: *const Compiled,
        out_alloc: std.mem.Allocator,
        ctx: *Context,
    ) (Error || std.mem.Allocator.Error)![]u8 {
        _ = self;
        _ = out_alloc;
        _ = ctx;
        return error.RenderError; // Implemented in Task 3.
    }
};

/// Expression evaluator for `{{ }}` placeholders. Supports a useful subset of Jinja expressions: * Identifiers / dotted paths        — `page`, `user.name` * Integer literals                  — `42`, `-7` * Arithmetic (precedence!)          — `+ - * / %`, unary minus, parens * Comparisons (precedence!)         — `== != < <= > >=` * Logic                             — `and`, `or`, `not` * Macro calls                       — `input('name', value=42)` Returns the evaluated `Value`, or `null` if the expression is malformed (unbalanced parens, unknown operator, missing identifier). The caller treats `null` as "render empty string" — which keeps plain path interpolation (`{{ user.name }}`) working by falling back to the path-only lookup.
fn evaluateExpr(
    ctx: *const Context,
    allocator: std.mem.Allocator,
    expr: []const u8,
    options: RenderOptions,
) ?Value {
    const trimmed = std.mem.trim(u8, expr, " \t");
    if (trimmed.len == 0) return null;

    var p = Parser{
        .input = trimmed,
        .pos = 0,
        .ctx = ctx,
        .allocator = allocator,
        .options = options,
    };
    return p.parseOr() catch null;
}

const Parser = struct {
    input: []const u8,
    pos: usize,
    ctx: *const Context,
    allocator: std.mem.Allocator,
    options: RenderOptions,

    fn peek(self: *Parser) ?u8 {
        if (self.pos >= self.input.len) return null;
        return self.input[self.pos];
    }

    fn skipWs(self: *Parser) void {
        while (self.pos < self.input.len and (self.input[self.pos] == ' ' or self.input[self.pos] == '\t')) : (self.pos += 1) {}
    }

    /// Parse `or_expr ('or' or_expr)*` — lowest precedence. `or` is short-circuit: if the left side is truthy, the right side is not evaluated (matches Python's lazy semantics).
    fn parseOr(self: *Parser) anyerror!?Value {
        var left = (try self.parseAnd()) orelse return null;
        while (true) {
            self.skipWs();
            const kw = self.matchKeyword("or");
            if (kw) {
                // Lazy: if left is truthy, return left without evaluating right. Otherwise evaluate and return right.
                if (isTruthy(left)) {
                    // Still need to consume the right-hand operand so the parser position advances (matches Python's behaviour of always consuming both sides).
                    _ = (try self.parseAnd()) orelse .null;
                    return left;
                }
                left = (try self.parseAnd()) orelse return null;
                continue;
            }
            break;
        }
        return left;
    }

    /// `and_expr ('and' and_expr)*`. Same short-circuit semantics as `or` — left falsy short-circuits without evaluating right.
    fn parseAnd(self: *Parser) anyerror!?Value {
        var left = (try self.parseNot()) orelse return null;
        while (true) {
            self.skipWs();
            const kw = self.matchKeyword("and");
            if (kw) {
                if (!isTruthy(left)) {
                    _ = (try self.parseNot()) orelse .null;
                    return left;
                }
                left = (try self.parseNot()) orelse return null;
                continue;
            }
            break;
        }
        return left;
    }

    /// `'not' not_expr | compare_expr`. Unary.
    fn parseNot(self: *Parser) anyerror!?Value {
        self.skipWs();
        if (self.matchKeyword("not")) {
            // `not X` — we still consume X (so the parser position advances) but the value is determined by the truthiness of the operand. If X is null (undefined path), `not` returns true (undefined is falsy → `not undefined` → true).
            const operand = (try self.parseNot()) orelse {
                return Value{ .bool = true };
            };
            return Value{ .bool = !isTruthy(operand) };
        }
        return try self.parseCompare();
    }

    /// `add_expr (cmp_op add_expr)?`. Comparison operators have the same precedence (left-to-right associativity, Python-style). We only consume ONE comparison — chained comparisons like `a < b < c` are NOT supported (a Jinja-compatible subset).
    fn parseCompare(self: *Parser) anyerror!?Value {
        const left = (try self.parseAdd()) orelse return null;
        self.skipWs();
        const op_c = self.peek() orelse return left;
        const op_str: []const u8 = switch (op_c) {
            '=' => blk: {
                if (self.pos + 1 < self.input.len and self.input[self.pos + 1] == '=') {
                    self.pos += 2;
                    break :blk "==";
                }
                return left; // bare `=` isn't valid; treat as no-op
            },
            '!' => blk: {
                if (self.pos + 1 < self.input.len and self.input[self.pos + 1] == '=') {
                    self.pos += 2;
                    break :blk "!=";
                }
                return left;
            },
            '<' => blk: {
                if (self.pos + 1 < self.input.len and self.input[self.pos + 1] == '=') {
                    self.pos += 2;
                    break :blk "<=";
                }
                self.pos += 1;
                break :blk "<";
            },
            '>' => blk: {
                if (self.pos + 1 < self.input.len and self.input[self.pos + 1] == '=') {
                    self.pos += 2;
                    break :blk ">=";
                }
                self.pos += 1;
                break :blk ">";
            },
            else => return left,
        };
        // Comparison operands need special handling: `a == b` compares values; if either is undefined the comparison is false (we don't propagate null up — that would make `{% if a == b %}` false for any undefined operand, which is correct).
        const right = try self.parseAdd();
        const l = left;
        const r = right orelse .null;
        return Value{ .bool = compareValues(op_str, l, r) };
    }

    /// `mul (('+' | '-') mul)*` (lowest-precedence arithmetic).
    fn parseAdd(self: *Parser) anyerror!?Value {
        var left = (try self.parseMul()) orelse return null;
        while (true) {
            self.skipWs();
            const op = self.peek() orelse break;
            if (op != '+' and op != '-') break;
            self.pos += 1;
            const right = (try self.parseMul()) orelse return null;
            const l_int = left.asInt() orelse return parseFail();
            const r_int = right.asInt() orelse return parseFail();
            left = Value{ .int = switch (op) {
                '+' => l_int + r_int,
                '-' => l_int - r_int,
                else => unreachable,
            } };
        }
        return left;
    }

    /// `unary (('*' | '/' | '%') unary)*`.
    fn parseMul(self: *Parser) anyerror!?Value {
        var left = (try self.parseUnary()) orelse return null;
        while (true) {
            self.skipWs();
            const op = self.peek() orelse break;
            if (op != '*' and op != '/' and op != '%') break;
            self.pos += 1;
            const right = (try self.parseUnary()) orelse return null;
            const l_int = left.asInt() orelse return parseFail();
            const r_int = right.asInt() orelse return parseFail();
            left = Value{ .int = switch (op) {
                '*' => l_int * r_int,
                '/' => if (r_int == 0) return parseFail() else @divTrunc(l_int, r_int),
                '%' => if (r_int == 0) return parseFail() else @rem(l_int, r_int),
                else => unreachable,
            } };
        }
        return left;
    }

    /// `'-' unary | primary`.
    fn parseUnary(self: *Parser) anyerror!?Value {
        self.skipWs();
        const op = self.peek() orelse return parseFail();
        if (op == '-') {
            self.pos += 1;
            const inner = (try self.parseUnary()) orelse return null;
            const v = inner.asInt() orelse return parseFail();
            return Value{ .int = -v };
        }
        return try self.parsePrimary();
    }

    /// `primary`: * `( expr )` — parenthesized sub-expression * integer literal — `42` * path — `name`, `user.name`, `items[0]` * macro call — `macro_name(arg1, arg2)`
    fn parsePrimary(self: *Parser) anyerror!?Value {
        self.skipWs();
        const c = self.peek() orelse return parseFail();
        if (c == '(') {
            self.pos += 1;
            const inner = (try self.parseOr()) orelse return null;
            self.skipWs();
            if (self.peek() != ')') return parseFail();
            self.pos += 1;
            return inner;
        }
        if (c >= '0' and c <= '9') {
            return try self.parseInt();
        }
        // String literal: `"..."` or `'...'`. The slice points into `self.input` which is the caller's `expr` slice — the caller (callMacro) keeps `expr` alive for the duration of the macro body render, so the slice stays valid.
        if (c == '"' or c == '\'') {
            return try self.parseStringLiteral(c);
        }
        // Path expression. Allowed chars: alphanumerics, `_`, `.`, `[`, `]`. Everything else (operators, parens, commas, whitespace) terminates the path.
        const start = self.pos;
        while (self.pos < self.input.len) : (self.pos += 1) {
            const ch = self.input[self.pos];
            // Note: char-set check MUST use `ch` (the loop variable), not `c` (the first peeked char). The earlier version had `c >= '0' and c <= '9'` which broke paths containing digits — e.g. `page_2` was truncated to `page_`.
            const ok = (ch >= 'a' and ch <= 'z') or
                (ch >= 'A' and ch <= 'Z') or
                (ch >= '0' and ch <= '9') or
                ch == '_' or ch == '.' or ch == '[' or ch == ']';
            if (!ok) break;
        }
        const path_str = self.input[start..self.pos];
        if (path_str.len == 0) return parseFail();
        // Macro call: `path(args)`. The path resolves to a `Value.macro` (set by the renderer when `{% macro NAME() %}...{% endmacro %}` runs at top level). If found, parse the args and invoke.
        self.skipWs();
        if (self.peek() == '(') {
            return try self.callMacro(path_str);
        }
        // Plain path lookup — return null on undefined (Jinja-compatible).
        return self.ctx.getPath(path_str);
    }

    /// Parse a single- or double-quoted string literal. Supports either quote character (so `"can't"` and `'say "hi"'` both work). The slice points into `self.input` (no allocation); the caller is responsible for keeping the input alive.
    fn parseStringLiteral(self: *Parser, quote: u8) anyerror!Value {
        self.pos += 1; // consume opening quote
        const start = self.pos;
        while (self.pos < self.input.len and self.input[self.pos] != quote) {
            self.pos += 1;
        }
        if (self.pos >= self.input.len) return parseFail();
        const str = self.input[start..self.pos];
        self.pos += 1; // consume closing quote
        return Value{ .string = str };
    }

    /// `name(args)` — look up the macro in the context, evaluate each argument (using the current parser context), and render the macro body in a fresh child context populated with the args. Macro calls return `Value.string` (the rendered output).
    fn callMacro(self: *Parser, name: []const u8) anyerror!Value {
        const macro_val = self.ctx.getPath(name) orelse {
            // Undefined name — treat as a parse error (the expression is malformed — there's no such function). Returning null here would render empty, which is surprising for typos.
            return parseFail();
        };
        if (macro_val != .macro) return parseFail();
        const m = macro_val.macro;

        // Parse argument list: `(` ( expr ( ',' expr )* )? `)`.
        self.skipWs();
        if (self.peek() != '(') return parseFail();
        self.pos += 1;

        // Collect args in declaration order. Args are passed positionally (no `key=value` syntax for now — keeps the parser simpler). String literals from `parseStringLiteral` are slices into `self.input`, NOT heap-allocated — we dupe them here so the context's StringHashMap owns an independent copy (otherwise freeing `arg_vals` items would double-free the source slice).
        var arg_vals = std.ArrayListUnmanaged(Value).empty;
        defer {
            for (arg_vals.items) |v| {
                if (v == .string) self.allocator.free(v.string);
            }
            arg_vals.deinit(self.allocator);
        }

        self.skipWs();
        if (self.peek() != ')') {
            while (true) {
                const arg = (try self.parseOr()) orelse .null;
                // Dup string slices into our allocator so the value is independent of `self.input` (the input slice outlives this call but a follow-up parseOr may mutate `self.pos` and we'd rather not rely on immutability).
                const owned = switch (arg) {
                    .string => |s| Value{ .string = try self.allocator.dupe(u8, s) },
                    else => arg,
                };
                try arg_vals.append(self.allocator, owned);
                self.skipWs();
                const nc = self.peek() orelse return parseFail();
                if (nc == ',') {
                    self.pos += 1;
                    self.skipWs();
                    continue;
                }
                if (nc == ')') break;
                return parseFail();
            }
        }
        if (self.peek() != ')') return parseFail();
        self.pos += 1;

        // Build the macro's call context: a fresh child of the caller's context (Jinja has closure-like semantics for macros; we keep it simple — args only).
        var call_ctx = Context.child(self.ctx);
        defer call_ctx.deinit();
        for (m.params, 0..) |p, i| {
            if (i < arg_vals.items.len) {
                try call_ctx.put(p.name, arg_vals.items[i]);
            } else if (p.default) |def_expr| {
                // Evaluate default — uses the caller's context (not call_ctx) so the default sees what the caller sees.
                const def_val = self.evaluateInCaller(def_expr) orelse .null;
                try call_ctx.put(p.name, def_val);
            } else {
                // Required parameter missing — leave undefined (Jinja emits empty string for the missing arg's references).
                try call_ctx.put(p.name, .null);
            }
        }

        // Render the macro body into a fresh buffer.
        var out = std.ArrayListUnmanaged(u8).empty;
        errdefer out.deinit(self.allocator);
        try renderNodes(self.allocator, &out, m.body, &call_ctx, self.options);
        const rendered = try out.toOwnedSlice(self.allocator);
        return Value{ .string = rendered };
    }

    /// Helper used by `callMacro` to evaluate a default expression in the caller's context (a separate parser instance with fresh state). Returns null on parse failure (the caller falls back to `.null`).
    fn evaluateInCaller(self: *Parser, expr: []const u8) ?Value {
        var p = Parser{
            .input = std.mem.trim(u8, expr, " \t"),
            .pos = 0,
            .ctx = self.ctx,
            .allocator = self.allocator,
            .options = self.options,
        };
        return p.parseOr() catch null;
    }

    /// Try to consume `kw` as a keyword (followed by whitespace or end of input). Returns true if matched (and advances `pos`), false otherwise. Used for `and` / `or` / `not` — these are reserved words, so a variable named `and` would shadow the operator. (Jinja has the same limitation.)
    fn matchKeyword(self: *Parser, kw: []const u8) bool {
        if (self.pos + kw.len > self.input.len) return false;
        if (!std.mem.eql(u8, self.input[self.pos .. self.pos + kw.len], kw)) return false;
        // Word boundary — the next char must not be part of an identifier (so `anda` doesn't match `and`).
        const after = self.pos + kw.len;
        if (after < self.input.len) {
            const ch = self.input[after];
            const is_ident = (ch >= 'a' and ch <= 'z') or
                (ch >= 'A' and ch <= 'Z') or
                (ch >= '0' and ch <= '9') or
                ch == '_';
            if (is_ident) return false;
        }
        self.pos += kw.len;
        return true;
    }

    fn parseInt(self: *Parser) anyerror!Value {
        const start = self.pos;
        while (self.pos < self.input.len and self.input[self.pos] >= '0' and self.input[self.pos] <= '9') : (self.pos += 1) {}
        const digits = self.input[start..self.pos];
        if (digits.len == 0) return parseFail();
        const n = std.fmt.parseInt(i64, digits, 10) catch return parseFail();
        return Value{ .int = n };
    }
};

fn parseFail() error{ParseError} {
    return error.ParseError;
}

/// Append the HTML-escaped form of `s` to `out`. Escapes & → &amp;     < → &lt;      > → &gt; " → &quot;    ' → &#x27; Both attributes and text content are protected.
fn escapeHtml(allocator: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8), s: []const u8) (Error || std.mem.Allocator.Error)!void {
    // Reserve the common case (no escaping, 1:1) up front so the per-char append loop doesn't regrow logarithmically. Worst case (all '&' → 5x) still regrows, but only for hostile input.
    try out.ensureTotalCapacity(allocator, out.items.len + s.len);
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        switch (c) {
            '&' => try out.appendSlice(allocator, "&amp;"),
            '<' => try out.appendSlice(allocator, "&lt;"),
            '>' => try out.appendSlice(allocator, "&gt;"),
            '"' => try out.appendSlice(allocator, "&quot;"),
            '\'' => try out.appendSlice(allocator, "&#x27;"),
            else => try out.append(allocator, c),
        }
        i += 1;
    }
}

/// Append the string form of a value to `out`. Strings are escaped; other types are rendered as-is (Jinja default).
fn appendValue(
    allocator: std.mem.Allocator,
    out: *std.ArrayListUnmanaged(u8),
    v: Value,
) (Error || std.mem.Allocator.Error)!void {
    switch (v) {
        .null => {},
        .bool => |b| try out.appendSlice(allocator, if (b) "true" else "false"),
        .int => |i| {
            var int_buf: [32]u8 = undefined;
            const int_str = std.fmt.bufPrint(&int_buf, "{d}", .{i}) catch return error.OutOfMemory;
            try out.appendSlice(allocator, int_str);
        },
        .string => |s| try escapeHtml(allocator, out, s),
        .array => |a| {
            for (a) |item| {
                try appendValue(allocator, out, item);
            }
        },
        .map => |m| {
            var it = m.iterator();
            while (it.next()) |entry| {
                try out.appendSlice(allocator, entry.key_ptr.*);
                try out.append(allocator, '=');
                try appendValue(allocator, out, entry.value_ptr.*);
            }
        },
        // Macros are callable — they shouldn't appear as direct output values (the call site `{{ macro(args) }}` invokes the macro, not renders it). Render an empty string defensively so a misfiring `{{ macro }}` doesn't crash.
        .macro => {},
    }
}

/// Render-time options. Most templates need only `loader_ctx` + `loader_fn` to enable `{% include %}`; everything else is a sensible default. Pass `RenderOptions{}` when includes aren't used.
pub const RenderOptions = struct {
    /// Loader for `{% include "path.html" %}`. When null, encountering an include errors out with `error.IncludeLoaderRequired`. The loader receives a path string and returns a heap-allocated source buffer (caller owns it). Same signature as the compile- time `LoaderFn` so a single loader can serve both.
    loader_ctx: ?*anyopaque = null,
    loader_fn: ?LoaderFn = null,
    /// Base directory for resolving relative include paths. When a `{% include "partial.html" %}` is encountered inside a template loaded from `handlers/users_page.html`, this is `"handlers"`. Empty string = CWD.
    base_dir: []const u8 = "",
};

/// Load an included template by path and render it inline. The included template's AST is parsed fresh each call (no caching — a future enhancement). Relative paths are joined against `options.base_dir`; absolute paths skip the join. Errors: * `error.IncludeLoaderRequired` — `options.loader_fn` is null but an include was encountered. * `error.TemplateNotFound` — the loader returned that error. * `error.ParseError` — the included template failed to parse (emits a diagnostic, like other parse errors).
fn renderInclude(
    allocator: std.mem.Allocator,
    out: *std.ArrayListUnmanaged(u8),
    inc: Include,
    ctx: *Context,
    options: RenderOptions,
) (Error || std.mem.Allocator.Error)!void {
    const loader_fn = options.loader_fn orelse return error.IncludeLoaderRequired;
    const loader_ctx = options.loader_ctx orelse
        @as(*anyopaque, @ptrCast(@constCast(&options)));

    // Resolve the include path. Relative paths are joined against the current template's base directory — so `{% include "foo.html" %}` inside `users_page.html` (base_dir = "handlers") resolves to `handlers/foo.html`. Absolute paths (containing `/` at the start or recognized as such by the loader) skip the join — but the join is a no-op for paths that already start with a separator.
    const full_path = blk: {
        if (inc.path.len == 0 or inc.path[0] == '/') break :blk inc.path;
        if (options.base_dir.len == 0) break :blk inc.path;
        break :blk std.fs.path.join(allocator, &.{ options.base_dir, inc.path }) catch
            break :blk inc.path;
    };
    // `full_path` is either the input slice (no allocation) or a freshly joined heap slice. Track ownership so we can free.
    const full_path_owned = full_path.ptr != inc.path.ptr;
    defer if (full_path_owned) allocator.free(full_path);

    const source = loader_fn(loader_ctx, allocator, full_path) catch |err| switch (err) {
        error.TemplateNotFound => {
            if (inc.ignore_missing) return;
            return error.TemplateNotFound;
        },
        // The loader's signature is `anyerror![]u8` — any other error is collapsed into OutOfMemory (the only realistic non- TemplateNotFound failure from a file-read loader; other errors from custom loaders would surface as ParseError or an undocumented runtime failure). Callers can supply their own loader that narrows this if needed.
        else => return error.OutOfMemory,
    };
    defer allocator.free(source);

    // Parse + render the included template. We re-use parseSource so the AST is self-contained (freeable without holding the source).
    const nodes = try parseSource(allocator, source);
    defer freeNodes(allocator, nodes);

    // `with context` (default) — the included template sees the caller's variables. `without context` — fresh empty context.
    if (inc.with_context) {
        try renderNodes(allocator, out, nodes, ctx, options);
    } else {
        var fresh_ctx = Context.init(allocator);
        defer fresh_ctx.deinit();
        try renderNodes(allocator, out, nodes, &fresh_ctx, options);
    }
}

/// Render an AST node list with the given context. Output is allocated into `out_alloc`. Replaces the placeholder `Compiled.render` — the Compiled struct is a future convenience wrapper.
pub fn render(
    out_alloc: std.mem.Allocator,
    nodes: []const Node,
    ctx: *Context,
    options: RenderOptions,
) (Error || std.mem.Allocator.Error)![]u8 {
    var out = std.ArrayListUnmanaged(u8).empty;
    errdefer out.deinit(out_alloc);
    // Seed with 1 KiB so tiny templates render with a single allocation instead of 3-4 logarithmic regrowths.
    try out.ensureTotalCapacity(out_alloc, 1024);
    try renderNodes(out_alloc, &out, nodes, ctx, options);
    return out.toOwnedSlice(out_alloc);
}

fn renderNodes(
    allocator: std.mem.Allocator,
    out: *std.ArrayListUnmanaged(u8),
    nodes: []const Node,
    ctx: *Context,
    options: RenderOptions,
) (Error || std.mem.Allocator.Error)!void {
    for (nodes) |node| {
        switch (node) {
            .text => |t| try out.appendSlice(allocator, t),
            .variable => |path| {
                // Try to evaluate as an expression (supports `+ - * /` comparisons, logic, arithmetic, and macro calls — see `evaluateExpr`). Falls back to a plain path lookup when the expression has no operators / parens / etc.
                if (evaluateExpr(ctx, allocator, path, options)) |v| {
                    try appendValue(allocator, out, v);
                } else if (ctx.getPath(path)) |v| {
                    try appendValue(allocator, out, v);
                }
            },
            .if_block => |b| {
                // Iterate the branches list, render the first body whose condition evaluates truthy. If none match, fall through to the optional else_branch. We use a tagged flag to break out of the branch loop instead of `return` — `return` here would exit `renderNodes` itself, skipping subsequent sibling nodes (a bug that ate "END-B" in nested-if-inside-else tests). The condition is FULLY evaluated as an expression — `count == 5`, `not ready`, `n >= 10 and n <= 10` all work, not just bare path lookups. If `evaluateExpr` returns null (parse failure), fall back to a plain path lookup so legacy `{% if user.is_admin %}` templates keep working.
                var matched = false;
                for (b.branches) |br| {
                    const cond = evaluateExpr(ctx, allocator, br.condition, options) orelse
                        ctx.getPath(br.condition) orelse .null;
                    if (isTruthy(cond)) {
                        try renderNodes(allocator, out, br.body, ctx, options);
                        matched = true;
                        break;
                    }
                }
                if (!matched) {
                    try renderNodes(allocator, out, b.else_branch, ctx, options);
                }
            },
            .for_loop => |l| {
                // Pre-render: if `condition` is set, we iterate the array filtering out items where the condition evaluates falsy. `loop.length` is the COUNT OF ITERATED ITEMS (post-filter), per Jinja semantics — `loop.index` also counts only iterated items. To honour that, we walk the iterable TWICE when there's a filter: once to count the kept items, once to render them. The double-walk is O(n) per loop body which is fine for any realistic template size. The iterable itself is evaluated as an expression (so `{% for x in items + extras %}` would work in principle); falls back to a plain path lookup if the expression doesn't parse — matches the if-block pattern above.
                const iterable = evaluateExpr(ctx, allocator, l.iterable, options) orelse
                    ctx.getPath(l.iterable) orelse .null;
                if (iterable != .array or iterable.array.len == 0) {
                    try renderNodes(allocator, out, l.empty_body, ctx, options);
                    return;
                }

                if (l.condition) |cond_expr| {
                    // Two passes: count kept, then render kept.
                    var kept_count: usize = 0;
                    for (iterable.array) |item| {
                        var probe = Context.child(ctx);
                        defer probe.deinit();
                        try probe.put(l.var_name, item);
                        const cond_val = evaluateExpr(&probe, allocator, cond_expr, options) orelse
                            ctx.getPath(cond_expr) orelse .null;
                        if (isTruthy(cond_val)) kept_count += 1;
                    }
                    if (kept_count == 0) {
                        try renderNodes(allocator, out, l.empty_body, ctx, options);
                        return;
                    }
                    var i: usize = 0;
                    for (iterable.array) |item| {
                        var probe = Context.child(ctx);
                        const cond_val = blk: {
                            defer probe.deinit();
                            try probe.put(l.var_name, item);
                            const r = evaluateExpr(&probe, allocator, cond_expr, options) orelse
                                ctx.getPath(cond_expr) orelse .null;
                            break :blk r;
                        };
                        if (!isTruthy(cond_val)) continue;

                        var inner = Context.child(ctx);
                        errdefer inner.deinit();
                        try inner.put(l.var_name, item);

                        // Push the `loop` map for this iteration.
                        var loop_map = std.StringHashMap(Value).init(allocator);
                        errdefer loop_map.deinit();
                        try loop_map.put("index", .{ .int = @intCast(i + 1) });
                        try loop_map.put("index0", .{ .int = @intCast(i) });
                        try loop_map.put("first", .{ .bool = i == 0 });
                        try loop_map.put("last", .{ .bool = i == kept_count - 1 });
                        try loop_map.put("length", .{ .int = @intCast(kept_count) });
                        try inner.put("loop", .{ .map = loop_map });

                        // Ownership of loop_map transfers to inner — its inner storage will be freed by inner.deinit when the iteration scope ends. We don't call loop_map.deinit() here.
                        try renderNodes(allocator, out, l.body, &inner, options);
                        i += 1;
                    }
                    return;
                }

                // No filter — original (simple) iteration.
                for (iterable.array, 0..) |item, i| {
                    var inner = Context.child(ctx);
                    defer inner.deinit();
                    try inner.put(l.var_name, item);

                    var loop_map = std.StringHashMap(Value).init(allocator);
                    defer loop_map.deinit();
                    try loop_map.put("index", .{ .int = @intCast(i + 1) });
                    try loop_map.put("index0", .{ .int = @intCast(i) });
                    try loop_map.put("first", .{ .bool = i == 0 });
                    try loop_map.put("last", .{ .bool = i == iterable.array.len - 1 });
                    try loop_map.put("length", .{ .int = @intCast(iterable.array.len) });
                    try inner.put("loop", .{ .map = loop_map });

                    try renderNodes(allocator, out, l.body, &inner, options);
                }
            },
            .block => |b| {
                // In standalone rendering (no inheritance), blocks just render their body. Inheritance layer (Task 4) rewrites these bodies to child blocks at compile time.
                try renderNodes(allocator, out, b.body, ctx, options);
            },
            .extends => {
                // Standalone render of an extends node emits nothing — the entire output is the parent template's render. The inheritance layer handles this at compile time.
            },
            .raw => |r| {
                // Raw nodes contain a single text node whose content is the verbatim source (excluding the {% raw %} / {% endraw %} tags themselves). Emit as-is.
                for (r) |child| {
                    if (child == .text) try out.appendSlice(allocator, child.text);
                }
            },
            .include => |i| {
                try renderInclude(allocator, out, i, ctx, options);
            },
            .set => |s| {
                // Evaluate the expression and put the result into the current context. Assignments inside a `{% for %}` go into the loop's child context (and don't escape) — assignments inside `{% if %}` go into the same context (visible after the block), matching Jinja's `if doesn't introduce scope` rule.
                const val = evaluateExpr(ctx, allocator, s.value, options) orelse
                    ctx.getPath(s.value) orelse .null;
                try ctx.put(s.var_name, val);
            },
            .macro => |m| {
                // Macros defined at the top level become callable values in the context. We render the macro into a temporary buffer on each call — the macro itself is a callable (a struct holding params + body), and the call site `{{ macro_name(arg1, arg2) }}` invokes it via `evaluateExpr`'s function-call arm.
                try ctx.put(m.name, .{ .macro = m });
            },
        }
    }
}

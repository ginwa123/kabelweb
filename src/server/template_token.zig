const std = @import("std");

/// Errors raised by the engine. Each error tags a specific failure mode so call sites can distinguish (e.g. missing-file vs parse-error). NOTE on `ParseError` — the error code itself carries no payload, but every site that returns `error.ParseError` also prints a human-readable diagnostic to stderr before the return (see `reportParseError` below). That diagnostic includes: 1. A short description of the failure mode (e.g. "expected 'in' in 'for' tag"). 2. The source file location (line:column) where the parse failed. 3. The offending source line and a caret pointing at the column. Caller-visible signature of `parseError` is just the bare code — the existing tests check `expectError(error.ParseError, ...)` and keep working unchanged. The diagnostic is a side effect intended for developer eyes (a server returning 500 because of a typo'd template is far easier to debug with a line number than without).
pub const Error = error{
    UnclosedVariable,
    UnclosedTag,
    UnclosedComment,
    ParseError,
    RenderError,
    TemplateNotFound,
    CircularExtends,
    /// A `{% include %}` tag was encountered but no loader was provided in `RenderOptions`. Either pass a loader or remove the include.
    IncludeLoaderRequired,
};

/// 1-based line/column location in a source buffer. Returned by `offsetToLocation`. Used internally by `reportParseError` to format the caret-under-source-line diagnostics emitted alongside every `ParseError` return.
const ParseLocation = struct {
    line: usize,
    column: usize,
    /// The byte offset this location corresponds to (echoed back so callers can slice `source[loc.offset..]` without recomputing).
    offset: usize,
};

/// Convert a byte offset into a 1-based (line, column) pair. Walks `source[0..offset]` counting `\n` boundaries. O(offset) — only called once per parse error, which is fine since errors are rare and template sizes are bounded.
fn offsetToLocation(source: []const u8, offset: usize) ParseLocation {
    const end = @min(offset, source.len);
    var line: usize = 1;
    var col: usize = 1;
    var i: usize = 0;
    while (i < end) : (i += 1) {
        if (source[i] == '\n') {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    return .{ .line = line, .column = col, .offset = end };
}

/// Resolve a `Token` slice back to its byte offset in `source`. Tokens are slices INTO the source buffer, so the offset is just the pointer distance between the token's slice and the source's base pointer — no string search needed. Returns `source.len` for a degenerate "past the end" token (defensive — shouldn't happen, but kept simple).
pub fn tokenOffset(source: []const u8, token: Token) usize {
    const slice_ptr: [*]const u8 = switch (token) {
        .text => token.text.ptr,
        .var_expr => token.var_expr.ptr,
        .tag => token.tag.ptr,
    };
    const source_base = source.ptr;
    // Pointer ordering via `@intFromPtr` — Zig disallows `<` on `[*]const u8`.
    const slice_addr: usize = @intFromPtr(slice_ptr);
    const base_addr: usize = @intFromPtr(source_base);
    if (slice_addr < base_addr) return 0; // defensive
    const delta = slice_addr - base_addr;
    return @min(delta, source.len);
}

/// Emit a parse-error diagnostic to stderr. The format mirrors the `rustc` / `zig ast-check` style that developers already know: template: parse error: <description> --> template:<line>:<column> | LL | <source line> |     ^ `description` is the human-readable failure tag (e.g. "expected 'in' in 'for' tag"); `offset` is the byte position in `source` where the error was detected. Errors from the underlying `std.debug.print` are intentionally swallowed — the diagnostic must NEVER mask the real `error.ParseError` we return to the caller. Losing the diagnostic in a degenerate write failure is strictly preferable to losing the error code.
pub fn reportParseError(source: []const u8, offset: usize, description: []const u8) void {
    const loc = offsetToLocation(source, offset);

    // Slice out the offending source line so we can echo it under the error header. We bound the search at line breaks; lines longer than 4096 bytes are truncated at the right edge — pathological inputs (single-line minified HTML) would otherwise produce an unreadable diagnostic that's wider than a terminal.
    const max_line_len: usize = 4096;
    var line_start: usize = loc.offset;
    while (line_start > 0 and source[line_start - 1] != '\n') {
        line_start -= 1;
    }
    var line_end: usize = loc.offset;
    while (line_end < source.len and source[line_end] != '\n' and
        line_end - line_start < max_line_len)
    {
        line_end += 1;
    }
    const line_text = source[line_start..line_end];

    // The caret sits under the offending column. We bound the pad so a column past the (possibly truncated) source-line end still produces a readable diagnostic. Buffer is on the stack; 256 bytes covers any reasonable single-line column.
    const col_pad_len: usize = if (loc.column <= 1)
        0
    else if (loc.column - 1 < line_text.len)
        loc.column - 1
    else
        @min(line_text.len, 256);
    var col_pad: [256]u8 = undefined;
    @memset(col_pad[0..col_pad_len], ' ');

    std.debug.print(
        "template: parse error: {s}\n  --> template:{d}:{d}\n   |\n {d:>3} | {s}\n   | {s}^\n",
        .{
            description,
            loc.line,
            loc.column,
            loc.line,
            line_text,
            col_pad[0..col_pad_len],
        },
    );
}

/// A single token produced by the tokenizer. The string slices point into the source buffer — the caller must keep `source` alive for the lifetime of the tokens.
pub const Token = union(enum) {
    /// Raw text between tags. Always emitted at the start and between every other token (you will never see two non-text tokens in a row).
    text: []const u8,
    /// Content of `{{ ... }}`. Whitespace inside is preserved.
    var_expr: []const u8,
    /// Content of `{% ... %}`. Whitespace inside is preserved.
    tag: []const u8,
};

/// Tokenize `source` into a slice of `Token`. Comments `{# ... #}` are dropped (no token emitted). Returns an error on unclosed tags.
pub fn tokenize(allocator: std.mem.Allocator, source: []const u8) (Error || std.mem.Allocator.Error)![]Token {
    var tokens = std.ArrayListUnmanaged(Token).empty;
    errdefer tokens.deinit(allocator);

    var pos: usize = 0;
    while (pos < source.len) {
        // Look for the next tag-like opening: {{, {%, or {#.
        const next_open = findNextOpen(source, pos);
        if (next_open) |open| {
            // Emit text from `pos` up to `open` (if non-empty).
            if (open > pos) {
                try tokens.append(allocator, .{ .text = source[pos..open] });
            }
            // Determine which opener we hit.
            if (open + 1 >= source.len) {
                // Defensive: shouldn't happen — findNextOpen guarantees 2 chars.
                return error.UnclosedTag;
            }
            switch (source[open + 1]) {
                '{' => {
                    // Variable expression.
                    const close = std.mem.indexOfPos(u8, source, open + 2, "}}") orelse
                        return error.UnclosedVariable;
                    try tokens.append(allocator, .{ .var_expr = source[open + 2 .. close] });
                    pos = close + 2;
                },
                '%' => {
                    // Tag.
                    const close = std.mem.indexOfPos(u8, source, open + 2, "%}") orelse
                        return error.UnclosedTag;
                    // Strip Jinja's whitespace-control markers (`-` and `+`) at the start and end of the tag content. `{%- ... %}` strips whitespace before the tag; `{% ... -%}` strips after; `{%- ... -%}` does both. `+` is the opposite (preserve whitespace). We don't currently act on the surrounding text (the tokenizer doesn't track newlines separately), but stripping the markers lets the parser's keyword comparators (endmacro, endif, etc.) match correctly when used with whitespace control.
                    var content_start: usize = open + 2;
                    var content_end: usize = close;
                    if (content_end > content_start and
                        (source[content_start] == '-' or source[content_start] == '+'))
                    {
                        content_start += 1;
                    }
                    if (content_end > content_start and
                        (source[content_end - 1] == '-' or source[content_end - 1] == '+'))
                    {
                        content_end -= 1;
                    }
                    try tokens.append(allocator, .{ .tag = source[content_start..content_end] });
                    pos = close + 2;
                },
                '#' => {
                    // Comment — drop entirely.
                    const close = std.mem.indexOfPos(u8, source, open + 2, "#}") orelse
                        return error.UnclosedComment;
                    pos = close + 2;
                },
                else => {
                    // Should be unreachable since findNextOpen only returns positions followed by {, %, or #.
                    return error.UnclosedTag;
                },
            }
        } else {
            // No more tags — emit the rest as text.
            try tokens.append(allocator, .{ .text = source[pos..] });
            pos = source.len;
        }
    }

    return tokens.toOwnedSlice(allocator);
}

/// Find the next position in `source` (at or after `from`) that starts a template tag — `{{`, `{%`, or `{#`. Returns null if no more tags.
fn findNextOpen(source: []const u8, from: usize) ?usize {
    var i = from;
    while (i + 1 < source.len) : (i += 1) {
        if (source[i] == '{') {
            switch (source[i + 1]) {
                '{', '%', '#' => return i,
                else => continue,
            }
        }
    }
    return null;
}

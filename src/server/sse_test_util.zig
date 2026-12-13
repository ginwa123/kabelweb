const std = @import("std");

/// Drop everything from the first colocated-tests banner onwards so source-grep tests only see the implementation.
pub fn trimColocatedTests(allocator: std.mem.Allocator, source: []u8) []u8 {
    const marker = "// Tests — moved here from";
    const idx = std.mem.indexOf(u8, source, marker) orelse return source;
    // Cut back to the end of the last implementation line before the banner.
    var end = idx;
    while (end > 0 and switch (source[end - 1]) {
        '\n', '\r', ' ', '\t' => true,
        else => false,
    }) end -= 1;
    // Return a fresh (short) allocation and release the full buffer: the callers `free` whatever they get, so the length must match.
    const trimmed = allocator.dupe(u8, source[0..end]) catch return source;
    allocator.free(source);
    return trimmed;
}

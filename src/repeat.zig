//! Comptime repetition helpers for the `**` operator removed in Zig 0.17.

pub fn array(comptime T: type, comptime value: T, comptime n: usize) [n]T {
    return @splat(value);
}

pub fn str(comptime s: []const u8, comptime n: usize) [s.len * n]u8 {
    var out: [s.len * n]u8 = undefined;
    for (0..n) |i| @memcpy(out[i * s.len ..][0..s.len], s);
    return out;
}

test "array repeats a value" {
    const got = array(u8, 7, 3);
    try @import("std").testing.expectEqualSlices(u8, &.{ 7, 7, 7 }, &got);
}

test "str repeats a string" {
    const got = str("ab", 2);
    try @import("std").testing.expectEqualStrings("abab", &got);
}

pub fn indexOfIgnoreCase(haystack: []const u8, needle: []const u8) ?usize {
    if (needle.len > haystack.len) return null;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (@import("std").ascii.eqlIgnoreCase(haystack[i..][0..needle.len], needle)) return i;
    }
    return null;
}

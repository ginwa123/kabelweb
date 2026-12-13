const std = @import("std");

/// decoded — a single `dupe` avoids the two-pass scan + parseInt loop.
pub fn urlDecode(data: []const u8, allocator: std.mem.Allocator) ![]u8 {
    var needs_decode = false;
    for (data) |c| {
        if (c == '%' or c == '+') {
            needs_decode = true;
            break;
        }
    }
    if (!needs_decode) return allocator.dupe(u8, data);
    // Calculate exact size needed
    var decoded_len: usize = 0;
    var i: usize = 0;
    while (i < data.len) : (i += 1) {
        if (data[i] == '%' and i + 2 < data.len) {
            _ = std.fmt.parseInt(u8, data[i + 1 .. i + 3], 16) catch {
                decoded_len += 1;
                i += 1;
                continue;
            };
            decoded_len += 1;
            i += 2;
        } else if (data[i] == '+') {
            decoded_len += 1;
        } else {
            decoded_len += 1;
        }
    }

    // Allocate exact size
    const result = try allocator.alloc(u8, decoded_len);
    var j: usize = 0;
    i = 0;
    while (i < data.len) : (i += 1) {
        if (data[i] == '%' and i + 2 < data.len) {
            const decoded = std.fmt.parseInt(u8, data[i + 1 .. i + 3], 16) catch {
                result[j] = data[i];
                j += 1;
                i += 1;
                continue;
            };
            result[j] = decoded;
            j += 1;
            i += 2;
        } else if (data[i] == '+') {
            result[j] = ' ';
            j += 1;
        } else {
            result[j] = data[i];
            j += 1;
        }
    }

    return result[0..j];
}

/// Parse an `application/x-www-form-urlencoded` body into a key→value map. Empty body returns an empty map. Caller frees the map (and the duped key/value slices it owns) via `map.deinit()`. On partial-parse failure the map is freed by the errdefer so the caller never leaks. The HTTP primitive underlying `HttpRequest.form`. Most callers should use `HttpRequest.form(T, allocator)` directly — this lower-level API is useful for advanced cases (e.g. partial parses, custom validation).
pub fn parseFormBody(allocator: std.mem.Allocator, body: []const u8) !std.StringHashMap([]const u8) {
    var map = std.StringHashMap([]const u8).init(allocator);
    errdefer map.deinit();
    if (body.len == 0) return map;

    var it = std.mem.splitScalar(u8, body, '&');
    while (it.next()) |pair| {
        if (pair.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        const raw_key = pair[0..eq];
        const raw_val = pair[eq + 1 ..];
        const key = try urlDecode(raw_key, allocator);
        errdefer allocator.free(key);
        const value = try urlDecode(raw_val, allocator);
        errdefer allocator.free(value);
        try map.put(key, value);
    }
    return map;
}

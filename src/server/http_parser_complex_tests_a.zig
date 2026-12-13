const std = @import("std");
const Template = @import("template.zig");
const context_mod = @import("context.zig");
const Stream = @import("stream.zig").Stream;
const complex_cases_tests = struct {
    // Complex test cases for custom_http_server module. These tests target edge cases and behaviors NOT covered by the basic test files: - HTTP parser: malformed requests, edge case bodies, header edge cases - URL decoder: percent-encoded sequences, edge cases, mixed content - Router: complex patterns, traversal cases, edge cases - Response builder: all status codes, multi-value headers, JSON edge cases - HTTP server: lifecycle, edge cases in Address / GinwaServer Each section has its own helper functions and shared imports. TDD methodology: tests are written first, the production code is updated only when a test reveals a real bug (not just a missing test case).

    const http_parser = @import("http_parser.zig");
    const http_server = @import("http_server.zig");
    const test_tcp = @import("test_tcp.zig");

    /// A loopback port that is free *right now*. Bind :0, read back the kernel's choice, release it, and hand that back. A hardcoded literal is NOT reserved — any process on the box can be handed the same number as an ephemeral client port by `connect()`, and two shards of the suite binding the same literal is a `error.BindFailed` that has nothing to do with the code under test. The release→rebind window is microscopic and nothing else in this binary asks for that number.
    fn freePort() !u16 {
        const probe = try http_server.Address.init("127.0.0.1", 0);
        defer closeI32Fd(probe.sock_fd);
        return test_tcp.boundPort(probe.sock_fd);
    }
    const router = @import("router.zig");
    const sse_manager = @import("sse_manager.zig");
    const builtin = @import("builtin");
    const linux = std.posix.system;
    const helpers = @import("test_helpers.zig");
    const toI32 = helpers.toI32;
    const closeSocketPair = helpers.closeSocketPair;
    const closeI32Fd = helpers.closeI32Fd;

    const posix = std.posix;

    const allocator = std.testing.allocator;
    const expect = std.testing.expect;
    const expectEqual = std.testing.expectEqual;
    const expectEqualStrings = std.testing.expectEqualStrings;
    const expectError = std.testing.expectError;
    const expectEqualSlices = std.testing.expectEqualSlices;

    // ============================================================================ SECTION 1: HTTP Parser Edge Cases ============================================================================ These exercise parseRequest() and urlDecode() with malformed, unusual, or boundary inputs. The goal is to lock in correct behavior for the "long tail" of HTTP requests that the basic happy-path tests don't cover.

    fn createRawRequest(allocator_: std.mem.Allocator, raw: []const u8) ![]u8 {
        // Tests construct raw HTTP request bytes directly (not via the createHttpRequest helper) so they can craft malformed inputs (missing headers, no \r\n\r\n, etc.).
        return try allocator_.dupe(u8, raw);
    }

    // ============================================================================ 1.1 Missing terminator (\r\n\r\n not found) ============================================================================

    test "parser: reject request missing CRLFCRLF terminator" {
        // Per RFC 9112, a request without the header-body separator is malformed. parseRequest returns error.IncompleteRequest.
        const data = "GET /test HTTP/1.1\r\nHost: localhost\r\n";
        const request_data = try createRawRequest(allocator, data);
        defer allocator.free(request_data);

        const result = http_parser.parseRequest(request_data, allocator, undefined, 0);
        try expectError(error.IncompleteRequest, result);
    }

    // ============================================================================ 1.2 Empty body with POST and explicit Content-Length: 0 ============================================================================

    test "parser: POST with Content-Length: 0 has empty body" {
        const data =
            "POST /api/submit HTTP/1.1\r\n" ++
            "Host: localhost\r\n" ++
            "Content-Length: 0\r\n" ++
            "\r\n";
        const request_data = try createRawRequest(allocator, data);
        defer allocator.free(request_data);

        var req = try http_parser.parseRequest(request_data, allocator, undefined, 0);
        defer req.deinit(allocator);

        try expectEqualStrings("POST", req.method);
        try expectEqualStrings("/api/submit", req.path);
        try expectEqualStrings("", req.body);
        try expectEqual(@as(usize, 0), req.body.len);
    }

    // ============================================================================ 1.3 Method names — should NOT be uppercased ============================================================================

    test "parser: lowercase method is preserved" {
        const data = "get /test HTTP/1.1\r\n\r\n";
        const request_data = try createRawRequest(allocator, data);
        defer allocator.free(request_data);

        var req = try http_parser.parseRequest(request_data, allocator, undefined, 0);
        defer req.deinit(allocator);

        try expectEqualStrings("get", req.method);
    }

    // ============================================================================ 1.4 Path with embedded spaces (technically invalid HTTP, but seen in the wild) ============================================================================

    test "parser: path with literal spaces is truncated at first space" {
        // DOCUMENTED LIMITATION: the parser splits the first line by ' ' and takes only the first three fields (method, path, version). For `GET /hello world HTTP/1.1`, the path becomes "/hello" — the rest goes into version, which then matches what splitScalar returns third. Effectively, paths with literal spaces are truncated. Real-world clients should percent-encode spaces (%20) — this test locks in the truncation behavior so a future "fix" doesn't break callers that rely on it.
        const data = "GET /hello world HTTP/1.1\r\n\r\n";
        const request_data = try createRawRequest(allocator, data);
        defer allocator.free(request_data);

        var req = try http_parser.parseRequest(request_data, allocator, undefined, 0);
        defer req.deinit(allocator);

        // Path is truncated to "/hello" (everything before the first space).
        try expectEqualStrings("/hello", req.path);
    }

    // ============================================================================ 1.5 Body with embedded \r\n\r\n (false terminator) ============================================================================

    test "parser: body containing CRLFCRLF is treated as body (after first terminator)" {
        // The FIRST \r\n\r\n is the header terminator. Subsequent \r\n\r\n in the body are part of the body, not headers.
        const body_str = "line1\r\n\r\nline2"; // 5+2+2+5 = 14 bytes
        var data_buf: [256]u8 = undefined;
        const data = try std.fmt.bufPrint(
            &data_buf,
            "POST /api HTTP/1.1\r\nContent-Length: {d}\r\n\r\n{s}",
            .{ body_str.len, body_str },
        );
        const request_data = try allocator.dupe(u8, data);
        defer allocator.free(request_data);

        var req = try http_parser.parseRequest(request_data, allocator, undefined, 0);
        defer req.deinit(allocator);

        try expectEqualStrings(body_str, req.body);
        try expectEqual(body_str.len, req.body.len);
    }

    // ============================================================================ 1.6 Headers with leading/trailing whitespace — trim behavior ============================================================================

    test "parser: header values with surrounding whitespace are trimmed" {
        const data =
            "GET / HTTP/1.1\r\n" ++
            "Host:    localhost:8080    \r\n" ++
            "\r\n";
        const request_data = try createRawRequest(allocator, data);
        defer allocator.free(request_data);

        var req = try http_parser.parseRequest(request_data, allocator, undefined, 0);
        defer req.deinit(allocator);

        const host_raw = req.headers.get("Host") orelse "";
        // The parser trims header values via std.mem.trim — verify no leading/trailing spaces.
        try expect(!std.mem.startsWith(u8, host_raw, " "));
        try expect(!std.mem.endsWith(u8, host_raw, " "));
    }

    // ============================================================================ 1.7 Very long header value (10 KB) ============================================================================

    test "parser: handles 10 KB header value" {
        var header_value_buf: [10240]u8 = undefined;
        for (&header_value_buf) |*c| c.* = 'x';

        var data = std.ArrayList(u8).empty;
        defer data.deinit(allocator);
        try data.appendSlice(allocator, "GET / HTTP/1.1\r\nX-Long: ");
        try data.appendSlice(allocator, &header_value_buf);
        try data.appendSlice(allocator, "\r\n\r\n");

        const request_data = try data.toOwnedSlice(allocator);
        defer allocator.free(request_data);

        var req = try http_parser.parseRequest(request_data, allocator, undefined, 0);
        defer req.deinit(allocator);

        const hv = req.headers.get("X-Long") orelse "";
        try expectEqual(@as(usize, 10240), hv.len);
        // Verify first/last chars are 'x'
        try expectEqual(@as(u8, 'x'), hv[0]);
        try expectEqual(@as(u8, 'x'), hv[10239]);
    }

    // ============================================================================ 1.8 Multiple values for same header — last one wins ============================================================================

    test "parser: duplicate header — last value wins" {
        const data =
            "GET / HTTP/1.1\r\n" ++
            "Host: first.example.com\r\n" ++
            "Host: second.example.com\r\n" ++
            "\r\n";
        const request_data = try createRawRequest(allocator, data);
        defer allocator.free(request_data);

        var req = try http_parser.parseRequest(request_data, allocator, undefined, 0);
        defer req.deinit(allocator);

        const host = req.headers.get("Host") orelse "";
        const trimmed = std.mem.trim(u8, host, "\r");
        try expectEqualStrings("second.example.com", trimmed);
    }

    // ============================================================================ 1.9 Header with colons in value ============================================================================

    test "parser: header value containing colon is preserved" {
        const data =
            "GET / HTTP/1.1\r\n" ++
            "X-Time: 12:34:56\r\n" ++
            "\r\n";
        const request_data = try createRawRequest(allocator, data);
        defer allocator.free(request_data);

        var req = try http_parser.parseRequest(request_data, allocator, undefined, 0);
        defer req.deinit(allocator);

        const time_val = req.headers.get("X-Time") orelse "";
        const trimmed = std.mem.trim(u8, time_val, "\r");
        try expectEqualStrings("12:34:56", trimmed);
    }

    // ============================================================================ 1.10 Query string with no value (`?flag`) ============================================================================

    test "parser: query param with no value parses as empty string" {
        const data = "GET /api?flag&debug HTTP/1.1\r\n\r\n";
        const request_data = try createRawRequest(allocator, data);
        defer allocator.free(request_data);

        var req = try http_parser.parseRequest(request_data, allocator, undefined, 0);
        defer req.deinit(allocator);

        try expectEqualStrings("/api", req.path);
        try expect(req.query.get("flag") != null);
        try expectEqualStrings("", req.query.get("flag").?);
        try expectEqualStrings("", req.query.get("debug").?);
    }

    // ============================================================================ 1.11 Query param with multiple `=` signs ============================================================================

    test "parser: query value containing = is preserved" {
        const data = "GET /api?filter=a=b=c HTTP/1.1\r\n\r\n";
        const request_data = try createRawRequest(allocator, data);
        defer allocator.free(request_data);

        var req = try http_parser.parseRequest(request_data, allocator, undefined, 0);
        defer req.deinit(allocator);

        const v = req.query.get("filter") orelse "";
        try expectEqualStrings("a=b=c", v);
    }

    // ============================================================================ 1.12 Special HTTP version strings ============================================================================

    test "parser: HTTP/1.0 version is preserved" {
        const data = "GET / HTTP/1.0\r\n\r\n";
        const request_data = try createRawRequest(allocator, data);
        defer allocator.free(request_data);

        var req = try http_parser.parseRequest(request_data, allocator, undefined, 0);
        defer req.deinit(allocator);

        try expectEqualStrings("HTTP/1.0", req.version);
    }

    // ============================================================================ SECTION 2: URL Decoder Edge Cases ============================================================================

    test "urlDecode: empty string returns empty slice (or zero-alloc)" {
        const result = try http_parser.urlDecode("", allocator);
        defer allocator.free(result);
        try expectEqual(@as(usize, 0), result.len);
    }

    test "urlDecode: %20 decodes to space" {
        const result = try http_parser.urlDecode("hello%20world", allocator);
        defer allocator.free(result);
        try expectEqualStrings("hello world", result);
    }

    test "urlDecode: lowercase hex %2f decodes to /" {
        const result = try http_parser.urlDecode("path%2fsegment", allocator);
        defer allocator.free(result);
        try expectEqualStrings("path/segment", result);
    }

    test "urlDecode: + decodes to space (form-urlencoded semantics)" {
        const result = try http_parser.urlDecode("a+b+c", allocator);
        defer allocator.free(result);
        try expectEqualStrings("a b c", result);
    }

    test "urlDecode: invalid percent sequence is preserved literally" {
        // %XY is not a valid hex pair — the implementation falls through to a literal '%' (the spec mandates this fallback).
        const result = try http_parser.urlDecode("100%XYZ", allocator);
        defer allocator.free(result);
        try expect(std.mem.indexOfScalar(u8, result, '%') != null);
    }

    test "urlDecode: trailing incomplete %X is preserved" {
        const result = try http_parser.urlDecode("foo%", allocator);
        defer allocator.free(result);
        // Should preserve the '%' (incomplete escape is literal).
        try expect(std.mem.indexOfScalar(u8, result, '%') != null);
    }

    test "urlDecode: percent-encoded special chars (slash, colon, query, hash, ampersand, equals)" {
        // %2F = /, %3A = :, %3F = ?, %23 = #, %26 = &, %3D = =
        const result = try http_parser.urlDecode("%2F%3A%3F%23%26%3D", allocator);
        defer allocator.free(result);
        try expectEqualStrings("/:?#&=", result);
    }

    test "urlDecode: long string stress test (10 KB input → 5 KB output)" {
        // Build input "a%61a%61a%61..." (4 input bytes → 2 decoded 'a' bytes). 10240 input bytes / 4 = 2560 groups → 2560 * 2 = 5120 decoded bytes.
        var input_buf: [10240]u8 = undefined;
        for (&input_buf, 0..) |*c, i| {
            const in_group = i % 4;
            c.* = switch (in_group) {
                0 => 'a',
                1 => '%',
                2 => '6',
                3 => '1',
                else => unreachable,
            };
        }
        const result = try http_parser.urlDecode(&input_buf, allocator);
        defer allocator.free(result);

        // 10240 input bytes → 5120 decoded bytes.
        try expectEqual(@as(usize, 5120), result.len);
        // Every char should be 'a'.
        for (result) |c| try expectEqual(@as(u8, 'a'), c);
    }
};

comptime {
    _ = complex_cases_tests;
}

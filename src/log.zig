//! Gated logging for the library.
//!
//! Nothing is logged unless the process runs in a development environment:
//! set `KABELWEB_ENV=development` (or `DEVELOPMENT=1`). Every log call in
//! `src/` goes through this module so that rule lives in one place.

const std = @import("std");

/// True when the process environment asks for development logging.
pub fn isDevelopment() bool {
    if (std.c.getenv("KABELWEB_ENV")) |raw| {
        return isDevelopmentValue(std.mem.span(raw));
    }
    if (std.c.getenv("DEVELOPMENT")) |raw| {
        return isDevelopmentValue(std.mem.span(raw));
    }
    return false;
}

fn isDevelopmentValue(raw: []const u8) bool {
    const value = std.mem.trim(u8, raw, " \t\r\n");
    return std.ascii.eqlIgnoreCase(value, "development") or
        std.ascii.eqlIgnoreCase(value, "dev") or
        std.ascii.eqlIgnoreCase(value, "true") or
        std.mem.eql(u8, value, "1");
}

pub inline fn err(comptime fmt: []const u8, args: anytype) void {
    if (isDevelopment()) std.log.err(fmt, args);
}

pub inline fn warn(comptime fmt: []const u8, args: anytype) void {
    if (isDevelopment()) std.log.warn(fmt, args);
}

pub inline fn info(comptime fmt: []const u8, args: anytype) void {
    if (isDevelopment()) std.log.info(fmt, args);
}

pub inline fn debug(comptime fmt: []const u8, args: anytype) void {
    if (isDevelopment()) std.log.debug(fmt, args);
}

/// Same API as `std.log.scoped`, with the development gate applied.
pub fn scoped(comptime scope: @EnumLiteral()) type {
    return struct {
        const logger = std.log.scoped(scope);

        pub inline fn err(comptime fmt: []const u8, args: anytype) void {
            if (isDevelopment()) logger.err(fmt, args);
        }

        pub inline fn warn(comptime fmt: []const u8, args: anytype) void {
            if (isDevelopment()) logger.warn(fmt, args);
        }

        pub inline fn info(comptime fmt: []const u8, args: anytype) void {
            if (isDevelopment()) logger.info(fmt, args);
        }

        pub inline fn debug(comptime fmt: []const u8, args: anytype) void {
            if (isDevelopment()) logger.debug(fmt, args);
        }
    };
}

test "development values" {
    try std.testing.expect(isDevelopmentValue("development"));
    try std.testing.expect(isDevelopmentValue("DEV"));
    try std.testing.expect(isDevelopmentValue("1"));
    try std.testing.expect(isDevelopmentValue(" true "));
    try std.testing.expect(!isDevelopmentValue(""));
    try std.testing.expect(!isDevelopmentValue("production"));
    try std.testing.expect(!isDevelopmentValue("0"));
}

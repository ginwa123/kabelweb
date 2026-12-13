const std = @import("std");
const context_mod = @import("context.zig");
const ContextStore = context_mod.ContextStore;
const nextContextId = @import("context_id.zig").next;

pub const Session = struct {
    /// Server-side session storage. Wired by `GinwaServer.context_store` in main.zig. When `null`, the simple `set`/`get` API is disabled — handlers will get `error.NoContextStore` on `set` / `setInt` / `setBool` and `null` on `get` / `getString` / etc.
    context_store: ?*ContextStore,
    /// Context rebuilt from the incoming `Cookie: ctx=<id>` header. BORROWED from `context_store`; never free this directly.
    incoming: ?*context_mod.Context = null,
    /// Cookie id that produced `incoming`. Used by `flashString` to evict the entry from the store on consume. BORROWED from the store's internal dup — freed by `store.remove(id)`.
    incoming_id: ?[]const u8 = null,
    /// Context accumulating values set this request. Lazily created by the first `set` call; ownership transfers to the store via `flushPending` on a redirect.
    outgoing: ?*context_mod.Context = null,

    /// Build a session with an optional pre-populated `incoming` and `incoming_id`. The listen loop calls this after parsing the request and looking up the cookie in the store. `incoming_id` is the cookie id used to load `incoming` — needed by `flashString` to evict the entry from the store on consume.
    pub fn init(
        store: ?*ContextStore,
        incoming: ?*context_mod.Context,
        incoming_id: ?[]const u8,
    ) Session {
        return .{
            .context_store = store,
            .incoming = incoming,
            .incoming_id = incoming_id,
        };
    }

    /// No-op deinit. Kept for symmetry with the other request-scoped types so callers can write `defer session.deinit();` without thinking. All fields are either borrowed (`context_store`, `incoming`) or transferred-to-store (`outgoing`); nothing to free here.
    pub fn deinit(self: *Session) void {
        _ = self;
    }

    /// Store a string value for the next request. The redirect helper `HttpResponse.redirectWith` serialises pending values into a cookie; the next request's `get`/`getString` reads them back. Returns `error.NoContextStore` if the server didn't wire a `ContextStore` (no cookie round-trip is possible).
    pub fn set(self: *Session, key: []const u8, value: []const u8) !void {
        const store = self.context_store orelse return error.NoContextStore;
        if (self.outgoing == null) {
            self.outgoing = try store.newContext();
        }
        try self.outgoing.?.put(key, .{ .string = value });
    }

    /// Store an i64 for the next request.
    pub fn setInt(self: *Session, key: []const u8, value: i64) !void {
        const store = self.context_store orelse return error.NoContextStore;
        if (self.outgoing == null) {
            self.outgoing = try store.newContext();
        }
        try self.outgoing.?.put(key, .{ .int = value });
    }

    /// Store a bool for the next request.
    pub fn setBool(self: *Session, key: []const u8, value: bool) !void {
        const store = self.context_store orelse return error.NoContextStore;
        if (self.outgoing == null) {
            self.outgoing = try store.newContext();
        }
        try self.outgoing.?.put(key, .{ .bool = value });
    }

    /// Read a value by key. Walks outgoing (set this request) first, then incoming (rebuilt from the previous request's cookie). Returns `null` if no store is wired AND no incoming context is available locally — the only way to read is via a populated `incoming` (which itself requires a store).
    pub fn get(self: *const Session, key: []const u8) ?context_mod.Value {
        if (self.outgoing) |o| if (o.get(key)) |v| return v;
        if (self.incoming) |i| return i.get(key);
        return null;
    }

    /// Convenience: `get` projected to `[]const u8` (returns `null` for any non-string value or missing key).
    pub fn getString(self: *const Session, key: []const u8) ?[]const u8 {
        return if (self.get(key)) |v| switch (v) {
            .string => |s| s,
            else => null,
        } else null;
    }

    /// Convenience: `get` projected to `i64`.
    pub fn getInt(self: *const Session, key: []const u8) ?i64 {
        return if (self.get(key)) |v| switch (v) {
            .int => |n| n,
            else => null,
        } else null;
    }

    /// Convenience: `get` projected to `bool`.
    pub fn getBool(self: *const Session, key: []const u8) ?bool {
        return if (self.get(key)) |v| switch (v) {
            .bool => |b| b,
            else => null,
        } else null;
    }

    // ─── Rails-style flash messages (one-shot) ───────────────────────── The `flash` API matches Rails / Laravel / Django: set a value with `flash(k, v)` before redirecting; the next request reads it with `flashString(k)` (or `takeString`) which auto-evicts it from the store. Subsequent requests see nothing. Use this for "Welcome aboard!" banners and other one-shot notifications. For persistent per-user state (login flags, preferences) use the regular `set`/`getString` API.

    /// Set a one-shot flash message. Same storage as `set` — the difference is at read time: `flashString` evicts on consume. Rails-style `flash[:notice] = "..."`.
    pub fn flash(self: *Session, key: []const u8, value: []const u8) !void {
        const store = self.context_store orelse return error.NoContextStore;
        if (self.outgoing == null) {
            self.outgoing = try store.newContext();
        }
        try self.outgoing.?.put(key, .{ .string = value });
    }

    /// Read a one-shot flash message AND evict it. Rails-style `flash[:notice]`. After this call: - the key is removed from the underlying Context - if the Context is now empty AND it lives in the store, the whole entry is removed from the store - subsequent requests with the same cookie see no incoming Returns `null` if no incoming context or the key isn't there. The returned slice is owned by the per-request arena (ctx.allocator) so the caller can use it freely for the duration of the request.
    pub fn flashString(self: *Session, key: []const u8, allocator: std.mem.Allocator) ?[]const u8 {
        const incoming = self.incoming orelse return null;
        const val = incoming.get(key) orelse return null;
        const str = switch (val) {
            .string => |s| s,
            else => return null,
        };
        // Copy the string BEFORE evicting — `incoming.remove(key)` frees the heap-allocated value back to the store's allocator, and returning a slice into freed memory would be use-after-free.
        const owned = allocator.dupe(u8, str) catch return null;
        _ = incoming.remove(key);
        // If the Context is now empty AND it was loaded from the store, evict the whole entry. Empty contexts in the store are dead weight; removing them also frees the cookie id memory.
        if (incoming.values.count() == 0) {
            if (self.context_store) |store| {
                if (self.incoming_id) |id| {
                    store.remove(id);
                    self.incoming = null;
                    self.incoming_id = null;
                }
            }
        }
        return owned;
    }

    /// Move `outgoing` into the `ContextStore` and return the cookie id. Returns `null` if there's no outgoing Context or it's empty. Detaches `outgoing` so subsequent `set` calls start a fresh one. The returned id is store-owned memory (the store takes ownership via `putOwned`). The caller (typically `redirectWith`) uses it to build the cookie; the cookie's lifetime is bounded by response.deinit, and the id's lifetime is bounded by store.deinit.
    pub fn flushPending(self: *Session) !?[]const u8 {
        const store = self.context_store orelse return null;
        const out = self.outgoing orelse return null;
        if (out.values.count() == 0) return null;

        // Mint an opaque ID and hand it (and the Context) to the store. The store owns the id slice from here on — it's freed when the Context is removed or the store is destroyed.
        var id_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &id_buf, nextContextId(), .little);
        const id = try std.fmt.allocPrint(store.allocator, "{x}", .{id_buf});
        try store.putOwned(id, out);

        self.outgoing = null;
        return id;
    }
};

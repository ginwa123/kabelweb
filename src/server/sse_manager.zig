const std = @import("std");
const posix = std.posix;
const socket = posix.system;
const c = std.c;

const builtin = @import("builtin");

const is_windows = builtin.os.tag == .windows;
const is_linux = builtin.os.tag == .linux;
const is_macos = builtin.os.tag == .macos;
const is_bsd = switch (builtin.os.tag) {
    .freebsd, .openbsd, .netbsd, .dragonfly => true,
    else => false,
};

const sse_io = @import("sse_io.zig");
const worker_pool_mod = @import("worker_pool.zig");
const sendAll = sse_io.sendAll;
const timestamp = sse_io.timestamp;
const SSE_SEND_TIMEOUT_MS = sse_io.SSE_SEND_TIMEOUT_MS;

const LOOP_COUNT = 4;

/// Development-gated `[sse]` logger for SSE-manager diagnostics.
const log = @import("../log.zig").scoped(.sse);

/// Why a client was removed. Required parameter on every remove path so we can correlate the disconnects the frontend sees with the actual reason nalar dropped the connection. Add new variants here whenever you add a new removal path — the diagnostic goal is for the log line to be self-explanatory without reading the source.
pub const RemoveReason = enum {
    /// POLL.HUP — peer closed its side of the socket (TCP FIN or RST).
    poll_hup,
    /// POLL.ERR — kernel marked the socket as errored.
    poll_err,
    /// POLL.NVAL — fd was already closed (race or leak indicator).
    poll_nval,
    /// `read()` returned 0 (EOF) on a still-poll-able socket — peer sent FIN and we caught the EOF before HUP fired.
    eof_read,
    /// `sendHeartbeat` → `writeChunkedFrame` failed — peer is gone from the server's perspective (EPIPE / ECONNRESET / EBADF).
    heartbeat_write_failed,
    /// `sendToClient` → `writeChunkedFrame` failed mid-event.
    send_to_client_failed,
    /// `broadcast` / `broadcastTyped` → `writeChunkedFrame` failed.
    broadcast_write_failed,
    /// `sweepStaleClients` removed the client because last_heartbeat exceeded 3 heartbeat cycles (15 s by default).
    sweep_stale,
    /// `gracefulShutdown` / `deinit` — explicit, server-side intent.
    explicit_shutdown,
    /// Test code path that bypassed normal removal logic.
    test_only,
};

pub const Self = @This();

pub const SseClient = @import("sse_client.zig").SseClient;
pub const writeChunkedFrame = @import("sse_io.zig").writeChunkedFrame;
pub const setFdSendTimeout = @import("sse_io.zig").setFdSendTimeout;

pub const SseManager = struct {
    io: std.Io,
    clients: std.AutoHashMapUnmanaged([16]u8, *SseClient),
    fd_to_id: std.AutoHashMapUnmanaged(i32, [16]u8),
    lock: std.Io.Mutex = .init,
    allocator: std.mem.Allocator,
    server_allocator: std.mem.Allocator,
    running: bool,
    /// Joinable handles for the `runEventLoop` threads started by `startEventLoop`. `stop()` / `deinit()` join them, which is the teardown barrier that keeps a loop from touching freed clients/maps. Plain `std.Thread`, deliberately NOT `std.Io.Group` / `io.concurrent`: each loop parks in a blocking `poll()` on a raw fd, and a runtime-scheduled task that blocks inside a raw syscall is not guaranteed to make progress. Observed in production (desktop app + example server): the 4 loop tasks reached `poll(fds, 15000)` and never woke again — the syscall's timeout never fired — so `sendHeartbeat` was never reached, `data: ping` never hit the wire, and every client stall-reconnected forever. A dedicated OS thread has no executor coupling: its poll timeout always fires, so heartbeats (and the `running == false` exit check) always run.
    loop_threads: std.ArrayListUnmanaged(std.Thread) = .empty,
    loop_threads_lock: std.atomic.Mutex = .unlocked,
    on_disconnect: ?*const fn (client_id: [16]u8) void = null,
    /// Serializes fan-out rounds (one event written by several threads).
    broadcast_lock: std.atomic.Mutex = .unlocked,
    /// Persistent writers for broadcast fan-out; started on first use.
    fanout_pool: ?worker_pool_mod.WorkerPool = null,
    /// How many writers one broadcast round is split across (default 4).
    fanout_threads: usize = FANOUT_THREADS,
    fanout_remaining: std.atomic.Value(u32) = .init(0),
    notify_pipe: [2]i32,
    /// Set once `drainPipeNonBlocking` has flipped the notify pipe's read end to O_NONBLOCK. Idempotent (double fcntl SETFL is harmless) so no extra lock is needed.
    pipe_nonblock_set: bool = false,

    pub fn init(allocator: std.mem.Allocator, server_allocator: std.mem.Allocator, io: std.Io) !SseManager {
        var notify_pipe: [2]i32 = .{ -1, -1 };
        if (!is_windows) {
            const rc = socket.pipe(&notify_pipe);
            if (rc < 0) return error.PipeFailed;
        }
        return .{
            .clients = .empty,
            .fd_to_id = .empty,
            .lock = .init,
            .allocator = allocator,
            .server_allocator = server_allocator,
            .running = true,
            .io = io,
            .notify_pipe = notify_pipe,
        };
    }

    pub fn deinit(self: *SseManager) void {
        // Stop AND JOIN the heartbeat loops before touching anything they use. The join is the teardown barrier: a loop can otherwise be mid-`removeClientByFd` against these maps while we free them (misalignment panic in `fetchRemove`). Bounded — each loop wakes from its poll within one slice and re-checks `running`.
        self.stop();
        self.lock.lock(self.io) catch @panic("sse manager lock failed");
        defer self.lock.unlock(self.io);

        var it = self.clients.iterator();
        while (it.next()) |entry| {
            // Use the full `deinit()` (not `forceDestroy()`) so each client's per-client arena (which holds every message string ever sent through `sendToClient` and any other allocations made via `client.allocator()`) is freed. `forceDestroy` closes the fd but leaks the arena — for a long-lived server that has served many distinct connections, that leak accumulates to the point of `ProcessFdQuotaExceeded` (the prior commit `5df11a9a` documented a 1011-FD leak; the leaked ARENA memory is the same shape of bug, just measured in bytes instead of FDs).
            entry.value_ptr.*.release(self.server_allocator);
        }
        // Free the map buckets (not just clearRetainingCapacity): this is deinit — the manager is being destroyed, so retained capacity would leak (caught by leak-checking tests on any server that ever registered an SSE client, loop or threaded path alike).
        self.clients.deinit(self.server_allocator);
        self.fd_to_id.deinit(self.server_allocator);

        if (self.fanout_pool) |*pool| {
            pool.deinit();
            self.fanout_pool = null;
        }
        if (!is_windows) {
            if (self.notify_pipe[0] >= 0) _ = socket.close(self.notify_pipe[0]);
            if (self.notify_pipe[1] >= 0) _ = socket.close(self.notify_pipe[1]);
        }
    }

    pub fn registerClient(self: *SseManager, fd: i32) ![16]u8 {
        _ = try self.lock.lock(self.io);
        defer self.lock.unlock(self.io);

        if (self.getClientIdByFdLocked(fd)) |id| return id;

        var id: [16]u8 = undefined;
        while (true) {
            self.io.random(&id);
            if (!self.clients.contains(id)) break;
        }

        const client = try self.server_allocator.create(SseClient);
        client.* = SseClient.init(id, fd, self.allocator, self.io);

        // Bound every subsequent write on this socket. Without this, a peer that stops reading parks whichever thread emits the next SSE event — while holding `self.lock` — which stalls every SSE emit in the process (see `SSE_SEND_TIMEOUT_MS` for the full agent-abort chain). Best-effort: failures are ignored.
        setFdSendTimeout(fd, SSE_SEND_TIMEOUT_MS);

        try self.clients.put(self.server_allocator, id, client);
        try self.fd_to_id.put(self.server_allocator, fd, id);

        log.info("register fd={d} id={x} total_clients={d}", .{ fd, id, self.clients.count() });

        // Wake up all event loops so they pick up the new client
        self.notifyLoops();

        return id;
    }

    /// Test-only helper that registers `fd` with a caller-provided id, bypassing `self.io.random` (which requires being called on the Io runtime's own thread and therefore crashes when called from a unit test's main thread). NOT for production use — production code should call `registerClient` so the id is cryptographically random and collisions are detected.
    pub fn registerClientForTest(self: *SseManager, fd: i32, id: [16]u8) ![16]u8 {
        // Skip the std.Io.Mutex here: the Io runtime's `lock` requires being called from the Io thread, and we're in a unit test's main thread. Tests must not call this concurrently with other SseManager methods.
        if (self.fd_to_id.get(fd)) |existing| return existing;
        if (self.clients.contains(id)) return error.TestIdAlreadyUsed;

        const client = try self.server_allocator.create(SseClient);
        client.* = SseClient.init(id, fd, self.allocator, self.io);

        try self.clients.put(self.server_allocator, id, client);
        try self.fd_to_id.put(self.server_allocator, fd, id);

        return id;
    }

    pub fn removeClient(self: *SseManager, id: [16]u8, reason: RemoveReason) void {
        self.lock.lock(self.io) catch @panic("sse manager lock failed");
        defer self.lock.unlock(self.io);

        if (self.clients.fetchRemove(id)) |entry| {
            _ = self.fd_to_id.remove(entry.value.*.fd);
            const fd = entry.value.*.fd;
            log.info("remove fd={d} id={x} reason={s} remaining={d}", .{
                fd, id, @tagName(reason), self.clients.count(),
            });
            // Send the chunked-encoding terminator (0\r\n\r\n) BEFORE closing the fd so intermediaries (Vite, browser) can finalize their chunked-decoding state cleanly. The write will fail silently if the peer is already gone (which is the common POLL.HUP case), and that's fine.
            _ = sendAll(entry.value.*.fd, "0\r\n\r\n");
            entry.value.*.release(self.server_allocator);
            if (self.on_disconnect) |cb| cb(id);
        }
    }

    pub fn removeClientByFd(self: *SseManager, fd: i32, reason: RemoveReason) ?[16]u8 {
        self.lock.lock(self.io) catch @panic("sse manager lock failed");
        defer self.lock.unlock(self.io);

        if (self.fd_to_id.fetchRemove(fd)) |entry| {
            const id = entry.value;
            if (self.clients.fetchRemove(id)) |client_entry| {
                log.info("remove fd={d} id={x} reason={s} remaining={d}", .{
                    fd, id, @tagName(reason), self.clients.count(),
                });
                // Same as removeClient: send terminator BEFORE close.
                _ = sendAll(client_entry.value.*.fd, "0\r\n\r\n");
                client_entry.value.*.release(self.server_allocator);
            }
            if (self.on_disconnect) |cb| cb(id);
            return id;
        }
        return null;
    }

    fn getClientIdByFdLocked(self: *SseManager, fd: i32) ?[16]u8 {
        return self.fd_to_id.get(fd);
    }

    pub fn getClientIdByFd(self: *SseManager, fd: i32) ?[16]u8 {
        self.lock.lock(self.io) catch @panic("sse manager lock failed");
        defer self.lock.unlock(self.io);
        return self.getClientIdByFdLocked(fd);
    }

    fn notifyLoops(self: *SseManager) void {
        if (!is_windows and self.notify_pipe[1] >= 0) {
            var byte_buf: [1]u8 = .{'x'};
            _ = socket.write(self.notify_pipe[1], &byte_buf, 1);
        }
    }

    /// Drain the notify pipe WITHOUT blocking. Every byte is an equivalent
    /// wakeup, so a loop consumes the WHOLE batch and rebuilds its poll set
    /// once per batch. The old one-byte-per-call rule forced a full O(N)
    /// rebuild for every registration on every loop -- at 14 k clients that
    /// feedback loop throttled registration to ~350/s. Both ends are
    /// non-blocking: a drain can never park a loop, and a registration can
    /// never block on a full pipe. A loop that misses a wakeup still rebuilds
    /// on its next poll timeout (<= 250 ms), so shard updates stay bounded.
    fn drainPipeNonBlocking(self: *SseManager) void {
        if (is_windows) return;
        const read_fd = self.notify_pipe[0];
        if (read_fd < 0) return;

        if (!self.pipe_nonblock_set) {
            setFdNonBlocking(read_fd);
            setFdNonBlocking(self.notify_pipe[1]);
            self.pipe_nonblock_set = true;
        }

        var buf: [64]u8 = undefined;
        while (true) {
            const n = socket.read(read_fd, &buf, buf.len);
            if (n <= 0) break; // EAGAIN: batch drained
        }
    }

    /// Start LOOP_COUNT event loops as dedicated OS threads. Returns once the threads are spawned (each loop then runs for the manager's lifetime). Why plain `std.Thread` and not `io.concurrent`/`Io.Group`: see the `loop_threads` field contract — a runtime-scheduled task that blocks in the raw `poll()` used by `runEventLoop` was observed to never wake, which silently killed every heartbeat. `stop()` joins exactly these handles.
    pub fn startEventLoop(self: *SseManager, heartbeat_secs: u32) !void {
        self.running = true;
        for (0..LOOP_COUNT) |loop_id| {
            const t = std.Thread.spawn(
                .{},
                struct {
                    fn run(mgr: *SseManager, secs: u32, id: usize) void {
                        mgr.runEventLoop(secs, id);
                    }
                }.run,
                .{ self, heartbeat_secs, loop_id },
            ) catch |err| {
                // Roll back the loops already started so a retry doesn't leave two sets heartbeating the same clients.
                self.stop();
                return err;
            };
            while (!self.loop_threads_lock.tryLock()) std.atomic.spinLoopHint();
            self.loop_threads.append(self.allocator, t) catch {
                self.loop_threads_lock.unlock();
                // Tracking failed (OOM) — the thread is already running and still exits on `running == false`; detach so the handle doesn't leak, and let `stop()` join the rest.
                t.detach();
                continue;
            };
            self.loop_threads_lock.unlock();
        }
    }

    /// Signal the loops to exit and JOIN them. Idempotent: a second call finds no handles and returns immediately.
    pub fn stop(self: *SseManager) void {
        self.running = false;
        self.notifyLoops();
        self.joinLoops();
    }

    /// Join (and drop) every handle in `loop_threads`. Bounded: each loop wakes from its poll within one slice, sees `running == false`, and returns.
    fn joinLoops(self: *SseManager) void {
        while (!self.loop_threads_lock.tryLock()) std.atomic.spinLoopHint();
        const threads = self.loop_threads.toOwnedSlice(self.allocator) catch {
            self.loop_threads_lock.unlock();
            return;
        };
        self.loop_threads_lock.unlock();
        defer if (threads.len > 0) self.allocator.free(threads);
        for (threads) |t| t.join();
    }

    pub fn gracefulShutdown(self: *SseManager) void {
        const close_msg = "event: close\ndata: Server shutting down\n\n";

        self.lock.lock(self.io) catch @panic("sse manager lock failed");
        defer self.lock.unlock(self.io);

        var it = self.clients.iterator();
        while (it.next()) |entry| {
            const fd = entry.value_ptr.*.fd;
            // Send the close event as one chunked frame, then send the chunked-encoding terminator (0\r\n\r\n) so the peer can finalize its chunked-decoding state cleanly. Both writes are best-effort — `deinit` below closes the fd regardless, and a stale peer will get EPOLLHUP on its next read.
            writeChunkedFrame(fd, close_msg) catch {};
            _ = sendAll(fd, "0\r\n\r\n");
        }

        log.info("gracefulShutdown removing={d}", .{self.clients.count()});
        while (self.clients.count() > 0) {
            var it2 = self.clients.iterator();
            if (it2.next()) |entry| {
                const client = entry.value_ptr.*;
                const id = entry.key_ptr.*;
                const fd = client.fd;
                _ = self.clients.remove(id);
                _ = self.fd_to_id.remove(fd);
                client.release(self.server_allocator);
            }
        }
        self.clients.clearRetainingCapacity();
        self.fd_to_id.clearRetainingCapacity();
    }

    /// Each loop handles clients at indices where client_index % LOOP_COUNT == loop_id
    fn runEventLoop(self: *SseManager, heartbeat_secs: u32, loop_id: usize) void {
        const heartbeat_ms: i32 = @intCast(heartbeat_secs * 1000);
        var last_hb: i64 = @intCast(timestamp(self.io));

        while (self.running) {
            // --- snapshot fds under lock (fast, no poll while holding lock) ---
            self.lock.lock(self.io) catch @panic("sse manager lock failed");

            var my_fds = std.ArrayListUnmanaged(i32).empty;
            defer my_fds.deinit(self.allocator);

            var it = self.clients.iterator();
            while (it.next()) |entry| {
                // deterministic ownership by client id — stable across inserts/removes
                if (entry.value_ptr.*.id[0] % LOOP_COUNT == loop_id) {
                    my_fds.append(self.allocator, entry.value_ptr.*.fd) catch break;
                }
            }
            self.lock.unlock(self.io); // release before poll — critical

            const has_pipe = self.notify_pipe[0] >= 0;
            const total_fds = if (has_pipe) my_fds.items.len + 1 else my_fds.items.len;

            if (total_fds == 0) {
                // no clients — wait for notification or heartbeat interval
                if (!is_windows) {
                    var ts: socket.timespec = .{
                        .sec = @intCast(heartbeat_secs),
                        .nsec = 0,
                    };
                    _ = socket.nanosleep(&ts, null);
                } else {
                    // Zig 0.16 removed `.{ .seconds = N }` from std.Io.Duration — only `.{ .nanoseconds = N }` is available. Convert the wall-clock heartbeat interval (heartbeat_secs, a u32) to nanoseconds via std.time.ns_per_s. The cast to i96 is safe: heartbeat_ns fits in i64 (the underlying type of `nanoseconds` minus its 32 sign bits is huge), and the @as(i96, ...) widening is always lossless for non-negative u64 values. NB: widen heartbeat_secs to u64 BEFORE the multiply — multiplying u32 by the comptime int 1_000_000_000 produces a u32 result which OVERFLOWS for any heartbeat_secs >= 5 (5 * 1e9 > u32 max = 4_294_967_295). That was the source of the "thread panic: integer overflow" on Windows startup — every SSE worker thread crashed before it could service any clients, leaving the HTTP server unable to accept /health probes from nalar-desktop → AutoSpawnFailed.
                    std.Io.sleep(self.io, .{ .nanoseconds = @as(i96, @intCast(@as(u64, heartbeat_secs) * std.time.ns_per_s)) }, .real) catch {};
                }
                continue;
            }

            // === Windows path: no posix.poll/pollfd/POLL.* available. The SSE manager is designed around posix.poll for socket readiness, which doesn't exist on Windows (use WSAPoll from std.os.windows.ws2_32 with different namespace + types). The SSE server on Windows still works — clients receive data via the direct `sendHeartbeat` / `broadcast` write paths below. Full Windows SSE support requires porting the poll-based loop to WSAPoll, which is out of scope for the fix-windows-ci task. Disconnect detection on Windows therefore relies on heartbeat write failures + the periodic sweep (same as the Linux belt-and-suspenders path), NOT on poll HUP/ERR. CRITICAL: this branch MUST call sendHeartbeat + sweep on the same cadence as the Linux path. The frontend SseClient has a 7s stall detector (stallThresholdMs) with stallRecovery that force-reconnects on silence. Skipping the heartbeat here leaves Windows clients silent forever → EventSource connects, gets `connected`, then stall-reconnects every 7s.
            if (is_windows) {
                std.Io.sleep(self.io, .{ .nanoseconds = @as(i96, @intCast(@as(u64, heartbeat_secs) * std.time.ns_per_s)) }, .real) catch {};
                const now_win: i64 = @intCast(timestamp(self.io));
                if (now_win - last_hb >= heartbeat_ms) {
                    self.sendHeartbeat(loop_id);
                    last_hb = now_win;
                    self.sweepStaleClients(@as(u64, @intCast(heartbeat_ms)) * 3, 64);
                }
                continue;
            }

            var poll_fds: []posix.pollfd = self.allocator.alloc(posix.pollfd, total_fds) catch {
                if (!is_windows) {
                    var ts: socket.timespec = .{
                        .sec = @intCast(heartbeat_secs),
                        .nsec = 0,
                    };
                    _ = socket.nanosleep(&ts, null);
                } else {
                    std.Io.sleep(self.io, .{ .nanoseconds = @as(i96, @intCast(@as(u64, heartbeat_secs) * std.time.ns_per_s)) }, .real) catch {};
                }
                continue;
            };
            defer self.allocator.free(poll_fds);

            var idx: usize = 0;
            if (has_pipe) {
                poll_fds[0] = .{
                    .fd = self.notify_pipe[0],
                    .events = posix.POLL.IN,
                    .revents = undefined,
                };
                idx = 1;
            }
            for (my_fds.items) |fd| {
                poll_fds[idx] = .{
                    .fd = fd,
                    .events = posix.POLL.IN | posix.POLL.HUP | posix.POLL.NVAL,
                    .revents = undefined,
                };
                idx += 1;
            }

            // poll blocks here — lock is FREE, sendToClient/registerClient can proceed Bounded slice (not the whole heartbeat interval): `stop()` / `deinit` then join a loop within ~one slice instead of up to `heartbeat_secs`, and the heartbeat can't be pushed past its deadline by a single long wait. The `now - last_hb >= heartbeat_ms` check below still owns the actual cadence, so slicing changes nothing about it.
            const poll_slice_ms: i32 = 250;
            _ = posix.poll(poll_fds, @min(heartbeat_ms, poll_slice_ms)) catch continue;

            for (poll_fds[0..total_fds]) |pfd| {
                const revents = @as(u16, @bitCast(pfd.revents));
                if (revents == 0) continue;

                const poll_err = @as(u16, @intCast(posix.POLL.ERR));
                const poll_hup = @as(u16, @intCast(posix.POLL.HUP));
                // POLL.NVAL is the only event the kernel can set on a "sock but not IPv4" orphan FD — the classic signature of a leaked FD whose underlying kernel socket has already been reaped (peer FIN + 2MSL + unlink) but whose userspace FD was never close()'d. Without this branch, those FDs are invisible to the reaper and accumulate until `RLIMIT_NOFILE` is hit, surfacing as `ProcessFdQuotaExceeded` for every FD-allocating syscall (`read_file`, `bash`, sub-agent `spawn`, etc.).
                const poll_nval = @as(u16, @intCast(posix.POLL.NVAL));
                const poll_in = @as(u16, @intCast(posix.POLL.IN));

                if (revents & (poll_err | poll_hup | poll_nval) != 0) {
                    log.debug("poll revents fd={d} revents=0x{x}", .{ pfd.fd, revents });
                    if (revents & poll_hup != 0) {
                        _ = self.removeClientByFd(pfd.fd, .poll_hup);
                    } else if (revents & poll_err != 0) {
                        _ = self.removeClientByFd(pfd.fd, .poll_err);
                    } else {
                        _ = self.removeClientByFd(pfd.fd, .poll_nval);
                    }
                    continue;
                }

                if (revents & poll_in != 0) {
                    if (has_pipe and pfd.fd == self.notify_pipe[0]) {
                        if (!is_windows) {
                            // Consume exactly ONE wakeup byte, non-blocking. The old blocking drain-everything read stranded the other LOOP_COUNT-1 event loops forever — see drainPipeNonBlocking's doc comment.
                            self.drainPipeNonBlocking();
                        }
                    } else {
                        var buf: [64]u8 = undefined;
                        const n = socket.read(pfd.fd, &buf, buf.len);
                        if (n <= 0) {
                            log.debug("read() returned {d} on fd={d} (EOF or error)", .{ n, pfd.fd });
                            _ = self.removeClientByFd(pfd.fd, .eof_read);
                        }
                    }
                }
            }

            // only send heartbeat when actually due
            const now: i64 = @intCast(timestamp(self.io));
            if (now - last_hb >= heartbeat_ms) {
                self.sendHeartbeat(loop_id);
                last_hb = now;
                // Belt-and-suspenders sweep: pick up any client whose `last_heartbeat` is older than 3 heartbeat cycles. Defends against any future bug that lets a dead client slip past the poll reaper (POLL.HUP/ERR/NVAL) and the heartbeat reaper (EPIPE/ECONNRESET/EBADF). Capped at 64 removals per iteration to avoid O(N²) behaviour when many clients go stale at once (e.g., a server-side rollback).
                self.sweepStaleClients(@as(u64, @intCast(heartbeat_ms)) * 3, 64);
            }
        }
    }

    /// Sweep clients whose `last_heartbeat` is older than `max_stale_ms`. Removes up to `max_per_call` clients per call to bound the worst-case CPU cost when a large batch goes stale at once. Must be called under the per-loop cadence — typically once per heartbeat cycle. Exposed as `pub` so the unit test can verify the staleness sweep without standing up the full event loop. Production callers should rely on `runEventLoop`'s per-cycle call.
    pub fn sweepStaleClients(self: *SseManager, max_stale_ms: u64, max_per_call: usize) void {
        const now = timestamp(self.io);

        self.lock.lock(self.io) catch @panic("sse manager lock failed");
        defer self.lock.unlock(self.io);

        var stale_ids: std.ArrayListUnmanaged([16]u8) = .empty;
        defer stale_ids.deinit(self.allocator);

        var it = self.clients.iterator();
        outer: while (it.next()) |entry| {
            const client = entry.value_ptr.*;
            const age_ms = now -| client.last_heartbeat;
            if (age_ms > max_stale_ms) {
                stale_ids.append(self.allocator, client.id) catch break :outer;
                if (stale_ids.items.len >= max_per_call) break :outer;
            }
        }

        // Reap under the same lock. Mirrors the close-before-deinit pattern in `removeClient` so partial-write chunked frames don't produce `ERR_INCOMPLETE_CHUNKED_ENCODING` in the browser.
        for (stale_ids.items) |id| {
            if (self.clients.fetchRemove(id)) |entry| {
                const fd = entry.value.*.fd;
                _ = self.fd_to_id.remove(fd);
                log.info("sweepStale fd={d} id={x} age_ms={d} threshold_ms={d}", .{
                    fd, id, now -| entry.value.*.last_heartbeat, max_stale_ms,
                });
                _ = sendAll(fd, "0\r\n\r\n");
                entry.value.*.deinit();
                self.server_allocator.destroy(entry.value);
            }
        }
    }

    /// Only send heartbeat to clients owned by this loop
    fn sendHeartbeat(self: *SseManager, loop_id: usize) void {
        const ping = "data: ping\n\n";

        // Snapshot the client pointers under the lock. Without the lock, a concurrent `registerClient` / `removeClient` could invalidate the iterator or free a client we are about to dereference — the resulting use-after-free corrupts the heap, and a write to an already-closed fd can also produce a half-flushed chunked frame (no terminating `0\r\n\r\n`), which the browser then surfaces as `net::ERR_INCOMPLETE_CHUNKED_ENCODING 200 (OK)` after the long-idle page finally drops the connection. The probability of hitting this race grows with uptime and concurrent register/remove activity, which matches the "long period on page" symptom from the user report.
        self.lock.lock(self.io) catch @panic("sse manager lock failed");
        var client_ptrs: std.ArrayListUnmanaged(*SseClient) = .empty;
        defer client_ptrs.deinit(self.allocator);

        var it = self.clients.iterator();
        // Shard by `id[0] % LOOP_COUNT` to MATCH the poll loop's sharding rule (`sse_manager.zig:308`). The previous implementation used `global_idx % LOOP_COUNT`, which depended on hashmap iteration order — two shards can disagree on which loop "owns" a client. While every client was still heartbeated (the modulo covered all residue classes), the sharding rule had to match the poll loop's so future per-client ownership invariants (e.g., the periodic sweep in `sweepStaleClients`) can rely on a single source of truth.
        while (it.next()) |entry| {
            if (entry.value_ptr.*.id[0] % LOOP_COUNT == loop_id) {
                entry.value_ptr.*.retain();
                client_ptrs.append(self.allocator, entry.value_ptr.*) catch {
                    entry.value_ptr.*.release(self.server_allocator);
                    break;
                };
            }
        }
        self.lock.unlock(self.io);

        var dead_ids: std.ArrayListUnmanaged([16]u8) = .empty;
        defer dead_ids.deinit(self.allocator);

        for (client_ptrs.items) |client| {
            defer client.release(self.server_allocator);
            // Route through `SseClient.sendEvent` so the ping takes the PER-CLIENT lock. Writing the chunked frame unlocked raced with concurrent `sendToClient` / broadcast writers on the same fd: two threads interleaving their `<hex len>\r\n` headers + payloads corrupt the chunked framing, which the browser surfaces as a protocol error → EventSource reconnects forever. The manager-lock snapshot above only protects the client LIST, not the fd's byte stream. Only update `last_heartbeat` on a SUCCESSFUL write so the periodic sweep (`sweepStaleClients`) can still reap a client whose pings keep failing.
            if (client.sendEvent(ping)) |_| {
                client.last_heartbeat = timestamp(self.io);
                log.info("heartbeat sent fd={d} id={x}", .{ client.fd, client.id });
            } else |_| {
                log.info("heartbeat write FAILED fd={d} id={x}", .{ client.fd, client.id });
                dead_ids.append(self.allocator, client.id) catch break;
            }
        }

        for (dead_ids.items) |id| {
            self.removeClient(id, .heartbeat_write_failed);
        }
    }

    pub fn sendToClient(self: *SseManager, id: [16]u8, data: []const u8) !void {
        // Acquire the per-manager lock BEFORE reading from `self.clients` so a concurrent `registerClient` / `removeClient` cannot rehash the underlying bucket array out from under us (which would read freed memory and — if `client.fd` happened to be recycled by a subsequent `registerClient` — write chunked data to the wrong socket, causing `removeClient` on the failure path to fire against a foreign client and leak the real victim's fd). See the "sendToClient UAF" audit in docs/superpowers/plans/2026-07-01-fix-remaining-fd-leak-risks.md.
        self.lock.lock(self.io) catch @panic("sse manager lock failed");
        defer self.lock.unlock(self.io);

        const client = self.clients.get(id) orelse return error.ClientNotFound;

        // Route through the chunked-encoding helper so the peer's HTTP/1.1 chunked-decoder can parse the byte stream. A write failure (peer gone) means the client is dead; remove it and bubble up the error to the caller. Zig pattern: `if (error_union) { success } else |err| { ... }` compiles because the else branch handles the error and returns it — the body of the if-statement is reached only on success. The payload capture `|_|` is required because `writeChunkedFrame` returns `!void` (no payload) and the pattern needs explicit binding for the success branch.
        if (writeChunkedFrame(client.fd, data)) |_| {
            // success
        } else |_| {
            log.info("sendToClient write FAILED fd={d} id={x}", .{ client.fd, id });
            // Failed write — inline the remove logic so we don't try to re-acquire `self.lock` (which we already hold). Mirrors the close-before-deinit pattern in `removeClient` so partial chunked frames don't produce `ERR_INCOMPLETE_CHUNKED_ENCODING` in the browser.
            if (self.clients.fetchRemove(id)) |entry| {
                const fd = entry.value.*.fd;
                log.info("remove fd={d} id={x} reason={s} remaining={d}", .{
                    fd, id, @tagName(RemoveReason.send_to_client_failed), self.clients.count(),
                });
                _ = self.fd_to_id.remove(fd);
                _ = sendAll(fd, "0\r\n\r\n");
                entry.value.*.deinit();
                self.server_allocator.destroy(entry.value);
            }
            if (self.on_disconnect) |cb| cb(id);
            // The only error variant in the `writeChunkedFrame` error set is `WriteFailed`; map it to ClientDisconnected to preserve the original public API of `sendToClient`.
            return error.ClientDisconnected;
        }
    }

    pub const FANOUT_THREADS = 4;

    /// Tune the fan-out width before the first broadcast (the pool is sized
    /// once). Values < 1 fall back to the default.
    pub fn setFanoutThreads(self: *SseManager, n: usize) void {
        if (n >= 1) self.fanout_threads = n;
    }

    /// Renders one recipient's payload at write time (e.g. a per-connection
    /// timestamp). `now_ns` is CLOCK realtime, the same clock clients compare to.
    pub const PayloadFn = *const fn (ctx: *anyopaque, buf: []u8, now_ns: u64) []const u8;

    const FanoutJob = struct {
        manager: *SseManager,
        event: []const u8,
        ctx: *anyopaque = undefined,
        format: ?PayloadFn = null,
        clients: []*SseClient,
        payload_buf: [512]u8 = undefined,
        /// Lives on the broadcaster's stack; it waits before returning.
        remaining: *std.atomic.Value(u32),
    };

    fn fanoutRun(raw: *anyopaque) void {
        const job: *FanoutJob = @ptrCast(@alignCast(raw));
        for (job.clients) |client| {
            const payload = if (job.format) |format|
                format(job.ctx, &job.payload_buf, @intCast(std.Io.Timestamp.now(job.manager.io, .real).nanoseconds))
            else
                job.event;
            if (payload.len == 0) continue;
            if (client.sendEvent(payload)) |_| {} else |_| {
                job.manager.removeClient(client.id, .broadcast_write_failed);
            }
        }
        _ = job.remaining.fetchSub(1, .acq_rel);
    }

    /// Write to every client on the calling thread. Used when the set is small
    /// and, for paced delivery, deliberately for every bucket: a thread handoff
    /// per bucket would blur the delivery phases.
    fn writeInline(self: *SseManager, event: []const u8, format: ?PayloadFn, ctx: *anyopaque, ptrs: []*SseClient) void {
        var payload_buf: [512]u8 = undefined;
        for (ptrs) |client| {
            const payload = if (format) |format_fn|
                format_fn(ctx, &payload_buf, @intCast(std.Io.Timestamp.now(self.io, .real).nanoseconds))
            else
                event;
            if (payload.len == 0) continue;
            if (client.sendEvent(payload)) |_| {} else |_| self.removeClient(client.id, .broadcast_write_failed);
        }
    }

    fn ensureFanoutPool(self: *SseManager) ?*worker_pool_mod.WorkerPool {
        if (self.fanout_pool != null) return &self.fanout_pool.?;
        // Install into the field BEFORE start(): the workers are handed
        // `self`, so a start on a stack copy would leave them waiting on a
        // dead mutex (jobs never run, the broadcast wait never ends).
        self.fanout_pool = worker_pool_mod.WorkerPool.init(self.allocator, self.io, .{
            .thread_count = self.fanout_threads,
            .queue_depth = 64,
        }) catch {
            self.fanout_pool = null;
            return null;
        };
        self.fanout_pool.?.start() catch {
            self.fanout_pool.?.deinit();
            self.fanout_pool = null;
            return null;
        };
        return &self.fanout_pool.?;
    }

    /// Write `event` to every client in `ptrs` (refs held by the caller).
    /// Small sets stay inline; large ones are split across the fan-out pool so
    /// one broadcast round is not a single thread's write loop.
    fn fanoutWrite(self: *SseManager, event: []const u8, ptrs: []*SseClient) void {
        self.fanoutWriteFmt(event, null, undefined, ptrs);
    }

    fn fanoutWriteFmt(self: *SseManager, event: []const u8, format: ?PayloadFn, ctx: *anyopaque, ptrs: []*SseClient) void {
        const pool: ?*worker_pool_mod.WorkerPool = if (ptrs.len >= 256) self.ensureFanoutPool() else null;
        if (pool == null) {
            self.writeInline(event, format, ctx, ptrs);
            return;
        }
        const width = self.fanout_threads;
        var jobs_buf: [64]FanoutJob = undefined;
        const jobs = jobs_buf[0..width];
        var remaining = std.atomic.Value(u32).init(@intCast(width));
        const chunk = ptrs.len / width + 1;
        for (0..width) |k| {
            const lo = k * chunk;
            if (lo >= ptrs.len) {
                _ = remaining.fetchSub(1, .acq_rel);
                continue;
            }
            jobs[k] = .{
                .manager = self,
                .event = event,
                .ctx = ctx,
                .format = format,
                .clients = ptrs[lo..@min(lo + chunk, ptrs.len)],
                .remaining = &remaining,
            };
            pool.?.submit(.{ .run = fanoutRun, .ctx = @ptrCast(&jobs[k]) }) catch fanoutRun(@ptrCast(&jobs[k]));
        }
        // Always wait: the counter lives on this stack.
        var spins: usize = 0;
        while (remaining.load(.acquire) != 0) {
            std.Io.sleep(self.io, .{ .nanoseconds = 20 * std.time.ns_per_us }, .real) catch {};
            spins += 1;
            if (spins % 500_000 == 0) log.info("fanout still waiting: remaining={d}", .{remaining.load(.acquire)});
        }
    }

    /// Like `broadcast`, but the payload is rendered per recipient at write
    /// time through `format` (the fan-out workers call it with their own
    /// buffer). Synchronous: returns after every recipient was written.
    pub fn broadcastEach(self: *SseManager, ctx: *anyopaque, format: PayloadFn) !void {
        self.lock.lock(self.io) catch @panic("sse manager lock failed");
        var client_ptrs: std.ArrayListUnmanaged(*SseClient) = .empty;
        defer client_ptrs.deinit(self.allocator);
        try client_ptrs.ensureTotalCapacity(self.allocator, self.clients.count());
        var it = self.clients.iterator();
        while (it.next()) |entry| {
            entry.value_ptr.*.retain();
            client_ptrs.append(self.allocator, entry.value_ptr.*) catch {
                entry.value_ptr.*.release(self.server_allocator);
                break;
            };
        }
        self.lock.unlock(self.io);

        self.fanoutWriteFmt("", format, ctx, client_ptrs.items);
        for (client_ptrs.items) |client| client.release(self.server_allocator);
    }

    /// Like `broadcastEach`, but spreads delivery across `window_ns` instead of
    /// writing to every client in one burst. Each client owns a stable phase
    /// (hash of its id), so it receives its event at the same offset inside
    /// every window: the load on the network stack and on slow consumers is a
    /// trickle rather than a thundering herd, which keeps queueing delay (and
    /// therefore delivery latency) near zero. Blocks for roughly `window_ns`.
    pub fn broadcastEachPaced(
        self: *SseManager,
        ctx: *anyopaque,
        format: PayloadFn,
        window_ns: u64,
        buckets: usize,
    ) !void {
        if (window_ns == 0 or buckets <= 1) return self.broadcastEach(ctx, format);
        const k = @min(buckets, 1024);

        self.lock.lock(self.io) catch @panic("sse manager lock failed");
        var client_ptrs: std.ArrayListUnmanaged(*SseClient) = .empty;
        defer client_ptrs.deinit(self.allocator);
        try client_ptrs.ensureTotalCapacity(self.allocator, self.clients.count());
        var it = self.clients.iterator();
        while (it.next()) |entry| {
            entry.value_ptr.*.retain();
            client_ptrs.append(self.allocator, entry.value_ptr.*) catch {
                entry.value_ptr.*.release(self.server_allocator);
                break;
            };
        }
        self.lock.unlock(self.io);
        defer for (client_ptrs.items) |client| client.release(self.server_allocator);
        if (client_ptrs.items.len == 0) return;

        // Bucket by stable phase. The lists are rebuilt every window, but the
        // phase a client lands in never changes, so its delivery slot is
        // steady across ticks (no jitter between rounds).
        const lists = try self.allocator.alloc(std.ArrayListUnmanaged(*SseClient), k);
        defer {
            for (lists) |*list| list.deinit(self.allocator);
            self.allocator.free(lists);
        }
        for (lists) |*list| list.* = .empty;
        for (client_ptrs.items) |client| {
            const phase: usize = @intCast(std.hash.Wyhash.hash(0, &client.id) % k);
            lists[phase].append(self.allocator, client) catch {};
        }

        const start: u64 = @intCast(std.Io.Timestamp.now(self.io, .real).nanoseconds);
        const step = window_ns / k;
        for (lists, 0..) |*list, b| {
            if (list.items.len == 0) continue;
            const due = start + b * step;
            const now: u64 = @intCast(std.Io.Timestamp.now(self.io, .real).nanoseconds);
            if (due > now) {
                std.Io.sleep(self.io, .{ .nanoseconds = due - now }, .real) catch {};
            }
            self.fanoutWriteFmt("", format, ctx, list.items);
        }
    }

    pub fn broadcast(self: *SseManager, data: []const u8) !void {
        const event = try std.fmt.allocPrint(self.allocator, "data: {s}\n\n", .{data});
        defer self.allocator.free(event);

        self.lock.lock(self.io) catch @panic("sse manager lock failed");
        var client_ptrs: std.ArrayListUnmanaged(*SseClient) = .empty;
        defer client_ptrs.deinit(self.allocator);

        // Pre-size snapshot to client count: avoids regrowth when broadcasting to many clients (1 alloc instead of log N).
        try client_ptrs.ensureTotalCapacity(self.allocator, self.clients.count());
        var it = self.clients.iterator();
        while (it.next()) |entry| {
            entry.value_ptr.*.retain();
            client_ptrs.append(self.allocator, entry.value_ptr.*) catch {
                entry.value_ptr.*.release(self.server_allocator);
                break;
            };
        }
        self.lock.unlock(self.io);

        // Write in parallel across the fan-out pool; refs keep every client
        // alive until its slice is done, then the snapshot drops them.
        self.fanoutWrite(event, client_ptrs.items);
        for (client_ptrs.items) |client| client.release(self.server_allocator);
    }

    pub fn broadcastTyped(self: *SseManager, event_type: []const u8, data: []const u8) !void {
        const event = try std.fmt.allocPrint(self.allocator, "event: {s}\ndata: {s}\n\n", .{ event_type, data });
        defer self.allocator.free(event);

        self.lock.lock(self.io) catch @panic("sse manager lock failed");
        var client_ptrs: std.ArrayListUnmanaged(*SseClient) = .empty;
        defer client_ptrs.deinit(self.allocator);

        // Pre-size snapshot (see broadcast).
        try client_ptrs.ensureTotalCapacity(self.allocator, self.clients.count());
        var it = self.clients.iterator();
        while (it.next()) |entry| {
            entry.value_ptr.*.retain();
            client_ptrs.append(self.allocator, entry.value_ptr.*) catch {
                entry.value_ptr.*.release(self.server_allocator);
                break;
            };
        }
        self.lock.unlock(self.io);

        self.fanoutWrite(event, client_ptrs.items);
        for (client_ptrs.items) |client| client.release(self.server_allocator);
    }

    pub fn clientCount(self: *SseManager) usize {
        self.lock.lock(self.io) catch @panic("sse manager lock failed");
        defer self.lock.unlock(self.io);
        return self.clients.count();
    }

    /// Send `data` as one HTTP/1.1 chunked-transfer-encoding frame on the wire: `<hex length>\r\n<data>\r\n`. Returns `error.ClientDisconnected` if the peer hung up (peer socket closed) or the write itself failed. Allocates a small stack-buffer for the length header (16 bytes is enough for any 64-bit length).
    pub fn sendChunked(self: *SseManager, id: [16]u8, data: []const u8) !void {
        const client = self.clients.get(id) orelse return error.ClientNotFound;
        try writeChunkedFrame(client.fd, data);
    }

    /// Send the chunked-encoding terminator: `0\r\n\r\n`. Call this once on every SSE connection just before closing the socket, so that intermediaries (Vite, browser) can finalize their chunked decoding state cleanly. Failure is non-fatal — the socket close itself signals end-of-stream.
    pub fn sendTerminatingChunk(self: *SseManager, id: [16]u8) void {
        const client = self.clients.get(id) orelse return;
        // Failure is non-fatal — caller is about to close the fd anyway.
        _ = sendAll(client.fd, "0\r\n\r\n");
    }
};

/// Set O_NONBLOCK on `fd` so reads on an empty pipe return EAGAIN instead of blocking forever. Best-effort: failures are swallowed (worst case the caller keeps the old blocking behaviour). Per-platform strategy: - **Linux**: raw `std.os.linux.fcntl` syscall. Zig 0.16's `std.posix` has no fcntl wrapper, and this file already links libc, but the syscall path avoids any libc-version variance. - **macOS / BSD**: libc `fcntl` via `std.c.fcntl` (variadic extern). F_GETFL and F_SETFL are 3 and 4 like Linux, but O_NONBLOCK is 0x0004 (not 0o4000), so the flag is chosen per platform. - **Windows**: no-op — the SSE manager never creates a pipe on Windows (`init` skips `pipe()`; the event loop is a sleep + heartbeat cycle), so there is nothing to make non-blocking.
fn setFdNonBlocking(fd: i32) void {
    if (is_windows) return;
    const F_GETFL: i32 = 3;
    const F_SETFL: i32 = 4;
    const O_NONBLOCK: i32 = if (is_linux) 0o4000 else 0x0004;

    if (is_linux) {
        const getfl_rc = std.os.linux.fcntl(fd, F_GETFL, 0);
        if (std.os.linux.errno(getfl_rc) == .SUCCESS) {
            const flags: usize = @intCast(getfl_rc);
            const setfl_rc = std.os.linux.fcntl(
                fd,
                F_SETFL,
                flags | @as(usize, @intCast(O_NONBLOCK)),
            );
            _ = std.os.linux.errno(setfl_rc); // best-effort; ignore result
        }
        return;
    }

    // macOS / BSD: variadic libc fcntl. Zig's std.c.fcntl is declared `extern "c" fn fcntl(fd: fd_t, cmd: c_int, ...) c_int`.
    const flags = c.fcntl(fd, F_GETFL);
    if (flags >= 0) {
        _ = c.fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
}

comptime {
    _ = @import("sse_manager_complex_tests.zig");
    _ = @import("sse_manager_chunked_tests.zig");
    _ = @import("sse_manager_keepalive_tests.zig");
    _ = @import("sse_manager_lifecycle_tests.zig");
    _ = @import("sse_manager_session_tests.zig");
}

test "a non-blocking fd read returns at once when the pipe is empty" {
    if (is_windows) return error.SkipZigTest;
    var fds: [2]i32 = .{ -1, -1 };
    const rc = socket.pipe(&fds);
    try std.testing.expect(rc >= 0);
    defer {
        _ = socket.close(fds[0]);
        _ = socket.close(fds[1]);
    }
    setFdNonBlocking(fds[0]);
    var buf: [8]u8 = undefined;
    const n = socket.read(fds[0], &buf, buf.len);
    try std.testing.expect(n < 0);
}

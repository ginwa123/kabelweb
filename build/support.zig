pub const std = @import("std");

/// Cross-platform "does this file exist" check used by the system-deps probe below. Earlier revisions ran `sh -c "test -f ..."` here, which is unreliable on Windows dev boxes (Git for Windows ships git.exe + bash.exe but doesn't add `C:\Program Files\Git\bin` to PATH automatically). The probe then silently fell through to "vendor fallback" even when vcpkg had the libraries installed at `C:\vcpkg\installed\x64-windows\` — same failure mode the root build.zig hit (and fixed). Host-OS-specific direct syscalls via `std.os`, NOT `std.c` — build.zig doesn't link libc by default (Zig 0.16 requires an explicit `link_libc = true` on the build runner module for `std.c` to resolve `fopen`). - Linux:   `faccessat(AT_FDCWD, path, mode=0)` returns 0 when the file exists. - macOS:   same `faccessat` (POSIX). - Windows: `GetFileAttributesW` returns INVALID_FILE_ATTRIBUTES on missing; existence = attrs != invalid AND attrs doesn't have the DIRECTORY bit set (mirror `test -f`).
pub fn fileExists(absolute_path: []const u8) bool {
    var buf: [std.fs.max_path_bytes:0]u8 = undefined;
    if (absolute_path.len >= buf.len) return false;
    @memcpy(buf[0..absolute_path.len], absolute_path);
    buf[absolute_path.len] = 0;
    return switch (@import("builtin").os.tag) {
        .linux => blk: {
            const rc = std.os.linux.faccessat(std.os.linux.AT.FDCWD, &buf, 0, 0);
            break :blk rc == 0;
        },
        // macOS: libc `access()` — same F_OK check as `test -f`. (The build runner links libc, so the extern is always resolvable; no shell-out needed. Zig 0.16 removed std.posix.access / made it Io-based, and the old shell-out used std.heap.GeneralPurposeAllocator + a pre-0.16 std.process.run signature that no longer compile.)
        .macos => blk: {
            const rc = std.c.access(&buf, 0); // F_OK = 0
            break :blk rc == 0;
        },
        .windows => blk: {
            // Win32 GetFileAttributesW (kernel32.dll, always linked on Windows). UTF-8 path → WTF-16. Directory bit excluded so this matches `test -f` semantics.
            var wide: [std.fs.max_path_bytes]u16 = undefined;
            const written = std.unicode.wtf8ToWtf16Le(&wide, absolute_path) catch break :blk false;
            if (written >= wide.len) break :blk false;
            wide[written] = 0;
            const attrs = GetFileAttributesW(@ptrCast(&wide));
            if (attrs == INVALID_FILE_ATTRIBUTES) break :blk false;
            if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) break :blk false;
            break :blk true;
        },
        else => false,
    };
}

// Win32 GetFileAttributesW (mirrors the root build.zig declarations — declared locally because std.os.windows.kernel32 0.16 doesn't expose it. Win32 kernel32.dll is always linked on Windows).
extern "kernel32" fn GetFileAttributesW(lpPathName: [*:0]const u16) callconv(.winapi) u32;
pub const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFFFFFF;
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x00000010;

/// Windows-only stub-libcurl generator. Compiles `scripts/stub_libcurl.c` (a no-op implementation of the libcurl symbols kabelweb `src/client/curl.zig` references) and writes the resulting `.o` + `.a` + stub `curl/curl.h` header into the per-target vendor directory so the test compile's cimport + link line resolve cleanly on dev boxes that don't have vcpkg libcurl installed. Runs at config time (synchronously, via `std.process.run`) rather than as a deferred `addSystemCommand` step, because: - The stub files only need to exist on disk BEFORE the test compile's link-line-construction phase — there's no reason to serialize them through the build runner's parallel-execution model. - A deferred step would require propagating the step handle through the kabelweb module graph so root build.zig's test compile could wire a `dependOn` — that's brittle and cross-module-coupled. Why Windows-only: real libcurl is available via vcpkg on Windows (system probe above takes over) or via the vendored archive on Linux/macOS. The stub is a dev-box-only fallback for the case where neither is available. The stub functions are empty no-ops — see scripts/stub_libcurl.c's top comment for the runtime behavior (curl_easy_init returns NULL, curl_easy_perform returns CURLE_FAILED_INIT, etc.).
pub fn generateStubLibcurlWindows(b: *std.Build, target_dir: []const u8) void {
    const zig_exe = b.graph.zig_exe;
    // Package directory: b.path("") resolves to <package_dir>. The cmd.exe invocations below all set cwd to this directory so that relative paths (target_dir = "vendor/curl/windows-amd64", stub_src_dir = "scripts") resolve against the package root, matching where b.path() places files for the consumer's link line.
    const pkg_dir_bs = blk: {
        // b.root is the absolute package directory for this dependency's build.zig. Strip leading "./" if present.
        var path: []const u8 = b.root.joinString(b.allocator, "") catch ".";
        if (std.mem.startsWith(u8, path, "./")) path = path[2..];
        const buf = b.allocator.alloc(u8, path.len) catch @panic("OOM");
        @memcpy(buf, path);
        std.mem.replaceScalar(u8, buf, '/', '\\');
        break :blk buf;
    };
    defer b.allocator.free(pkg_dir_bs);
    // Path to the stub source files (relative to the package root).
    const stub_src_dir = "scripts";

    // === 1. ensure target_dir/lib + target_dir/include/curl/ exist === Idempotent mkdir via cmd.exe. (Avoids the Zig 0.16 std.fs API churn — the simpler `mkdir -p` semantics via cmd's `if not exist` is portable across dev boxes without fighting the new Io-based filesystem API.)
    {
        var cmd_buf: [512]u8 = undefined;
        // Normalize target_dir to all-backslashes (cmd.exe doesn't accept mixed `/` + `\` in `if not exist` paths — fails with "syntax incorrect").
        const tgt_dir_bs = blk: {
            const buf = b.allocator.alloc(u8, target_dir.len) catch @panic("OOM");
            @memcpy(buf, target_dir);
            std.mem.replaceScalar(u8, buf, '/', '\\');
            break :blk buf;
        };
        defer b.allocator.free(tgt_dir_bs);
        const mkdir_cmd = std.fmt.bufPrint(
            cmd_buf[0..],
            "cd /D {s} & if not exist {s}\\lib mkdir {s}\\lib & if not exist {s}\\include\\curl mkdir {s}\\include\\curl",
            .{ pkg_dir_bs, tgt_dir_bs, tgt_dir_bs, tgt_dir_bs, tgt_dir_bs },
        ) catch @panic("OOM formatting mkdir cmd");
        const argv = [_][]const u8{ "cmd.exe", "/c", mkdir_cmd };
        const result = std.process.run(
            b.allocator,
            b.graph.io,
            .{ .argv = &argv },
        ) catch |err| {
            std.debug.print(
                "[kabelweb] stub-libcurl mkdir failed: {t} (fallback skipped)\n",
                .{err},
            );
            return;
        };
        defer {
            b.allocator.free(result.stdout);
            b.allocator.free(result.stderr);
        }
        const bad_exit = switch (result.term) {
            .exited => |code| code != 0,
            .signal, .stopped, .unknown => true,
        };
        if (bad_exit) {
            std.debug.print(
                "[kabelweb] stub-libcurl mkdir exited non-zero ({t})\n",
                .{result.term},
            );
            std.debug.print("  stderr: {s}\n", .{result.stderr});
            return;
        }
    }

    // === 2. copy scripts/stub_libcurl.h → target_dir/include/curl/curl.h ===
    {
        var cmd_buf: [512]u8 = undefined;
        // Normalize target_dir's forward slashes to backslashes — cmd.exe is happiest with all-backslash paths (mixed slashes intermittently fail with "The system cannot find the path specified" on Windows dev boxes).
        const tgt_dir_bs = blk: {
            const buf = b.allocator.alloc(u8, target_dir.len) catch @panic("OOM");
            @memcpy(buf, target_dir);
            std.mem.replaceScalar(u8, buf, '/', '\\');
            break :blk buf;
        };
        defer b.allocator.free(tgt_dir_bs);
        const copy_cmd = std.fmt.bufPrint(
            cmd_buf[0..],
            "cd /D {s} & copy /Y {s}\\stub_libcurl.h {s}\\include\\curl\\curl.h 1>NUL",
            .{ pkg_dir_bs, stub_src_dir, tgt_dir_bs },
        ) catch @panic("OOM formatting copy cmd");
        const argv = [_][]const u8{ "cmd.exe", "/c", copy_cmd };
        const result = std.process.run(
            b.allocator,
            b.graph.io,
            .{ .argv = &argv },
        ) catch |err| {
            std.debug.print(
                "[kabelweb] stub-libcurl header copy failed: {t} (fallback skipped)\n",
                .{err},
            );
            return;
        };
        defer {
            b.allocator.free(result.stdout);
            b.allocator.free(result.stderr);
        }
        const bad_exit = switch (result.term) {
            .exited => |code| code != 0,
            .signal, .stopped, .unknown => true,
        };
        if (bad_exit) {
            std.debug.print(
                "[kabelweb] stub-libcurl header copy exited non-zero ({t})\n",
                .{result.term},
            );
            std.debug.print("  stderr: {s}\n", .{result.stderr});
            return;
        }
        std.debug.print(
            "[kabelweb] wrote stub header: {s}\\include\\curl\\curl.h\n",
            .{target_dir},
        );
    }

    // === 3. compile scripts/stub_libcurl.c → target_dir/lib/stub_libcurl.o === Use `zig cc` (the host's bundled clang) — no MinGW gcc dependency. The target x86_64-windows-gnu matches the dev box's default target. Cross-compile consumers would need a per-target stub — out of scope for the dev-box fallback.
    const obj_path = b.fmt("{s}/lib/stub_libcurl.o", .{target_dir});
    {
        const obj_path_bs = blk: {
            const buf = b.allocator.alloc(u8, obj_path.len) catch @panic("OOM");
            @memcpy(buf, obj_path);
            std.mem.replaceScalar(u8, buf, '/', '\\');
            break :blk buf;
        };
        defer b.allocator.free(obj_path_bs);
        const argv = [_][]const u8{
            zig_exe,                                         "cc",
            "-target",                                       "x86_64-windows-gnu",
            "-c",                                            "-I",
            b.fmt("{s}/{s}", .{ pkg_dir_bs, stub_src_dir }), "-o",
            b.fmt("{s}\\{s}", .{ pkg_dir_bs, obj_path_bs }), b.fmt("{s}\\{s}\\stub_libcurl.c", .{ pkg_dir_bs, stub_src_dir }),
        };
        const result = std.process.run(
            b.allocator,
            b.graph.io,
            .{ .argv = &argv },
        ) catch |err| {
            std.debug.print(
                "[kabelweb] zig cc (stub-libcurl compile) failed: {t}\n",
                .{err},
            );
            return;
        };
        defer {
            b.allocator.free(result.stdout);
            b.allocator.free(result.stderr);
        }
        const bad_exit = switch (result.term) {
            .exited => |code| code != 0,
            .signal, .stopped, .unknown => true,
        };
        if (bad_exit) {
            std.debug.print(
                "[kabelweb] zig cc (stub-libcurl compile) exited non-zero ({t})\n",
                .{result.term},
            );
            std.debug.print("  stderr: {s}\n", .{result.stderr});
            return;
        }
        std.debug.print(
            "[kabelweb] compiled stub object: {s}\n",
            .{obj_path},
        );
    }

    // === 4. archive stub_libcurl.o → target_dir/lib/libcurl.a ===
    {
        const archive_path = b.fmt("{s}/lib/libcurl.a", .{target_dir});
        const archive_path_bs = blk: {
            const buf = b.allocator.alloc(u8, archive_path.len) catch @panic("OOM");
            @memcpy(buf, archive_path);
            std.mem.replaceScalar(u8, buf, '/', '\\');
            break :blk buf;
        };
        defer b.allocator.free(archive_path_bs);
        const obj_path_bs = blk: {
            const buf = b.allocator.alloc(u8, obj_path.len) catch @panic("OOM");
            @memcpy(buf, obj_path);
            std.mem.replaceScalar(u8, buf, '/', '\\');
            break :blk buf;
        };
        defer b.allocator.free(obj_path_bs);
        const argv = [_][]const u8{
            zig_exe,                                             "ar",                                            "rcs",
            b.fmt("{s}\\{s}", .{ pkg_dir_bs, archive_path_bs }), b.fmt("{s}\\{s}", .{ pkg_dir_bs, obj_path_bs }),
        };
        const result = std.process.run(
            b.allocator,
            b.graph.io,
            .{ .argv = &argv },
        ) catch |err| {
            std.debug.print(
                "[kabelweb] zig ar (stub-libcurl archive) failed: {t}\n",
                .{err},
            );
            return;
        };
        defer {
            b.allocator.free(result.stdout);
            b.allocator.free(result.stderr);
        }
        const bad_exit = switch (result.term) {
            .exited => |code| code != 0,
            .signal, .stopped, .unknown => true,
        };
        if (bad_exit) {
            std.debug.print(
                "[kabelweb] zig ar (stub-libcurl archive) exited non-zero ({t})\n",
                .{result.term},
            );
            std.debug.print("  stderr: {s}\n", .{result.stderr});
            return;
        }
        std.debug.print(
            "[kabelweb] wrote stub archive: {s}\n",
            .{archive_path},
        );
    }
}

/// Result of probing the host system for libcurl / libssl / libcrypto. SYSTEM-ONLY LINKS: when `use_system` is true, the package links against the host's installed libcurl / libssl / libcrypto via `linkSystemLibrary` and uses the host's `/usr/include` for the cimported headers. The vendored prebuilt archive at `vendor/curl/<target>/lib/libcurl.a` is NOT linked — saves ~30 min cross-compile on hosts that have the system libs (Arch / Debian / Ubuntu / Fedora all do). VENDOR FALLBACK: when the probe can't find a usable system libcurl, the package uses the vendored archive as before. The archive is a "fat" build with OpenSSL symbols merged in (see scripts/build-vendor-curl.sh), so it works without any host-installed TLS lib.
pub const SystemLibs = struct {
    use_system: bool,
    /// True when the probe found curl.h AND libcurl.so on the host.
    found_curl: bool,
    /// True when the probe found openssl/ssl.h AND libssl.so on the host.
    found_ssl: bool,
    /// True when the probe found openssl/ssl.h AND libcrypto.so on the host.
    found_crypto: bool,
};

/// Probe the host system for libcurl / libssl / libcrypto. Runs `sh -c` synchronously at build config time (via `std.process.run`) and parses 5 boolean fields out of its stdout. The probe runs in ~25 ms on a typical Linux host — cheap enough to re-run on every `zig build` invocation (no caching needed). `use_system` is true ONLY when all three libs are present on the host AND the COMPILE target is the same as the host. Cross-compile (Linux host → macOS target) always falls back to vendor because the host's libs are for Linux, not macOS — linking them into a macOS binary would fail at link time with mismatched arch. `target` is the COMPILE's resolved target (what the binary will run on), NOT `b.graph.host` (what the build is running on). The package's `build()` function passes `target` to this probe so cross-compile picks up the vendored archive automatically. A partial setup (curl but no SSL) is treated as "no system libs" — the vendored archive is self-contained with OpenSSL merged in, so partial system setups would create a mixed link line that could fail in non-obvious ways (e.g. undefined symbol `SSL_CTX_set_keylog_callback` if libssl.so is missing). Only Linux + macOS (native) are probed. Windows needs explicit .lib paths and falls back to vendor. Cross-compile (Linux host → macOS target, or vice versa) also falls back to vendor because the host's libs are for the host OS, not the target OS. On macOS the probe checks Homebrew's keg-only paths under `/opt/homebrew/opt/<name>/{include,lib}/`. The CI yml installs `pkg-config openssl@3 coreutils` (but NOT curl) on Mac runners and exports LDFLAGS/CPPFLAGS from `brew --prefix openssl@3`. For system libcurl on Mac, add `brew install curl` to the CI yml — the probe will then pick it up at `/opt/homebrew/opt/curl/`.
pub fn probeSystemLibs(b: *std.Build, target: std.Build.ResolvedTarget) SystemLibs {
    // Only native (target == host) goes system-only. Cross-compile (Linux host → macOS target, or vice versa) always falls back to vendor — the host's libs are for the host OS.
    if (target.result.os.tag != b.graph.host.result.os.tag) {
        return .{
            .use_system = false,
            .found_curl = false,
            .found_ssl = false,
            .found_crypto = false,
        };
    }

    // Pure-Zig probe — no shell, no `bash` / `sh` dependency. Earlier revisions ran `sh -c "test -f ..."` here via `std.process.run`. Windows dev boxes without `bash` / `sh` on PATH (Git for Windows ships bash.exe at `C:\Program Files\Git\ bin` but doesn't add it to PATH automatically) saw the probe spawn-fail, fall through to `use_system = false`, and end up looking for the vendored `vendor/curl/<target>/lib/libcurl.a` archive — which on Windows is hardcoded to `windows-amd64/` and doesn't exist for any host (the script `scripts/build-vendor-curl.sh` only cross-compiles Linux + macOS archives; Windows archives are intentionally NOT built). Pure-Zig fix: use the local `fileExists` helper (defined above) with host-OS-specific paths. Mirrors the equivalent change in the root build.zig's system-deps probe.
    var curl_hdr: bool = false;
    var found_curl_lib: bool = false;
    var ssl_hdr: bool = false;
    var found_ssl_lib: bool = false;
    var found_crypto_lib: bool = false;
    switch (b.graph.host.result.os.tag) {
        .linux => {
            // Linux: checks /usr/include + /usr/lib (Arch / Debian / Ubuntu / Fedora layouts). Headers at the canonical paths; libs probed via direct .so path glob since `ldconfig -p` is shell-only. (We check the unversioned `libcurl.so` symlink AND the unversioned `libssl.so` / `libcrypto.so` — most distros keep these as symlinks to the versioned .so.N library.) Debian/Ubuntu multiarch puts the unversioned linker symlinks under /usr/lib/<triplet>/ (e.g. /usr/lib/x86_64-linux-gnu/libcurl.so from libcurl4-openssl-dev) instead of /usr/lib/ — check both. The curl headers can also live under the multiarch include dir (/usr/include/<triplet>/curl/curl.h) since curlbuild.h is arch-dependent — check those too.
            curl_hdr = fileExists("/usr/include/curl/curl.h") or
                fileExists("/usr/include/x86_64-linux-gnu/curl/curl.h") or
                fileExists("/usr/include/aarch64-linux-gnu/curl/curl.h");
            found_curl_lib = fileExists("/usr/lib/libcurl.so") or
                fileExists("/usr/lib/x86_64-linux-gnu/libcurl.so") or
                fileExists("/usr/lib/aarch64-linux-gnu/libcurl.so");
            ssl_hdr = fileExists("/usr/include/openssl/ssl.h");
            found_ssl_lib = fileExists("/usr/lib/libssl.so") or
                fileExists("/usr/lib/x86_64-linux-gnu/libssl.so") or
                fileExists("/usr/lib/aarch64-linux-gnu/libssl.so");
            found_crypto_lib = fileExists("/usr/lib/libcrypto.so") or
                fileExists("/usr/lib/x86_64-linux-gnu/libcrypto.so") or
                fileExists("/usr/lib/aarch64-linux-gnu/libcrypto.so");
        },
        .macos => {
            // macOS: Homebrew installs keg-only libs at `/opt/homebrew/opt/<name>/{include,lib}/`. No ldconfig equivalent — we test for the .dylib file directly at the canonical brew path. We also accept a system `/usr/include` install (rare).
            curl_hdr = fileExists("/opt/homebrew/opt/curl/include/curl/curl.h") or
                fileExists("/usr/include/curl/curl.h");
            found_curl_lib = fileExists("/opt/homebrew/opt/curl/lib/libcurl.dylib") or
                fileExists("/usr/lib/libcurl.dylib");
            ssl_hdr = fileExists("/opt/homebrew/opt/openssl@3/include/openssl/ssl.h") or
                fileExists("/opt/homebrew/opt/openssl/include/openssl/ssl.h") or
                fileExists("/usr/include/openssl/ssl.h");
            found_ssl_lib = fileExists("/opt/homebrew/opt/openssl@3/lib/libssl.dylib") or
                fileExists("/usr/lib/libssl.dylib");
            found_crypto_lib = fileExists("/opt/homebrew/opt/openssl@3/lib/libcrypto.dylib") or
                fileExists("/usr/lib/libcrypto.dylib");
        },
        .windows => {
            // Windows: vcpkg at `C:/vcpkg/installed/x64-windows/`. The CI installs curl + openssl via `vcpkg install --recurse <port>:x64-windows`. Header-only probe: vcpkg's `lib/` filenames differ between MSVC (`curl.lib`) and MinGW (`libcurl.lib`), and may also be hidden behind `.dll.lib` or vendor-specific names. Rather than enumerate every naming variant, we just check headers — `linkSystemLibrary` / `addObjectFile` will fail loudly with "file not found" if the lib is actually missing. Headers are stable across toolchain variants.
            curl_hdr = fileExists("C:/vcpkg/installed/x64-windows/include/curl/curl.h");
            ssl_hdr = fileExists("C:/vcpkg/installed/x64-windows/include/openssl/ssl.h");
        },
        else => {
            // Cross-compile to an unknown OS — bail.
            curl_hdr = false;
            found_curl_lib = false;
            ssl_hdr = false;
            found_ssl_lib = false;
            found_crypto_lib = false;
        },
    }

    // Two patterns of use_system: - Linux/macOS: require header + matching .so/.dylib to be present. We need both: header alone (libcurl dev package installed without runtime) means consumer compile passes but the linked .so is missing → runtime crash. The .so/.dylib files live under the same brew keg / distro paths. - Windows: header-only. The kabelweb module uses `addObjectFile` to wire the exact `.lib` path into the link line; that fails loudly if the lib is actually missing (Zig prints the missing path). So we don't need a redundant lib check.
    const use_system: bool = switch (b.graph.host.result.os.tag) {
        .linux => curl_hdr and found_curl_lib and ssl_hdr and found_ssl_lib and found_crypto_lib,
        .macos => curl_hdr and found_curl_lib and ssl_hdr and found_ssl_lib and found_crypto_lib,
        .windows => curl_hdr and ssl_hdr,
        else => false,
    };
    const found_curl = curl_hdr;
    const found_ssl = ssl_hdr;
    const found_crypto = ssl_hdr; // crypto lives under openssl/ssl.h — same header

    // Log the probe result so the operator sees which path was taken. On a quiet build (no --verbose) zig's std.debug.print routes to stderr — easy to spot in build output.
    if (use_system) {
        std.debug.print(
            "[kabelweb] using system libcurl + ssl + crypto (host has all 3 headers)\n",
            .{},
        );
    } else {
        std.debug.print(
            "[kabelweb] using vendored libcurl fat archive (host probe: curl_hdr={} ssl_hdr={})\n",
            .{ curl_hdr, ssl_hdr },
        );
    }

    return .{
        .use_system = use_system,
        .found_curl = found_curl,
        .found_ssl = found_ssl,
        .found_crypto = found_crypto,
    };
}

// ═══════════════════════════════════════════════════════════════════════ Sharded test execution ═══════════════════════════════════════════════════════════════════════ `zig build test` was 402 s on a 16-core box: ~8 s of compile and ~390 s of ONE test binary running its 791 tests strictly in sequence inside a single process. No amount of `-j` touches that 390 s — the parallelism has to come from SEPARATE test binaries. So the same test set is split at CONFIGURE time into N shards, each its own `b.addTest` compile carrying a `--test-filter` subset, and `zig build`'s own step scheduler compiles and runs them concurrently. ── Why filters and not one module per subtree ───────────────────────── `src/root.zig` is the single root module every test step compiles, and its files self-import by relative path. A second module rooted inside `src/` would make Zig reject the build with "file exists in modules 'root' and '…'" the moment the two modules' file tables overlap. Filters sidestep that entirely: every shard shares ONE root module, so there is nothing to collide. ── The contract that makes this safe ────────────────────────────────── 1. EVERY named `test` under `src/` lands in EXACTLY one shard, discovered by scanning the sources — never a hand-written list. 2. The one unnamed `test { _ = @import(...) }` discovery block in `src/root.zig` has an empty name, which no `--test-filter` can select, so Zig runs it in EVERY shard. Duplicated, never dropped. 3. A shard is a normal build step, so `zig build --summary all` still prints per-shard pass counts and a failure in one shard does not mask another shard's results. 4. `-Dtest-shards=1` restores the old single unfiltered binary verbatim, which is the escape hatch if a machine cannot afford N concurrent compilers (~500 MB RSS each).

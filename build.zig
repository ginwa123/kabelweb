//! `kabelweb` package — self-contained Zig web-framework library used by nalarcore: a pure-Zig HTTP server (`server/`) + a libcurl-backed HTTP client (`client/`). Mirrors `src/modules/databases/build.zig`'s pattern: vendored libcurl is a per-target prebuilt archive under `vendor/curl/<target>/lib/libcurl.a` + a portable C header under `vendor/curl/<target>/include/`. Consumers (`b.dependency("kabelweb", .{...})`) get the right include path + library archive for the TARGET they pass in, without the consumer needing to wire per-platform system library paths itself. Why per-TARGET (not per-Compile from the consumer): the consumer build.zig's curl include-path plumbing no longer needs to know about Homebrew keg-only paths or vcpkg sysroots. The kabelweb module carries those for its own target, and Zig's module-graph dep propagation handles the rest. The server half needs no vendored deps (pure Zig + system ssl/crypto for the OpenSSL server-side TLS, linked via `linkSystemLibrary` in the system path and covered by the fat libcurl archive — curl + ssl + crypto merged — in the vendored path). Why `addObjectFile` (not `linkSystemLibrary("curl")`): the vendored `libcurl.a` lives at a non-standard path that the cross-target linker can't find via `-lcurl` / `-L<dir>`. The `addObjectFile` call embeds the archive's symbols directly in the consumer's link line, bypassing the search-path resolution. The result is that libcurl is STATICALLY LINKED into every consumer — verified by `ldd zig-out/bin/nalar | grep -i curl` showing no `libcurl.so.4` line (the hermetic-build goal). ## System-deps probe In addition to the vendored path, this package probes the host system at build config time for libcurl + libssl + libcrypto. If the host has all three (the normal case on Arch / Debian / Fedora / Ubuntu dev hosts), the package links the system libs via `linkSystemLibrary` and skips the vendored archive entirely. This saves ~30 min of cross-compile on a fresh checkout AND produces a binary that uses the host's libcurl — which is what the user asked for: "before use vendor script to build, check the current system deps first, if system have the lib no need use vendor". Override with `-Dforce-vendor=true` to always use the vendored archive (useful for CI runners + testing the vendored path).

const std = @import("std");

const support = @import("build/support.zig");
const fileExists = support.fileExists;
const INVALID_FILE_ATTRIBUTES = support.INVALID_FILE_ATTRIBUTES;
const FILE_ATTRIBUTE_DIRECTORY = support.FILE_ATTRIBUTE_DIRECTORY;
const generateStubLibcurlWindows = support.generateStubLibcurlWindows;
const SystemLibs = support.SystemLibs;
const probeSystemLibs = support.probeSystemLibs;

const test_shards = @import("build/test_shards.zig");
const TestShardEntry = test_shards.TestShardEntry;
const average_test_weight = test_shards.average_test_weight;
const slow_test_weights = test_shards.slow_test_weights;
const testWeight = test_shards.testWeight;
const containsFast = test_shards.containsFast;
const PairIndex = test_shards.PairIndex;
const countNamesContaining = test_shards.countNamesContaining;
const fatalConfig = test_shards.fatalConfig;
const isUnsafeFilterByte = test_shards.isUnsafeFilterByte;
const TestFilterCandidates = test_shards.TestFilterCandidates;
const safeTestFilter = test_shards.safeTestFilter;
const pickLeastOverlappingFilter = test_shards.pickLeastOverlappingFilter;
const decodeZigStringBody = test_shards.decodeZigStringBody;
const parseTestName = test_shards.parseTestName;
const collectTestShardEntries = test_shards.collectTestShardEntries;
const balanceTestShards = test_shards.balanceTestShards;
pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Path to the vendored curl directory, relative to this package's build.zig. Default is `vendor/curl/` co-located with this build.zig (the package owns its own vendor dir — the build script at scripts/build-vendor-curl.sh populates it). Override with `-Dvendor-dir=...` if you move it elsewhere.
    const vendor_dir = b.option(
        []const u8,
        "vendor-dir",
        "Path to vendor/curl/ (relative to this package, default 'vendor/curl')",
    ) orelse "vendor/curl";

    // Force-use vendor (skip the system probe). Useful for CI runners that have system libs but want a hermetic build, or for testing the vendored path. Default: false (probe decides).
    const force_vendor = b.option(
        bool,
        "force-vendor",
        "Skip the system probe and always use the vendored libcurl archive",
    ) orelse false;

    // Refuse the no-op stub. The stub exists so a checkout with no curl at all still COMPILES on Windows, but a binary linked against it can never reach the network — it reports a failed request instead. CI passes `-Drequire-real-curl=true` on every leg (kurirw's Windows job does), so a stub can never reach a release artifact: the build fails at configure time with the reason and the fix, instead of shipping a client that cannot send.
    const require_real_curl = b.option(
        bool,
        "require-real-curl",
        "Fail the build instead of falling back to the no-op stub libcurl (CI uses this)",
    ) orelse false;

    // Test filter (substring match on the test name). Zig 0.16's test runner no longer parses `--test-filter` on its own command line (it only accepts `--listen=-` / `--seed=` / `--cache-dir=`), so the old `zig build test -- --test-filter=...` passthrough below aborts the runner with "unrecognized command line argument". The build step applies the filter over the `--listen=-` protocol instead: zig build test -Dtest-filter=hijacks
    const test_filter: []const u8 = b.option(
        []const u8,
        "test-filter",
        "Only run tests whose name contains this substring (localizes a hang)",
    ) orelse "";
    const test_filters: []const []const u8 = if (test_filter.len > 0)
        &.{test_filter}
    else
        &.{};

    // Debian/Ubuntu multiarch: headers AND libs can live under /usr/include/<triplet>/ + /usr/lib/<triplet>/ instead of the plain dirs. Resolve the triplet present on this host (at most one will be) so the link/include wiring below can add it. Gated on existence — passing a nonexistent -L dir is a hard error, not a no-op.
    const multiarch_triplet: ?[]const u8 = if (fileExists("/usr/lib/x86_64-linux-gnu/libcurl.so") or
        fileExists("/usr/include/x86_64-linux-gnu/curl/curl.h"))
        "x86_64-linux-gnu"
    else if (fileExists("/usr/lib/aarch64-linux-gnu/libcurl.so") or
        fileExists("/usr/include/aarch64-linux-gnu/curl/curl.h"))
        "aarch64-linux-gnu"
    else
        null;
    const multiarch_lib_dir: ?[]const u8 = if (multiarch_triplet) |t|
        b.fmt("/usr/lib/{s}", .{t})
    else
        null;
    const multiarch_include_dir: ?[]const u8 = if (multiarch_triplet) |t|
        b.fmt("/usr/include/{s}", .{t})
    else
        null;

    const mod = b.addModule("kabelweb", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    // Zig 0.17 removed @cImport: translate curl/curl.h into an imported module.
    const curl_translate = b.addTranslateC(.{
        .root_source_file = b.path("src/curl_c.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    curl_translate.addIncludePath(.{ .cwd_relative = "/usr/include" });
    curl_translate.addIncludePath(.{ .cwd_relative = "/opt/homebrew/opt/curl/include" });
    curl_translate.addIncludePath(.{ .cwd_relative = "/opt/homebrew/opt/openssl@3/include" });
    curl_translate.addIncludePath(.{ .cwd_relative = "C:/vcpkg/installed/x64-windows/include" });
    const curl_vendor_subdir: []const u8 = switch (target.result.os.tag) {
        .linux => switch (target.result.cpu.arch) {
            .x86_64 => "linux-x86_64",
            .aarch64 => "linux-aarch64",
            else => "",
        },
        .macos => switch (target.result.cpu.arch) {
            .aarch64 => "macos-arm64",
            .x86_64 => "macos-x86_64",
            else => "",
        },
        .windows => "windows-amd64",
        else => "",
    };
    if (curl_vendor_subdir.len > 0) {
        curl_translate.addIncludePath(b.path(b.fmt("vendor/curl/{s}/include", .{curl_vendor_subdir})));
    }
    const curl_mod = curl_translate.createModule();

    // Tests are colocated with the implementation: every `src/**/*.zig` file carries its own `test { ... }` blocks (the former `*_test.zig` files were merged into them and deleted), and `src/root.zig` imports each test-owning file in its `test {}` block so the runner can reach them. All four test steps compile that same root and differ only in the test-name filter + environment (see the step wiring below): test        → everything, incl. the 2×60 s SSE soaks (KABELWEB_SOAK=1) test-fast   → everything except the soaks (they self-skip) test-server → `server.` prefixed test names only test-client → `client.` prefixed test names only
    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    test_mod.linkSystemLibrary("c", .{});
    test_mod.link_libc = true;

    const fast_test_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    fast_test_mod.linkSystemLibrary("c", .{});
    fast_test_mod.link_libc = true;

    const server_test_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    server_test_mod.linkSystemLibrary("c", .{});
    server_test_mod.link_libc = true;
    const client_test_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    client_test_mod.linkSystemLibrary("c", .{});
    client_test_mod.link_libc = true;

    // The server demo is an executable root that consumes the lib through `@import("kabelweb")`, so the lib test root cannot pull its tests in (a named self-import would be a module cycle) — it gets its own test module + `test-demo` wiring below. Its tests are the static-contract checks on the landing page HTML.
    const demo_test_mod = b.createModule(.{
        .root_source_file = b.path("src/examples/server_demo.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "kabelweb", .module = mod },
        },
    });
    demo_test_mod.linkSystemLibrary("c", .{});
    demo_test_mod.link_libc = true;

    for ([_]*std.Build.Module{ mod, test_mod, fast_test_mod, server_test_mod, client_test_mod, demo_test_mod }) |m| {
        m.addImport("curl", curl_mod);
    }

    // Example binaries (living docs — see src/examples/). The server demo serves the landing page + SSE/WS/template routes; the client smoke CLI fires one request. Both consume the lib via `@import("kabelweb")` (same as any external user) and join the link wiring loop below.
    const server_demo_exe = b.addExecutable(.{
        .name = "kabelweb-server-demo",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/examples/server_demo.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "kabelweb", .module = mod },
            },
        }),
    });
    server_demo_exe.root_module.link_libc = true;
    b.installArtifact(server_demo_exe);
    const client_smoke_exe = b.addExecutable(.{
        .name = "kabelweb-client-smoke",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/examples/client_smoke.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "kabelweb", .module = mod },
            },
        }),
    });
    client_smoke_exe.root_module.link_libc = true;
    const client_smoke_install = b.addInstallArtifact(client_smoke_exe, .{});
    b.getInstallStep().dependOn(&client_smoke_install.step);

    // The client half ALONE, cross-compilable. `zig build` also builds the server demo + the TLS server probe, and those need OpenSSL for the *server* side — which Windows has no static archive for here (the vendored Windows curl is Schannel-only by design). So the client half, the one every consumer actually links, gets its own step: zig build client-smoke -Dtarget=x86_64-windows-gnu -Dforce-vendor=true -Drequire-real-curl=true That installs `zig-out/bin/kabelweb-client-smoke[.exe]` — a real Windows binary linked against the committed vendored archive, buildable from any host. CI builds it and then RUNS it against a real URL on the Windows runner: a linked stub would fail that, a real curl prints its status.
    const client_smoke_step = b.step("client-smoke", "Build only the client smoke CLI (cross-compiles to any target)");
    client_smoke_step.dependOn(&client_smoke_install.step);

    // TLS server probe. Boots a `GinwaServer` with `enableTls` on 127.0.0.1:21997 from a self-signed pair, using the same three calls a consumer makes (`GinwaServer.init` → `setTlsCtx` → `listenEventLoop` with `.dispatch_mode = .worker_pool`) — the fd path that `runTlsServe` owns. It is the manual harness for the TLS hijack: zig-out/bin/kabelweb-tls-server-probe & curl -k -i https://127.0.0.1:21997/health      # HTTP/2 200 + body "OK" Before the `setBlocking` fix in `runTlsServe` the same command gave `curl: (35) Send failure: Broken pipe` and the server logged `TLS handshake failed: HandshakeFailed`.
    const tls_probe_exe = b.addExecutable(.{
        .name = "kabelweb-tls-server-probe",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/examples/tls_server_probe.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "kabelweb", .module = mod },
            },
        }),
    });
    tls_probe_exe.root_module.link_libc = true;
    b.installArtifact(tls_probe_exe);

    const run_step = b.step("run", "Run the kabelweb server demo");
    const run_cmd = b.addRunArtifact(server_demo_exe);
    run_step.dependOn(&run_cmd.step);
    run_cmd.step.dependOn(b.getInstallStep());

    // Universal: libc is required by every libcurl binding + cimport.
    mod.linkSystemLibrary("c", .{});
    mod.link_libc = true;

    // Probe host system for libcurl + openssl. When the probe finds usable system libs (typical Arch / Debian / Fedora dev hosts), link the system libs and skip the vendored archive entirely. Otherwise fall back to the vendored fat archive (curl + ssl + crypto merged into one .a).
    const sys = if (force_vendor) SystemLibs{
        .use_system = false,
        .found_curl = false,
        .found_ssl = false,
        .found_crypto = false,
    } else probeSystemLibs(b, target);

    // Lib wiring applies to ALL modules (lib + both test modules + both example exes). The test binaries compile the same server + client sources, so they need the same include paths + link line; the exes need it too. Second iteration skips the Windows stub generation via the fileExists check (first iteration already wrote the archive).
    for ([_]*std.Build.Module{ mod, test_mod, fast_test_mod, server_test_mod, client_test_mod, demo_test_mod, server_demo_exe.root_module, client_smoke_exe.root_module, tls_probe_exe.root_module }) |m| {
        if (sys.use_system) {
            // System libs path. `linkSystemLibrary("curl")` does NOT auto- pull libssl/libcrypto (no pkg-config Requires honour), so we link them explicitly. The cimport for `curl/curl.h` needs `/usr/include` on the include path on Linux (Debian/Ubuntu put curl.h at `/usr/include/curl/curl.h` and the cimport does `#include <curl/curl.h>`, so /usr/include must be on the search path). Most distros add /usr/include by default, but some configurations (e.g. cross-compile toolchains) don't — add it explicitly so the cimport works everywhere. On macOS, the probe only returns `use_system=true` when both /opt/homebrew/opt/curl/include/curl/curl.h AND /opt/homebrew/opt/openssl@3/include/openssl/ssl.h exist. We mirror those paths here so the cimport resolves <curl/curl.h> and <openssl/ssl.h> regardless of which include-path probe happens to win the search.
            switch (target.result.os.tag) {
                .linux => {
                    m.addIncludePath(.{ .cwd_relative = "/usr/include" });
                    // Library search path. Without this, Zig 0.16's `linkSystemLibrary("curl"/"ssl"/"crypto")` calls below fail with "unable to find dynamic system library 'curl' using strategy 'paths_first'. searched paths: none" because the glibc 2.38+ default target's link search path doesn't include /usr/lib for some Compile steps (cli tests, package tests) — even though it works for the main exe via the root build.zig's `linkPlatformDeps`. Mirrors the macOS branch below. The multiarch dirs cover Debian/Ubuntu, whose headers + linker symlinks live under /usr/<include|lib>/<triplet>/ (resolved above; null elsewhere).
                    m.addLibraryPath(.{ .cwd_relative = "/usr/lib" });
                    if (multiarch_lib_dir) |dir| {
                        m.addLibraryPath(.{ .cwd_relative = dir });
                    }
                    if (multiarch_include_dir) |dir| {
                        m.addIncludePath(.{ .cwd_relative = dir });
                    }
                },
                .macos => {
                    // Probe uses an OR-of-paths predicate, but link only succeeds against the path that actually has the .dylib. /opt/homebrew/opt/curl/include and /opt/homebrew/opt/openssl@3/include are the canonical keg-only Homebrew paths on Apple Silicon.
                    m.addIncludePath(.{ .cwd_relative = "/opt/homebrew/opt/curl/include" });
                    m.addIncludePath(.{ .cwd_relative = "/opt/homebrew/opt/openssl@3/include" });
                    // Library search paths so linkSystemLibrary can find the .dylib (it's keg-only — not on the default search path). The /usr/lib fallback covers system-wide installs.
                    m.addLibraryPath(.{ .cwd_relative = "/opt/homebrew/opt/curl/lib" });
                    m.addLibraryPath(.{ .cwd_relative = "/opt/homebrew/opt/openssl@3/lib" });
                    m.addLibraryPath(.{ .cwd_relative = "/usr/lib" });
                },
                .windows => {
                    // vcpkg at `C:/vcpkg/installed/x64-windows/`. Both the include and lib subdirs are added explicitly because the cimport in src/curl.zig resolves <curl/curl.h> and the linker needs to find the .lib files at link time. The `\` → `/` translation is fine on Windows since the NTFS layer accepts both separators — Zig's path-handler routes them through the same kernel APIs. Use addObjectFile (not linkSystemLibrary) to bypass the GNU-vs-MSVC lib-name convention mismatch: the build target is `x86_64-windows-gnu` (GNU toolchain conventions — `libcurl.a`), but vcpkg ships `libcurl.lib` (MSVC-style extension, GCC-style name). Explicit object-file links work with either naming — the linker doesn't try to translate `-lcurl` → `libcurl.{a,lib}` it just adds the file the build.zig hands it.
                    m.addIncludePath(.{ .cwd_relative = "C:/vcpkg/installed/x64-windows/include" });
                    m.addObjectFile(.{ .cwd_relative = "C:/vcpkg/installed/x64-windows/lib/libcurl.lib" });
                    m.addObjectFile(.{ .cwd_relative = "C:/vcpkg/installed/x64-windows/lib/libssl.lib" });
                    m.addObjectFile(.{ .cwd_relative = "C:/vcpkg/installed/x64-windows/lib/libcrypto.lib" });
                },
                else => {
                    m.addIncludePath(.{ .cwd_relative = "/usr/include" });
                },
            }
            // addObjectFile above replaces these linkSystemLibrary calls on Windows (where the vcpkg lib-file naming doesn't match the GNU `libfoo.a` convention). On Linux + macOS the linkSystemLibrary calls below work because the system libs are at `/usr/lib/libfoo.so.<n>` / `/opt/homebrew/opt/...`/ `libfoo.dylib`, which IS the convention `linkSystemLibrary` looks for on those platforms.
            if (target.result.os.tag != .windows) {
                m.linkSystemLibrary("curl", .{});
                m.linkSystemLibrary("ssl", .{});
                m.linkSystemLibrary("crypto", .{});
            }
        } else {
            // Vendored path. Add the per-target include path + embed the prebuilt archive as an object file.
            const target_subdir = switch (target.result.os.tag) {
                .linux => b.fmt("linux-{s}", .{switch (target.result.cpu.arch) {
                    .x86_64 => "x86_64",
                    .aarch64 => "aarch64",
                    else => @panic("vendored curl: unsupported Linux arch"),
                }}),
                .macos => switch (target.result.cpu.arch) {
                    .aarch64 => "macos-arm64",
                    .x86_64 => "macos-x86_64",
                    else => @panic("vendored curl: unsupported macOS arch"),
                },
                .windows => "windows-amd64", // script doesn't build yet — see note
                else => @panic("vendored curl: unsupported OS"),
            };
            const target_dir = b.fmt("{s}/{s}", .{ vendor_dir, target_subdir });

            // Header path — needed by `@cImport(@cInclude("curl/curl.h"))` inside src/curl.zig. The header is portable C, so the same vendored copy works for every host (Zig's cimport uses the HOST C compiler, not the cross-target compiler).
            m.addIncludePath(b.path(b.fmt("{s}/include", .{target_dir})));

            // Link the prebuilt vendored archive directly into every consumer. addObjectFile embeds the .a symbols in the consumer's link line (no separate -L/-l needed — Zig's linker resolves the archive's undefined symbols at consumer link time). Linux + macOS archives are FAT builds: curl + libssl + libcrypto objects merged in one .a (scripts/build-vendor-curl.sh), so we do NOT also link ssl/crypto. The Windows archive is a real libcurl too, built by `scripts/build-vendor-curl-windows.sh` for `x86_64-windows-gnu` with **Schannel** as its only TLS backend — no OpenSSL at all — and every optional dependency switched off. That combination is what makes it linkable here: its remaining undefined symbols are Win32 system libraries, which Zig's bundled mingw-w64 already ships (see the Windows link list below). The archive is committed to the repository because kabelweb is consumed by URL + hash: an archive that is not in git does not exist for a consumer.
            const archive_rel = b.fmt("{s}/lib/libcurl.a", .{target_dir});
            const libcurl_a = b.path(archive_rel);
            const pkg_dir = b.root.joinString(b.allocator, "") catch ".";
            const have_archive = fileExists(b.fmt("{s}/{s}", .{ pkg_dir, archive_rel }));

            // A STATICALLY linked libcurl must be told so: without this, curl.h declares every entry point `__declspec(dllimport)` on Windows and the link dies on undefined `__imp_curl_easy_init` / `__imp_curl_easy_perform`.
            m.addCMacro("CURL_STATICLIB", "1");

            if (have_archive) {
                std.debug.print(
                    "[kabelweb] libcurl: real static archive {s} (target {s})\n",
                    .{ archive_rel, @tagName(target.result.os.tag) },
                );
            } else if (target.result.os.tag == .windows) {
                // LAST RESORT — THE STUB: `scripts/stub_libcurl.{h,c}` is a no-op libcurl: curl_easy_init returns NULL, curl_easy_perform returns CURLE_FAILED_INIT. It exists only so a checkout with NO curl anywhere still COMPILES on Windows (the cimport in src/client/curl.zig needs the header, and the link line needs an archive). A binary linked against it can never reach the network: every Send fails with a clear InitFailed error. The repository carries `vendor/curl/windows-amd64/`, so the normal path is the real archive above. `-Drequire-real-curl=true` turns this fallback into a hard build error, which is what CI passes so a stub can never end up in a release artifact.
                if (require_real_curl) {
                    std.debug.print(
                        "[kabelweb] FATAL: -Drequire-real-curl was set, but there is no vendored libcurl at {s}.\n" ++
                            "          Build it with scripts/build-vendor-curl-windows.sh (Windows)\n" ++
                            "          or scripts/build-vendor-curl.sh (Linux/macOS).\n",
                        .{archive_rel},
                    );
                    @panic("-Drequire-real-curl: refusing to fall back to the no-op stub libcurl");
                }
                std.debug.print(
                    "[kabelweb] libcurl: STUB (no-op) — {s} is missing, so this build CANNOT reach the network.\n" ++
                        "          Build the real archive: scripts/build-vendor-curl-windows.sh\n",
                    .{archive_rel},
                );
                generateStubLibcurlWindows(b, target_dir);
                // After the stub is generated, addObjectFile points at the now-existing file. (The compile step's file existence check is lazy — addObjectFile records the path; the actual check happens at link-line construction time.)
            } else {
                std.debug.print(
                    "[kabelweb] libcurl: no archive at {s} and no system libcurl — the link will fail.\n" ++
                        "          Build one: scripts/build-vendor-curl.sh\n",
                    .{archive_rel},
                );
            }

            if (target.result.os.tag == .windows) {
                // Windows' libcurl links against Win32 itself, never against a bundled libssl: ws2_32 (sockets), crypt32 + secur32 + bcrypt (Schannel TLS), advapi32 + user32 (system cert store and windows), iphlpapi + wldap32 (interface lookup, LDAP), normaliz (IDN). Zig's mingw-w64 provides every one of them, so this needs nothing installed on the machine that builds.
                for ([_][]const u8{
                    "ws2_32",   "crypt32", "secur32",  "bcrypt",
                    "advapi32", "user32",  "iphlpapi", "wldap32",
                    "normaliz",
                }) |win_lib| {
                    m.linkSystemLibrary(win_lib, .{});
                }
            }
            m.addObjectFile(libcurl_a);
        }
    }

    // === Tests for the package itself === `b.addTest({ .root_module = test_mod })` runs the full entry (src/root.zig): fast suites + the 60 s SSE soaks. Both test modules carry link_libc + (system or vendored) curl/ssl/crypto (wired above), so the TLS + in-process-server suites link and resolve cleanly. On Linux the system libssl/libcrypto live in /usr/lib, which Zig does not add by default for some Compile steps.
    for ([_]*std.Build.Module{ test_mod, fast_test_mod, server_test_mod, client_test_mod, demo_test_mod }) |tm| {
        if (target.result.os.tag == .linux and sys.use_system) {
            tm.addLibraryPath(.{ .cwd_relative = "/usr/lib" });
            if (multiarch_lib_dir) |dir| {
                tm.addLibraryPath(.{ .cwd_relative = dir });
            }
            if (multiarch_include_dir) |dir| {
                tm.addIncludePath(.{ .cwd_relative = dir });
            }
        }
    }

    // ── Sharded `test` step ──────────────────────────────────────────── The full `test` step was 402 s on a 16-core box: ~8 s of compile and ~390 s of ONE test binary running its 791 tests strictly in sequence inside a single process. No amount of `-j` touches that 390 s — the parallelism has to come from SEPARATE test binaries. So the same test set is split at CONFIGURE time into N shards, each its own `b.addTest` compile carrying a `--test-filter` subset, and `zig build`'s own step scheduler compiles and runs them concurrently. See the "Sharded test execution" block above for why filters (not separate modules) and why the shard membership is scanned from the sources rather than hand-listed. Default is half the core count, capped at 8: each shard is its own `zig test` compile peaking around 500 MB RSS, so an unconstrained `-j` on a big workstation would OOM rather than get faster. Pass `-Dtest-shards=1` for the old single-binary behaviour. An explicit `-Dtest-filter=…` disables sharding entirely: the user asked for one specific subset, so it goes through one unfiltered compile exactly as before.
    const host_cpus = std.Thread.getCpuCount() catch 4;
    const default_shards: usize = @max(1, @min(8, host_cpus / 2));
    const shard_count = b.option(
        usize,
        "test-shards",
        "Number of parallel shards for `zig build test` (default: min(8, cpus/2); 1 = single binary, legacy behaviour)",
    ) orelse default_shards;

    const shard_entries = if (test_filter.len > 0)
        &[_]TestShardEntry{}
    else
        collectTestShardEntries(b);
    // One shard means "no filters at all": pass the whole suite through a single unfiltered compile, which is both faster (one compile) and the exact legacy behaviour. Filtering by name would only slow it down.
    const use_filters = shard_count > 1 and shard_entries.len > 0;
    const shards = if (use_filters)
        balanceTestShards(b, shard_entries, shard_count)
    else
        &[_][]const []const u8{};

    if (shard_entries.len > 0) {
        std.debug.print(
            "[test] mod_tests split into {d} shard(s) from {d} scanned test names " ++
                "(`zig build test:shard:<i>` runs one)\n",
            .{ if (use_filters) shard_count else @as(usize, 1), shard_entries.len },
        );
    }

    const test_step = b.step("test", "Run kabelweb package tests (fast suites + 60s SSE soaks)");

    for (shards, 0..) |filters, i| {
        const shard_tests = b.addTest(.{
            .root_module = test_mod,
            .filters = filters,
        });
        const run_shard = b.addRunArtifact(shard_tests);
        // The 2×60 s SSE soaks live in `server/sse_manager.zig` and self-skip (`error.SkipZigTest`) unless KABELWEB_SOAK is set — every shard of the full `test` step gets it, so the soaks still run exactly once (they are in the weight table, so the balancer gives them their own shard rather than piling them onto one).
        run_shard.setEnvironmentVariable("KABELWEB_SOAK", "1");
        test_step.dependOn(&run_shard.step);
        // Per-shard step so a failure — or a re-measure for `slow_test_weights` above — can be reproduced in isolation.
        const shard_label = b.fmt("test:shard:{d}", .{i});
        b.step(
            shard_label,
            b.fmt("Run shard {d}/{d} of the kabelweb test suite ({d} tests)", .{ i + 1, shards.len, filters.len }),
        ).dependOn(&run_shard.step);
    }

    if (!use_filters) {
        const mod_tests = b.addTest(.{ .root_module = test_mod, .filters = test_filters });
        const run_mod_tests = b.addRunArtifact(mod_tests);
        run_mod_tests.setEnvironmentVariable("KABELWEB_SOAK", "1");
        test_step.dependOn(&run_mod_tests.step);
    }
    test_step.dependOn(b.getInstallStep());

    // Fast suites only (no 60 s soaks) — what CI runs on every platform. The soaks are timing-sensitive; they run in the full `test` step (ubuntu job) instead of blocking mac/Windows. Sharded the same way as `test` above: the fast set was 174 s of one sequential binary, and it is the step CI runs on every push.
    const fast_shards = if (test_filter.len > 0 or shard_count <= 1)
        &[_][]const []const u8{}
    else
        balanceTestShards(b, shard_entries, shard_count);
    const fast_use_filters = fast_shards.len > 1;

    const test_fast_step = b.step("test-fast", "Run kabelweb fast suites (no 60s SSE soaks)");
    for (fast_shards, 0..) |filters, i| {
        const shard_tests = b.addTest(.{
            .root_module = fast_test_mod,
            .filters = filters,
        });
        const run_shard = b.addRunArtifact(shard_tests);
        test_fast_step.dependOn(&run_shard.step);
        const shard_label = b.fmt("test-fast:shard:{d}", .{i});
        b.step(
            shard_label,
            b.fmt("Run shard {d}/{d} of the kabelweb fast suite ({d} tests)", .{ i + 1, fast_shards.len, filters.len }),
        ).dependOn(&run_shard.step);
    }
    if (!fast_use_filters) {
        const fast_tests = b.addTest(.{ .root_module = fast_test_mod, .filters = test_filters });
        const run_fast_tests = b.addRunArtifact(fast_tests);
        test_fast_step.dependOn(&run_fast_tests.step);
    }
    test_fast_step.dependOn(b.getInstallStep());

    // Split halves of the fast set (server-only / client-only) — CI runs these separately so a hanging suite is localized to one half instead of stalling the whole binary with zero output. The halves are selected by test-name prefix: with the root module rooted at `src/root.zig`, a test name starts with the module-relative file path (`server.…` / `client.…`). An explicit `-Dtest-filter=…` still wins.
    const server_filters: []const []const u8 = if (test_filter.len > 0) test_filters else &.{"server."};
    const server_tests = b.addTest(.{ .root_module = server_test_mod, .filters = server_filters });
    const run_server_tests = b.addRunArtifact(server_tests);
    const test_server_step = b.step("test-server", "Run kabelweb server suites only (no soaks)");
    test_server_step.dependOn(&run_server_tests.step);
    test_server_step.dependOn(b.getInstallStep());
    const client_filters: []const []const u8 = if (test_filter.len > 0) test_filters else &.{"client."};
    const client_tests = b.addTest(.{ .root_module = client_test_mod, .filters = client_filters });
    const run_client_tests = b.addRunArtifact(client_tests);
    // A hung test would otherwise burn the whole job timeout with no output.
    run_client_tests.addArgs(&.{ "--test-timeout", "120s" });
    const test_client_step = b.step("test-client", "Run kabelweb client suites only");
    test_client_step.dependOn(&run_client_tests.step);
    test_client_step.dependOn(b.getInstallStep());

    // Demo (executable root) tests — the landing-page static-contract checks that live in `src/examples/server_demo.zig`. They are fast file-grep assertions, so they join both the full and the fast gates.
    const demo_tests = b.addTest(.{ .root_module = demo_test_mod, .filters = test_filters });
    const run_demo_tests = b.addRunArtifact(demo_tests);
    const test_demo_step = b.step("test-demo", "Run the server-demo (example) tests only");
    test_demo_step.dependOn(&run_demo_tests.step);
    test_demo_step.dependOn(b.getInstallStep());
    test_step.dependOn(&run_demo_tests.step);
    test_fast_step.dependOn(&run_demo_tests.step);
}

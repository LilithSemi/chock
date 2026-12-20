//! What a session puts around the workspace before the first turn. The
//! scratchpad, the cache directories, the dev shell, and the environment a tool
//! call runs under.

const std = @import("std");
const chock_core = @import("chock-core");
const chock_nix = @import("chock-nix");
const palisade = @import("palisade");

const session_paths = @import("../session.zig");
const tty = @import("../tty.zig");
const run = @import("../run.zig");
const Options = run.Options;
const StartError = run.StartError;
const start = run.start;
const run_toolchain = @import("toolchain.zig");
const loadImage = run_toolchain.loadImage;
const pathIsDirectory = run_toolchain.pathIsDirectory;

const testing = std.testing;

pub fn prepareScratchpad(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    id: []const u8,
    options: Options,
) std.mem.Allocator.Error!?[]const u8 {
    if (options.scratchpad.len != 0) {
        var diag: ?chock_core.Diagnostic = null;
        defer if (diag) |*fault| fault.deinit(gpa);
        chock_core.scratchpad.makeLayout(
            io,
            options.scratchpad,
            chock_core.scratchpad.sinkOf(gpa, &diag),
        ) catch {
            if (diag) |fault| {
                tty.print(
                    .warn,
                    "chock run: the scratchpad {s} this session was given could not be built ({f}), " ++
                        "so it runs with the TMPDIR it was given and can start no command in the " ++
                        "background.\n",
                    .{ options.scratchpad, fault },
                );
            } else {
                tty.print(
                    .warn,
                    "chock run: the scratchpad {s} this session was given could not be built, so it " ++
                        "runs with the TMPDIR it was given and can start no command in the background.\n",
                    .{options.scratchpad},
                );
            }
            return null;
        };
        return options.scratchpad;
    }

    const dir = try session_paths.scratchpadDir(arena, env, id);

    var made_diag: ?chock_core.Diagnostic = null;
    defer if (made_diag) |*fault| fault.deinit(gpa);
    chock_core.scratchpad.makeLayout(io, dir, chock_core.scratchpad.sinkOf(gpa, &made_diag)) catch {
        if (made_diag) |fault| tty.print(.warn, "chock run: {f}\n", .{fault});
        tty.print(
            .warn,
            "chock run: the scratchpad {s} could not be made, so this session runs with the " ++
                "TMPDIR it was given and can start no command in the background.\n",
            .{dir},
        );
        return null;
    };
    return dir;
}

pub fn resolvedForSandbox(
    arena: std.mem.Allocator,
    io: std.Io,
    dir: ?[]const u8,
) std.mem.Allocator.Error!?[]const u8 {
    const path = dir orelse return null;
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const resolved = palisade.Sandbox.resolvedPath(io, path, &buffer);
    if (std.mem.eql(u8, resolved, path)) return path;
    return try arena.dupe(u8, resolved);
}

pub fn prepareCache(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
) std.mem.Allocator.Error!?[]const u8 {
    const dir = session_paths.cacheDir(arena, env, project_root) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NoHomeDirectory => {
            tty.print(
                .warn,
                "chock run: the toolchain cache directory is unknown, so tool calls have " ++
                    "nowhere but the workspace to write.\n",
                .{},
            );
            return null;
        },
    };

    var diag: ?chock_core.Diagnostic = null;
    defer if (diag) |*fault| fault.deinit(gpa);
    const is_new = session_paths.createCacheDir(
        io,
        dir,
        chock_core.cache.sinkOf(gpa, &diag),
    ) catch {
        if (diag) |fault| {
            tty.print(
                .warn,
                "chock run: the toolchain cache {s} could not be made ({f}), so a compiler in " ++
                    "this session has nowhere but the workspace to write.\n",
                .{ dir, fault },
            );
        } else {
            tty.print(
                .warn,
                "chock run: the toolchain cache {s} could not be made, so a compiler in this " ++
                    "session has nowhere but the workspace to write.\n",
                .{dir},
            );
        }
        return null;
    };

    if (is_new) {
        tty.print(
            .plain,
            "chock: this project has no toolchain cache yet, so one is made at {s}. " ++
                "`chock cache clear` empties it.\n",
            .{dir},
        );
        return dir;
    }

    const size = chock_core.cache.measure(arena, io, dir, chock_core.cache.max_bytes);
    if (chock_core.cache.verdictFor(size) == .empty) {
        const went = chock_core.cache.clear(arena, io, dir, chock_core.cache.sinkOf(gpa, &diag)) catch {
            if (diag) |fault| {
                tty.print(
                    .warn,
                    "chock: the toolchain cache {s} is over its bound and could not be emptied ({f})\n",
                    .{ dir, fault },
                );
            } else {
                tty.print(
                    .warn,
                    "chock: the toolchain cache {s} is over its bound and could not be emptied\n",
                    .{dir},
                );
            }
            return dir;
        };
        tty.print(
            .warn,
            "chock: the toolchain cache {s} held {d} MiB, over the bound of {d} MiB, so it was " ++
                "emptied. This session builds from nothing.\n",
            .{ dir, went.bytes / (1024 * 1024), chock_core.cache.max_bytes / (1024 * 1024) },
        );
        return dir;
    }
    if (size.files != 0) {
        tty.detail("chock: toolchain cache {d} MiB in {d} files ({s})\n", .{
            size.bytes / (1024 * 1024),
            size.files,
            dir,
        });
    }
    return dir;
}

pub fn loadDevShell(
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
    cache_dir: ?[]const u8,
    shell_name: ?[]const u8,
    staging_dir: ?[]const u8,
    proxy: ?[]const u8,
) StartError!?chock_nix.DevShell {
    const dir = cache_dir orelse return null;

    if (shell_name) |name| {
        tty.detail("chock: the dev shell is the {s} attribute of this flake\n", .{name});
    }

    var diag: ?chock_nix.Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);

    const loaded = chock_nix.DevShell.load(gpa, io, .{
        .project_root = project_root,
        .cache_dir = dir,
        .shell_name = shell_name,
        .host_env = env,
        .on_evaluate = reportEvaluatingDevShell,
        .staging_dir = staging_dir,
        .proxy = proxy,
        .diag = &diag,
    }) catch |err| loaded: {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*fault| {
            tty.print(.err, "chock: this project's dev shell could not be read: {f}\n", .{fault});
        } else {
            tty.print(.err, "chock: this project's dev shell could not be read ({t})\n", .{err});
        }
        if (shell_name) |name| {
            const installable = chock_nix.dev_env.installableFor(gpa, project_root, name) catch name;
            tty.print(
                .err,
                "chock: nothing named {s} could be read, so this session stops. " ++
                    "`nix develop {s}` says the same thing.\n",
                .{ name, installable },
            );
            return error.Reported;
        }
        break :loaded null;
    };

    // A session that was told which toolchain to use never falls back to this
    // machine's own programs. That is how a different compiler gets in.
    if (loaded == null) {
        if (shell_name) |name| {
            tty.print(
                .err,
                "chock: the dev shell {s} was asked for and {s} has no flake.nix to read it " ++
                    "from, so this session stops. Name the flake it comes from, as in " ++
                    "nixpkgs#zig_0_17, or write a flake.nix that holds a {s} dev shell.\n",
                .{ name, project_root, name },
            );
            return error.Reported;
        }
    }

    if (loaded != null) {
        if (diag) |*notice| tty.print(.warn, "chock: {f}\n", .{notice});
    }

    if (loaded) |shell| {
        tty.detail("chock: dev shell {s}: {d} variables, {d} store paths mounted\n", .{
            if (shell.evaluated) "evaluated" else "cached",
            shell.variables.len,
            shell.store_paths.len,
        });
    }
    return loaded;
}

pub fn devShellDirFor(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
) std.mem.Allocator.Error!?[]const u8 {
    const dir = session_paths.devShellDir(arena, env, project_root) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NoHomeDirectory => {
            tty.print(
                .warn,
                "chock: the dev shell directory is unknown, so this session has no dev shell\n",
                .{},
            );
            return null;
        },
    };
    session_paths.createDevShellDir(io, dir) catch return null;
    return dir;
}

pub fn devShellStagingDirFor(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
) std.mem.Allocator.Error!?[]const u8 {
    const dir = session_paths.devShellStagingDir(arena, env, project_root) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NoHomeDirectory => {
            tty.print(
                .warn,
                "chock: the dev shell staging directory is unknown, so nix picks its own\n",
                .{},
            );
            return null;
        },
    };
    session_paths.createDevShellStagingDir(io, dir) catch return null;
    return dir;
}

pub fn reportEvaluatingDevShell(project_root: []const u8) void {
    tty.print(.plain, "chock: reading the dev shell of {s} with nix\n", .{project_root});
}

pub fn toolStagingDir(
    arena: std.mem.Allocator,
    scratch_dir: ?[]const u8,
) std.mem.Allocator.Error!?[]const u8 {
    const dir = scratch_dir orelse return null;
    return try chock_core.scratchpad.stageDir(arena, dir);
}

test "the directory a tool call stages into is inside the scratchpad and built with it" {
    const gpa = testing.allocator;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const io = testing.io;

    var temp = testing.tmpDir(.{});
    defer temp.cleanup();
    var where: [std.fs.max_path_bytes]u8 = undefined;
    const length = try temp.dir.realPath(io, &where);

    const scratch = try std.fs.path.join(arena, &.{ where[0..length], "chock", "01SESSION" });
    try chock_core.scratchpad.makeLayout(io, scratch, null);

    const staging = (try toolStagingDir(arena, scratch)).?;
    try testing.expect(std.mem.startsWith(u8, staging, scratch));
    try testing.expect(pathIsDirectory(io, staging));

    const mounted = try std.fs.path.join(arena, &.{ scratch, chock_core.scratchpad.scratch_leaf });
    try testing.expect(!std.mem.startsWith(u8, staging, mounted));

    try testing.expectEqual(@as(?[]const u8, null), try toolStagingDir(arena, null));
}

pub fn toolEnvironment(
    arena: std.mem.Allocator,
    host_env: *std.process.Environ.Map,
    dev_shell: ?chock_nix.DevShell,
) std.mem.Allocator.Error!*std.process.Environ.Map {
    const shell = dev_shell orelse {
        const copy = try arena.create(std.process.Environ.Map);
        copy.* = try host_env.clone(arena);
        return copy;
    };

    const map = try arena.create(std.process.Environ.Map);
    map.* = std.process.Environ.Map.init(arena);
    for (shell.variables) |record| {
        const equals = std.mem.indexOfScalar(u8, record, '=') orelse continue;
        if (equals == 0) continue;
        try map.put(record[0..equals], record[equals + 1 ..]);
    }
    return map;
}

pub fn sandboxEnvironment(
    arena: std.mem.Allocator,
    workspace_env: []const []const u8,
    shell: chock_nix.DevShell,
) std.mem.Allocator.Error![]const []const u8 {
    var entries: std.ArrayList([]const u8) = .empty;
    try entries.appendSlice(arena, workspace_env);

    for (shell.variables) |record| {
        const equals = std.mem.indexOfScalar(u8, record, '=') orelse continue;
        const key = record[0..equals];
        if (key.len == 0) continue;
        if (namesKey(workspace_env, key)) continue;
        try entries.append(arena, record);
    }

    return entries.toOwnedSlice(arena);
}

pub fn namesKey(entries: []const []const u8, key: []const u8) bool {
    for (entries) |entry| {
        const equals = std.mem.indexOfScalar(u8, entry, '=') orelse continue;
        if (std.mem.eql(u8, entry[0..equals], key)) return true;
    }
    return false;
}

test "the sandbox environment keeps the workspace's own variables and carries the dev shell's PATH" {
    const allocator = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const workspace_env = [_][]const u8{ "GIT_OBJECT_DIRECTORY=/run/chock/git/objects", "KEEP=me" };
    const variables = [_][]const u8{
        "GIT_OBJECT_DIRECTORY=/somewhere/a/flake/chose",
        "PATH=/nix/store/aaa/bin",
        "ZIG_GLOBAL_CACHE_DIR=/nix/store/bbb-cache",
    };
    const shell = chock_nix.DevShell{
        .arena = undefined,
        .variables = &variables,
        .store_paths = &.{},
        .evaluated = true,
    };

    const built = try sandboxEnvironment(arena, &workspace_env, shell);

    try std.testing.expectEqual(@as(usize, 4), built.len);
    try std.testing.expectEqualStrings("GIT_OBJECT_DIRECTORY=/run/chock/git/objects", built[0]);
    try std.testing.expectEqualStrings("KEEP=me", built[1]);
    try std.testing.expectEqualStrings("PATH=/nix/store/aaa/bin", built[2]);
    try std.testing.expectEqualStrings("ZIG_GLOBAL_CACHE_DIR=/nix/store/bbb-cache", built[3]);

    try std.testing.expect(namesKey(built, "PATH"));
}

test "the tool environment is the dev shell's own, and the host's when there is none" {
    const allocator = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var host = std.process.Environ.Map.init(allocator);
    defer host.deinit();
    try host.put("PATH", "/host/bin");

    const without = try toolEnvironment(arena, &host, null);
    try std.testing.expectEqualStrings("/host/bin", without.get("PATH").?);

    const variables = [_][]const u8{"PATH=/nix/store/aaa-zig/bin"};
    const shell = chock_nix.DevShell{
        .arena = undefined,
        .variables = &variables,
        .store_paths = &.{},
        .evaluated = true,
    };
    const with = try toolEnvironment(arena, &host, shell);
    try std.testing.expectEqualStrings("/nix/store/aaa-zig/bin", with.get("PATH").?);
}

test "session setup paths preserve allocation failure" {
    const gpa = testing.allocator;
    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try env.put("XDG_DATA_HOME", "/data");
    try env.put("XDG_STATE_HOME", "/state");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    var scratch_allocator = testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    try testing.expectError(
        error.OutOfMemory,
        prepareScratchpad(
            scratch_allocator.allocator(),
            gpa,
            testing.io,
            &env,
            id,
            .{},
        ),
    );

    var cache_allocator = testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    try testing.expectError(
        error.OutOfMemory,
        prepareCache(cache_allocator.allocator(), gpa, testing.io, &env, "/project"),
    );

    var shell_allocator = testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    try testing.expectError(
        error.OutOfMemory,
        devShellDirFor(shell_allocator.allocator(), testing.io, &env, "/project"),
    );

    var staging_allocator = testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    try testing.expectError(
        error.OutOfMemory,
        devShellStagingDirFor(staging_allocator.allocator(), testing.io, &env, "/project"),
    );

    var image_allocator = testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    try testing.expectError(
        error.OutOfMemory,
        loadImage(gpa, image_allocator.allocator(), testing.io, &env, "/project"),
    );
}

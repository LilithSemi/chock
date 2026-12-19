//! What a tool call can run. The host programs a session mounts, the dev shell
//! it takes them from, and the container image a project names instead.

const std = @import("std");
const chock_auth = @import("chock-auth");
const chock_broker = @import("chock-broker");
const chock_container = @import("chock-container");
const chock_core = @import("chock-core");
const chock_nix = @import("chock-nix");
const palisade = @import("palisade");
const vmm = @import("chock-vmm");

const directory_help = @import("../directory_help.zig");
const guest_limits = @import("../guest_limits.zig");
const session_paths = @import("../session.zig");
const trust = @import("../trust.zig");
const tty = @import("../tty.zig");
const run = @import("../run.zig");
const StartError = run.StartError;
const namesKey = @import("workspace_setup.zig").namesKey;
const start = run.start;

const testing = std.testing;

pub const Toolchain = struct {
    store_paths: []const []const u8 = &.{},
    mounts: []const chock_core.tools.ToolchainMount = &.{},
    which: Which,

    const Which = enum { dev_shell, image, host };
};

pub const host_toolchain_candidates = guest_limits.host_toolchain_candidates;

pub fn hostToolchainPaths(
    arena: std.mem.Allocator,
    io: std.Io,
) std.mem.Allocator.Error![]const []const u8 {
    if (pathIsDirectory(io, host_toolchain_candidates[0])) {
        return arena.dupe([]const u8, host_toolchain_candidates[0..1]);
    }

    var found: std.ArrayList([]const u8) = .empty;
    for (host_toolchain_candidates[1..]) |path| {
        if (!pathIsDirectory(io, path)) continue;
        try found.append(arena, path);
    }
    return found.toOwnedSlice(arena);
}

pub fn pathIsDirectory(io: std.Io, path: []const u8) bool {
    const stat = std.Io.Dir.cwd().statFile(io, path, .{}) catch return false;
    return stat.kind == .directory;
}

pub const ChockOwnHeld = struct {
    project: []const u8,
    own: []const u8,
};

pub const ChockOwnError = std.mem.Allocator.Error || chock_auth.paths.DirError;

pub fn projectGrantDir(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
) std.mem.Allocator.Error![]const u8 {
    const git_dir = try std.fs.path.join(arena, &.{ project_root, ".git" });
    return if (pathIsDirectory(io, git_dir)) git_dir else project_root;
}

pub fn chockOwnInProject(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
) ChockOwnError!?ChockOwnHeld {
    var resolved: [std.fs.max_path_bytes]u8 = undefined;
    const root = root: {
        var dir = std.Io.Dir.cwd().openDir(io, project_root, .{}) catch break :root project_root;
        defer dir.close(io);
        const length = dir.realPath(io, &resolved) catch break :root project_root;
        break :root resolved[0..length];
    };

    const granted = try projectGrantDir(arena, io, root);
    const chock_own = [_][]const u8{
        try chock_auth.paths.configDir(arena, env),
        try chock_auth.paths.dataDir(arena, env),
        try chock_auth.paths.stateDir(arena, env),
    };
    for (chock_own) |own| {
        if (!vmm.shareCovers(own, granted)) continue;
        return .{ .project = try arena.dupe(u8, granted), .own = own };
    }
    return null;
}

fn imageToolchainMounts(
    arena: std.mem.Allocator,
    image: *const chock_container.Image,
    sandbox_mounts: []const palisade.linux.namespace.Mount,
) std.mem.Allocator.Error!ImageMounts {
    var kept: std.ArrayList(chock_core.tools.ToolchainMount) = .empty;
    var dropped: std.ArrayList([]const u8) = .empty;

    for (image.mounts) |one| {
        if (isAboveAMount(one.target, sandbox_mounts)) {
            try dropped.append(arena, one.target);
            continue;
        }
        try kept.append(arena, .{
            .source = one.source,
            .target = one.target,
            .kind = switch (one.kind) {
                .directory => .directory,
                .file => .file,
            },
        });
    }

    return .{
        .mounts = try kept.toOwnedSlice(arena),
        .dropped = try dropped.toOwnedSlice(arena),
    };
}

const ImageMounts = struct {
    mounts: []const chock_core.tools.ToolchainMount,
    dropped: []const []const u8,
};

fn isAboveAMount(target: []const u8, mounts: []const palisade.linux.namespace.Mount) bool {
    for (mounts) |mount| {
        const other = switch (mount) {
            .bind => |b| b.target,
            .overlay => |o| o.target,
            .proc => |p| p.target,
            .devpts => |d| d.target,
            .deny => |d| d.target,
        };
        if (other.len <= target.len) continue;
        if (!std.mem.startsWith(u8, other, target)) continue;
        if (other[target.len] != '/') continue;
        return true;
    }
    return false;
}

pub fn imageToolEnvironment(
    arena: std.mem.Allocator,
    image: *const chock_container.Image,
) std.mem.Allocator.Error!*std.process.Environ.Map {
    const map = try arena.create(std.process.Environ.Map);
    map.* = std.process.Environ.Map.init(arena);

    for (image.variables) |record| {
        const equals = std.mem.indexOfScalar(u8, record, '=') orelse continue;
        if (equals == 0) continue;
        const key = record[0..equals];
        const value = record[equals + 1 ..];
        if (!std.mem.eql(u8, key, "PATH")) {
            try map.put(key, value);
            continue;
        }
        try map.put(key, try hostSearchPath(arena, image.rootfs, value));
    }
    return map;
}

fn hostSearchPath(
    arena: std.mem.Allocator,
    rootfs: []const u8,
    search: []const u8,
) std.mem.Allocator.Error![]const u8 {
    var built: std.ArrayList(u8) = .empty;
    var it = std.mem.tokenizeScalar(u8, search, ':');
    while (it.next()) |entry| {
        if (entry.len == 0 or entry[0] != '/') continue;
        if (built.items.len != 0) try built.append(arena, ':');
        try built.appendSlice(arena, rootfs);
        try built.appendSlice(arena, entry);
    }
    return built.toOwnedSlice(arena);
}

pub fn imageSandboxEnvironment(
    arena: std.mem.Allocator,
    workspace_env: []const []const u8,
    image: *const chock_container.Image,
) std.mem.Allocator.Error![]const []const u8 {
    var entries: std.ArrayList([]const u8) = .empty;
    try entries.appendSlice(arena, workspace_env);

    for (image.variables) |record| {
        const equals = std.mem.indexOfScalar(u8, record, '=') orelse continue;
        const key = record[0..equals];
        if (key.len == 0) continue;
        if (namesKey(workspace_env, key)) continue;
        try entries.append(arena, record);
    }

    return entries.toOwnedSlice(arena);
}

pub fn loadImage(
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
) StartError!?chock_container.Image {
    const named = switch (chock_container.config.load(arena, io, project_root) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            tty.print(
                .err,
                "chock run: the container block of this project's chock.zon could not be read ({t}). " ++
                    "Fix the file, or remove the block to use this machine's own toolchain.\n",
                .{err},
            );
            return error.Reported;
        },
    }) {
        .none => return null,
        .refused => |text| {
            tty.print(.err, "chock run: {s}\n", .{text});
            return error.Reported;
        },
        .named => |reference| reference,
    };

    var diag: ?chock_container.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);
    const sink = chock_container.sinkOf(arena, &diag);

    const found = switch (chock_container.Runtime.detect(arena, io, env, &diag) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            tty.print(
                .err,
                "chock run: this project names the image {s} and its runtime could not be run ({t}).\n",
                .{ named, err },
            );
            return error.Reported;
        },
    }) {
        .not_installed => {
            tty.print(
                .err,
                "chock run: this project names the image {s}, and {s}\n",
                .{ named, try chock_container.Runtime.notInstalledText(arena) },
            );
            return error.Reported;
        },
        .refused => |refusal| {
            tty.print(.err, "chock run: {s}\n", .{refusal.text});
            return error.Reported;
        },
        .ready => |value| value,
    };

    const dir_name = try chock_container.reference.directoryName(arena, named);
    const cache_dir = session_paths.imageDir(arena, env, dir_name) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NoHomeDirectory => {
            directory_help.report("run", .state);
            return error.Reported;
        },
    };
    session_paths.createImageDir(io, cache_dir) catch |err| {
        tty.print(
            .err,
            "chock run: the directory {s} could not be made ({t}), so the image {s} cannot be read.\n",
            .{ cache_dir, err, named },
        );
        return error.Reported;
    };

    var host = found.host(env, sink);
    const answer = chock_container.Image.load(gpa, io, .{
        .reference = named,
        .cache_dir = cache_dir,
        .kind = found.kind,
        .trust = found.trust,
        .runner = host.runner(),
        .on_extract = reportExtractingImage,
        .on_wait = reportWaitingForImage,
        .diag = sink,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            if (diag) |*fault| {
                tty.print(.err, "chock run: the image {s} could not be read: {f}\n", .{ named, fault });
            } else {
                tty.print(.err, "chock run: the image {s} could not be read ({t})\n", .{ named, err });
            }
            return error.Reported;
        },
    };

    switch (answer) {
        .refused => |text| {
            defer gpa.free(text);
            tty.print(.err, "chock run: {s}\n", .{text});
            return error.Reported;
        },
        .provided => |image| {
            if (diag) |*notice| tty.print(.warn, "chock: {f}\n", .{notice});
            return image;
        },
    }
}

test "the one act an agent may ask for is spelled the same in all three places" {
    try std.testing.expectEqualStrings(
        chock_broker.actions.Kind.workspace_apply.wireName(),
        chock_core.handback.apply_action,
    );
    try std.testing.expectEqualStrings(
        chock_broker.actions.self_asked_tool,
        chock_core.Loop.request_tool_name,
    );
}

test "a machine with a nix store gets only that, and one without gets its own system directories" {
    const allocator = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const paths = try hostToolchainPaths(arena, std.testing.io);

    if (pathIsDirectory(std.testing.io, "/nix/store")) {
        try std.testing.expectEqual(@as(usize, 1), paths.len);
        try std.testing.expectEqualStrings("/nix/store", paths[0]);
        return;
    }

    try std.testing.expect(paths.len != 0);
    for (paths) |path| try std.testing.expect(!std.mem.eql(u8, path, "/nix/store"));
}

test "every host candidate is absolute, so a session's mount set cannot depend on a working directory" {
    for (host_toolchain_candidates) |path| {
        try std.testing.expect(std.fs.path.isAbsolute(path));
    }
}

test "an image's own PATH is rewritten to the tree on the host" {
    const allocator = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const built = try hostSearchPath(arena, "/state/images/alpine-3-20/rootfs", "/usr/bin:/bin");
    try std.testing.expectEqualStrings(
        "/state/images/alpine-3-20/rootfs/usr/bin:/state/images/alpine-3-20/rootfs/bin",
        built,
    );

    const filtered = try hostSearchPath(arena, "/tree", "/usr/bin:.:bin");
    try std.testing.expectEqualStrings("/tree/usr/bin", filtered);

    const empty = try hostSearchPath(arena, "/tree", "");
    try std.testing.expectEqual(@as(usize, 0), empty.len);
}

test "an image's mount kinds carry through, because landlock refuses a directory right over a file" {
    const allocator = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const mounts = [_]chock_container.Image.Mount{
        .{ .source = "/tree/usr", .target = "/usr", .kind = .directory },
        .{ .source = "/tree/.dockerenv", .target = "/.dockerenv", .kind = .file },
    };
    const image = chock_container.Image{
        .arena = undefined,
        .kind = .docker,
        .trust = .root_daemon,
        .reference = "debian:stable-slim",
        .digest = "sha256:aaa",
        .variables = &.{},
        .workdir = "/",
        .rootfs = "/tree",
        .mounts = &mounts,
        .extracted = false,
        .in_use = undefined,
    };

    const built = try imageToolchainMounts(arena, &image, &.{});
    try std.testing.expectEqual(@as(usize, 2), built.mounts.len);
    try std.testing.expectEqual(@as(usize, 0), built.dropped.len);
    try std.testing.expectEqual(chock_core.tools.ToolchainMount.Kind.directory, built.mounts[0].kind);
    try std.testing.expectEqual(chock_core.tools.ToolchainMount.Kind.file, built.mounts[1].kind);
    try std.testing.expectEqualStrings("/tree/usr", built.mounts[0].source);
    try std.testing.expectEqualStrings("/usr", built.mounts[0].target);
}

test "an image entry above a mount the sandbox makes itself is left out and said out loud" {
    const allocator = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const image_mounts = [_]chock_container.Image.Mount{
        .{ .source = "/tree/home", .target = "/home", .kind = .directory },
        .{ .source = "/tree/usr", .target = "/usr", .kind = .directory },
    };
    const image = chock_container.Image{
        .arena = undefined,
        .kind = .podman,
        .trust = .user_only,
        .reference = "alpine:3.20",
        .digest = "sha256:ccc",
        .variables = &.{},
        .workdir = "/",
        .rootfs = "/tree",
        .mounts = &image_mounts,
        .extracted = false,
        .in_use = undefined,
    };

    const sandbox_mounts = [_]palisade.linux.namespace.Mount{.{ .bind = .{
        .source = "/state/01.work/wt",
        .target = "/home/somebody/project",
        .read_only = false,
    } }};

    const built = try imageToolchainMounts(arena, &image, &sandbox_mounts);
    try std.testing.expectEqual(@as(usize, 1), built.mounts.len);
    try std.testing.expectEqualStrings("/usr", built.mounts[0].target);
    try std.testing.expectEqual(@as(usize, 1), built.dropped.len);
    try std.testing.expectEqualStrings("/home", built.dropped[0]);

    try std.testing.expect(!isAboveAMount("/ho", &sandbox_mounts));
    try std.testing.expect(!isAboveAMount("/home/somebody/project", &sandbox_mounts));
}

test "an image session keeps the workspace's own variables and carries the image's PATH" {
    const allocator = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const workspace_env = [_][]const u8{ "GIT_OBJECT_DIRECTORY=/run/chock/git/objects", "KEEP=me" };
    const variables = [_][]const u8{
        "GIT_OBJECT_DIRECTORY=/somewhere/an/image/chose",
        "PATH=/usr/local/bin:/usr/bin:/bin",
        "LANG=C.UTF-8",
    };
    const image = chock_container.Image{
        .arena = undefined,
        .kind = .podman,
        .trust = .user_only,
        .reference = "alpine:3.20",
        .digest = "sha256:bbb",
        .variables = &variables,
        .workdir = "/",
        .rootfs = "/tree",
        .mounts = &.{},
        .extracted = true,
        .in_use = undefined,
    };

    const built = try imageSandboxEnvironment(arena, &workspace_env, &image);
    try std.testing.expectEqual(@as(usize, 4), built.len);
    try std.testing.expectEqualStrings("GIT_OBJECT_DIRECTORY=/run/chock/git/objects", built[0]);
    try std.testing.expectEqualStrings("KEEP=me", built[1]);
    try std.testing.expectEqualStrings("PATH=/usr/local/bin:/usr/bin:/bin", built[2]);
    try std.testing.expectEqualStrings("LANG=C.UTF-8", built[3]);

    const tool_env = try imageToolEnvironment(arena, &image);
    try std.testing.expectEqualStrings("/tree/usr/local/bin:/tree/usr/bin:/tree/bin", tool_env.get("PATH").?);
    try std.testing.expectEqualStrings("C.UTF-8", tool_env.get("LANG").?);
}

fn reportExtractingImage(reference: []const u8) void {
    tty.print(.plain, "chock: writing the files of {s} to disk, once\n", .{reference});
}

fn reportWaitingForImage(reference: []const u8) void {
    tty.print(
        .plain,
        "chock: another session is writing the files of {s} to disk. Waiting for it\n",
        .{reference},
    );
}

pub fn toolchainFor(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
    dev_shell: ?chock_nix.DevShell,
    image: ?*const chock_container.Image,
    sandbox_mounts: []const palisade.linux.namespace.Mount,
) !Toolchain {
    if (image) |one| {
        const built = try imageToolchainMounts(arena, one, sandbox_mounts);
        tty.detail("chock: image {s}: {s}, {d} variables, {d} paths mounted\n", .{
            one.reference,
            if (one.extracted) "extracted" else "already on disk",
            one.variables.len,
            built.mounts.len,
        });
        for (built.dropped) |target| {
            tty.print(
                .warn,
                "chock: the image's own {s} is not mounted, because this session puts its own " ++
                    "directories under it. It is empty in a base image.\n",
                .{target},
            );
        }
        if (one.trust.isPrivileged()) {
            tty.print(
                .warn,
                "chock: {s} unpacked this image and {s}. The sandbox a tool call runs in is " ++
                    "unchanged.\n",
                .{ one.kind.displayName(), one.trust.text() },
            );
        }
        return .{ .mounts = built.mounts, .which = .image };
    }

    if (dev_shell) |shell| {
        return .{ .store_paths = shell.store_paths, .which = .dev_shell };
    }

    const paths = try hostToolchainPaths(arena, io);
    if (paths.len == 0) {
        tty.print(
            .err,
            "chock run: this machine has no directory a tool call could run a program from. " ++
                "None of the usual system directories is there, this project states no dev shell, " ++
                "and its chock.zon names no container image. A session would start and every tool " ++
                "call in it would fail, so it does not start. Give the project a flake.nix with a " ++
                "dev shell, or a chock.zon holding .container = .{{ .image = \"...\" }}.\n",
            .{},
        );
        return error.Reported;
    }

    tty.print(
        .warn,
        "chock: {s} states no toolchain, so tool calls use this machine's own programs and the " ++
            "sandbox mounts {d} of its system directories, read only. Narrow it with a flake.nix " ++
            "dev shell, or with .container = .{{ .image = \"...\" }} in chock.zon.\n",
        .{ project_root, paths.len },
    );
    return .{ .store_paths = paths, .which = .host };
}

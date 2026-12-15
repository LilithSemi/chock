//! What a project tells the agent before the first turn. The instruction files,
//! the skills, the hooks and the commands a message can name.

const std = @import("std");
const chock_core = @import("chock-core");
const chock_policy = @import("chock-policy");

const tty = @import("../tty.zig");
const run = @import("../run.zig");
const StartError = run.StartError;
const Started = run.Started;
const reaches = run.reaches;
const start = run.start;

const testing = std.testing;

pub fn reportNotes(io: std.Io, started: *const Started) void {
    const dir = started.memory_dir orelse return;
    const now = chock_core.memory.count(io, dir);
    if (now == 0) return;
    if (now > started.notes_at_start) {
        tty.print(.plain, "chock: {d} new notes, {d} in all ({s})\n", .{
            now - started.notes_at_start,
            now,
            dir,
        });
        return;
    }
    tty.print(.plain, "chock: {d} notes ({s}). Read or clear them with: chock memory\n", .{ now, dir });
}

pub fn projectNamedInstructions(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
) StartError![]const []const u8 {
    var diag: ?chock_policy.instructions.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);

    const block = chock_policy.instructions.load(arena, io, project_root, &diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*d| {
            tty.print(.err, "chock run: the instructions block in chock.zon could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the instructions block in chock.zon could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };

    const resolved = try arena.alloc([]const u8, block.files.len);
    for (block.files, 0..) |name, index_of| {
        resolved[index_of] = chock_policy.instructions.resolve(arena, io, project_root, name, &diag) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            if (diag) |*d| {
                tty.print(.err, "chock run: the instructions block in chock.zon could not be read: {f}\n", .{d});
            } else {
                tty.print(.err, "chock run: the instructions block in chock.zon could not be read: {t}\n", .{err});
            }
            return error.Reported;
        };
    }
    return resolved;
}

pub fn skillsFor(
    arena: std.mem.Allocator,
    io: std.Io,
    config_dir: ?[]const u8,
    project_root: []const u8,
    store_paths: []const []const u8,
) StartError!chock_core.skills.Found {
    var roots: std.ArrayList(chock_core.skills.Root) = .empty;

    if (config_dir) |dir| try roots.append(arena, .{
        .layer = .operator,
        .path = try std.fs.path.join(arena, &.{ dir, chock_core.skills.operator_dir_name }),
    });

    for (try projectSkillDirs(arena, io, project_root)) |path| {
        try roots.append(arena, .{ .layer = .project, .path = path });
    }

    for (try chock_core.skills.packagedRootsIn(arena, io, store_paths)) |one| {
        try roots.append(arena, one);
    }

    return chock_core.skills.discover(arena, io, roots.items);
}

pub fn guidanceFor(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
) StartError!chock_core.guidance.Found {
    return chock_core.guidance.discoverProject(
        arena,
        io,
        try projectDirs(arena, io, project_root, .guidance),
    );
}

pub fn reportGuidance(found: chock_core.guidance.Found) void {
    for (found.refused) |one| tty.print(.warn, "chock: {s} is not project guidance: {s}\n", .{
        one.path,
        one.fault.sentence(),
    });
    if (found.left_out != 0) tty.print(.warn, "chock: {d} more project guidance documents were not listed\n", .{found.left_out});
    if (found.pieces.len != 0) tty.print(.plain, "chock: {d} guidance document{s} from this project\n", .{
        found.pieces.len,
        if (found.pieces.len == 1) "" else "s",
    });
}

/// The hooks a project declared, read the way every other block of its
/// `chock.zon` is read. A file that cannot be read stops the session, because
/// a hook that was meant to refuse something and is quietly absent is the
/// worst of the three outcomes.
pub fn projectHooks(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
) StartError![]const chock_core.hooks.Hook {
    var diag: ?chock_core.hooks.Diagnostic = null;
    defer if (diag) |*one| one.deinit(arena);

    const block = chock_core.hooks.load(arena, io, project_root, &diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*one| {
            tty.print(.err, "chock run: the hooks block in chock.zon could not be read: {f}\n", .{one});
        } else {
            tty.print(.err, "chock run: the hooks block in chock.zon could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };
    return block.hooks;
}

pub fn reportHooks(hooks: []const chock_core.hooks.Hook) void {
    for (hooks) |one| {
        tty.detail("chock: hook {s} at {s}, output {s}\n", .{
            one.name,
            one.trigger.wireName(),
            one.output.wireName(),
        });
    }
    if (hooks.len != 0) {
        tty.print(.plain, "chock: {d} hook{s} from this project\n", .{
            hooks.len,
            if (hooks.len == 1) "" else "s",
        });
    }
}

pub fn commandsFor(
    arena: std.mem.Allocator,
    io: std.Io,
    config_dir: ?[]const u8,
    project_root: []const u8,
) StartError!chock_core.commands.Found {
    var roots: std.ArrayList(chock_core.commands.Root) = .empty;

    if (config_dir) |dir| try roots.append(arena, .{
        .layer = .operator,
        .path = try std.fs.path.join(arena, &.{ dir, chock_core.commands.operator_dir_name }),
    });

    for (try projectDirs(arena, io, project_root, .commands)) |path| {
        try roots.append(arena, .{ .layer = .project, .path = path });
    }

    return chock_core.commands.discover(arena, io, roots.items);
}

/// A message that names a command becomes that command's text. Every other
/// message is the person's own words and reaches the model unchanged, so a
/// session that uses no command reads no command directory either.
pub fn expandCommand(
    arena: std.mem.Allocator,
    io: std.Io,
    config_dir: ?[]const u8,
    project_root: []const u8,
    typed: []const u8,
) StartError![]const u8 {
    const named = chock_core.commands.invocationIn(typed) orelse return typed;

    const found = try commandsFor(arena, io, config_dir, project_root);
    for (found.refused) |one| {
        tty.print(.warn, "chock: {s} is not a command: {s}\n", .{ one.path, one.fault.sentence() });
    }

    const one = chock_core.commands.findIn(found.commands, named.name) orelse {
        tty.print(.err, "chock run: there is no command named {s}.\n", .{named.name});
        reportCommandNames(found.commands);
        return error.Reported;
    };

    // The path reads as a person wrote it, under the project, rather than as
    // the absolute path the block resolved to.
    const shown = underneath(one.path, project_root) orelse one.path;
    tty.print(.plain, "chock: command {s} ({t}, {s})\n", .{ one.name, one.layer, shown });
    return chock_core.commands.expand(arena, one, named.rest) catch return error.OutOfMemory;
}

pub fn reportCommandNames(commands: []const chock_core.commands.Command) void {
    if (commands.len == 0) {
        tty.print(.plain, "chock: this project and your own configuration hold no commands.\n", .{});
        return;
    }
    tty.print(.plain, "chock: the commands you have are", .{});
    for (commands, 0..) |one, at| {
        tty.print(.plain, "{s} {s}", .{ if (at == 0) "" else ",", one.name });
    }
    tty.print(.plain, "\n", .{});
}

pub fn placeSkills(
    arena: std.mem.Allocator,
    found: []chock_core.skills.Skill,
    project_root: []const u8,
    sandbox_root: []const u8,
) std.mem.Allocator.Error![]const chock_core.tools.ToolchainMount {
    var mounts: std.ArrayList(chock_core.tools.ToolchainMount) = .empty;

    for (found) |*one| {
        switch (one.layer) {
            .packaged => one.inside = one.dir,
            .project => one.inside = if (underneath(one.dir, project_root)) |rest|
                try std.fs.path.join(arena, &.{ sandbox_root, rest })
            else
                "",
            .operator => {
                const target = try std.fs.path.join(
                    arena,
                    &.{ chock_core.skills.inside_root, one.name },
                );
                one.inside = target;
                try mounts.append(arena, .{
                    .source = one.dir,
                    .target = target,
                    .kind = .directory,
                });
            },
        }
    }

    return mounts.toOwnedSlice(arena);
}

pub fn underneath(path: []const u8, root: []const u8) ?[]const u8 {
    if (root.len == 0) return null;
    if (!std.mem.startsWith(u8, path, root)) return null;
    if (path.len <= root.len or path[root.len] != '/') return null;
    return path[root.len + 1 ..];
}

pub fn projectSkillDirs(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
) StartError![]const []const u8 {
    return projectDirs(arena, io, project_root, .skills);
}

/// The directories one block of `chock.zon` names, each resolved to its real
/// path under the project. A block that names none gets an empty list.
pub fn projectDirs(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
    which: chock_policy.dirs.Which,
) StartError![]const []const u8 {
    var diag: ?chock_policy.dirs.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);

    const block = chock_policy.dirs.load(arena, io, project_root, which, &diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        reportBlockFault(which, if (diag) |*one| one else null, err);
        return error.Reported;
    };

    const resolved = try arena.alloc([]const u8, block.dirs.len);
    for (block.dirs, 0..) |name, at| {
        resolved[at] = chock_policy.dirs.resolve(
            arena,
            io,
            project_root,
            which,
            name,
            &diag,
        ) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            reportBlockFault(which, if (diag) |*one| one else null, err);
            return error.Reported;
        };
    }
    return resolved;
}

pub fn reportBlockFault(
    which: chock_policy.dirs.Which,
    diag: ?*const chock_policy.dirs.Diagnostic,
    err: anyerror,
) void {
    if (diag) |one| {
        tty.print(.err, "chock run: the {s} block in chock.zon could not be read: {f}\n", .{
            which.blockName(),
            one,
        });
    } else {
        tty.print(.err, "chock run: the {s} block in chock.zon could not be read: {t}\n", .{
            which.blockName(),
            err,
        });
    }
}

pub fn reportSkills(found: chock_core.skills.Found) void {
    if (found.skills.len != 0) {
        tty.print(.plain, "chock: skills", .{});
        for (found.skills, 0..) |one, at| {
            tty.print(.plain, "{s} {s} ({t})", .{ if (at == 0) "" else ",", one.name, one.layer });
        }
        tty.print(.plain, "\n", .{});
    }
    for (found.skills) |one| {
        tty.detail("chock: skill {s} ({t}, {s})\n", .{ one.name, one.layer, one.dir });
    }
    for (found.refused) |one| {
        tty.print(.warn, "chock: {s} is not a skill: {s}\n", .{ one.dir, one.fault.sentence() });
    }
    if (found.left_out != 0) {
        tty.print(
            .warn,
            "chock: {d} more skills were found and are not listed to the agent\n",
            .{found.left_out},
        );
    }
}

pub fn reportInstructions(loaded: chock_core.instructions.Loaded) void {
    if (loaded.files.len != 0) {
        tty.print(.plain, "chock: instructions", .{});
        for (loaded.files, 0..) |file, index| {
            tty.print(.plain, "{s} {s}", .{ if (index == 0) "" else ",", file.path });
        }
        tty.print(.plain, "\n", .{});
    }
    for (loaded.files) |file| {
        tty.detail("chock: instructions {s} ({t}, {d} bytes)\n", .{ file.path, file.layer, file.bytes });
    }
    for (loaded.refused) |one| {
        tty.print(
            .warn,
            "chock: {s} is a link or not a regular file, so it is not read. A project file is " ++
                "read in place only. Copy the file into the project to use it\n",
            .{one.name},
        );
    }
    if (loaded.subtrees_left_out != 0) {
        tty.print(
            .warn,
            "chock: {d} more instruction files are in this project and are not listed to the agent\n",
            .{loaded.subtrees_left_out},
        );
    }
}

test "a message that names a command becomes that command's text" {
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Held, because what this prints would otherwise reach the test runner's
    // own stdout protocol.
    var said: tty.Capture = undefined;
    said.start(io, std.testing.allocator);
    defer said.stop(io);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "project/.chock/commands");
    try tmp.dir.writeFile(io, .{
        .sub_path = "project/chock.zon",
        .data = ".{ .commands = .{ \".chock/commands\" } }\n",
    });
    try tmp.dir.writeFile(io, .{
        .sub_path = "project/.chock/commands/review.md",
        .data = "---\ndescription: Review it.\n---\nRead $1 and say what it does.\n",
    });

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = buffer[0..try tmp.dir.realPath(io, &buffer)];
    const project = try std.fs.path.join(arena, &.{ root, "project" });

    const text = try expandCommand(arena, io, null, project, "/review src/main.zig");
    try std.testing.expect(std.mem.indexOf(u8, text, "Read src/main.zig and say what it does.") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "command `review`") != null);

    // The person is told which file the text came from, under the project.
    try std.testing.expect(std.mem.indexOf(
        u8,
        said.err(),
        "command review (project, .chock/commands/review.md)",
    ) != null);

    // Everything else is the person's own words, unchanged.
    const plain = try expandCommand(arena, io, null, project, "read the parser");
    try std.testing.expectEqualStrings("read the parser", plain);
}

test "a command this project does not have stops the session rather than reaching the model" {
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(io, std.testing.allocator);
    defer said.stop(io);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "project");

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = buffer[0..try tmp.dir.realPath(io, &buffer)];
    const project = try std.fs.path.join(arena, &.{ root, "project" });

    try std.testing.expectError(
        error.Reported,
        expandCommand(arena, io, null, project, "/review the diff"),
    );
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "no command named review") != null);
}

test "a project whose commands block names a directory outside it is refused" {
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(io, std.testing.allocator);
    defer said.stop(io);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "project");
    try tmp.dir.writeFile(io, .{
        .sub_path = "project/chock.zon",
        .data = ".{ .commands = .{ \"../elsewhere\" } }\n",
    });

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = buffer[0..try tmp.dir.realPath(io, &buffer)];
    const project = try std.fs.path.join(arena, &.{ root, "project" });

    try std.testing.expectError(
        error.Reported,
        expandCommand(arena, io, null, project, "/review it"),
    );
    try std.testing.expect(std.mem.indexOf(
        u8,
        said.err(),
        "reaches outside the project",
    ) != null);
}

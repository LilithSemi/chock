//! The microVM a daemon session runs in. The daemon starts one, gives it the
//! shares the project allows, and retires a machine that ended.

const std = @import("std");
const builtin = @import("builtin");
const chock_container = @import("chock-container");
const chock_core = @import("chock-core");
const chock_net = @import("chock-net");
const chock_policy = @import("chock-policy");
const vmm = @import("chock-vmm");
const control = @import("chock-proto").control;

const run_cmd = @import("../run.zig");
const session_paths = @import("../session.zig");
const tty = @import("../tty.zig");
const daemon_cmd = @import("../daemon.zig");
const Daemon = daemon_cmd.Daemon;
const Diagnostic = daemon_cmd.Diagnostic;
const Guest = daemon_cmd.Guest;
const GuestTurn = daemon_cmd.GuestTurn;
const Options = daemon_cmd.Options;
const Running = daemon_cmd.Running;
const guest_boot_ms = daemon_cmd.guest_boot_ms;
const guest_idle_ms = daemon_cmd.guest_idle_ms;
const guest_look_ms = daemon_cmd.guest_look_ms;
const guest_name_bytes = daemon_cmd.guest_name_bytes;
const isDirectory = daemon_cmd.isDirectory;
const max_granted_roots = daemon_cmd.max_granted_roots;
const max_guests = daemon_cmd.max_guests;
const realPathOf = daemon_cmd.realPathOf;
const releaseShares = daemon_cmd.releaseShares;
const resolvedOr = daemon_cmd.resolvedOr;
const start = daemon_cmd.start;

const testing = std.testing;

pub fn startGuest(
    daemon: *Daemon,
    id: *const [session_paths.id_length]u8,
    project: []const u8,
) ?[:0]const u8 {
    if (daemon.sandbox.chosen() != .microvm) return null;
    while (true) switch (daemon.guestState(id)) {
        .ready => |had| {
            const why = retirementFor(had.running) orelse return had.socket;
            retireDeadGuest(daemon, id, had, why);
        },
        .snapshotting => std.Io.sleep(
            daemon.io,
            .fromNanoseconds(guest_look_ms * std.time.ns_per_ms),
            .awake,
        ) catch return null,
        .none => break,
    };

    if (daemon.guestCount() >= max_guests) {
        tty.print(
            .warn,
            "chock daemon: session {s} gets no guest: this daemon already holds {d}, which is " ++
                "all it will\n",
            .{ id, max_guests },
        );
        return null;
    }

    const socket = guestSocketPath(daemon, id) orelse return null;
    var socket_owned = true;
    defer if (socket_owned) daemon.gpa.free(socket);

    const room = daemon.gpa.create(std.heap.ArenaAllocator) catch return null;
    var room_owned = true;
    defer if (room_owned) {
        room.deinit();
        daemon.gpa.destroy(room);
    };
    room.* = std.heap.ArenaAllocator.init(daemon.gpa);

    const shares = guestShares(room.allocator(), daemon, id, project) orelse return null;
    const snapshot_path = daemon.snapshotPathFor(id) orelse return null;
    const restore = if (daemon.takeSnapshot(id)) snapshot_path else null;

    const running = daemon.gpa.create(Running) catch return null;
    var running_owned = true;
    defer if (running_owned) daemon.gpa.destroy(running);
    running.* = .{ .thread = undefined, .instance = chock_net.vm_stop.newInstance() };

    const guest_machine = chock_policy.sandbox.Machine.now();

    const console = guestConsolePath(daemon, id) orelse return null;
    var console_owned = true;
    defer if (console_owned) daemon.gpa.free(console);

    const work = GuestWork{
        .daemon = daemon,
        .running = running,
        .options = .{
            .kernel = daemon.sandbox.kernel.?,
            .initrd = daemon.sandbox.initrd,
            .session = socket,
            .memory_mb = daemon.sandbox.memory(guest_machine, builtin.os.tag),
            .cpus = daemon.sandbox.processors(guest_machine, builtin.os.tag),
            .shares = shares,
            .restore = restore,
            .save = snapshot_path,
            .control = vmm.fork_sets_control,
        },
        .shares = room,
        .console = console,
    };

    running.thread = std.Thread.spawn(.{}, runGuest, .{work}) catch |err| {
        tty.print(.err, "chock daemon: session {s} could not be given a guest: {t}\n", .{ id, err });
        return null;
    };
    room_owned = false;
    console_owned = false;

    if (!waitForGuest(daemon.io, running)) {
        tty.print(
            .err,
            "chock daemon: the guest of session {s} did not come up{s}\n",
            .{ id, if (restore != null) " from its snapshot; trying a cold boot" else ", so the session runs none" },
        );
        running.stopping.store(true, .release);
        running.thread.join();
        if (restore != null) {
            std.Io.Dir.deleteFileAbsolute(daemon.io, snapshot_path) catch {};
            return startGuest(daemon, id, project);
        }
        return null;
    }

    // A snapshot describes the quiescent guest before this one resumed. Once
    // the restored guest is ready it is the authoritative state; retaining the
    // old file would let a daemon crash roll the session back to an earlier
    // tool-side state on its next start.
    if (restore != null) std.Io.Dir.deleteFileAbsolute(daemon.io, snapshot_path) catch {};

    if (!daemon.rememberGuest(id, .{ .running = running, .socket = socket, .instance = running.instance })) {
        running.stopping.store(true, .release);
        running.thread.join();
        return daemon.guestFor(id).?.socket;
    }
    socket_owned = false;
    running_owned = false;
    tty.detail("chock daemon: session {s} has a guest at {s}, console at {s}\n", .{ id, socket, console });
    return socket;
}

/// A guest that missed its cancel grace is gone, so it is let go and the next turn boots a new one.
/// Why a remembered guest cannot take another turn.
pub const Retire = enum {
    /// It did not end a cancelled call, so its process was killed.
    unresponsive,
    /// The machine is gone. It exited on its own, or something outside stopped it.
    gone,
};

/// Null while the guest can still take a turn. A machine that ended is kept
/// in the session until a turn asks for it, so this is where it is noticed.
pub fn retirementFor(running: *const Running) ?Retire {
    if (running.dead.load(.acquire)) return .unresponsive;
    if (running.ended.load(.acquire)) return .gone;
    return null;
}

pub fn retireDeadGuest(
    daemon: *Daemon,
    id: *const [session_paths.id_length]u8,
    had: Guest,
    why: Retire,
) void {
    const one = daemon.takeGuest(id, .{ .instance = had.instance, .count = had.turns }) orelse return;
    defer daemon.gpa.free(one.socket);
    defer daemon.gpa.destroy(one.running);
    one.running.stopping.store(true, .release);
    one.running.thread.join();
    daemon.noteSnapshot(id, false);
    switch (why) {
        .unresponsive => tty.print(
            .warn,
            "chock daemon: the guest of session {s} did not end a cancelled call and was stopped\n",
            .{id},
        ),
        .gone => tty.print(
            .warn,
            "chock daemon: the guest of session {s} is gone, so the next turn starts a new machine\n",
            .{id},
        ),
    }
}

pub const KillTarget = struct {
    child: *vmm.Child,
    running: *Running,

    pub fn run(ptr: *anyopaque) void {
        const self: *KillTarget = @ptrCast(@alignCast(ptr));
        self.running.dead.store(true, .release);
        self.child.kill();
    }
};

pub const GuestWork = struct {
    daemon: *Daemon,
    running: *Running,
    options: vmm.Options,
    shares: *std.heap.ArenaAllocator,
    /// Where the guest's console is written. Owned by the thread that runs the
    /// guest, and freed with it.
    console: [:0]u8,
};

pub fn runGuest(work: GuestWork) void {
    const daemon = work.daemon;
    const running = work.running;

    defer daemon.gpa.free(work.console);

    // A file and not this daemon's own output. A guest writes its kernel log and
    // its init script to this, and a daemon that answers many sessions would
    // otherwise have all of them spliced through its own messages.
    var console = std.Io.Dir.cwd().createFile(daemon.io, work.console, .{}) catch {
        tty.print(
            .err,
            "chock daemon: a guest's console could not be opened at {s}\n",
            .{work.console},
        );
        releaseShares(daemon, work.shares);
        running.ended.store(true, .release);
        return;
    };
    defer console.close(daemon.io);

    var child = vmm.forkHost(daemon.io, work.options, console.handle) catch |err| {
        tty.print(.err, "chock daemon: a guest's own process could not be started: {t}\n", .{err});
        releaseShares(daemon, work.shares);
        running.ended.store(true, .release);
        return;
    };
    releaseShares(daemon, work.shares);

    var target: KillTarget = .{ .child = &child, .running = running };
    const listed = chock_net.vm_stop.add(daemon.io, work.options.session, running.instance, .{ .ptr = &target, .run = KillTarget.run });
    defer if (listed) chock_net.vm_stop.remove(daemon.io, work.options.session);

    defer {
        child.stop();
        const code = child.wait();
        if (code == 0 and running.snapshotting.load(.acquire)) {
            running.snapshot_saved.store(true, .release);
        }
        if (code == 0) {
            tty.detail("chock daemon: a guest's own process ended, answering 0\n", .{});
        } else {
            tty.print(.err, "chock daemon: a guest's own process ended badly, answering {d}\n", .{code});
        }
        std.Io.Dir.deleteFileAbsolute(daemon.io, work.options.session) catch {};
    }
    defer running.ended.store(true, .release);

    child.sendShares(daemon.gpa, &.{}) catch |err| {
        tty.print(
            .err,
            "chock daemon: a guest's own process would not be told to start ({t}), so it is " ++
                "already gone\n",
            .{err},
        );
        return;
    };

    child.waitReady(daemon.io, guest_boot_ms) catch |err| {
        if (child.fault()) |said| {
            if (said.detail.len == 0) {
                tty.print(.err, "chock daemon: a guest: {s}.\n", .{said.said});
            } else {
                tty.print(.err, "chock daemon: a guest: {s}: {s}\n", .{ said.said, said.detail });
            }
        }
        tty.print(.err, "chock daemon: a guest did not come up: {t}\n", .{err});
        return;
    };
    if (child.sev != .off) {
        tty.print(.dim, "chock daemon: a guest's memory is encrypted ({s}).\n", .{child.sev.text()});
    }
    running.snapshot_allowed.store(vmm.snapshots and child.sev == .off, .release);
    running.ready.store(true, .release);

    while (!running.stopping.load(.acquire)) {
        if (running.snapshotting.load(.acquire)) {
            child.snapshotStop() catch |err| {
                running.snapshotting.store(false, .release);
                tty.print(.err, "chock daemon: a guest could not be asked for a snapshot: {t}\n", .{err});
            };
            return;
        }
        std.Io.sleep(daemon.io, .fromNanoseconds(guest_look_ms * std.time.ns_per_ms), .awake) catch
            return;
    }
}

pub fn guestShares(
    arena: std.mem.Allocator,
    daemon: *Daemon,
    id: *const [session_paths.id_length]u8,
    project: []const u8,
) ?[]const vmm.Options.Share {
    var project_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = realPathOf(daemon.io, project, &project_buffer) orelse {
        tty.print(.err, "chock daemon: {s} has no real path, so no guest is started\n", .{project});
        return null;
    };

    var out: std.ArrayList(vmm.Options.Share) = .empty;
    var resolve_buffer: [std.fs.max_path_bytes]u8 = undefined;

    const toolchain = run_cmd.hostToolchainPaths(arena, daemon.io) catch return null;
    for (toolchain) |path| grant(arena, &out, daemon.io, path, false) catch return null;

    const paths = session_paths.pathsFor(arena, daemon.env, root, id) catch return null;
    session_paths.create(daemon.io, paths) catch return null;
    session_paths.markProject(daemon.io, paths, root);
    grant(arena, &out, daemon.io, paths.work, true) catch return null;

    const backing = run_cmd.projectGrantDir(arena, daemon.io, root) catch return null;

    if (run_cmd.chockOwnInProject(arena, daemon.io, daemon.env, root) catch return null) |held| {
        tty.print(
            .err,
            "chock daemon: the project {s} holds {s}, which is Chock's own, so no guest is " ++
                "started for it. A guest granted that directory reads this user's " ++
                "credentials. Name the project itself.\n",
            .{ held.project, held.own },
        );
        return null;
    }
    grant(arena, &out, daemon.io, backing, false) catch return null;

    if (imageDirFor(arena, daemon.io, daemon.env, root)) |dir| {
        session_paths.createImageDir(daemon.io, dir) catch return null;
        grant(arena, &out, daemon.io, dir, false) catch return null;
    }

    const cache_dir = session_paths.cacheDir(arena, daemon.env, root) catch return null;
    var cache_diag: ?chock_core.Diagnostic = null;
    const cache_made = session_paths.createCacheDir(
        daemon.io,
        cache_dir,
        chock_core.cache.sinkOf(arena, &cache_diag),
    ) catch {
        if (cache_diag) |fault| {
            tty.print(
                .err,
                "chock daemon: the toolchain cache {s} could not be made ({f}), so no guest is " ++
                    "started: a session whose cache is missing has nowhere but the workspace " ++
                    "to write.\n",
                .{ cache_dir, fault },
            );
        } else {
            tty.print(
                .err,
                "chock daemon: the toolchain cache {s} could not be made, so no guest is " ++
                    "started.\n",
                .{cache_dir},
            );
        }
        return null;
    };
    if (cache_made) {
        tty.print(
            .plain,
            "chock daemon: this project has no toolchain cache yet, so one is made at {s}. " ++
                "`chock cache clear` empties it.\n",
            .{cache_dir},
        );
    }
    grant(arena, &out, daemon.io, resolvedOr(daemon.io, cache_dir, &resolve_buffer), true) catch
        return null;

    const scratch_dir = session_paths.scratchpadDir(arena, daemon.env, id) catch return null;
    chock_core.scratchpad.makeLayout(daemon.io, scratch_dir, null) catch return null;
    const scratch_mount = std.fs.path.join(arena, &.{ scratch_dir, chock_core.scratchpad.scratch_leaf }) catch
        return null;
    grant(arena, &out, daemon.io, resolvedOr(daemon.io, scratch_mount, &resolve_buffer), true) catch
        return null;
    const tasks_mount = std.fs.path.join(arena, &.{ scratch_dir, chock_core.scratchpad.tasks_leaf }) catch
        return null;
    grant(arena, &out, daemon.io, resolvedOr(daemon.io, tasks_mount, &resolve_buffer), false) catch
        return null;
    const agents_mount = std.fs.path.join(arena, &.{ scratch_dir, chock_core.scratchpad.agents_leaf }) catch
        return null;
    grant(arena, &out, daemon.io, resolvedOr(daemon.io, agents_mount, &resolve_buffer), false) catch
        return null;
    const stage_mount = chock_core.scratchpad.stageDir(arena, scratch_dir) catch return null;
    grant(arena, &out, daemon.io, resolvedOr(daemon.io, stage_mount, &resolve_buffer), true) catch
        return null;

    const memory_dir = session_paths.memoryDir(arena, daemon.env, root) catch return null;
    if (session_paths.createMemoryDir(daemon.io, memory_dir)) {
        grant(arena, &out, daemon.io, memory_dir, true) catch return null;
    } else |_| {}

    return out.toOwnedSlice(arena) catch null;
}

pub fn grant(
    arena: std.mem.Allocator,
    out: *std.ArrayList(vmm.Options.Share),
    io: std.Io,
    path: []const u8,
    writable: bool,
) std.mem.Allocator.Error!void {
    if (!isDirectory(io, path)) return;
    for (out.items) |had| {
        if (!vmm.shareCovers(path, had.host_path)) continue;
        if (had.writable or !writable) return;
    }
    try out.append(arena, .{
        .name = try vmm.shareNameFor(arena, out.items, path),
        .host_path = try arena.dupe(u8, path),
        .writable = writable,
    });
}

pub fn imageDirFor(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    root: []const u8,
) ?[]const u8 {
    const named = switch (chock_container.config.load(arena, io, root) catch return null) {
        .named => |reference| reference,
        .none, .refused => return null,
    };
    const leaf = chock_container.reference.directoryName(arena, named) catch return null;
    return session_paths.imageDir(arena, env, leaf) catch null;
}

pub fn waitForGuest(io: std.Io, running: *Running) bool {
    var waited: u64 = 0;
    while (waited < guest_boot_ms) : (waited += guest_look_ms) {
        if (running.ready.load(.acquire)) return true;
        if (running.ended.load(.acquire)) return false;
        std.Io.sleep(io, .fromNanoseconds(guest_look_ms * std.time.ns_per_ms), .awake) catch
            return false;
    }
    return false;
}

/// Where a guest's console is written, beside its socket and named the same.
pub fn guestConsolePath(
    daemon: *Daemon,
    id: *const [session_paths.id_length]u8,
) ?[:0]u8 {
    const tail = id[id.len - guest_name_bytes ..];
    return std.fmt.allocPrintSentinel(
        daemon.gpa,
        "{s}/g-{s}.console",
        .{ daemon.socket_dir, tail },
        0,
    ) catch null;
}

pub fn guestSnapshotPath(
    daemon: *Daemon,
    id: *const [session_paths.id_length]u8,
) ?[:0]u8 {
    const dir = if (daemon.snapshot_dir.len != 0) daemon.snapshot_dir else daemon.socket_dir;
    return session_paths.guestSnapshotPath(daemon.gpa, dir, id) catch null;
}

pub fn guestSocketPath(
    daemon: *Daemon,
    id: *const [session_paths.id_length]u8,
) ?[:0]u8 {
    const tail = id[id.len - guest_name_bytes ..];
    const path = std.fmt.allocPrintSentinel(
        daemon.gpa,
        "{s}/g-{s}.sock",
        .{ daemon.socket_dir, tail },
        0,
    ) catch return null;

    if (path.len > std.Io.net.UnixAddress.max_len) {
        tty.print(
            .err,
            "chock daemon: a guest socket at {s} would be {d} bytes and a unix socket path " ++
                "takes {d}. Give the daemon a shorter --socket path: its own directory is " ++
                "where a guest's goes.\n",
            .{ path, path.len, std.Io.net.UnixAddress.max_len },
        );
        daemon.gpa.free(path);
        return null;
    }
    return path;
}

/// Give a fork its own copy of the source session's quiescent checkpoint. The
/// source retains its copy so either branch can resume independently.
pub fn copyForkSnapshot(
    daemon: *Daemon,
    source_id: *const [session_paths.id_length]u8,
    target_path: []const u8,
) bool {
    const source_path = daemon.snapshotPathFor(source_id) orelse return false;

    while (true) switch (daemon.claimForkSnapshot(source_id)) {
        .wait => std.Io.sleep(
            daemon.io,
            .fromNanoseconds(guest_look_ms * std.time.ns_per_ms),
            .awake,
        ) catch return false,
        .none => return false,
        .file => break,
        .guest => |guest| {
            guest.running.snapshotting.store(true, .release);
            guest.running.thread.join();
            const saved = guest.running.snapshot_saved.load(.acquire);
            daemon.gpa.destroy(guest.running);
            daemon.gpa.free(guest.socket);
            if (!saved) {
                daemon.finishForkSnapshot(source_id, false);
                std.Io.Dir.deleteFileAbsolute(daemon.io, source_path) catch {};
                return false;
            }
            break;
        },
    };
    std.Io.Dir.copyFileAbsolute(source_path, target_path, daemon.io, .{}) catch |err| {
        std.Io.Dir.deleteFileAbsolute(daemon.io, target_path) catch {};
        daemon.finishForkSnapshot(source_id, true);
        tty.print(
            .warn,
            "chock daemon: session {s}'s microVM checkpoint could not be copied to its fork: {t}\n",
            .{ source_id, err },
        );
        return false;
    };
    daemon.finishForkSnapshot(source_id, true);
    tty.detail("chock daemon: session {s}'s microVM checkpoint copied to its fork\n", .{source_id});
    return true;
}

pub fn releaseGuestLater(daemon: *Daemon, id: [session_paths.id_length]u8, turn: GuestTurn) void {
    std.Io.sleep(
        daemon.io,
        .fromNanoseconds(guest_idle_ms * std.time.ns_per_ms),
        .awake,
    ) catch return;

    const one = daemon.takeGuest(&id, turn) orelse return;
    defer daemon.gpa.free(one.socket);
    defer daemon.gpa.destroy(one.running);

    if (one.running.snapshot_allowed.load(.acquire)) {
        one.running.snapshotting.store(true, .release);
    } else {
        one.running.stopping.store(true, .release);
    }
    one.running.thread.join();
    const saved = one.running.snapshot_saved.load(.acquire);
    daemon.noteSnapshot(&id, saved);
    if (saved) {
        tty.detail("chock daemon: the guest of session {s} was snapshotted after an idle spell\n", .{id});
    } else {
        tty.detail("chock daemon: the guest of session {s} was let go after an idle spell\n", .{id});
    }
}

test "a completed checkpoint is copied to a fork and retained by its source" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buffer);
    const dir = dir_buffer[0..dir_len];

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    var daemon = Daemon{
        .gpa = gpa,
        .io = io,
        .exe_path = "/nowhere/chock",
        .env = &env,
        .socket_dir = dir,
    };
    defer daemon.deinit();

    const source_id = "01JQ" ++ @as([22]u8, @splat('S'));
    const target_id = "01JQ" ++ @as([22]u8, @splat('T'));
    const source_path = guestSnapshotPath(&daemon, source_id).?;
    const target_path = guestSnapshotPath(&daemon, target_id).?;
    defer gpa.free(target_path);
    defer std.Io.Dir.deleteFileAbsolute(io, target_path) catch {};

    const log_path = try gpa.dupeSentinel(u8, "/nowhere/source.jsonl", 0);
    const project = try gpa.dupe(u8, "/project");
    _ = try daemon.remember(.{
        .id = source_id.*,
        .log_path = log_path,
        .snapshot_path = source_path,
        .project = project,
        .has_snapshot = true,
    });

    var snapshot = try std.Io.Dir.createFileAbsolute(io, source_path, .{});
    try snapshot.writeStreamingAll(io, "guest state");
    snapshot.close(io);

    try testing.expect(copyForkSnapshot(&daemon, source_id, target_path));
    const source_bytes = try std.Io.Dir.cwd().readFileAlloc(io, source_path, gpa, .limited(64));
    defer gpa.free(source_bytes);
    try testing.expectEqualStrings("guest state", source_bytes);
    const target_bytes = try std.Io.Dir.cwd().readFileAlloc(io, target_path, gpa, .limited(64));
    defer gpa.free(target_bytes);
    try testing.expectEqualStrings("guest state", target_bytes);
    try testing.expect(daemon.takeSnapshot(source_id));
}

test "a guest's grant holds every directory its session offers" {
    const gpa = testing.allocator;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var temp = testing.tmpDir(.{});
    defer temp.cleanup();
    var where: [std.fs.max_path_bytes]u8 = undefined;
    const length = try temp.dir.realPath(io, &where);
    const base = where[0..length];

    const state = try std.fs.path.join(arena, &.{ base, "state" });
    const data = try std.fs.path.join(arena, &.{ base, "data" });
    const project = try std.fs.path.join(arena, &.{ base, "project" });
    try session_paths.createDirAll(io, project);
    var project_dir = try std.Io.Dir.openDirAbsolute(io, project, .{});
    defer project_dir.close(io);
    try project_dir.writeFile(io, .{ .sub_path = "flake.nix", .data = "{}\n" });

    var env = std.process.Environ.Map.init(arena);
    try env.put("HOME", try std.fs.path.join(arena, &.{ base, "home" }));
    try env.put("XDG_STATE_HOME", state);
    try env.put("XDG_DATA_HOME", data);
    try env.put("TMPDIR", try std.fs.path.join(arena, &.{ base, "tmp" }));

    var daemon: Daemon = .{ .gpa = gpa, .io = io, .exe_path = "chock", .env = &env };
    const id = session_paths.newId(io);

    const shares = guestShares(arena, &daemon, &id, project).?;

    try testing.expect(std.mem.indexOf(u8, said.err(), "chock cache clear") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), try session_paths.cacheDir(arena, &env, project)) != null);

    const paths = try session_paths.pathsFor(arena, &env, project, &id);
    const wanted = [_][]const u8{
        paths.work,
        project,
        try session_paths.cacheDir(arena, &env, project),
        try std.fs.path.join(arena, &.{ try session_paths.scratchpadDir(arena, &env, &id), "scratch" }),
        try std.fs.path.join(arena, &.{ try session_paths.scratchpadDir(arena, &env, &id), "tasks" }),
        try std.fs.path.join(arena, &.{ try session_paths.scratchpadDir(arena, &env, &id), "agents" }),
        try session_paths.memoryDir(arena, &env, project),
        (try run_cmd.toolStagingDir(arena, try session_paths.scratchpadDir(arena, &env, &id))).?,
    };
    for (wanted) |one| {
        var held = false;
        for (shares) |share| {
            if (vmm.shareCovers(one, share.host_path)) held = true;
        }
        if (!held) {
            const message = try std.fmt.allocPrint(arena, "no share covers {s}\n", .{one});
            try testing.expectEqualStrings("", message);
        }
    }

    for (shares) |share| {
        try testing.expect(!std.mem.eql(u8, share.host_path, paths.dir));
    }

    try testing.expect(shares.len <= max_granted_roots);

    const dev_shell_staging = try session_paths.devShellStagingDir(arena, &env, project);
    for (shares) |share| {
        if (!vmm.shareCovers(dev_shell_staging, share.host_path)) continue;
        const message = try std.fmt.allocPrint(
            arena,
            "{s} is granted as {s}\n",
            .{ dev_shell_staging, share.name },
        );
        try testing.expectEqualStrings("", message);
    }
}

test "a project with no flake.nix is granted the directory its tool calls stage into" {
    const gpa = testing.allocator;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var temp = testing.tmpDir(.{});
    defer temp.cleanup();
    var where: [std.fs.max_path_bytes]u8 = undefined;
    const length = try temp.dir.realPath(io, &where);
    const base = where[0..length];

    const project = try std.fs.path.join(arena, &.{ base, "project" });
    try session_paths.createDirAll(io, project);

    var env = std.process.Environ.Map.init(arena);
    try env.put("HOME", try std.fs.path.join(arena, &.{ base, "home" }));
    try env.put("XDG_STATE_HOME", try std.fs.path.join(arena, &.{ base, "state" }));
    try env.put("XDG_DATA_HOME", try std.fs.path.join(arena, &.{ base, "data" }));
    try env.put("TMPDIR", try std.fs.path.join(arena, &.{ base, "tmp" }));

    var daemon: Daemon = .{ .gpa = gpa, .io = io, .exe_path = "chock", .env = &env };
    const id = session_paths.newId(io);

    const shares = guestShares(arena, &daemon, &id, project).?;

    const scratch = try session_paths.scratchpadDir(arena, &env, &id);
    const staging = (try run_cmd.toolStagingDir(arena, scratch)) orelse
        env.get("TMPDIR").?;

    for (shares) |share| {
        if (vmm.shareCovers(staging, share.host_path) and share.writable) return;
    }
    const message = try std.fmt.allocPrint(arena, "no writable share covers {s}\n", .{staging});
    try testing.expectEqualStrings("", message);
}

test "a project that holds Chock's own data directory is refused by name" {
    const gpa = testing.allocator;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var temp = testing.tmpDir(.{});
    defer temp.cleanup();
    var where: [std.fs.max_path_bytes]u8 = undefined;
    const length = try temp.dir.realPath(io, &where);
    const base = where[0..length];

    var env = std.process.Environ.Map.init(arena);
    try env.put("HOME", try std.fs.path.join(arena, &.{ base, "home" }));
    try env.put("XDG_STATE_HOME", try std.fs.path.join(arena, &.{ base, "state" }));
    try env.put("XDG_DATA_HOME", try std.fs.path.join(arena, &.{ base, "data" }));
    try env.put("TMPDIR", try std.fs.path.join(arena, &.{ base, "tmp" }));

    var daemon: Daemon = .{ .gpa = gpa, .io = io, .exe_path = "chock", .env = &env };
    const id = session_paths.newId(io);

    try testing.expectEqual(@as(?[]const vmm.Options.Share, null), guestShares(arena, &daemon, &id, base));

    try testing.expect(std.mem.indexOf(u8, said.err(), base) != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "Name the project itself.") != null);
}

test "a root that holds one already granted is kept, in whichever order the two arrive" {
    const gpa = testing.allocator;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const io = testing.io;

    var temp = testing.tmpDir(.{});
    defer temp.cleanup();
    var where: [std.fs.max_path_bytes]u8 = undefined;
    const length = try temp.dir.realPath(io, &where);
    const base = where[0..length];

    const outer = try std.fs.path.join(arena, &.{ base, "outer" });
    const inner = try std.fs.path.join(arena, &.{ base, "outer", "inner" });
    try session_paths.createDirAll(io, inner);

    var broad_first: std.ArrayList(vmm.Options.Share) = .empty;
    try grant(arena, &broad_first, io, outer, false);
    try grant(arena, &broad_first, io, inner, false);
    try testing.expectEqual(@as(usize, 1), broad_first.items.len);
    try testing.expectEqualStrings(outer, broad_first.items[0].host_path);

    var narrow_first: std.ArrayList(vmm.Options.Share) = .empty;
    try grant(arena, &narrow_first, io, inner, false);
    try grant(arena, &narrow_first, io, outer, false);
    var holds_outer = false;
    for (narrow_first.items) |share| {
        if (std.mem.eql(u8, share.host_path, outer)) holds_outer = true;
    }
    try testing.expect(holds_outer);

    var widening: std.ArrayList(vmm.Options.Share) = .empty;
    try grant(arena, &widening, io, outer, false);
    try grant(arena, &widening, io, inner, true);
    try testing.expectEqual(@as(usize, 2), widening.items.len);
}

test "a session is granted nothing it never asks for" {
    const gpa = testing.allocator;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var temp = testing.tmpDir(.{});
    defer temp.cleanup();
    var where: [std.fs.max_path_bytes]u8 = undefined;
    const length = try temp.dir.realPath(io, &where);
    const base = where[0..length];

    const project = try std.fs.path.join(arena, &.{ base, "project" });
    try session_paths.createDirAll(io, project);

    var env = std.process.Environ.Map.init(arena);
    try env.put("HOME", try std.fs.path.join(arena, &.{ base, "home" }));
    try env.put("XDG_STATE_HOME", try std.fs.path.join(arena, &.{ base, "state" }));
    try env.put("XDG_DATA_HOME", try std.fs.path.join(arena, &.{ base, "data" }));
    try env.put("TMPDIR", try std.fs.path.join(arena, &.{ base, "tmp" }));

    try session_paths.createDirAll(io, try session_paths.imagesDir(arena, &env));

    var daemon: Daemon = .{ .gpa = gpa, .io = io, .exe_path = "chock", .env = &env };
    const id = session_paths.newId(io);

    const shares = guestShares(arena, &daemon, &id, project).?;

    const unwanted = [_][]const u8{
        try session_paths.imagesDir(arena, &env),
        try session_paths.devShellStagingDir(arena, &env, project),
    };
    for (unwanted) |one| {
        for (shares) |share| {
            if (!vmm.shareCovers(one, share.host_path)) continue;
            const message = try std.fmt.allocPrint(arena, "{s} is granted as {s}\n", .{ one, share.name });
            try testing.expectEqualStrings("", message);
        }
    }
}

test "no writable guest share holds the task or supervisor directories" {
    const gpa = testing.allocator;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var temp = testing.tmpDir(.{});
    defer temp.cleanup();
    var where: [std.fs.max_path_bytes]u8 = undefined;
    const length = try temp.dir.realPath(io, &where);
    const base = where[0..length];

    const project = try std.fs.path.join(arena, &.{ base, "project" });
    try session_paths.createDirAll(io, project);

    var env = std.process.Environ.Map.init(arena);
    try env.put("HOME", try std.fs.path.join(arena, &.{ base, "home" }));
    try env.put("XDG_STATE_HOME", try std.fs.path.join(arena, &.{ base, "state" }));
    try env.put("XDG_DATA_HOME", try std.fs.path.join(arena, &.{ base, "data" }));
    try env.put("TMPDIR", try std.fs.path.join(arena, &.{ base, "tmp" }));

    var daemon: Daemon = .{ .gpa = gpa, .io = io, .exe_path = "chock", .env = &env };
    const id = session_paths.newId(io);

    const shares = guestShares(arena, &daemon, &id, project).?;

    const scratch = try session_paths.scratchpadDir(arena, &env, &id);
    for ([_][]const u8{ "tasks", "supervisors", "tasks/supervisors" }) |leaf| {
        const inside = try std.fs.path.join(arena, &.{ scratch, leaf });
        for (shares) |share| {
            if (!share.writable) continue;
            if (!vmm.shareCovers(inside, share.host_path)) continue;
            const message = try std.fmt.allocPrint(arena, "writable share {s} holds {s}\n", .{ share.host_path, inside });
            try testing.expectEqualStrings("", message);
        }
    }
}

test "a guest that ended is retired at the next turn, and a running one is not" {
    var thread_placeholder: Running = .{ .thread = undefined };
    try testing.expectEqual(@as(?Retire, null), retirementFor(&thread_placeholder));

    // The machine exited on its own, which every end of the VMM thread records.
    thread_placeholder.ended.store(true, .release);
    try testing.expectEqual(Retire.gone, retirementFor(&thread_placeholder));

    // A call that found it unresponsive killed it, which is the older case and
    // says so differently, so one is never read as the other.
    thread_placeholder.dead.store(true, .release);
    try testing.expectEqual(Retire.unresponsive, retirementFor(&thread_placeholder));
}

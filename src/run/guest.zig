//! The microVM a session runs in when it asks for one. Chock forks its own
//! guest, waits for it to say hello, and gives it the shares it may read.

const std = @import("std");
const builtin = @import("builtin");
const chock_auth = @import("chock-auth");
const chock_core = @import("chock-core");
const chock_net = @import("chock-net");
const chock_policy = @import("chock-policy");
const palisade = @import("palisade");
const vmm = @import("chock-vmm");

const session_paths = @import("../session.zig");
const tty = @import("../tty.zig");
const run = @import("../run.zig");
const Options = run.Options;
const StartError = run.StartError;
const Started = run.Started;
const chockOwnInProject = @import("toolchain.zig").chockOwnInProject;
const reaches = run.reaches;
const start = run.start;

const testing = std.testing;

pub const OwnGuest = struct {
    child: vmm.Child,
    socket: [:0]const u8,
    console: [:0]const u8,
    snapshot: [:0]const u8,
    snapshot_allowed: bool = false,
    restoring: bool = false,

    pub fn killNow(ptr: *anyopaque) void {
        const self: *OwnGuest = @ptrCast(@alignCast(ptr));
        self.child.kill();
    }

    pub fn stop(self: *OwnGuest, io: std.Io, checkpoint: bool) void {
        var saving = checkpoint and self.snapshot_allowed;
        if (saving) self.child.snapshotStop() catch |err| {
            saving = false;
            tty.print(.warn, "chock: the guest could not be asked for a checkpoint: {t}\n", .{err});
            self.child.stop();
        } else self.child.stop();
        const code = self.child.wait();
        if (code == 0) {
            tty.detail("chock: the guest's own process ended, answering 0\n", .{});
        } else {
            tty.print(
                .err,
                "chock: the guest's own process ended badly, answering {d}. Its console is at " ++
                    "{s}.\n",
                .{ code, self.console },
            );
        }
        std.Io.Dir.deleteFileAbsolute(io, self.socket) catch {};
        if (!saving or code != 0) std.Io.Dir.deleteFileAbsolute(io, self.snapshot) catch {};
    }
};

pub fn ownGuestSnapshotPath(
    arena: std.mem.Allocator,
    state_dir: []const u8,
    session_id: []const u8,
) std.mem.Allocator.Error![:0]const u8 {
    return session_paths.guestSnapshotPath(arena, state_dir, session_id);
}

pub fn refuseGuestOverChockOwn(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project_root: []const u8,
) StartError!void {
    const held = chockOwnInProject(arena, io, env, project_root) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NoHomeDirectory => {
            tty.print(
                .err,
                "chock run: this machine says where none of Chock's own directories are, so " ++
                    "whether a guest for {s} would be granted one cannot be answered and the " ++
                    "session does not start.\n",
                .{project_root},
            );
            return error.Reported;
        },
    } orelse return;

    tty.print(
        .err,
        "chock run: the project {s} holds {s}, which is Chock's own, so no guest is started " ++
            "for it and the session does not start. A guest granted that directory reads this " ++
            "user's credentials. Name the project itself.\n",
        .{ held.project, held.own },
    );
    return error.Reported;
}

pub fn forkOwnGuest(
    arena: std.mem.Allocator,
    io: std.Io,
    state_dir: []const u8,
    choice: chock_policy.sandbox.Block,
    session_dir: []const u8,
    session_id: []const u8,
) StartError!*OwnGuest {
    if (!vmm.available) {
        tty.print(
            .err,
            "chock run: this build runs no guest, and the configuration asks for one. A guest " ++
                "runs on aarch64 or x86_64 Linux under KVM, and on aarch64 macOS under " ++
                "Hypervisor.framework.\n",
            .{},
        );
        return error.Reported;
    }

    const socket = std.fmt.allocPrintSentinel(
        arena,
        "{s}/g-{s}.sock",
        .{ state_dir, session_id[session_id.len - 12 ..] },
        0,
    ) catch return error.OutOfMemory;
    const snapshot = try ownGuestSnapshotPath(arena, state_dir, session_id);
    const restore = if (std.Io.Dir.cwd().statFile(io, snapshot, .{})) |stat|
        if (stat.size > 0) snapshot else null
    else |_|
        null;

    if (socket.len > std.Io.net.UnixAddress.max_len) {
        tty.print(
            .err,
            "chock run: a guest socket at {s} would be {d} bytes and a unix socket path takes " ++
                "{d}.\n",
            .{ socket, socket.len, std.Io.net.UnixAddress.max_len },
        );
        return error.Reported;
    }

    const console = std.fmt.allocPrintSentinel(
        arena,
        "{s}/{s}.guest-console",
        .{ session_dir, session_id },
        0,
    ) catch return error.OutOfMemory;

    var file = std.Io.Dir.cwd().createFile(io, console, .{}) catch {
        tty.print(.err, "chock run: the guest's console could not be opened at {s}\n", .{console});
        return error.Reported;
    };
    defer file.close(io);

    const guest_machine = chock_policy.sandbox.Machine.now();

    const held = arena.create(OwnGuest) catch return error.OutOfMemory;

    const child = vmm.forkHost(io, .{
        .kernel = choice.kernel.?,
        .initrd = choice.initrd,
        .session = socket,
        .memory_mb = choice.memory(guest_machine, builtin.os.tag),
        .cpus = choice.processors(guest_machine, builtin.os.tag),
        .restore = restore,
        .save = snapshot,
        .control = vmm.fork_sets_control,
    }, file.handle) catch |err| {
        tty.print(
            .err,
            "chock run: the guest's own process could not be started: {t}. The session does not " ++
                "start, because its tool calls would otherwise run unsandboxed.\n",
            .{err},
        );
        return error.Reported;
    };

    held.* = .{
        .child = child,
        .socket = socket,
        .console = console,
        .snapshot = snapshot,
        .restoring = restore != null,
    };
    return held;
}

pub fn readyOwnGuest(
    arena: std.mem.Allocator,
    io: std.Io,
    started: *Started,
    shares: []const chock_net.vm_shares.Share,
) StartError!void {
    const one = started.own_guest.?;
    while (true) {
        readyOwnGuestOnce(arena, io, one, shares) catch |err| {
            if (!one.restoring) return err;
            tty.print(.warn, "chock run: the microVM checkpoint could not be restored; trying a cold boot\n", .{});
            one.stop(io, false);
            const cold = try forkOwnGuest(
                arena,
                io,
                started.state_dir,
                started.sandbox_choice,
                started.paths.dir,
                started.session_id,
            );
            one.* = cold.*;
            continue;
        };
        return;
    }
}

fn readyOwnGuestOnce(
    arena: std.mem.Allocator,
    io: std.Io,
    one: *OwnGuest,
    shares: []const chock_net.vm_shares.Share,
) StartError!void {
    one.child.sendShares(arena, try forGuest(arena, shares)) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Broke => {
            if (one.restoring) return error.Reported;
            tty.print(
                .err,
                "chock run: the guest's own process would not take this session's directories, " ++
                    "so it is already gone. Its console is at {s}.\n",
                .{one.console},
            );
            return error.Reported;
        },
    };

    one.child.waitReady(io, guest_boot_ms) catch |err| {
        if (one.child.fault()) |said| {
            if (said.detail.len == 0) {
                tty.print(if (one.restoring) .warn else .err, "chock run: the guest: {s}.\n", .{said.said});
            } else {
                tty.print(if (one.restoring) .warn else .err, "chock run: the guest: {s}: {s}\n", .{ said.said, said.detail });
            }
        }
        if (one.restoring) return error.Reported;
        tty.print(
            .err,
            "chock run: the guest did not come up ({t}), so the session does not start. Its " ++
                "console is at {s}.\n",
            .{ err, one.console },
        );
        return error.Reported;
    };
    one.snapshot_allowed = vmm.snapshots and one.child.sev == .off;

    if (one.child.sev != .off) {
        tty.print(.dim, "chock run: the guest's memory is encrypted ({s}).\n", .{one.child.sev.text()});
    }
}

fn forGuest(
    arena: std.mem.Allocator,
    shares: []const chock_net.vm_shares.Share,
) std.mem.Allocator.Error![]const vmm.Options.Share {
    if (comptime vmm.Options.Share == chock_net.vm_shares.Share) return shares;

    const out = try arena.alloc(vmm.Options.Share, shares.len);
    for (shares, out) |from, *to| to.* = .{
        .name = from.name,
        .host_path = from.host_path,
        .writable = from.writable,
    };
    return out;
}

test "a session with no daemon refuses a project that holds one of Chock's own directories" {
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
    try env.put("HOME", base);

    try testing.expectError(error.Reported, refuseGuestOverChockOwn(arena, io, &env, base));
    const config = try chock_auth.paths.configDir(arena, &env);
    try testing.expect(std.mem.indexOf(u8, said.err(), config) != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), base) != null);

    said.clear();
    const project = try std.fs.path.join(arena, &.{ base, "project" });
    try session_paths.createDirAll(io, project);
    try refuseGuestOverChockOwn(arena, io, &env, project);
    try testing.expectEqualStrings("", said.err());

    try session_paths.createDirAll(io, try std.fs.path.join(arena, &.{ base, ".git" }));
    try refuseGuestOverChockOwn(arena, io, &env, base);
    try testing.expectEqualStrings("", said.err());
}

const guest_boot_ms: u64 = 30 * std.time.ms_per_s;

pub fn sandboxChoice(
    arena: std.mem.Allocator,
    io: std.Io,
    config_dir: []const u8,
) StartError!chock_policy.sandbox.Block {
    const path = std.fs.path.joinZ(arena, &.{ config_dir, chock_auth.config.file_name }) catch
        return error.OutOfMemory;

    const source = std.Io.Dir.cwd().readFileAllocOptions(
        io,
        path,
        arena,
        .limited(chock_auth.config.max_file_bytes),
        .of(u8),
        0,
    ) catch return .{};

    var diag: ?chock_policy.sandbox.Diagnostic = null;
    const block = chock_policy.sandbox.parse(arena, source, &diag) catch {
        if (diag) |*one| {
            tty.print(.err, "chock run: {s}: {f}\n", .{ path, one });
        } else {
            tty.print(.err, "chock run: the sandbox block of {s} could not be read\n", .{path});
        }
        return error.Reported;
    };

    if (block.missing()) |key| {
        tty.print(
            .err,
            "chock run: {s} chose the microvm sandbox driver and names no {s}. Add " ++
                ".sandbox = .{{ .{s} = \"...\" }} to it. The images are the flake's own " ++
                "guest-kernel and guest-initrd outputs.\n",
            .{ path, key, key },
        );
        return error.Reported;
    }

    std.crypto.secureZero(u8, source);
    return block;
}

const guest_share_root = "/mnt/shares";

/// Asks whichever process started a guest to end it, by the guest's socket.
const StopTarget = struct {
    io: std.Io,
    path: []const u8,
    instance: u64,

    fn run(ptr: *anyopaque) void {
        const self: *StopTarget = @ptrCast(@alignCast(ptr));
        _ = chock_net.vm_stop.end(self.io, self.path, self.instance);
    }
};

pub const GuestLink = struct {
    control: std.posix.fd_t,
    stream: std.posix.fd_t,
    guest: chock_net.vm_driver.Guest,

    reaching: ?std.Thread = null,
    stopping: std.atomic.Value(bool) = .init(false),
    stop_target: StopTarget = undefined,

    pub fn decide(ptr: *anyopaque, text: []const u8, port: u16) vmm.Reached {
        const self: *GuestLink = @ptrCast(@alignCast(ptr));
        const router = self.guest.routerNow() orelse return .refused;
        const address = chock_net.vm_wire.addressIn(text) orelse return .refused;
        return switch (router.open(address, port)) {
            .granted => |fd| .{ .connected = fd },
            .refused => .refused,
        };
    }

    pub fn reaches(self: *GuestLink) vmm.Reaches {
        return .{ .ptr = self, .decide = GuestLink.decide };
    }

    pub fn close(self: *GuestLink, io: std.Io) void {
        if (self.reaching) |one| {
            self.stopping.store(true, .release);
            one.join();
        }
        std.Io.File.close(.{ .handle = self.stream, .flags = .{ .nonblocking = false } }, io);
        std.Io.File.close(.{ .handle = self.control, .flags = .{ .nonblocking = false } }, io);
        self.* = undefined;
    }
};

pub fn attachGuest(
    arena: std.mem.Allocator,
    io: std.Io,
    socket_path: []const u8,
    shares: []const chock_net.vm_shares.Share,
) StartError!*GuestLink {
    var refused: ?chock_net.vm_shares.Share = null;
    const reached = vmm.attach(io, socket_path, shares, guest_port, &refused) catch |err| {
        switch (err) {
            error.NoGuest => tty.print(
                .err,
                "chock run: the guest at {s} could not be reached. This session was told to " ++
                    "run its tool calls in one, so it does not run them another way.\n",
                .{socket_path},
            ),
            error.ShareRefused => if (refused) |one| tty.print(
                .err,
                "chock run: the guest would not take {s}, which this session needs " ++
                    "{s}. The guest's own console says why. If this daemon started the " ++
                    "guest, that directory is outside the set it was granted, and the " ++
                    "usual cause is a `read_only` or `write` entry in this project's " ++
                    "`workspace.binds`: a daemon grants none of those. Running `chock run` " ++
                    "on this project starts a guest with that directory in it.\n",
                .{ one.host_path, if (one.writable) "to write to" else "to read" },
            ) else tty.print(
                .err,
                "chock run: the guest would not take one of this session's directories, so " ++
                    "the session does not start.\n",
                .{},
            ),
            error.NoStream => tty.print(
                .err,
                "chock run: no stream into the guest at {s}. Its own chock guest may not be " ++
                    "running.\n",
                .{socket_path},
            ),
        }
        return error.Reported;
    };

    const link = try arena.create(GuestLink);
    link.* = .{
        .control = reached.control,
        .stream = reached.stream,
        .guest = .{
            .stream = .{ .handle = reached.stream, .flags = .{ .nonblocking = false } },
            .io = io,
            .shares = .{ .root = guest_share_root, .shares = shares },
            .read_buffer = try arena.alloc(u8, chock_net.vm_wire.max_message_bytes + 1),
            .write_buffer = try arena.alloc(u8, 64 * 1024),
        },
    };
    // Taken now, at attach, so a guest that replaces this one on the same path is not the one this call stops.
    if (chock_net.vm_stop.instanceOf(io, socket_path)) |instance| {
        link.stop_target = .{ .io = io, .path = try arena.dupe(u8, socket_path), .instance = instance };
        link.guest.stop_vmm = .{ .ptr = &link.stop_target, .run = StopTarget.run };
    }
    link.reaching = std.Thread.spawn(
        .{},
        vmm.serveReaching,
        .{ io, link.control, link.reaches(), &link.stopping },
    ) catch null;

    if (!waitForHello(io, link)) {
        tty.print(
            .err,
            "chock run: the guest at {s} booted but its chock guest never said hello, so " ++
                "this session does not start.\n",
            .{socket_path},
        );
        return error.Reported;
    }

    return link;
}

const hello_wait_ms: i32 = 20_000;

fn waitForHello(io: std.Io, link: *GuestLink) bool {
    var watching = [1]std.posix.pollfd{.{
        .fd = link.stream,
        .events = std.posix.POLL.IN,
        .revents = 0,
    }};
    const ready = std.posix.poll(&watching, hello_wait_ms) catch return false;
    if (ready == 0) return false;

    var reader = link.guest.stream.readerStreaming(io, link.guest.read_buffer);
    const line = chock_net.vm_wire.readLine(&reader.interface) catch return false;
    return chock_net.vm_wire.helloIn(line);
}

const guest_port: u32 = 1024;

pub fn guestShares(
    arena: std.mem.Allocator,
    io: std.Io,
    started: *const Started,
) StartError![]const chock_net.vm_shares.Share {
    var wanted: std.ArrayList(chock_net.vm_shares.Wanted) = .empty;

    for (started.toolchain.mounts) |one| {
        try wanted.append(arena, .{ .host_path = one.source, .writable = false });
    }
    if (started.cache_dir) |dir| {
        try wanted.append(arena, .{ .host_path = dir, .writable = true });
    }
    if (started.scratch_dir) |dir| {
        const mounted = try std.fs.path.join(arena, &.{ dir, chock_core.scratchpad.scratch_leaf });
        try wanted.append(arena, .{ .host_path = mounted, .writable = true });
        const children = try std.fs.path.join(arena, &.{ dir, chock_core.scratchpad.agents_leaf });
        try wanted.append(arena, .{ .host_path = children, .writable = false });
    }
    if (started.tasks_dir) |dir| {
        try wanted.append(arena, .{ .host_path = dir, .writable = false });
    }
    if (started.memory_dir) |dir| {
        try wanted.append(arena, .{ .host_path = dir, .writable = true });
    }

    var resolved: [std.fs.max_path_bytes]u8 = undefined;
    const staging = palisade.Sandbox.resolvedPath(io, started.tool_env.get("TMPDIR") orelse "/tmp", &resolved);
    try wanted.append(arena, .{ .host_path = try arena.dupe(u8, staging), .writable = true });

    return chock_net.vm_shares.offersFor(
        arena,
        io,
        started.sandbox_config,
        wanted.items,
        store_root,
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.TooManyOffers => {
            tty.print(
                .err,
                "chock run: this session binds more directories than the {d} a guest takes, " ++
                    "so it does not start.\n",
                .{chock_net.vm_shares.max_offers},
            );
            return error.Reported;
        },
    };
}

const store_root = "/nix/store";

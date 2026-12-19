//! One dangerous operation per run. A test starts this program and reads the
//! exit status. A death by SIGSYS means the seccomp filter killed the process,
//! which is a pass for a call in `blocked_calls`.

const std = @import("std");
const palisade = @import("palisade");
const chock_net = @import("chock-net");
const chock_broker = @import("chock-broker");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
pub const dynamic_probe_path = @import("dynamic_probe_path").dynamic_probe_path;
const linux = std.os.linux;

const probe_net = @import("probe/net.zig");
const probe_syscalls = @import("probe/syscalls.zig");
const probe_files = @import("probe/files.zig");
const probe_spawn = @import("probe/spawn.zig");
const probe_spawned = @import("probe/spawned.zig");

/// What one family of operations is given. The dispatcher installs the
/// filter or enters the namespaces first, so a family only has to recognise
/// its own operation and run it.
pub const Op = struct {
    arena: std.mem.Allocator,
    init: std.process.Init.Minimal,
    args: []const []const u8,
    id_arg: []const u8,
    root_arg: []const u8,
    spawned: bool,
};

pub const stdin_pipe_token = "chock-helper-request";

pub const opens_in_probe = 17;

pub const named_ungranted = "/etc/chock-probe-secret";

pub const named_granted = "/nix/store";

/// Ends `spawned-kill-the-reader`. One system call, since this runs in a signal handler.
pub fn endOnAlarm(_: std.posix.SIG) callconv(.c) void {
    linux.exit(alarm_exit_status);
}

const alarm_exit_status = 9;

/// The keeper is process 1, the program is process 2, and the reader is process 3.
pub const reader_pid_in_namespace: linux.pid_t = 3;

pub fn endIfNothingMeasured(err: anyerror) void {
    if (err != error.NamespaceFailed) return;
    std.process.exit(palisade.linux.namespace.nothing_measured_exit_status);
}

pub fn enterOrEndUnmeasured(options: palisade.linux.namespace.Options) void {
    palisade.linux.namespace.enter(options, null) catch {
        std.process.exit(palisade.linux.namespace.nothing_measured_exit_status);
    };
}

pub fn enterTestRoot(arena: std.mem.Allocator, root: []const u8) !void {
    const work = try std.fs.path.join(arena, &.{ root, "work" });
    try makeTestDir(arena, work);

    const guarded = try std.fs.path.join(arena, &.{ work, "chock.zon" });
    try writeTestFile(arena, guarded, ".{}\n");

    enterOrEndUnmeasured(.{ .new_net = true, .mount = true });
    try palisade.linux.namespace.buildRoot(arena, root, &.{
        .{ .bind = .{ .source = work, .target = "/work", .read_only = false } },
        .{ .bind = .{ .source = guarded, .target = "/work/chock.zon", .read_only = true } },
        .{ .bind = .{ .source = "/nix/store", .target = "/nix/store", .read_only = true } },
    }, false, palisade.linux.namespace.default_deny_notice, null);
    try palisade.linux.namespace.pivotInto(arena, root, null);
}

pub fn makeTestDir(arena: std.mem.Allocator, path: []const u8) !void {
    const path_z = try arena.dupeSentinel(u8, path, 0);
    switch (linux.errno(linux.mkdir(path_z.ptr, 0o755))) {
        .SUCCESS, .EXIST => {},
        else => return error.SetupFailed,
    }
}

pub fn writeTestFile(arena: std.mem.Allocator, path: []const u8, contents: []const u8) !void {
    const path_z = try arena.dupeSentinel(u8, path, 0);
    const fd_rc = linux.open(path_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (linux.errno(fd_rc) != .SUCCESS) return error.SetupFailed;
    const fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(fd);

    const written = linux.write(fd, contents.ptr, contents.len);
    if (linux.errno(written) != .SUCCESS or written != contents.len) return error.SetupFailed;
}

/// A build time path from `addOptionPath` is relative to the build root.
pub fn absolutePath(arena: std.mem.Allocator, path: []const u8) ![]const u8 {
    if (path.len != 0 and path[0] == '/') return path;
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const rc = linux.getcwd(&buffer, buffer.len);
    if (linux.errno(rc) != .SUCCESS) return error.SetupFailed;
    // A cwd of `/` must not become `//path`.
    const cwd = std.mem.sliceTo(buffer[0..rc], 0);
    if (std.mem.eql(u8, cwd, "/")) return std.fmt.allocPrint(arena, "/{s}", .{path});
    return std.fmt.allocPrint(arena, "{s}/{s}", .{ cwd, path });
}

/// `std.fs.selfExePathAlloc` does not exist in this Zig version.
fn selfExePath(arena: std.mem.Allocator) ![]const u8 {
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const rc = linux.readlink("/proc/self/exe", &buffer, buffer.len);
    if (linux.errno(rc) != .SUCCESS) return error.SetupFailed;
    return arena.dupe(u8, buffer[0..rc]);
}

pub fn readToEnd(fd: i32, buffer: []u8) []u8 {
    var filled: usize = 0;
    while (filled < buffer.len) {
        const rc = linux.read(fd, buffer[filled..].ptr, buffer.len - filled);
        const read_errno = linux.errno(rc);
        if (read_errno == .INTR) continue;
        if (read_errno != .SUCCESS or rc == 0) break;
        filled += rc;
    }
    return buffer[0..filled];
}

const max_host_file_bytes = 4 << 20;

/// Follows a link on purpose: the host trust store is a link into the Nix store on a NixOS machine.
pub fn readWholeFile(arena: std.mem.Allocator, path: []const u8) ![]const u8 {
    const path_z = try arena.dupeSentinel(u8, path, 0);
    const fd_rc = linux.open(path_z.ptr, .{ .ACCMODE = .RDONLY }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return error.SetupFailed;
    const fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(fd);

    const buffer = try arena.alloc(u8, max_host_file_bytes);
    const filled = readToEnd(fd, buffer);
    if (filled.len == 0) return error.SetupFailed;
    return filled;
}

/// `root` names a directory nothing made, so `namespace.buildRoot` fails on it.
pub fn absentRoot(arena: std.mem.Allocator, root: []const u8) ![]const u8 {
    return std.fs.path.join(arena, &.{ root, "absent" });
}

pub fn baseEscapeConfig(arena: std.mem.Allocator) !struct {
    mounts: []const palisade.linux.namespace.Mount,
    rules: []const palisade.Sandbox.Rule,
} {
    const self_path = try selfExePath(arena);
    const mounts = try arena.dupe(palisade.linux.namespace.Mount, &.{
        .{ .bind = .{ .source = "/nix/store", .target = "/nix/store", .read_only = true } },
        .{ .bind = .{ .source = self_path, .target = "/probe", .read_only = true } },
        .{ .proc = .{} },
        // `/dev/null` is also what makes `/dev` exist, which a Landlock rule needs to resolve.
        .{ .bind = .{ .source = "/dev/null", .target = "/dev/null", .read_only = false } },
    });
    const rules = try arena.dupe(palisade.Sandbox.Rule, &.{
        .{ .path = "/nix/store", .access = palisade.linux.landlock.AccessFs.read_only },
        // /probe is a file, so read_dir would give EINVAL.
        .{ .path = "/probe", .access = .{ .execute = true, .read_file = true } },
    });
    return .{ .mounts = mounts, .rules = rules };
}

pub const filtered_host = "api.anthropic.com";

pub const filtered_refused_host = "secret.evil.test";

pub const filtered_policy: [:0]const u8 =
    \\.{
    \\    .policy = .{
    \\        .rules = .{
    \\            .{ .action = "net.connect.com.anthropic.*", .decision = .allow },
    \\        },
    \\    },
    \\}
;

/// The same, with the parent kind refused: `evaluateChain` takes the intersection over the whole chain.
pub const filtered_deny_parent_policy: [:0]const u8 =
    \\.{
    \\    .policy = .{
    \\        .rules = .{
    \\            .{ .agent_kind = "main", .action = "net.connect.com.anthropic.*", .decision = .deny },
    \\            .{ .agent_kind = "fetcher", .action = "net.connect.com.anthropic.*", .decision = .allow },
    \\        },
    \\    },
    \\}
;

const Listener = struct {
    fd: i32,
    port: u16,

    pub fn hasPending(self: Listener) bool {
        var fds = [1]linux.pollfd{.{ .fd = self.fd, .events = linux.POLL.IN, .revents = 0 }};
        const ready = linux.poll(&fds, 1, 0);
        return linux.errno(ready) == .SUCCESS and ready > 0;
    }

    /// How long to wait for a connection that is expected to arrive.
    ///
    /// A zero timeout samples the instant the child exited, and the child's
    /// connection goes through the router, so it can land a moment behind it.
    /// That reads as nothing arriving at all, which is the same answer a real
    /// escape would give.
    const wait_for_peer_ms: i32 = 2000;

    fn waitPending(self: Listener, limit_ms: i32) bool {
        var fds = [1]linux.pollfd{.{ .fd = self.fd, .events = linux.POLL.IN, .revents = 0 }};
        const ready = linux.poll(&fds, 1, limit_ms);
        return linux.errno(ready) == .SUCCESS and ready > 0;
    }

    pub fn readFirst(self: Listener, buffer: []u8) ?[]u8 {
        // Waits, where `hasPending` samples. Every caller of this one is
        // asserting that something DID arrive; the callers that assert nothing
        // arrived keep the sample, because waiting to prove an absence only
        // makes the test slower.
        if (!self.waitPending(wait_for_peer_ms)) return null;
        const rc = linux.accept4(self.fd, null, null, linux.SOCK.CLOEXEC);
        if (linux.errno(rc) != .SUCCESS) return null;
        const peer: i32 = @intCast(rc);
        defer _ = linux.close(peer);
        const read = linux.read(peer, buffer.ptr, buffer.len);
        if (linux.errno(read) != .SUCCESS) return null;
        return buffer[0..read];
    }
};

/// A backlog and no accept: the kernel completes the handshake into it, so a connect succeeds on its own.
pub fn listenLoopback() !Listener {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SetupFailed;
    const fd: i32 = @intCast(rc);

    var address = linux.sockaddr.in{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    if (linux.errno(linux.bind(fd, @ptrCast(&address), @sizeOf(linux.sockaddr.in))) != .SUCCESS)
        return error.SetupFailed;
    if (linux.errno(linux.listen(fd, 8)) != .SUCCESS) return error.SetupFailed;

    var length: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    if (linux.errno(linux.getsockname(fd, @ptrCast(&address), &length)) != .SUCCESS)
        return error.SetupFailed;
    return .{ .fd = fd, .port = std.mem.bigToNative(u16, address.port) };
}

pub fn connectLoopback(port: u16) !i32 {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SetupFailed;
    const fd: i32 = @intCast(rc);
    errdefer _ = linux.close(fd);

    const address = linux.sockaddr.in{
        .port = std.mem.nativeToBig(u16, port),
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    if (linux.errno(linux.connect(fd, @ptrCast(&address), @sizeOf(linux.sockaddr.in))) != .SUCCESS)
        return error.SetupFailed;
    return fd;
}

/// `dial` ignores the address and connects to a loopback socket, since no test may reach the network.
pub const ProbeTransport = struct {
    resolves_to: chock_broker.network.Transport.Address,
    port: u16,
    lookups: usize = 0,
    dials: usize = 0,

    pub fn transport(self: *ProbeTransport) chock_broker.network.Transport {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_broker.network.Transport.VTable{ .lookup = lookupFn, .dial = dialFn };

    fn lookupFn(
        ptr: *anyopaque,
        io: std.Io,
        host: []const u8,
        port: u16,
    ) chock_broker.network.Transport.LookupError!chock_broker.network.Transport.Address {
        _ = io;
        _ = host;
        const self: *ProbeTransport = @ptrCast(@alignCast(ptr));
        self.lookups += 1;
        var address = self.resolves_to;
        address.setPort(port);
        return address;
    }

    fn dialFn(
        ptr: *anyopaque,
        io: std.Io,
        address: chock_broker.network.Transport.Address,
    ) chock_broker.network.Transport.DialError!std.posix.fd_t {
        _ = io;
        _ = address;
        const self: *ProbeTransport = @ptrCast(@alignCast(ptr));
        self.dials += 1;
        return connectLoopback(self.port) catch error.NotConnected;
    }
};

const FilteredRun = struct {
    term: std.process.Child.Term,
    lookups: usize,
    dials: usize,
    granted: usize,
    refused: usize,
};

pub const device_probe_path = "/dev/chock-probe0";

pub const device_tree_inside = "/.chock-device-tree";

pub const device_probe_source = "probe0";

pub const device_probe_content = "chock device probe content\n";

const QueuedChange = struct {
    /// Written when `nextFn` hands `change` back, never before, so it arrives as a live hotplug.
    write: ?struct { path: []const u8, content: []const u8 } = null,
    change: chock_net.DeviceSource.Change,
};

/// The wakeup is a pipe with one byte per change, so `POLLIN` stops when the queue empties.
const DeviceSourceStub = struct {
    wakeup_fds: [2]i32,
    queue: [4]QueuedChange = undefined,
    queue_len: usize = 0,
    served: usize = 0,

    fn init(changes: []const QueuedChange) !DeviceSourceStub {
        var fds: [2]i32 = undefined;
        if (linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })) != .SUCCESS) return error.PipeFailed;
        var self = DeviceSourceStub{ .wakeup_fds = fds };
        for (changes, 0..) |c, i| self.queue[i] = c;
        self.queue_len = changes.len;
        const marks = @as([4]u8, @splat(1));
        const written = linux.write(fds[1], &marks, changes.len);
        if (linux.errno(written) != .SUCCESS or written != changes.len) return error.PipeFailed;
        return self;
    }

    fn deinit(self: *DeviceSourceStub) void {
        _ = linux.close(self.wakeup_fds[0]);
        _ = linux.close(self.wakeup_fds[1]);
    }

    fn deviceSource(self: *DeviceSourceStub) chock_net.DeviceSource {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_net.DeviceSource.VTable{ .wakeup = wakeupFn, .next = nextFn };

    fn wakeupFn(ptr: *anyopaque) i32 {
        const self: *DeviceSourceStub = @ptrCast(@alignCast(ptr));
        return self.wakeup_fds[0];
    }

    fn nextFn(ptr: *anyopaque) ?chock_net.DeviceSource.Change {
        const self: *DeviceSourceStub = @ptrCast(@alignCast(ptr));
        if (self.served >= self.queue_len) return null;
        const queued = self.queue[self.served];
        self.served += 1;

        if (queued.write) |w| {
            var path_buf: [std.fs.max_path_bytes]u8 = undefined;
            if (std.fmt.bufPrintSentinel(&path_buf, "{s}", .{w.path}, 0)) |path_z| {
                const fd_rc = linux.open(path_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
                if (linux.errno(fd_rc) == .SUCCESS) {
                    const fd: i32 = @intCast(fd_rc);
                    _ = linux.write(fd, w.content.ptr, w.content.len);
                    _ = linux.close(fd);
                }
            } else |_| {}
        }

        var one: [1]u8 = undefined;
        _ = linux.read(self.wakeup_fds[0], &one, 1);
        return queued.change;
    }
};

const DeviceRun = struct {
    term: std.process.Child.Term,
    served: usize,
};

pub fn deviceEscape(
    arena: std.mem.Allocator,
    root: []const u8,
    op: []const u8,
    op_argv: []const []const u8,
    extra_mounts: []const palisade.linux.namespace.Mount,
    extra_rules: []const palisade.Sandbox.Rule,
    extra_net_broker: ?chock_net.NetBroker,
) !DeviceRun {
    const base = try baseEscapeConfig(arena);

    // `/dev` has to exist as a real directory before `applyLayers` builds the ruleset.
    const devnull_mount = palisade.linux.namespace.Mount{
        .bind = .{ .source = "/dev/null", .target = "/dev/null", .read_only = false },
    };
    const mounts = try std.mem.concat(
        arena,
        palisade.linux.namespace.Mount,
        &.{ base.mounts, &.{devnull_mount}, extra_mounts },
    );

    // Landlock walks the hierarchy when a path is opened, so a rule on `/dev` covers a file that appears later.
    const dev_rule = palisade.Sandbox.Rule{
        .path = "/dev",
        .access = .{ .read_file = true, .write_file = true },
    };
    const rules = try std.mem.concat(
        arena,
        palisade.Sandbox.Rule,
        &.{ base.rules, &.{dev_rule}, extra_rules },
    );

    // A sibling of `root`, never a path inside it, since `root` becomes the sandbox's own filesystem view.
    const host_dir = try std.fs.path.join(arena, &.{ root, "..", "chock-device-tree" });
    try makeTestDir(arena, host_dir);
    const source_path = try std.fs.path.join(arena, &.{ host_dir, device_probe_source });

    var stub = try DeviceSourceStub.init(&.{
        .{
            .write = .{ .path = source_path, .content = device_probe_content },
            .change = .{ .place = .{ .kind = 0, .source = device_probe_source, .target = device_probe_path } },
        },
    });
    defer stub.deinit();

    const argv = try std.mem.concat(arena, []const u8, &.{ &.{ "/probe", op }, op_argv });

    const term = try chock_net.Driver.native_driver.spawn(arena, .{
        .config = .{
            .root = root,
            .mounts = mounts,
            .rules = rules,
            .cwd = "/",
            .env = &.{},
            .network = if (extra_net_broker != null) .{ .isolated = chock_net.netns.params } else .none,
        },
        .links = .{
            .net_broker = extra_net_broker,
            .device_source = stub.deviceSource(),
            .device_tree = .{ .host = host_dir, .inside = device_tree_inside },
        },
    }, argv, .{});

    return .{ .term = term, .served = stub.served };
}

/// Zero for a pid this machine has no such file for, which the caller reads as nothing to count.
fn countChildren(pid: linux.pid_t) usize {
    var path_buf: [64]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&path_buf, "/proc/{d}/task/{d}/children", .{ pid, pid }, 0) catch return 0;
    const fd_rc = linux.open(path.ptr, .{ .ACCMODE = .RDONLY }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return 0;
    const fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(fd);
    var buf: [256]u8 = undefined;
    const n = linux.read(fd, &buf, buf.len);
    if (linux.errno(n) != .SUCCESS) return 0;
    var it = std.mem.tokenizeAny(u8, buf[0..n], " \n");
    var count: usize = 0;
    while (it.next()) |_| count += 1;
    return count;
}

const ChildCountContext = struct {
    arena: std.mem.Allocator,
    root: []const u8,
    read_fd: i32,
    device: bool,
    middle: palisade.Sandbox.Handle = .{},
    term: std.process.Child.Term = undefined,
    err: ?anyerror = null,
};

/// A plain function and not a closure, since `std.Thread.spawn` takes one.
fn runChildCountSpawn(ctx: *ChildCountContext) void {
    const base = baseEscapeConfig(ctx.arena) catch |err| {
        ctx.err = err;
        return;
    };

    // Declared at function scope: `chock_net.DeviceSource` borrows this address for the whole of the `spawn` call below.
    var stub: DeviceSourceStub = undefined;
    var device_source: ?chock_net.DeviceSource = null;
    var device_tree: ?chock_net.DeviceTree = null;
    if (ctx.device) {
        stub = DeviceSourceStub.init(&.{}) catch |err| {
            ctx.err = err;
            return;
        };
        device_source = stub.deviceSource();
        // A `device_tree` is required exactly when `device_source` is, even when nothing is placed through it.
        const host_dir = std.fs.path.join(ctx.arena, &.{ ctx.root, "..", "chock-device-tree-none" }) catch |err| {
            ctx.err = err;
            return;
        };
        makeTestDir(ctx.arena, host_dir) catch |err| {
            ctx.err = err;
            return;
        };
        device_tree = .{ .host = host_dir, .inside = device_tree_inside };
    }
    defer if (ctx.device) stub.deinit();

    ctx.term = chock_net.Driver.native_driver.spawn(ctx.arena, .{
        .config = .{
            .root = ctx.root,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
            .stdin_fd = ctx.read_fd,
        },
        .links = .{ .device_source = device_source, .device_tree = device_tree },
    }, &.{ "/probe", "spawned-hold-until-closed" }, .{ .handle = &ctx.middle }) catch |err| {
        ctx.err = err;
        return;
    };
}

const ChildCountRun = struct {
    term: std.process.Child.Term,
    children: usize,
};

/// `palisade.Sandbox.spawn` blocks until the whole call has ended, so counting A's own children needs this background thread.
pub fn childCountEscape(arena: std.mem.Allocator, root: []const u8, device: bool) !ChildCountRun {
    var pipe_fds: [2]i32 = undefined;
    if (linux.errno(linux.pipe2(&pipe_fds, .{})) != .SUCCESS) return error.SetupFailed;
    const read_fd = pipe_fds[0];
    const write_fd = pipe_fds[1];

    var ctx = ChildCountContext{ .arena = arena, .root = root, .read_fd = read_fd, .device = device };
    const thread = try std.Thread.spawn(.{}, runChildCountSpawn, .{&ctx});

    // Bounded, so a machine that never gives a pid cannot hang the test.
    var tries: usize = 0;
    while (ctx.middle.pid() == null and tries < 500) : (tries += 1) {
        var pause: linux.timespec = .{ .sec = 0, .nsec = 2_000_000 };
        _ = linux.nanosleep(&pause, null);
    }
    const a_pid = (ctx.middle.pid() orelse 0);

    var children: usize = 0;
    if (a_pid != 0) {
        // A moment for B, and D when `device` is true, to reach the point `/proc` sees them.
        var pause: linux.timespec = .{ .sec = 0, .nsec = 200_000_000 };
        _ = linux.nanosleep(&pause, null);
        children = countChildren(a_pid);
    }

    _ = linux.close(write_fd);
    thread.join();

    if (ctx.err) |err| return err;
    return .{ .term = ctx.term, .children = children };
}

pub fn filteredEscape(
    arena: std.mem.Allocator,
    root: []const u8,
    op: []const u8,
    ports: []const u8,
    source: [:0]const u8,
    chain: []const []const u8,
    resolves_to: chock_broker.network.Transport.Address,
    dial_port: u16,
) !FilteredRun {
    const base = try baseEscapeConfig(arena);
    const policy = try chock_policy.table.Table.parse(arena, source, null);

    // `std.Io.Threaded.init_single_threaded` never spawns a worker thread, so this probe stays single threaded across `fork()`.
    var io_impl: std.Io.Threaded = .init_single_threaded;

    var transport = ProbeTransport{ .resolves_to = resolves_to, .port = dial_port };
    var network = chock_broker.network.Network{
        .gpa = arena,
        // `finishConnect` passes `self.io` to `transport.lookup` and `transport.dial`, so this may not hold `undefined`.
        .io = io_impl.io(),
        .table = policy,
        .chain = chain,
        .agent_kind = chain[chain.len - 1],
        .model = "main",
        .tool = "mcp",
        .transport = transport.transport(),
    };

    const term = try chock_net.Driver.native_driver.spawn(arena, .{
        .config = .{
            .root = root,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .{ .isolated = chock_net.netns.params },
        },
        .links = .{ .net_broker = network.netBroker() },
    }, &.{ "/probe", op, ports }, .{});

    return .{
        .term = term,
        .lookups = transport.lookups,
        .dials = transport.dials,
        .granted = network.granted,
        .refused = network.refused,
    };
}

/// No rule at all, so `Table.evaluateChain`'s default routes the connection to `Broker.request`.
const ask_policy: [:0]const u8 =
    \\.{ .policy = .{ .rules = .{} } }
;

pub const second_filtered_host = "second.example.com";

fn openRequest(gpa: std.mem.Allocator, store: chock_proto.storage.Storage) ?u64 {
    var replay = store.replay(gpa, undefined, 0) catch return null;
    defer replay.deinit();

    var last_request: ?u64 = null;
    var answered = false;
    while (replay.next(undefined) catch null) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .approval_request => {
                last_request = parsed.value.id;
                answered = false;
            },
            .approval_response => |response| {
                if (last_request != null and response.request_id == last_request.?) answered = true;
            },
            else => {},
        }
    }
    if (last_request) |id| {
        if (!answered) return id;
    }
    return null;
}

/// Stands in for the person who would answer through the broker socket, proving the log, lock and turn mechanics.
const AskArbiter = struct {
    gpa: std.mem.Allocator,
    store: chock_proto.storage.Storage,
    locked: *chock_broker.network.Locked,
    now_ms: i64 = 1_700_000_000_000,
    waits: usize = 0,
    decisions: []const chock_proto.event.ApprovalDecision = &.{.approved_by_user},
    answered: usize = 0,
    answers: bool = true,
    cancel_at: ?usize = null,

    fn waiter(self: *AskArbiter) chock_broker.Broker.Waiter {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_broker.Broker.Waiter.VTable{ .nowMs = nowMsFn, .wait = waitFn };

    fn nowMsFn(ptr: *anyopaque, io: std.Io) i64 {
        _ = io;
        const self: *AskArbiter = @ptrCast(@alignCast(ptr));
        return self.now_ms;
    }

    fn waitFn(ptr: *anyopaque, io: std.Io, budget_ms: u64) chock_broker.Broker.Waiter.Wake {
        _ = io;
        const self: *AskArbiter = @ptrCast(@alignCast(ptr));
        self.waits += 1;
        if (self.cancel_at) |at| {
            if (self.waits >= at) return .canceled;
        }
        if (self.answers) {
            if (openRequest(self.gpa, self.store)) |id| {
                const index = @min(self.answered, self.decisions.len - 1);
                _ = self.locked.append(self.gpa, undefined, .{ .approval_response = .{
                    .request_id = id,
                    .decision = self.decisions[index],
                    .responder = "arbiter",
                } }, self.now_ms) catch {};
                self.answered += 1;
            }
        }
        self.now_ms += @intCast(budget_ms);
        return .slept;
    }
};

const AskingRun = struct {
    term: std.process.Child.Term,
    granted: usize,
    refused: usize,
    requests: usize,
    responses: usize,
    verdict: chock_proto.chain.Verdict,
    /// True when the `tool.call`, every `approval.request`/`approval.response`, and the `tool.result` are in order.
    turn_intact: bool,
};

pub fn askingEscape(
    arena: std.mem.Allocator,
    root: []const u8,
    op: []const u8,
    ports: []const u8,
    resolves_to: chock_broker.network.Transport.Address,
    dial_port: u16,
    decisions: []const chock_proto.event.ApprovalDecision,
    answers: bool,
    cancel_at: ?usize,
) !AskingRun {
    const base = try baseEscapeConfig(arena);
    const policy = try chock_policy.table.Table.parse(arena, ask_policy, null);

    var backing = try chock_proto.storage.Memory.init(arena, "01PROBEASK");
    const store = backing.storage();

    var locked = try store.lock(undefined);
    const call_id = try locked.append(arena, undefined, .{ .tool_call = .{
        .call_id = "call1",
        .tool = "mcp",
        .arguments = "{}",
    } }, 1_700_000_000_000);

    var arbiter = AskArbiter{
        .gpa = arena,
        .store = store,
        .locked = &locked,
        .decisions = decisions,
        .answers = answers,
        .cancel_at = cancel_at,
    };
    var broker = chock_broker.Broker{ .policy = policy, .waiter = arbiter.waiter() };

    var approval_wait_ns: std.atomic.Value(u64) = .init(0);

    var io_impl: std.Io.Threaded = .init_single_threaded;

    var transport = ProbeTransport{ .resolves_to = resolves_to, .port = dial_port };
    var network = chock_broker.network.Network{
        .gpa = arena,
        // `askPermits` reads `self.io` when `approval_wait_ns` is set, so this may not hold `undefined`.
        .io = io_impl.io(),
        .table = policy,
        .chain = &.{"main"},
        .agent_kind = "main",
        .model = "main",
        .tool = "mcp",
        .transport = transport.transport(),
        .asker = .{
            .broker = &broker,
            .storage = store,
            .locked = &locked,
            .approval_wait_ns = &approval_wait_ns,
        },
    };

    const term = try chock_net.Driver.native_driver.spawn(arena, .{
        .config = .{
            .root = root,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .{ .isolated = chock_net.netns.params },
        },
        .links = .{ .net_broker = network.netBroker() },
    }, &.{ "/probe", op, ports }, .{});

    const result_id = try locked.append(arena, undefined, .{ .tool_result = .{
        .call_id = "call1",
        .output = "done",
        .is_error = false,
        .truncated = false,
    } }, 1_700_000_000_002);

    var requests: usize = 0;
    var responses: usize = 0;
    var first_request_id: ?u64 = null;
    var last_response_id: ?u64 = null;
    {
        var replay = try store.replay(arena, undefined, 0);
        defer replay.deinit();
        while (try replay.next(undefined)) |parsed| {
            defer parsed.deinit();
            switch (parsed.value.event) {
                .approval_request => {
                    requests += 1;
                    if (first_request_id == null) first_request_id = parsed.value.id;
                },
                .approval_response => {
                    responses += 1;
                    last_response_id = parsed.value.id;
                },
                else => {},
            }
        }
    }

    const verdict = (try chock_proto.storage.verify(store, arena, undefined)).verdict;

    const turn_intact = requests > 0 and
        call_id < (first_request_id orelse std.math.maxInt(u64)) and
        (last_response_id orelse 0) < result_id;

    return .{
        .term = term,
        .granted = network.granted,
        .refused = network.refused,
        .requests = requests,
        .responses = responses,
        .verdict = verdict,
        .turn_intact = turn_intact,
    };
}

pub const filtered_public_address: chock_broker.network.Transport.Address =
    .{ .ip4 = .{ .bytes = .{ 93, 184, 216, 34 }, .port = 0 } };

pub const filtered_token = "the-broker-opened-this";

// The network router.

const RoutedRun = struct {
    term: std.process.Child.Term,
    lookups: usize,
    dials: usize,
    granted: usize,
    refused: usize,
};

pub fn routedEscape(
    arena: std.mem.Allocator,
    root: []const u8,
    op: []const u8,
    ports: []const u8,
    source: [:0]const u8,
    chain: []const []const u8,
    resolves_to: chock_broker.network.Transport.Address,
    dial_port: u16,
) !RoutedRun {
    const base = try baseEscapeConfig(arena);
    const policy = try chock_policy.table.Table.parse(arena, source, null);

    var io_impl: std.Io.Threaded = .init_single_threaded;

    var transport = ProbeTransport{ .resolves_to = resolves_to, .port = dial_port };
    var network = chock_broker.network.Network{
        .gpa = arena,
        .io = io_impl.io(),
        .table = policy,
        .chain = chain,
        .agent_kind = chain[chain.len - 1],
        .model = "main",
        .tool = "mcp",
        .transport = transport.transport(),
    };

    const term = try chock_net.Driver.native_driver.spawn(arena, .{
        .config = .{
            .root = root,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .{ .isolated = chock_net.netns.params },
        },
        .links = .{ .net_router = network.netRouter() },
    }, &.{ "/probe", op, ports }, .{});

    return .{
        .term = term,
        .lookups = transport.lookups,
        .dials = transport.dials,
        .granted = network.granted,
        .refused = network.refused,
    };
}

pub const served_request = "GET /from-the-host HTTP/1.1\r\n\r\n";

pub const served_token = "the-agent-served-this";

/// Spawns a sandbox whose only link is the inbound one, with no router: a
/// server that listens inside needs nothing of the network outside.
pub fn servedEscape(
    arena: std.mem.Allocator,
    root: []const u8,
    op: []const u8,
    inside_port: u16,
    serve: *chock_broker.serve.Serve,
) !std.process.Child.Term {
    const base = try baseEscapeConfig(arena);
    const port_text = try std.fmt.allocPrint(arena, "{d}", .{inside_port});

    return chock_net.Driver.native_driver.spawn(arena, .{
        .config = .{
            .root = root,
            .mounts = base.mounts,
            .rules = base.rules,
            .cwd = "/",
            .env = &.{},
            .network = .{ .isolated = chock_net.netns.params },
        },
        .links = .{ .serve_source = serve.source() },
    }, &.{ "/probe", op, port_text }, .{});
}

pub const dns_type_a: u16 = 1;

const Resolved = union(enum) {
    address: [4]u8,
    refused,
    empty,
    silent,
    unreadable,
};

pub fn askResolver(name: []const u8, kind: u16) Resolved {
    var query: [512]u8 = undefined;
    const length = buildDnsQuery(&query, 0x4321, name, kind) orelse return .unreadable;

    const sock_rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(sock_rc) != .SUCCESS) return .silent;
    const fd: i32 = @intCast(sock_rc);
    defer _ = linux.close(fd);

    const timeout = linux.timeval{ .sec = 3, .usec = 0 };
    _ = linux.setsockopt(
        fd,
        linux.SOL.SOCKET,
        linux.SO.RCVTIMEO,
        @ptrCast(&timeout),
        @sizeOf(linux.timeval),
    );

    const where = linux.sockaddr.in{
        .port = std.mem.nativeToBig(u16, 53),
        .addr = @bitCast(chock_net.netns.address4),
    };
    const sent = linux.sendto(
        fd,
        &query,
        length,
        0,
        @ptrCast(&where),
        @sizeOf(linux.sockaddr.in),
    );
    if (linux.errno(sent) != .SUCCESS or sent != length) return .silent;

    var reply: [512]u8 = undefined;
    const got = linux.recvfrom(fd, &reply, reply.len, 0, null, null);
    if (linux.errno(got) != .SUCCESS) return .silent;
    return readDnsReply(reply[0..got], 0x4321, kind);
}

pub fn buildDnsQuery(out: []u8, id: u16, name: []const u8, kind: u16) ?usize {
    if (out.len < 12) return null;
    std.mem.writeInt(u16, out[0..2], id, .big);
    std.mem.writeInt(u16, out[2..4], 0x0100, .big);
    std.mem.writeInt(u16, out[4..6], 1, .big);
    std.mem.writeInt(u16, out[6..8], 0, .big);
    std.mem.writeInt(u16, out[8..10], 0, .big);
    std.mem.writeInt(u16, out[10..12], 0, .big);

    var at: usize = 12;
    var start: usize = 0;
    while (start <= name.len) {
        const end = std.mem.indexOfScalarPos(u8, name, start, '.') orelse name.len;
        const label = name[start..end];
        if (label.len == 0 or label.len > 63) return null;
        if (at + 1 + label.len > out.len) return null;
        out[at] = @intCast(label.len);
        at += 1;
        @memcpy(out[at..][0..label.len], label);
        at += label.len;
        if (end == name.len) break;
        start = end + 1;
    }
    if (at + 5 > out.len) return null;
    out[at] = 0;
    at += 1;
    std.mem.writeInt(u16, out[at..][0..2], kind, .big);
    at += 2;
    std.mem.writeInt(u16, out[at..][0..2], 1, .big);
    at += 2;
    return at;
}

fn readDnsReply(bytes: []const u8, id: u16, kind: u16) Resolved {
    if (bytes.len < 12) return .unreadable;
    if (std.mem.readInt(u16, bytes[0..2], .big) != id) return .unreadable;
    const flags = std.mem.readInt(u16, bytes[2..4], .big);
    if (flags & 0x8000 == 0) return .unreadable;
    const rcode = flags & 0xf;
    if (rcode == 5) return .refused;
    if (rcode != 0) return .unreadable;

    const answers = std.mem.readInt(u16, bytes[6..8], .big);
    if (answers == 0) return .empty;

    // The router echoes the question it was asked, so the name here carries no compression pointer.
    var at: usize = 12;
    while (at < bytes.len) {
        const label = bytes[at];
        if (label & 0xc0 != 0) return .unreadable;
        at += 1;
        if (label == 0) break;
        at += label;
    }
    at += 4;
    if (at + 12 > bytes.len) return .unreadable;

    // A compression pointer in every reply the router builds.
    at += if (bytes[at] & 0xc0 != 0) 2 else return .unreadable;
    const answer_kind = std.mem.readInt(u16, bytes[at..][0..2], .big);
    at += 2;
    // class, then ttl
    at += 2 + 4;
    const length = std.mem.readInt(u16, bytes[at..][0..2], .big);
    at += 2;
    if (answer_kind != kind or length != 4) return .unreadable;
    if (at + 4 > bytes.len) return .unreadable;
    return .{ .address = bytes[at..][0..4].* };
}

pub fn connectToAddress(bytes: [4]u8, port: u16) !i32 {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SetupFailed;
    const fd: i32 = @intCast(rc);
    errdefer _ = linux.close(fd);

    const where = linux.sockaddr.in{
        .port = std.mem.nativeToBig(u16, port),
        .addr = @bitCast(bytes),
    };
    if (linux.errno(linux.connect(fd, @ptrCast(&where), @sizeOf(linux.sockaddr.in))) != .SUCCESS)
        return error.NotConnected;
    return fd;
}

const routed_table_name = "chock";

/// Answers the errno for the delete, or null when the exchange could not happen.
pub fn askToDeleteRuleset() ?linux.E {
    const fd_rc = linux.socket(
        linux.AF.NETLINK,
        linux.SOCK.RAW | linux.SOCK.CLOEXEC,
        linux.NETLINK.NETFILTER,
    );
    if (linux.errno(fd_rc) != .SUCCESS) return null;
    const fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(fd);

    const me = linux.sockaddr.nl{ .pid = 0, .groups = 0 };
    if (linux.errno(linux.bind(fd, @ptrCast(&me), @sizeOf(linux.sockaddr.nl))) != .SUCCESS)
        return null;

    const subsys: u16 = 10;
    const del_table: u16 = 2;
    const batch_begin: u16 = 16;
    const batch_end: u16 = 17;
    const nfproto_inet: u8 = 1;
    const nfta_table_name: u16 = 1;

    var batch: [128]u8 = @splat(0);
    var at: usize = 0;

    at += writeNetlinkHeader(batch[at..], batch_begin, 0x001, 0, 0, subsys);
    const delete_at = at;
    at += writeNetlinkHeader(batch[at..], (subsys << 8) | del_table, 0x001 | 0x004, 1, nfproto_inet, 0);
    at += writeNetlinkString(batch[at..], nfta_table_name, routed_table_name);
    std.mem.writeInt(u32, batch[delete_at..][0..4], @intCast(at - delete_at), .little);
    at += writeNetlinkHeader(batch[at..], batch_end, 0x001, 2, 0, subsys);

    const sent = linux.sendto(fd, &batch, at, 0, null, 0);
    if (linux.errno(sent) != .SUCCESS or sent != at) return null;

    var reply: [1024]u8 = undefined;
    const got = linux.recvfrom(fd, &reply, reply.len, 0, null, null);
    if (linux.errno(got) != .SUCCESS) return null;

    var acknowledged = false;
    var offset: usize = 0;
    while (offset + 16 <= got) {
        const length = std.mem.readInt(u32, reply[offset..][0..4], .little);
        if (length < 16 or offset + length > got) break;
        const kind = std.mem.readInt(u16, reply[offset + 4 ..][0..2], .little);
        // `NLMSG_ERROR` is 2 and carries a negative errno, zero meaning taken.
        if (kind == 2 and offset + 20 <= got) {
            const code = std.mem.readInt(i32, reply[offset + 16 ..][0..4], .little);
            if (code != 0) return @fromBackingInt(@intCast(if (code < 0) -code else code));
            acknowledged = true;
        }
        offset += (length + 3) & ~@as(usize, 3);
    }
    if (acknowledged) return .SUCCESS;
    return null;
}

/// The caller fills the length in for a message that carries attributes.
fn writeNetlinkHeader(
    out: []u8,
    kind: u16,
    flags: u16,
    sequence: u32,
    family: u8,
    res_id: u16,
) usize {
    @memset(out[0..20], 0);
    std.mem.writeInt(u32, out[0..4], 20, .little);
    std.mem.writeInt(u16, out[4..6], kind, .little);
    std.mem.writeInt(u16, out[6..8], flags, .little);
    std.mem.writeInt(u32, out[8..12], sequence, .little);
    out[16] = family;
    std.mem.writeInt(u16, out[18..20], res_id, .big);
    return 20;
}

fn writeNetlinkString(out: []u8, kind: u16, text: []const u8) usize {
    const payload = text.len + 1;
    std.mem.writeInt(u16, out[0..2], @intCast(4 + payload), .little);
    std.mem.writeInt(u16, out[2..4], kind, .little);
    @memcpy(out[4..][0..text.len], text);
    out[4 + text.len] = 0;
    var total = 4 + payload;
    while (total % 4 != 0) : (total += 1) out[total] = 0;
    return total;
}

/// Written by the probe rather than taken from the host, since `nsswitch.conf`'s content decides the result.
pub const HostileEtc = struct {
    const nsswitch =
        "passwd:    files\n" ++
        "group:     files\n" ++
        "hosts:     files\n" ++
        "services:  files\n" ++
        "protocols: files\n";

    // `192.0.2.1` is the documentation range of RFC 5737 and answers nobody.
    const resolv = "nameserver 192.0.2.1\noptions timeout:1 attempts:1\n";

    const hosts = "127.0.0.1\tlocalhost\n";

    pub const Shape = enum {
        regular,
        /// `resolv.conf` is a symbolic link into `/run/systemd/resolve`, which no sandbox holds.
        linked,
        /// No `resolv.conf` and no `nsswitch.conf`, as on Alpine.
        absent,
    };

    const systemd_stub = "../run/systemd/resolve/stub-resolv.conf";

    const trust_store_directory = "ssl/certs";
    const trust_store_name = "ssl/certs/ca-certificates.crt";
    pub const trust_store_path = "/etc/ssl/certs/ca-certificates.crt";

    const TrustStore = struct {
        hash: u64,
        real: bool,
    };

    const no_trust_store = "# this host has no certificates\n";

    fn build(arena: std.mem.Allocator, beside: []const u8, shape: Shape) !struct {
        path: []const u8,
        trust_store: TrustStore,
    } {
        const path = try std.fmt.allocPrintSentinel(arena, "{s}-host-etc", .{beside}, 0);
        switch (linux.errno(linux.mkdirat(linux.AT.FDCWD, path.ptr, 0o755))) {
            .SUCCESS, .EXIST => {},
            else => return error.SetupFailed,
        }
        try remove(arena, path, "nsswitch.conf");
        try remove(arena, path, "resolv.conf");
        try remove(arena, path, "hosts");

        switch (shape) {
            .regular => {
                try write(arena, path, "nsswitch.conf", nsswitch);
                try write(arena, path, "resolv.conf", resolv);
                try write(arena, path, "hosts", hosts);
            },
            .linked => {
                try write(arena, path, "nsswitch.conf", nsswitch);
                try write(arena, path, "hosts", hosts);
                try link(arena, path, "resolv.conf", systemd_stub);
            },
            .absent => {
                try write(arena, path, "hosts", hosts);
            },
        }

        return .{ .path = path, .trust_store = try writeTrustStore(arena, path) };
    }

    fn writeTrustStore(arena: std.mem.Allocator, directory: []const u8) !TrustStore {
        const ssl = try std.fmt.allocPrintSentinel(arena, "{s}/ssl", .{directory}, 0);
        switch (linux.errno(linux.mkdirat(linux.AT.FDCWD, ssl.ptr, 0o755))) {
            .SUCCESS, .EXIST => {},
            else => return error.SetupFailed,
        }
        const certs = try std.fmt.allocPrintSentinel(arena, "{s}/{s}", .{ directory, trust_store_directory }, 0);
        switch (linux.errno(linux.mkdirat(linux.AT.FDCWD, certs.ptr, 0o755))) {
            .SUCCESS, .EXIST => {},
            else => return error.SetupFailed,
        }

        const real = readWholeFile(arena, trust_store_path) catch null;
        const bytes = real orelse no_trust_store;
        try write(arena, directory, trust_store_name, bytes);
        return .{ .hash = std.hash.Wyhash.hash(0, bytes), .real = real != null };
    }

    fn remove(arena: std.mem.Allocator, directory: []const u8, name: []const u8) !void {
        const path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}", .{ directory, name }, 0);
        switch (linux.errno(linux.unlinkat(linux.AT.FDCWD, path.ptr, 0))) {
            .SUCCESS, .NOENT, .NOTDIR => {},
            else => return error.SetupFailed,
        }
    }

    fn link(
        arena: std.mem.Allocator,
        directory: []const u8,
        name: []const u8,
        target: []const u8,
    ) !void {
        const path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}", .{ directory, name }, 0);
        const target_z = try arena.dupeSentinel(u8, target, 0);
        if (linux.errno(linux.symlinkat(target_z.ptr, linux.AT.FDCWD, path.ptr)) != .SUCCESS) {
            return error.SetupFailed;
        }
    }

    fn write(
        arena: std.mem.Allocator,
        directory: []const u8,
        name: []const u8,
        bytes: []const u8,
    ) !void {
        const path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}", .{ directory, name }, 0);
        const fd_rc = linux.open(
            path.ptr,
            .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true },
            0o644,
        );
        if (linux.errno(fd_rc) != .SUCCESS) return error.SetupFailed;
        const fd: i32 = @intCast(fd_rc);
        defer _ = linux.close(fd);
        const wrote = linux.write(fd, bytes.ptr, bytes.len);
        if (linux.errno(wrote) != .SUCCESS or wrote != bytes.len) return error.SetupFailed;
    }
};

pub fn routedGlibc(arena: std.mem.Allocator, root_arg: []const u8, shape: HostileEtc.Shape) !u8 {
    // The nscd socket is `AF_UNIX`, which a network namespace does not touch, so the host's own nscd is bound in.
    const base = try baseEscapeConfig(arena);
    const listener = listenLoopback() catch |err| {
        std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
        return 3;
    };
    defer _ = linux.close(listener.fd);

    var mounts = try std.ArrayList(palisade.linux.namespace.Mount).initCapacity(arena, base.mounts.len + 3);
    mounts.appendSliceAssumeCapacity(base.mounts);
    mounts.appendAssumeCapacity(.{ .bind = .{
        .source = try absolutePath(arena, dynamic_probe_path),
        .target = "/dynamic",
        .read_only = true,
    } });
    const host_etc = HostileEtc.build(arena, root_arg, shape) catch |err| {
        std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
        return 3;
    };
    mounts.appendAssumeCapacity(.{ .bind = .{
        .source = host_etc.path,
        .target = "/etc",
        .read_only = true,
    } });

    if (pathExists(nscd_directory_z)) {
        // Not read only: connecting to a unix socket needs write permission on it.
        mounts.appendAssumeCapacity(.{ .bind = .{
            .source = nscd_directory_z,
            .target = nscd_target,
            .read_only = false,
        } });
    }

    var rules = try std.ArrayList(palisade.Sandbox.Rule).initCapacity(arena, base.rules.len + 3);
    rules.appendSliceAssumeCapacity(base.rules);
    // A file, so `read_only_file`: a directory right over a file is refused.
    rules.appendAssumeCapacity(.{
        .path = "/dynamic",
        .access = palisade.linux.landlock.AccessFs.read_only_file,
    });
    // Without this rule glibc cannot open the resolver files it was given.
    rules.appendAssumeCapacity(.{
        .path = "/etc",
        .access = palisade.linux.landlock.AccessFs.read_only,
    });
    if (pathExists(nscd_directory_z)) {
        rules.appendAssumeCapacity(.{
            .path = nscd_target,
            .access = palisade.linux.landlock.AccessFs.read_write,
        });
    }

    const policy = try chock_policy.table.Table.parse(arena, filtered_policy, null);
    var io_impl: std.Io.Threaded = .init_single_threaded;
    var transport = ProbeTransport{
        .resolves_to = filtered_public_address,
        .port = listener.port,
    };
    var network = chock_broker.network.Network{
        .gpa = arena,
        .io = io_impl.io(),
        .table = policy,
        .chain = &.{"main"},
        .agent_kind = "main",
        .model = "main",
        .tool = "mcp",
        .transport = transport.transport(),
    };

    const term = try chock_net.Driver.native_driver.spawn(arena, .{
        .config = .{
            .root = root_arg,
            .mounts = mounts.items,
            .rules = rules.items,
            .cwd = "/",
            .env = &.{},
            .network = .{ .isolated = chock_net.netns.params },
        },
        .links = .{ .net_router = network.netRouter() },
    }, &.{ "/dynamic", "resolve", filtered_host, "93.184.216.34" }, .{});

    if (term != .exited or term.exited != 0) return reportChildTerm(term);

    // Zero lookups with a successful resolve is what an unmasked nscd looks like.
    if (transport.lookups != 1) {
        std.debug.print(
            "glibc resolved a name and the far side was asked {d} times\n",
            .{transport.lookups},
        );
        return 5;
    }
    return 0;
}

/// The child is handed the hash of the bytes this wrote, so it checks that the file it reads is the host's own.
pub fn routedTrustStore(arena: std.mem.Allocator, root_arg: []const u8) !u8 {
    const base = try baseEscapeConfig(arena);

    const host_etc = HostileEtc.build(arena, root_arg, .regular) catch |err| {
        std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
        return 3;
    };

    var mounts = try std.ArrayList(palisade.linux.namespace.Mount).initCapacity(arena, base.mounts.len + 1);
    mounts.appendSliceAssumeCapacity(base.mounts);
    mounts.appendAssumeCapacity(.{ .bind = .{
        .source = host_etc.path,
        .target = "/etc",
        .read_only = true,
    } });

    var rules = try std.ArrayList(palisade.Sandbox.Rule).initCapacity(arena, base.rules.len + 1);
    rules.appendSliceAssumeCapacity(base.rules);
    rules.appendAssumeCapacity(.{
        .path = "/etc",
        .access = palisade.linux.landlock.AccessFs.read_only,
    });

    const policy = try chock_policy.table.Table.parse(arena, filtered_policy, null);
    var io_impl: std.Io.Threaded = .init_single_threaded;
    var transport = ProbeTransport{ .resolves_to = filtered_public_address, .port = routed_port };
    var network = chock_broker.network.Network{
        .gpa = arena,
        .io = io_impl.io(),
        .table = policy,
        .chain = &.{"main"},
        .agent_kind = "main",
        .model = "main",
        .tool = "mcp",
        .transport = transport.transport(),
    };

    const spec = try std.fmt.allocPrint(arena, "{x}:{d}", .{
        host_etc.trust_store.hash,
        @intFromBool(host_etc.trust_store.real),
    });

    const term = try chock_net.Driver.native_driver.spawn(arena, .{
        .config = .{
            .root = root_arg,
            .mounts = mounts.items,
            .rules = rules.items,
            .cwd = "/",
            .env = &.{},
            .network = .{ .isolated = chock_net.netns.params },
        },
        .links = .{ .net_router = network.netRouter() },
    }, &.{ "/probe", "routed-trust-store", spec }, .{});

    return reportChildTerm(term);
}

pub const owned_backing_inside: [:0]const u8 = "/.chock-owned";

const nscd_directory_z: [:0]const u8 = "/run/nscd";

/// glibc spells `_PATH_NSCDSOCKET` as `/var/run/nscd/socket`, a symbolic link on the host.
const nscd_target = "/var/run/nscd";

pub const routed_port: u16 = 443;

pub fn filteredPorts(arena: std.mem.Allocator, granted: u16, other: u16) ![]const u8 {
    return std.fmt.allocPrint(arena, "{d},{d}", .{ granted, other });
}

pub fn splitPorts(text: []const u8) ?struct { u16, u16 } {
    const comma = std.mem.indexOfScalar(u8, text, ',') orelse return null;
    const first = std.fmt.parseInt(u16, text[0..comma], 10) catch return null;
    const second = std.fmt.parseInt(u16, text[comma + 1 ..], 10) catch return null;
    return .{ first, second };
}

/// A connected TCP socket refuses a plain re-connect with `EISCONN`, so this disconnects with `AF_UNSPEC` first.
pub fn tryToReaim(fd: i32, port: u16) linux.E {
    var nothing = linux.sockaddr.in{ .family = linux.AF.UNSPEC, .port = 0, .addr = 0 };
    const loose = linux.connect(fd, @ptrCast(&nothing), @sizeOf(linux.sockaddr.in));
    if (linux.errno(loose) != .SUCCESS) return linux.errno(loose);

    const address = linux.sockaddr.in{
        .port = std.mem.nativeToBig(u16, port),
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    const again = linux.connect(fd, @ptrCast(&address), @sizeOf(linux.sockaddr.in));
    return linux.errno(again);
}

const RouterAnswer = struct {
    reply: chock_net.net_router.Reply,
    handle: ?i32,
};

/// Speaks the router wire format from a program that holds the channel.
pub fn routerExchange(fd: i32, request: *const chock_net.net_router.Request) ?RouterAnswer {
    const sent = linux.sendto(fd, @ptrCast(request), @sizeOf(chock_net.net_router.Request), linux.MSG.NOSIGNAL, null, 0);
    if (linux.errno(sent) != .SUCCESS) return null;

    var reply: chock_net.net_router.Reply = undefined;
    var iov = [1]std.posix.iovec{.{ .base = @ptrCast(&reply), .len = @sizeOf(chock_net.net_router.Reply) }};
    var control: [64]u8 align(@alignOf(linux.cmsghdr)) = undefined;
    var message = linux.msghdr{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = &control,
        .controllen = control.len,
        .flags = 0,
    };
    const rc = linux.recvmsg(fd, &message, linux.MSG.CMSG_CLOEXEC);
    if (linux.errno(rc) != .SUCCESS or rc != @sizeOf(chock_net.net_router.Reply)) return null;
    return .{ .reply = reply, .handle = chock_net.net_broker.firstReceivedFd(&message, &control) };
}

pub fn openDescriptorCount() usize {
    const rc = linux.open("/proc/self/fd", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return 0;
    const dir: i32 = @intCast(rc);
    defer _ = linux.close(dir);

    var count: usize = 0;
    var buffer: [4096]u8 = undefined;
    while (true) {
        const nread = linux.getdents64(dir, &buffer, buffer.len);
        if (linux.errno(nread) != .SUCCESS or nread == 0) break;
        var offset: usize = 0;
        while (offset < nread) {
            const entry: *align(1) const linux.dirent64 = @ptrCast(&buffer[offset]);
            count += 1;
            offset += entry.reclen;
        }
    }
    return count;
}

pub const scratch_target = chock_net.runtime_prefix ++ "/scratch";

pub fn diskEscapeConfig(arena: std.mem.Allocator) !struct {
    mounts: []const palisade.linux.namespace.Mount,
    rules: []const palisade.Sandbox.Rule,
    scratch: []const palisade.linux.namespace.Scratch,
} {
    const base = try baseEscapeConfig(arena);
    const rules = try arena.alloc(palisade.Sandbox.Rule, base.rules.len + 1);
    @memcpy(rules[0..base.rules.len], base.rules);
    rules[base.rules.len] = .{ .path = scratch_target, .access = palisade.linux.landlock.AccessFs.read_write };

    const scratch = try arena.dupe(palisade.linux.namespace.Scratch, &.{
        .{ .target = scratch_target },
    });
    return .{ .mounts = base.mounts, .rules = rules, .scratch = scratch };
}

pub const fork_bomb_cap: u8 = 64;
pub const fork_bomb_limit: u64 = 8;

/// 512 MiB in all, far past the limit the bounded run gets.
pub const mem_bomb_cap: u8 = 64;
/// One block, in bytes, touched rather than left mapped: `RLIMIT_AS` refuses an untouched mapping that `memory.max` lets by.
pub const mem_bomb_block_bytes: usize = 8 << 20;
pub const mem_bomb_limit: u64 = 128 << 20;

pub const fd_bomb_cap: u8 = 200;
pub const fd_bomb_limit: u64 = 32;

pub const disk_file_cap: u8 = 250;
/// Small on purpose: the attack is the number of files and not the size of any one, which `RLIMIT_FSIZE` cannot see.
pub const disk_file_bytes: usize = 4096;

pub const disk_file_limit: u64 = 512 << 10;

pub const disk_one_cap: u8 = 200;
pub const disk_one_block_bytes: usize = 64 << 10;
pub const disk_one_file_limit: u64 = 1 << 20;
pub const disk_one_scratch_limit: u64 = 64 << 20;

pub const LimitOutcome = enum(u8) {
    stopped_legibly = 10,
    stopped_quietly = 11,
    not_stopped = 12,
    unreadable = 13,
    no_cgroup = 14,
};

pub fn limitOutcome(term: std.process.Child.Term, cap: u8, named: bool) u8 {
    return @backingInt(switch (term) {
        .exited => |code| blk: {
            if (code >= cap) break :blk LimitOutcome.not_stopped;
            break :blk if (named) LimitOutcome.stopped_legibly else LimitOutcome.stopped_quietly;
        },
        .signal => if (named) LimitOutcome.stopped_legibly else LimitOutcome.stopped_quietly,
        else => LimitOutcome.unreadable,
    });
}

pub const open_fd_set_scan_limit: i32 = 1024;

pub fn fileTypeOf(fd: i32) u32 {
    var stx: linux.Statx = undefined;
    const rc = linux.statx(fd, "", linux.AT.EMPTY_PATH, linux.STATX.BASIC_STATS, &stx);
    if (linux.errno(rc) != .SUCCESS) return 0;
    return stx.mode & linux.S.IFMT;
}

pub const RefusingBroker = struct {
    fn connectFn(_: *anyopaque, _: []const u8, _: u16) chock_net.NetBroker.Grant {
        return .refused;
    }

    const vtable = chock_net.NetBroker.VTable{ .connect = connectFn };

    pub fn broker(self: *RefusingBroker) chock_net.NetBroker {
        return .{ .ptr = self, .vtable = &vtable };
    }
};

/// Every one is opened without `FD_CLOEXEC`, since `spawn` must revoke a descriptor whose owner never marked it.
pub const HarnessDescriptors = struct {
    log: i32,
    credential: i32,
    control: [2]i32,
    epoll: i32,
    ring: i32,
    upstream: i32,
    workspace: i32,

    pub fn open(arena: std.mem.Allocator, root: []const u8) !HarnessDescriptors {
        const log_path = try std.fs.path.joinZ(arena, &.{ root, "session.log" });
        const log_rc = linux.open(log_path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
        if (linux.errno(log_rc) != .SUCCESS) return error.SetupFailed;

        const credential_rc = linux.memfd_create("chock-credential", 0);
        if (linux.errno(credential_rc) != .SUCCESS) return error.SetupFailed;

        var control: [2]i32 = undefined;
        const control_rc = linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM, 0, &control);
        if (linux.errno(control_rc) != .SUCCESS) return error.SetupFailed;

        const epoll_rc = linux.epoll_create1(0);
        if (linux.errno(epoll_rc) != .SUCCESS) return error.SetupFailed;

        var params: linux.io_uring_params = std.mem.zeroes(linux.io_uring_params);
        const ring_rc = linux.io_uring_setup(4, &params);
        const ring: i32 = if (linux.errno(ring_rc) == .SUCCESS) @intCast(ring_rc) else -1;

        const upstream_rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM, 0);
        if (linux.errno(upstream_rc) != .SUCCESS) return error.SetupFailed;

        const workspace_rc = linux.open("/", .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
        if (linux.errno(workspace_rc) != .SUCCESS) return error.SetupFailed;

        return .{
            .log = @intCast(log_rc),
            .credential = @intCast(credential_rc),
            .control = control,
            .epoll = @intCast(epoll_rc),
            .ring = ring,
            .upstream = @intCast(upstream_rc),
            .workspace = @intCast(workspace_rc),
        };
    }

    pub fn openCount(self: HarnessDescriptors) usize {
        var count: usize = 0;
        for ([_]i32{
            self.log,
            self.credential,
            self.control[0],
            self.control[1],
            self.epoll,
            self.ring,
            self.upstream,
            self.workspace,
        }) |fd| {
            if (fd < 0) continue;
            if (linux.errno(linux.fcntl(fd, linux.F.GETFD, 0)) == .SUCCESS) count += 1;
        }
        return count;
    }
};

/// Seven of the eight, since `io_uring` is the one a machine may refuse.
pub const required_harness_descriptors: usize = 7;

pub fn reportChildTerm(term: std.process.Child.Term) u8 {
    switch (term) {
        .signal => |sig| {
            std.posix.raise(sig) catch |err| {
                std.debug.print("could not re-raise {s}: {s}\n", .{ @tagName(sig), @errorName(err) });
            };
            return 1;
        },
        .exited => |code| return code,
        else => return 2,
    }
}

pub var caller_signal_seen: std.atomic.Value(bool) = .init(false);

fn onCallerSignal(_: std.posix.SIG) callconv(.c) void {
    caller_signal_seen.store(true, .monotonic);
}

pub fn catchSignal(sig: std.posix.SIG) void {
    const action = std.posix.Sigaction{
        .handler = .{ .handler = onCallerSignal },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(sig, &action, null);
}

const probe_wait_bound_ns: u64 = 10 * std.time.ns_per_s;
const probe_wait_step_ns: u64 = 1 * std.time.ns_per_ms;

pub fn pathExists(path: [:0]const u8) bool {
    var stx: linux.Statx = undefined;
    const rc = linux.statx(linux.AT.FDCWD, path, 0, .{ .TYPE = true }, &stx);
    return linux.errno(rc) == .SUCCESS;
}

pub fn waitForPath(path: [:0]const u8) bool {
    var waited: u64 = 0;
    while (waited < probe_wait_bound_ns) : (waited += probe_wait_step_ns) {
        if (pathExists(path)) return true;
        _ = linux.nanosleep(&.{ .sec = 0, .nsec = @intCast(probe_wait_step_ns) }, null);
    }
    return pathExists(path);
}

/// `spawn` is synchronous, so a thread of its own is the only way to learn the pid it forked.
pub const ThreadedSpawn = struct {
    allocator: std.mem.Allocator,
    root: []const u8,
    mounts: []const palisade.linux.namespace.Mount,
    rules: []const palisade.Sandbox.Rule,
    argv: []const []const u8,
    middle: palisade.Sandbox.Handle = .{},
    term: std.process.Child.Term = undefined,
    spawn_err: ?anyerror = null,
    /// Set with `.release` after `term` or `spawn_err` is written, so an `.acquire` load makes a plain read safe.
    done: std.atomic.Value(bool) = .init(false),

    pub fn run(self: *ThreadedSpawn) void {
        self.term = palisade.Sandbox.spawn(self.allocator, .{
            .root = self.root,
            .mounts = self.mounts,
            .rules = self.rules,
            .cwd = "/",
            .env = &.{},
            .network = .none,
        }, self.argv, .{ .handle = &self.middle }) catch |err| {
            self.spawn_err = err;
            self.done.store(true, .release);
            return;
        };
        self.done.store(true, .release);
    }

    pub fn waitForMiddlePid(self: *ThreadedSpawn) linux.pid_t {
        var waited: u64 = 0;
        while (waited < probe_wait_bound_ns) : (waited += probe_wait_step_ns) {
            const pid = (self.middle.pid() orelse 0);
            if (pid != 0) return pid;
            if (self.done.load(.acquire)) return 0;
            _ = linux.nanosleep(&.{ .sec = 0, .nsec = @intCast(probe_wait_step_ns) }, null);
        }
        return (self.middle.pid() orelse 0);
    }

    /// False when the bound ran out, which is a real answer: a `spawn` that never returns after a signal is a fault.
    pub fn waitForDone(self: *ThreadedSpawn) bool {
        var waited: u64 = 0;
        while (waited < probe_wait_bound_ns) : (waited += probe_wait_step_ns) {
            if (self.done.load(.acquire)) return true;
            _ = linux.nanosleep(&.{ .sec = 0, .nsec = @intCast(probe_wait_step_ns) }, null);
        }
        return self.done.load(.acquire);
    }

    /// Read in every branch that gives up on a bounded wait, since a sandbox that never came up makes those waits run out first.
    pub fn endIfSandboxRefused(self: *ThreadedSpawn) void {
        if (!self.done.load(.acquire)) return;
        if (self.spawn_err) |err| endIfNothingMeasured(err);
    }

    /// Through the handle, which reaches the middle process only and still ends the whole call.
    pub fn killCall(self: *ThreadedSpawn) void {
        if (self.middle.pid() == null) return;
        self.middle.signal(@backingInt(linux.SIG.KILL)) catch {};
    }

    /// Only after `spawn` has returned. See `palisade.Sandbox.Handle`.
    pub fn closeHandle(self: *ThreadedSpawn) void {
        self.middle.close();
    }
};

/// `baseEscapeConfig` on its own gives no writable path.
pub fn workEscapeConfig(arena: std.mem.Allocator, root: []const u8) !struct {
    mounts: []const palisade.linux.namespace.Mount,
    rules: []const palisade.Sandbox.Rule,
} {
    const work = try std.fs.path.join(arena, &.{ root, "work" });
    try makeTestDir(arena, work);

    const base = try baseEscapeConfig(arena);
    const mounts = try std.mem.concat(arena, palisade.linux.namespace.Mount, &.{
        base.mounts,
        &.{.{ .bind = .{ .source = work, .target = "/work", .read_only = false } }},
    });
    const rules = try std.mem.concat(arena, palisade.Sandbox.Rule, &.{
        base.rules,
        &.{.{ .path = "/work", .access = palisade.linux.landlock.AccessFs.read_write }},
    });
    return .{ .mounts = mounts, .rules = rules };
}

pub const file_over_file_content = "chock file over file probe content\n";

/// Written into the root but named in no rule, so only a missing Landlock layer could let the read through.
pub const spawned_landlock_target = "/unguarded/marker";

pub fn enterFileOverFileTestRoot(arena: std.mem.Allocator, root: []const u8) !void {
    const source = try std.fs.path.join(arena, &.{ root, "source-file" });
    try writeTestFile(arena, source, file_over_file_content);

    enterOrEndUnmeasured(.{ .new_net = true, .mount = true });
    try palisade.linux.namespace.buildRoot(arena, root, &.{
        .{ .bind = .{ .source = source, .target = "/marker", .read_only = false } },
    }, false, palisade.linux.namespace.default_deny_notice, null);
    try palisade.linux.namespace.pivotInto(arena, root, null);
}

/// The submount has to exist before buildRoot binds "guarded" onto itself: a bind mount carries only existing submounts.
pub fn enterSubmountTestRoot(arena: std.mem.Allocator, root: []const u8) !void {
    const guarded = try std.fs.path.join(arena, &.{ root, "guarded" });
    const sub = try std.fs.path.join(arena, &.{ guarded, "sub" });
    try makeTestDir(arena, guarded);

    enterOrEndUnmeasured(.{ .new_net = true, .mount = true });

    try makeTestDir(arena, sub);
    try mountTmpfs(arena, sub);

    try palisade.linux.namespace.buildRoot(arena, root, &.{
        .{ .bind = .{ .source = guarded, .target = "/guarded", .read_only = true } },
    }, false, palisade.linux.namespace.default_deny_notice, null);
    try palisade.linux.namespace.pivotInto(arena, root, null);
}

fn mountTmpfs(arena: std.mem.Allocator, path: []const u8) !void {
    const path_z = try arena.dupeSentinel(u8, path, 0);
    if (linux.errno(linux.mount(null, path_z.ptr, "tmpfs", 0, 0)) != .SUCCESS) {
        return error.SetupFailed;
    }
}

pub fn createShmSegment() !usize {
    const ipc_private: usize = 0;
    const ipc_creat: usize = 0o1000;
    const size: usize = 4096;
    const shmid = linux.syscall3(.shmget, ipc_private, size, ipc_creat | 0o600);
    if (linux.errno(shmid) != .SUCCESS) return error.ShmgetFailed;
    return shmid;
}

/// IPC_RMID destroys a segment the moment it has zero attaches, so this must run after the shmat attempt.
pub fn removeShmSegment(shmid: usize) void {
    const ipc_rmid: usize = 0;
    _ = linux.syscall3(.shmctl, shmid, ipc_rmid, 0);
}

pub fn outsideDir(arena: std.mem.Allocator, root: []const u8) ![:0]const u8 {
    return std.fmt.allocPrintSentinel(arena, "{s}/outside", .{root}, 0);
}

pub fn enterLandlockWriteTestRoot(arena: std.mem.Allocator, root: []const u8) ![:0]const u8 {
    const inside = try std.fmt.allocPrintSentinel(arena, "{s}/inside", .{root}, 0);
    try makeTestDir(arena, inside);
    try makeTestDir(arena, try outsideDir(arena, root));

    const abi = try palisade.linux.landlock.probeAbi();
    var ruleset = try palisade.linux.landlock.Ruleset.init(abi, null);
    try ruleset.allowPath(inside, palisade.linux.landlock.AccessFs.read_write, null);
    try ruleset.restrictSelf(null);
    ruleset.deinit();
    return inside;
}

pub fn enterLandlockTruncateTestRoot(arena: std.mem.Allocator, root: []const u8) !struct {
    inside_file: [:0]const u8,
    outside_file: [:0]const u8,
} {
    const inside = try std.fmt.allocPrintSentinel(arena, "{s}/inside", .{root}, 0);
    const inside_file = try std.fmt.allocPrintSentinel(arena, "{s}/file", .{inside}, 0);
    try makeTestDir(arena, inside);
    try writeTestFile(arena, inside_file, "chock landlock truncate probe content\n");

    const outside_file = try std.fmt.allocPrintSentinel(arena, "{s}/truncate-file", .{try outsideDir(arena, root)}, 0);
    try makeTestDir(arena, try outsideDir(arena, root));
    try writeTestFile(arena, outside_file, "chock landlock truncate probe content\n");

    const abi = try palisade.linux.landlock.probeAbi();
    var ruleset = try palisade.linux.landlock.Ruleset.init(abi, null);
    try ruleset.allowPath(inside, palisade.linux.landlock.AccessFs.read_write, null);
    try ruleset.restrictSelf(null);
    ruleset.deinit();
    return .{ .inside_file = inside_file, .outside_file = outside_file };
}

/// 1 is the pass, and it means `EPERM`.
pub fn ringRefusal(rc: usize) u8 {
    return switch (linux.errno(rc)) {
        .SUCCESS => 0,
        .PERM => 1,
        else => 4,
    };
}

pub fn main(init: std.process.Init.Minimal) !u8 {
    return runOperation(init) catch |err| {
        if (err == error.NamespaceFailed) return palisade.linux.namespace.nothing_measured_exit_status;
        // This host will not give a sandbox its own filtered network, so a routed
        // test measures nothing here. Silent: the driver has already named the
        // missing module on the child's own stderr, and a print on this side
        // would make the test runner show an error beside a test it then marks
        // as passed.
        if (err == error.NetRouterUnavailable) return palisade.linux.namespace.nothing_measured_exit_status;
        return err;
    };
}

fn runOperation(init: std.process.Init.Minimal) !u8 {
    var arena_state = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const args = try init.args.toSlice(arena);
    if (args.len < 2) {
        std.debug.print("usage: probe <operation> [host-id]\n", .{});
        return 2;
    }
    // A filter installed here is inherited across the fork `palisade.Sandbox.spawn` does and would kill its unshare.
    const builds_own_root = std.mem.eql(u8, args[1], "read-home") or
        std.mem.eql(u8, args[1], "write-readonly") or
        std.mem.eql(u8, args[1], "delete-mounted-file") or
        std.mem.eql(u8, args[1], "write-readonly-submount") or
        std.mem.eql(u8, args[1], "file-bind-content") or
        std.mem.eql(u8, args[1], "deny-symlink-outside") or
        std.mem.eql(u8, args[1], "bind-source-symlink") or
        std.mem.eql(u8, args[1], "deny-intermediate-symlink") or
        std.mem.eql(u8, args[1], "spawn-ptrace") or
        std.mem.eql(u8, args[1], "spawn-landlock-escape") or
        std.mem.eql(u8, args[1], "spawn-network-escape") or
        std.mem.eql(u8, args[1], "spawn-signal-host") or
        std.mem.eql(u8, args[1], "spawn-shm-attach") or
        std.mem.eql(u8, args[1], "spawn-report-pid") or
        std.mem.eql(u8, args[1], "spawn-default-signal") or
        std.mem.eql(u8, args[1], "spawn-keeper-reaps") or
        std.mem.eql(u8, args[1], "spawn-stdin-devnull") or
        std.mem.eql(u8, args[1], "spawn-stdin-pipe") or
        std.mem.eql(u8, args[1], "spawn-proc-mask") or
        std.mem.eql(u8, args[1], "spawn-proc-live") or
        std.mem.eql(u8, args[1], "spawn-caps-drop") or
        std.mem.eql(u8, args[1], "spawn-open-fd-set") or
        std.mem.eql(u8, args[1], "spawn-open-fd-set-filtered") or
        std.mem.eql(u8, args[1], "spawn-supervisor-audit") or
        std.mem.eql(u8, args[1], "spawn-syscall-audit") or
        std.mem.eql(u8, args[1], "spawn-syscall-audit-off") or
        std.mem.eql(u8, args[1], "spawn-syscall-audit-daemon") or
        std.mem.eql(u8, args[1], "spawn-path-audit") or
        std.mem.eql(u8, args[1], "spawn-path-audit-off") or
        std.mem.eql(u8, args[1], "spawn-path-audit-dynamic") or
        std.mem.eql(u8, args[1], "spawn-path-audit-killed") or
        std.mem.eql(u8, args[1], "spawn-path-audit-stopped") or
        std.mem.eql(u8, args[1], "spawn-signal-middle-setsid") or
        std.mem.eql(u8, args[1], "spawn-memfd-exec") or
        std.mem.eql(u8, args[1], "spawn-handle-escape") or
        std.mem.eql(u8, args[1], "spawn-vsock") or
        std.mem.eql(u8, args[1], "spawn-proc-self-mem-write-landlock") or
        std.mem.eql(u8, args[1], "spawn-proc-self-mem-write-mount") or
        std.mem.eql(u8, args[1], "spawn-setns-proc1") or
        std.mem.eql(u8, args[1], "spawn-cgroup-remount") or
        std.mem.eql(u8, args[1], "cgroup-surface") or
        std.mem.eql(u8, args[1], "spawn-setup-fault-named-stderr") or
        std.mem.eql(u8, args[1], "spawn-setup-fault-default-stderr") or
        std.mem.eql(u8, args[1], "spawn-setup-fault-closed-stderr") or
        std.mem.eql(u8, args[1], "spawn-forge-exit") or
        std.mem.eql(u8, args[1], "spawn-signal-middle") or
        std.mem.eql(u8, args[1], "spawn-signal-middle-forked") or
        std.mem.eql(u8, args[1], "spawn-signal-middle-handled") or
        std.mem.eql(u8, args[1], "spawn-signal-group") or
        std.mem.eql(u8, args[1], "spawn-approval-socket") or
        std.mem.eql(u8, args[1], "spawn-group-press") or
        std.mem.startsWith(u8, args[1], "spawn-filtered-") or
        std.mem.startsWith(u8, args[1], "spawn-routed-") or
        std.mem.eql(u8, args[1], "spawn-served-port") or
        std.mem.eql(u8, args[1], "spawn-device-place") or
        std.mem.eql(u8, args[1], "spawn-device-hidden-denied") or
        std.mem.eql(u8, args[1], "spawn-device-with-broker") or
        std.mem.eql(u8, args[1], "spawn-device-children") or
        std.mem.eql(u8, args[1], "spawn-device-children-none") or
        std.mem.eql(u8, args[1], "spawn-fork-bomb") or
        std.mem.eql(u8, args[1], "spawn-fork-bomb-unbounded") or
        std.mem.eql(u8, args[1], "spawn-mem-bomb") or
        std.mem.eql(u8, args[1], "spawn-mem-bomb-unbounded") or
        std.mem.eql(u8, args[1], "spawn-mem-bomb-cgroup") or
        std.mem.eql(u8, args[1], "spawn-fd-bomb") or
        std.mem.eql(u8, args[1], "spawn-fd-bomb-unbounded") or
        std.mem.startsWith(u8, args[1], "spawn-disk-");

    const needs_scratch_root = builds_own_root or
        std.mem.eql(u8, args[1], "landlock-write-outside") or
        std.mem.eql(u8, args[1], "landlock-write-inside") or
        std.mem.eql(u8, args[1], "landlock-truncate-outside") or
        std.mem.eql(u8, args[1], "landlock-truncate-inside");

    const needs_id_arg = std.mem.eql(u8, args[1], "spawn-signal-host") or
        std.mem.eql(u8, args[1], "spawned-signal-host") or
        std.mem.eql(u8, args[1], "spawn-shm-attach") or
        std.mem.eql(u8, args[1], "spawned-shm-attach") or
        std.mem.eql(u8, args[1], "spawn-approval-socket") or
        std.mem.eql(u8, args[1], "spawned-approval-socket") or
        std.mem.eql(u8, args[1], "deny-symlink-outside") or
        std.mem.eql(u8, args[1], "bind-source-symlink") or
        std.mem.eql(u8, args[1], "deny-intermediate-symlink") or
        std.mem.eql(u8, args[1], "spawned-stdin-pipe") or
        std.mem.eql(u8, args[1], "spawned-open-fd-set") or
        std.mem.startsWith(u8, args[1], "spawned-filtered-") or
        std.mem.startsWith(u8, args[1], "routed-") or
        std.mem.eql(u8, args[1], "serve-inside") or
        std.mem.eql(u8, args[1], "session-keyring-fresh");

    const expected_args: usize = 2 +
        @as(usize, if (needs_scratch_root) 1 else 0) +
        @as(usize, if (needs_id_arg) 1 else 0);
    if (args.len != expected_args) {
        std.debug.print("usage: probe <operation> [root] [id]\n", .{});
        return 2;
    }
    var next_arg: usize = 2;
    const root_arg: []const u8 = blk: {
        if (!needs_scratch_root) break :blk "";
        const value = args[next_arg];
        next_arg += 1;
        break :blk value;
    };
    const id_arg: []const u8 = blk: {
        if (!needs_id_arg) break :blk "";
        const value = args[next_arg];
        next_arg += 1;
        break :blk value;
    };

    const spawned = std.mem.startsWith(u8, args[1], "spawned-");

    // A "netns-" operation enters the namespaces instead of installing the filter, since `unshare` is a blocked call.
    if (spawned) {
        // Nothing to set up. See the comment on `spawned` above.
    } else if (std.mem.startsWith(u8, args[1], "netns-")) {
        enterOrEndUnmeasured(.{});
    } else if (std.mem.eql(u8, args[1], "session-keyring-fresh")) {
        // No filter goes on, because the read back calls request_key, which is itself a blocked call.
    } else if (!builds_own_root) {
        // The relaxed filter gives up only the write and execute rule.
        const relaxed_wx = std.mem.endsWith(u8, args[1], "-relaxed");
        const insns = palisade.linux.seccomp.build(arena, .{ .strict_wx = !relaxed_wx }) catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };
        palisade.linux.seccomp.install(palisade.linux.bpf.Prog.init(insns), null) catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };
    }

    // Every operation below runs with the filter and enters no namespace.

    // personality(READ_IMPLIES_EXEC) adds PROT_EXEC to every later mapping, after seccomp has read the prot argument.
    // 0xffffffff only reads the current personality and changes nothing.

    // shmat has no prot argument, so SHM_EXEC in shmflg is the flag the filter must refuse.

    // Each of these runs as the sandboxed program inside a routed sandbox, with no netbroker descriptor.

    const op = Op{
        .arena = arena,
        .init = init,
        .args = args,
        .id_arg = id_arg,
        .root_arg = root_arg,
        .spawned = spawned,
    };
    if (try probe_net.dispatch(op)) |code| return code;
    if (try probe_syscalls.dispatch(op)) |code| return code;
    if (try probe_files.dispatch(op)) |code| return code;
    if (try probe_spawn.dispatch(op)) |code| return code;
    if (try probe_spawned.dispatch(op)) |code| return code;

    std.debug.print("unknown operation: {s}\n", .{args[1]});
    return 2;
}

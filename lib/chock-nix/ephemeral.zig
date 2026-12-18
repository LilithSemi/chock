//! The store a session owns. Inside the sandbox this directory is `/nix`, so
//! nix runs against it with its default settings and never sees the host's.

const std = @import("std");

const chock_net = @import("chock-net");
const palisade = @import("palisade");

const provision = @import("provision.zig");
const FakeRunner = @import("testing.zig").FakeRunner;

const testing = std.testing;

pub const CreateError = error{SessionGone} || std.Io.Dir.CreateDirPathError;

/// Every directory nix opens, named once so no caller joins these by hand.
pub const Layout = struct {
    session: []const u8,
    root: []const u8,
    store: []const u8,
    state: []const u8,
    db: []const u8,

    pub fn create(self: Layout, io: std.Io) CreateError!void {
        const cwd = std.Io.Dir.cwd();
        // Every directory below is made with its parents, so a session
        // directory that is gone would come back as an empty one that holds a
        // store no session owns.
        const session = cwd.statFile(io, self.session, .{}) catch return error.SessionGone;
        if (session.kind != .directory) return error.SessionGone;

        // Nix chowns a store directory it made itself, and that fails with
        // EINVAL where only one uid is mapped, so Chock makes them first.
        for ([_][]const u8{ self.root, self.store, self.state, self.db }) |one| try cwd.createDirPath(io, one);
    }
};

pub fn layoutFor(arena: std.mem.Allocator, session_dir: []const u8) std.mem.Allocator.Error!Layout {
    const root = try std.fs.path.join(arena, &.{ session_dir, "nix" });
    return .{
        .session = try arena.dupe(u8, session_dir),
        .root = root,
        .store = try std.fs.path.join(arena, &.{ root, "store" }),
        .state = try std.fs.path.join(arena, &.{ root, "var", "nix" }),
        .db = try std.fs.path.join(arena, &.{ root, "var", "nix", "db" }),
    };
}

pub const TransferError = error{RegistrationRefused} || provision.Error;

pub fn dumpArgv(
    arena: std.mem.Allocator,
    paths: []const []const u8,
) std.mem.Allocator.Error![]const []const u8 {
    const argv = try arena.alloc([]const u8, paths.len + 1);
    argv[0] = "--dump-db";
    @memcpy(argv[1..], paths);
    return argv;
}

pub fn loadArgv(arena: std.mem.Allocator) std.mem.Allocator.Error![]const []const u8 {
    const argv = try arena.alloc([]const u8, 1);
    argv[0] = "--load-db";
    return argv;
}

/// The session's own store, as nix names a store that is not the host's. Nix
/// looks under this root for `nix/store` and for the database beside it, which
/// is what `Layout` makes.
pub fn storeArg(arena: std.mem.Allocator, layout: Layout) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(arena, "local?root={s}", .{layout.session});
}

/// Asks the session's own store what one derivation built. A query reads the
/// database and writes nothing, so it needs no daemon and no build user.
pub fn outputsArgv(
    arena: std.mem.Allocator,
    layout: Layout,
    drv_path: []const u8,
) std.mem.Allocator.Error![]const []const u8 {
    const argv = try arena.alloc([]const u8, 6);
    argv[0] = "--store";
    argv[1] = try storeArg(arena, layout);
    argv[2] = "--query";
    argv[3] = "--outputs";
    argv[4] = "--";
    argv[5] = drv_path;
    return argv;
}

/// Asks the session's own store for everything the given paths need to run.
/// An output names its dependencies by store path, so the output alone cannot
/// run.
pub fn requisitesArgv(
    arena: std.mem.Allocator,
    layout: Layout,
    paths: []const []const u8,
) std.mem.Allocator.Error![]const []const u8 {
    const argv = try arena.alloc([]const u8, paths.len + 5);
    argv[0] = "--store";
    argv[1] = try storeArg(arena, layout);
    argv[2] = "--query";
    argv[3] = "--requisites";
    argv[4] = "--";
    @memcpy(argv[5..], paths);
    return argv;
}

/// Copies the registration of exactly `paths` into the session's database. It
/// reads the host's own database file and asks the host daemon for nothing.
pub fn transferRegistration(
    arena: std.mem.Allocator,
    io: std.Io,
    runner: provision.Runner,
    layout: Layout,
    paths: []const []const u8,
) TransferError!void {
    if (paths.len == 0) return;

    var dumped = try runner.runInvocation(arena, io, .{
        .program = .nix_store,
        .args = try dumpArgv(arena, paths),
    });
    defer dumped.deinit(arena);
    if (!dumped.succeeded()) return error.RegistrationRefused;

    var loaded = try runner.runInvocation(arena, io, .{
        .program = .nix_store,
        .args = try loadArgv(arena),
        .pins = &.{.{ .name = "NIX_STATE_DIR", .value = layout.state }},
        .stdin = dumped.stdout,
    });
    defer loaded.deinit(arena);
    if (!loaded.succeeded()) return error.RegistrationRefused;
}

/// Binds the session store at `/nix` and each closure path read only under it.
/// A path that is not there is left out: a bind that fails ends the call, and a
/// missing path can only make less available inside.
pub fn mountsFor(
    arena: std.mem.Allocator,
    io: std.Io,
    base: chock_net.Call,
    layout: Layout,
    closure: []const []const u8,
) std.mem.Allocator.Error!chock_net.Call {
    const held = try arena.alloc([]const u8, closure.len);
    var held_len: usize = 0;
    for (closure) |path| {
        _ = std.Io.Dir.cwd().statFile(io, path, .{}) catch continue;
        held[held_len] = path;
        held_len += 1;
    }

    const mounts = try arena.alloc(palisade.linux.namespace.Mount, base.config.mounts.len + held_len + 1);
    @memcpy(mounts[0..base.config.mounts.len], base.config.mounts);
    var next = base.config.mounts.len;
    mounts[next] = .{ .bind = .{ .source = layout.root, .target = "/nix", .read_only = false } };
    next += 1;
    // The closure comes after the store, because palisade binds in list order
    // and each of these goes on top of it. The read only flag is the whole
    // guard: a Landlock rule under a writable /nix cannot take write away.
    for (held[0..held_len]) |path| {
        mounts[next] = .{ .bind = .{ .source = path, .target = path, .read_only = true } };
        next += 1;
    }

    const rules = try arena.alloc(palisade.Sandbox.Rule, base.config.rules.len + 1);
    @memcpy(rules[0..base.config.rules.len], base.config.rules);
    rules[base.config.rules.len] = .{
        .path = "/nix",
        .access = palisade.linux.landlock.AccessFs.read_write,
    };

    var call = base;
    call.config.mounts = mounts;
    call.config.rules = rules;
    return call;
}

pub const Phase = enum { eval, bootstrap, build };

/// Where a phase's HOME points. The sandbox mounts a scratch directory here
/// for every phase.
pub const home = "/tmp";

/// The state directory as a phase sees it. The session's own `/nix` is bound
/// at `/nix`, so the host path of the same directory names nothing a phase
/// can reach.
pub const state_inside = "/nix/var/nix";

/// The settings one phase runs with. The build phase carries no substituter,
/// so a path it did not already have cannot arrive while the data is present.
pub fn environFor(
    arena: std.mem.Allocator,
    phase: Phase,
    daemon: bool,
) std.mem.Allocator.Error![]const provision.Variable {
    var config: std.ArrayList(u8) = .empty;
    try config.appendSlice(arena, "sandbox = true\n");
    // A phase reads none of the person's own nix configuration, so this one
    // goes back to the built in default, which gives the sandbox up when the
    // kernel refuses one. A build with no sandbox must fail instead.
    try config.appendSlice(arena, "sandbox-fallback = false\n");

    var vars: std.ArrayList(provision.Variable) = .empty;
    // Nix refuses to run at all when it cannot name a home directory, and a
    // phase has none of the person's own. The scratch directory every phase
    // gets is writable and goes away with the phase.
    try vars.append(arena, .{ .name = "HOME", .value = home });

    // The eval phase runs Chock and not nix, and the registration it makes
    // finds the store and the database at the places nix looks by default,
    // because the session's own `/nix` is bound there.
    if (phase == .eval) {
        try vars.append(arena, .{ .name = "NIX_CONFIG", .value = config.items });
        return vars.items;
    }

    if (!daemon) {
        try config.appendSlice(arena, "build-users-group =\n");
        // With no build users, nix drops supplementary groups with `setgroups`,
        // which a user namespace refuses.
        try config.appendSlice(arena, "require-drop-supplementary-groups = false\n");
    }
    // Nix reads NIX_CONFIG after every configuration file, so this one line
    // also clears what a file added with `extra-substituters`.
    if (phase == .build) try config.appendSlice(arena, "substituters =\n");

    try vars.append(arena, .{ .name = "NIX_STATE_DIR", .value = state_inside });
    try vars.append(arena, .{ .name = "NIX_CONFIG", .value = config.items });
    if (daemon) try vars.append(arena, .{ .name = "NIX_REMOTE", .value = "daemon" });
    return vars.items;
}

test "the layout names every directory nix needs, under the session" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const layout = try layoutFor(arena, "/sessions/01ABC.work");
    try testing.expectEqualStrings("/sessions/01ABC.work/nix", layout.root);
    try testing.expectEqualStrings("/sessions/01ABC.work/nix/store", layout.store);
    try testing.expectEqualStrings("/sessions/01ABC.work/nix/var/nix", layout.state);
    try testing.expectEqualStrings("/sessions/01ABC.work/nix/var/nix/db", layout.db);
}

test "create makes every directory under the session" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);

    const layout = try layoutFor(arena, buffer[0..len]);
    try layout.create(io);

    for ([_][]const u8{ layout.root, layout.store, layout.state, layout.db }) |one| {
        const stat = try std.Io.Dir.cwd().statFile(io, one, .{});
        try testing.expectEqual(std.Io.File.Kind.directory, stat.kind);
    }
}

test "create refuses a session directory that is gone or is a file" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);
    const session = buffer[0..len];

    const gone = try layoutFor(arena, try std.fs.path.join(arena, &.{ session, "vanished" }));
    try testing.expectError(error.SessionGone, gone.create(io));

    try tmp.dir.writeFile(io, .{ .sub_path = "occupied", .data = "" });
    const occupied = try layoutFor(arena, try std.fs.path.join(arena, &.{ session, "occupied" }));
    try testing.expectError(error.SessionGone, occupied.create(io));
}

test "create gives the real cause when a store directory cannot be made" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);

    // A file where `nix` belongs, so the fault is in the tree and not in the
    // session. The caller reports this errno, which one flat error would hide.
    try tmp.dir.writeFile(io, .{ .sub_path = "nix", .data = "" });
    const layout = try layoutFor(arena, buffer[0..len]);
    try testing.expectError(error.NotDir, layout.create(io));
}

test "the dump names exactly the closure, and the load is fed by stdin" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const paths = [_][]const u8{ "/nix/store/aaa-one", "/nix/store/bbb-two" };
    const dump = try dumpArgv(arena, &paths);
    try testing.expectEqualStrings("--dump-db", dump[0]);
    try testing.expectEqualStrings("/nix/store/aaa-one", dump[1]);
    try testing.expectEqualStrings("/nix/store/bbb-two", dump[2]);
    try testing.expectEqual(@as(usize, 3), dump.len);

    var fake = FakeRunner{ .gpa = gpa, .answers = &.{
        .{ .stdout = "the database dump" },
        .{},
    } };
    defer fake.deinit();

    const layout = try layoutFor(arena, "/sessions/01ABC.work");
    try transferRegistration(arena, io, fake.runner(), layout, &paths);

    try testing.expectEqual(@as(usize, 2), fake.seen.items.len);
    // Both halves run nix-store and neither runs nix, because the database
    // commands live only on that name.
    try testing.expectEqual(provision.Program.nix_store, fake.seen.items[0].program);
    try testing.expectEqual(provision.Program.nix_store, fake.seen.items[1].program);
    try testing.expectEqualStrings("", fake.seen.items[0].stdin);
    try testing.expectEqualStrings("the database dump", fake.seen.items[1].stdin);
    try testing.expectEqualStrings("--load-db", fake.seen.items[1].args[0]);
    try testing.expectEqual(@as(usize, 1), fake.seen.items[1].pins);
}

test "a query of what a build produced names the session's own store and never the host's" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const layout = try layoutFor(arena, "/sessions/01ABC.work");
    try testing.expectEqualStrings("local?root=/sessions/01ABC.work", try storeArg(arena, layout));

    const outputs = try outputsArgv(arena, layout, "/nix/store/aaa-p.drv");
    try testing.expectEqualStrings("--store", outputs[0]);
    try testing.expectEqualStrings("local?root=/sessions/01ABC.work", outputs[1]);
    try testing.expectEqualStrings("--query", outputs[2]);
    try testing.expectEqualStrings("--outputs", outputs[3]);
    try testing.expectEqualStrings("/nix/store/aaa-p.drv", outputs[5]);

    const paths = [_][]const u8{ "/nix/store/bbb-one", "/nix/store/ccc-two" };
    const requisites = try requisitesArgv(arena, layout, &paths);
    try testing.expectEqualStrings("--requisites", requisites[3]);
    try testing.expectEqualStrings("/nix/store/bbb-one", requisites[5]);
    try testing.expectEqualStrings("/nix/store/ccc-two", requisites[6]);
    try testing.expectEqual(@as(usize, 7), requisites.len);

    // The separator is there, because a store path may not be read as a flag.
    for ([_][]const []const u8{ outputs, requisites }) |argv| {
        try testing.expectEqualStrings("--", argv[4]);
    }
}

test "a dump the host refuses is a refusal and never an empty database" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var refusing = FakeRunner{ .gpa = gpa, .answers = &.{
        .{ .code = 1, .stderr = "error: path '/nix/store/aaa-one' is not valid" },
    } };
    defer refusing.deinit();

    const layout = try layoutFor(arena, "/sessions/01ABC.work");
    try testing.expectError(
        error.RegistrationRefused,
        transferRegistration(arena, io, refusing.runner(), layout, &.{"/nix/store/aaa-one"}),
    );
    // The load never ran, so nothing wrote a database that holds nothing.
    try testing.expectEqual(@as(usize, 1), refusing.calls);
}

test "an empty closure transfers nothing and runs no program" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var idle = FakeRunner{ .gpa = gpa, .answers = &.{} };
    defer idle.deinit();

    const layout = try layoutFor(arena, "/sessions/01ABC.work");
    try transferRegistration(arena, io, idle.runner(), layout, &.{});
    try testing.expectEqual(@as(usize, 0), idle.calls);
}

test "the session store is writable at /nix and the closure is read only under it" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);
    const layout = try layoutFor(arena, buffer[0..len]);
    try layout.create(io);

    // A real directory and a real file, because a closure holds both and only
    // a path that is there is bound.
    try tmp.dir.createDirPath(io, "closure-dir");
    try tmp.dir.writeFile(io, .{ .sub_path = "closure-file", .data = "x" });
    const dir_path = try std.fs.path.join(arena, &.{ buffer[0..len], "closure-dir" });
    const file_path = try std.fs.path.join(arena, &.{ buffer[0..len], "closure-file" });

    const base = chock_net.Call{ .config = .{
        .root = "/nowhere",
        .mounts = &.{.{ .bind = .{ .source = "/workspace", .target = "/workspace" } }},
        .rules = &.{.{ .path = "/workspace", .access = palisade.linux.landlock.AccessFs.read_write }},
        .cwd = "/",
        .env = &.{},
    } };

    const call = try mountsFor(arena, io, base, layout, &.{ dir_path, file_path });

    // What the caller already had stays, and ahead of the store.
    try testing.expectEqual(@as(usize, 4), call.config.mounts.len);
    try testing.expectEqualStrings("/workspace", call.config.mounts[0].bind.target);

    try testing.expectEqualStrings(layout.root, call.config.mounts[1].bind.source);
    try testing.expectEqualStrings("/nix", call.config.mounts[1].bind.target);
    try testing.expect(!call.config.mounts[1].bind.read_only);

    // Each closure path keeps its own name inside, and comes after the store,
    // or the store would cover it.
    try testing.expectEqualStrings(dir_path, call.config.mounts[2].bind.source);
    try testing.expectEqualStrings(dir_path, call.config.mounts[2].bind.target);
    try testing.expect(call.config.mounts[2].bind.read_only);
    try testing.expectEqualStrings(file_path, call.config.mounts[3].bind.source);
    try testing.expectEqualStrings(file_path, call.config.mounts[3].bind.target);
    try testing.expect(call.config.mounts[3].bind.read_only);

    // One rule for the store and nothing per path. A read only rule under a
    // writable /nix adds nothing, which was true on Landlock ABI 7.
    try testing.expectEqual(@as(usize, 2), call.config.rules.len);
    try testing.expectEqualStrings("/workspace", call.config.rules[0].path);
    try testing.expectEqualStrings("/nix", call.config.rules[1].path);
    try testing.expectEqual(
        palisade.linux.landlock.AccessFs.read_write,
        call.config.rules[1].access,
    );
}

test "a closure path the collector took is left out rather than ending the call" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buffer);
    const layout = try layoutFor(arena, buffer[0..len]);
    try layout.create(io);

    const base = chock_net.Call{ .config = .{
        .root = "/nowhere",
        .mounts = &.{},
        .rules = &.{},
        .cwd = "/",
        .env = &.{},
    } };
    const call = try mountsFor(arena, io, base, layout, &.{"/nix/store/gone-forever"});
    try testing.expectEqual(@as(usize, 1), call.config.mounts.len);
}

fn valueOf(vars: []const provision.Variable, name: []const u8) ?[]const u8 {
    for (vars) |one| if (std.mem.eql(u8, one.name, name)) return one.value;
    return null;
}

/// Whether `config` holds `name` as a whole setting line of its own, because
/// `substituters` is also the tail of `extra-substituters`.
fn setsLine(config: []const u8, line: []const u8) bool {
    var lines = std.mem.splitScalar(u8, config, '\n');
    while (lines.next()) |one| if (std.mem.eql(u8, one, line)) return true;
    return false;
}

test "the build phase names no substituter and no host daemon" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const layout = try layoutFor(arena, "/sessions/01ABC.work");
    const vars = try environFor(arena, .build, false);

    const config = valueOf(vars, "NIX_CONFIG").?;
    try testing.expect(setsLine(config, "substituters ="));
    try testing.expect(setsLine(config, "sandbox = true"));
    try testing.expect(setsLine(config, "build-users-group ="));
    try testing.expectEqualStrings(state_inside, valueOf(vars, "NIX_STATE_DIR").?);
    try testing.expectEqual(@as(?[]const u8, null), valueOf(vars, "NIX_REMOTE"));

    // No value names a path of the session as the host sees it. A phase
    // reaches the session's store at `/nix`, so a host path of the same
    // directory names nothing inside and a value that carries one is a leak.
    for (vars) |one| try testing.expect(std.mem.indexOf(u8, one.value, layout.session) == null);
}

test "the eval phase names no host daemon and no substituter" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const vars = try environFor(arena, .eval, false);

    try testing.expectEqual(@as(?[]const u8, null), valueOf(vars, "NIX_REMOTE"));
    try testing.expectEqual(@as(?[]const u8, null), valueOf(vars, "NIX_STATE_DIR"));
    try testing.expectEqualStrings(home, valueOf(vars, "HOME").?);

    const config = valueOf(vars, "NIX_CONFIG").?;
    try testing.expect(setsLine(config, "sandbox = true"));
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, config, "substituters"));

    for (vars) |one| try testing.expect(!std.mem.startsWith(u8, one.value, "/nix/"));
}

test "the bootstrap phase may substitute and the build phase may not" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const config = valueOf(try environFor(arena, .bootstrap, false), "NIX_CONFIG").?;
    try testing.expect(!setsLine(config, "substituters ="));
    // The inner sandbox is never given up to let a phase fetch.
    try testing.expect(setsLine(config, "sandbox = true"));
}

test "a daemon inside is reached by the session's own socket" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const layout = try layoutFor(arena, "/sessions/01ABC.work");
    const vars = try environFor(arena, .build, true);
    try testing.expectEqualStrings("daemon", valueOf(vars, "NIX_REMOTE").?);

    // With a daemon, builders come from its own user set, so the setting that
    // turns that set off is left out.
    const config = valueOf(vars, "NIX_CONFIG").?;
    try testing.expect(!setsLine(config, "build-users-group ="));
    try testing.expect(setsLine(config, "sandbox = true"));

    // The socket is the session's, which nix finds under NIX_STATE_DIR. A
    // phase reaches that directory at `/nix`, so a value that carries the host
    // path of the session is a leak.
    for (vars) |one| try testing.expect(std.mem.indexOf(u8, one.value, layout.session) == null);
}

test {
    // A function body is only checked where it is referenced, so a pub
    // function no caller has yet would never compile without this.
    testing.refAllDecls(@This());
}

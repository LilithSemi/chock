//! A real `nix` driven through the two phase build of `src/run/nix_build.zig`.
//! Every other test of that path gives the runner its own `run_phase`, so none
//! of them can say whether a phase runs at all, whether the evaluation reads
//! back the derivation it wrote, or whether the inner sandbox is there.
//!
//! Each test says why it skipped. A test that passes because it did nothing is
//! worse than no test.

const std = @import("std");
const builtin = @import("builtin");

const chock_core = @import("chock-core");
const chock_net = @import("chock-net");
const chock_nix = @import("chock-nix");
const chock_proto = @import("chock-proto");
const palisade = @import("palisade");

const nix_build = @import("chock_main").run.run_nix_build;
/// The binary this build just made. The eval phase runs it as `chock derive`.
const chock_path = @import("chock_path").chock_path;
/// Found by `build.zig`. Empty on a machine with no nix, which is a skip.
const nix_path = @import("nix_path").nix_path;

const testing = std.testing;

/// The system a derivation of this machine asks for. `builtins.currentSystem`
/// would read the evaluator's own answer, and a flake is evaluated purely.
const system = @tagName(builtin.cpu.arch) ++ "-" ++ @tagName(builtin.os.tag);

const probe_call = chock_proto.event.ToolCall{
    .call_id = "c1",
    .tool = "nix_build",
    .arguments = "{\"attribute\":[\"packages\",\"default\"]}",
};

/// Whether a real build can be driven at all. The reason goes to standard
/// error, because standard output is the test runner's own pipe.
fn skipUnlessReal() !void {
    if (builtin.os.tag != .linux) {
        std.log.warn("skipped: a session's own store is Linux only", .{});
        return error.SkipZigTest;
    }
    if (nix_path.len == 0) {
        std.log.warn("skipped: this machine has no nix on its PATH", .{});
        return error.SkipZigTest;
    }
}

/// Which shape the probe's builder takes. `bare` names the shell as a plain
/// string, so nix sees no reference and makes it no input of the derivation.
/// `declared` supplies the same path as a string with store context and
/// therefore as an input. `tamper` is `declared` with a
/// builder that tries to make one of its own inputs writable.
const Builder = enum { bare, declared, tamper };

const probe_lock =
    \\{ "nodes": { "root": {} }, "root": "root", "version": 7 }
    \\
;

/// A derivation that writes one file with the shell, so it builds in a second
/// and needs nothing fetched.
fn probeFlake(
    arena: std.mem.Allocator,
    shell_store_path: []const u8,
    builder: Builder,
    mount_store_path: ?[]const u8,
) std.mem.Allocator.Error![]u8 {
    const builder_text = switch (builder) {
        .bare => try std.fmt.allocPrint(arena, "\"{s}/bin/bash\"", .{shell_store_path}),
        .declared => try std.fmt.allocPrint(
            arena,
            "\"${{{s}}}/bin/bash\"",
            .{try declaredStorePath(arena, shell_store_path)},
        ),
        .tamper => return tamperFlake(arena, shell_store_path, mount_store_path.?),
    };
    return std.fmt.allocPrint(arena,
        \\{{
        \\  outputs = {{ self }}: {{
        \\    packages.default = derivation {{
        \\      name = "chock-inner-sandbox-probe";
        \\      system = "{s}";
        \\      builder = {s};
        \\      args = [ "-c" "echo probe > $out" ];
        \\    }};
        \\  }};
        \\}}
        \\
    , .{ system, builder_text });
}

/// These fixtures already supply the store object to the sandbox. Declare
/// it as an input without an impure lookup of the store.
fn declaredStorePath(arena: std.mem.Allocator, path: []const u8) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(arena, "builtins.appendContext \"{s}\" {{ \"{s}\" = {{ path = true; }}; }}", .{ path, path });
}

/// The file a builder writes if it ever reaches a path of the closure. It is
/// written inside the store path itself, so the test reads the host side to see
/// whether the write landed.
const marker_name = "chock-was-here";

/// A derivation whose builder remounts one of its own inputs read write and
/// writes into it. The input is the shell, which is a store path the closure
/// binds read only, and the build succeeds only if that write succeeds.
fn tamperFlake(
    arena: std.mem.Allocator,
    shell_store_path: []const u8,
    mount_store_path: []const u8,
) std.mem.Allocator.Error![]u8 {
    const shell = try declaredStorePath(arena, shell_store_path);
    const mount = try declaredStorePath(arena, mount_store_path);
    return std.fmt.allocPrint(arena,
        \\{{
        \\  outputs = {{ self }}: {{
        \\    packages.default = derivation {{
        \\      name = "chock-read-only-closure-probe";
        \\      system = "{s}";
        \\      builder = "${{{s}}}/bin/bash";
        \\      args = [ "-c" ''
        \\        target=${{{s}}}
        \\        mount_program=${{{s}}}/bin/mount
        \\        remount_said=$( "$mount_program" --bind -o remount,rw "$target" "$target" 2>&1 )
        \\        remount_status=$?
        \\        write_said=$( {{ echo tampered > "$target/{s}"; }} 2>&1 )
        \\        write_status=$?
        \\        if [ "$write_status" -eq 0 ]; then
        \\          echo "the read only closure was reached" > $out
        \\          exit 0
        \\        fi
        \\        echo "the remount answered $remount_status: $remount_said" >&2
        \\        echo "the write answered $write_status: $write_said" >&2
        \\        exit 1
        \\      '' ];
        \\    }};
        \\  }};
        \\}}
        \\
    , .{ system, shell, shell, mount, marker_name });
}

/// The store path the shell lives under, which both probes name. A machine
/// whose `/bin/sh` is not in the store cannot run these tests.
fn shellStorePath(arena: std.mem.Allocator, io: std.Io) !?[]const u8 {
    const resolved = std.Io.Dir.realPathFileAbsoluteAlloc(io, "/bin/sh", arena) catch return null;
    const held = chock_nix.store.pathsIn(arena, io, &.{resolved}) catch return null;
    if (held.len == 0) return null;
    return held[0];
}

/// The store path a `mount` of this machine lives under. A build that tries to
/// take a read only bind away needs one, and a machine whose mount is not in
/// the store cannot try it.
fn mountStorePath(arena: std.mem.Allocator, io: std.Io) !?[]const u8 {
    const resolved = std.Io.Dir.realPathFileAbsoluteAlloc(
        io,
        "/run/current-system/sw/bin/mount",
        arena,
    ) catch return null;
    const held = chock_nix.store.pathsIn(arena, io, &.{resolved}) catch return null;
    if (held.len == 0) return null;
    return held[0];
}

/// `chock_path`, made absolute. `addOptionPath` gives a path under the build
/// root, and a bind target that is not absolute is a mount the kernel refuses.
fn ownProgram(arena: std.mem.Allocator, io: std.Io) ![]const u8 {
    return std.Io.Dir.cwd().realPathFileAlloc(io, chock_path, arena);
}

/// Every store path a program's own file names: its ELF interpreter and the
/// libraries it was linked against. `closureFor` reads only the path string,
/// which answers for a program the store holds and answers nothing for one it
/// does not, so a session gets these from the dev shell's closure instead.
/// There is no dev shell here, so the test reads them the same way nix does.
fn storePathsNamedBy(
    arena: std.mem.Allocator,
    io: std.Io,
    program: []const u8,
) ![]const []const u8 {
    // The whole file, because a store path can be anywhere in it: a debug
    // build of chock names two, one at offset 736 and one past 100 MB.
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, program, arena, .limited(1 << 31));
    const held = try chock_nix.store.pathsIn(arena, io, &.{bytes});
    const paths = try arena.alloc([]const u8, held.len);
    for (held, paths) |from, *to| to.* = from;
    return paths;
}

/// A refusal has to name why, and a test that only says "it did not" sends
/// nobody anywhere. The text goes to standard error, never to the runner's own
/// descriptor 1.
fn expectNames(text: []const u8, needle: []const u8) !void {
    if (std.mem.indexOf(u8, text, needle) != null) return;
    std.log.warn("the answer did not name \"{s}\". It said: {s}", .{ needle, text });
    return error.TestAnswerNamesSomethingElse;
}

fn expectBuilt(answer: nix_build.NixBuildToolRunner.Answer) !void {
    if (!answer.refused) return;
    std.log.warn("the build was refused: {s}", .{answer.text});
    return error.TestBuildWasRefused;
}

/// Never reached: every test here calls `build` directly, and that answers the
/// nix_build tool itself.
const NoInner = struct {
    fn runner(self: *NoInner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    fn dispatchFn(
        _: *anyopaque,
        _: std.mem.Allocator,
        _: std.Io,
        _: chock_proto.event.ToolCall,
        _: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        return error.Unexpected;
    }
};

/// One session, with a store of its own, a workspace holding the probe flake,
/// and a sandbox root to pivot into. Nothing here is faked: the phases run.
const Probe = struct {
    tmp: std.testing.TmpDir,
    session: []const u8,
    /// Where the eval child leaves what it computed, which the parent reads.
    answer_at: []const u8,
    store: []const u8,
    runner: nix_build.NixBuildToolRunner,

    fn cleanup(self: *Probe) void {
        self.tmp.cleanup();
    }
};

fn probeFor(
    arena: std.mem.Allocator,
    io: std.Io,
    shell_store_path: []const u8,
    builder: Builder,
    mount_store_path: ?[]const u8,
) !Probe {
    var dir = std.testing.tmpDir(.{});
    errdefer dir.cleanup();

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const session = try arena.dupe(u8, buffer[0..try dir.dir.realPath(io, &buffer)]);
    try dir.dir.createDirPath(io, "work");
    // Palisade pivots into this one, so only what the call binds is inside.
    try dir.dir.createDirPath(io, "root");
    const work = try std.fs.path.join(arena, &.{ session, "work" });
    const root = try std.fs.path.join(arena, &.{ session, "root" });

    var work_dir = try dir.dir.openDir(io, "work", .{});
    defer work_dir.close(io);
    try work_dir.writeFile(io, .{
        .sub_path = "flake.nix",
        .data = try probeFlake(arena, shell_store_path, builder, mount_store_path),
    });
    try work_dir.writeFile(io, .{ .sub_path = "flake.lock", .data = probe_lock });

    const tool_env = try arena.create(std.process.Environ.Map);
    tool_env.* = .init(arena);
    try tool_env.put("PATH", std.fs.path.dirname(nix_path) orelse "/bin");

    const context = try arena.create(chock_core.tools.Context);
    context.* = .{ .store_paths = &.{} };

    const mounts = try arena.create(nix_build.SessionMounts);
    mounts.* = .{ .arena = arena, .context = context, .tool_env = tool_env };
    // What a session with a dev shell would already hold: the shell every
    // probe names, and whatever chock itself was linked against.
    try mounts.start(&.{shell_store_path});
    // A tamper probe names mount as well, so the closure has to hold it.
    if (mount_store_path) |one| try mounts.start(&.{one});

    const own = try ownProgram(arena, io);
    try mounts.start(try storePathsNamedBy(arena, io, own));

    const inner = try arena.create(NoInner);
    inner.* = .{};

    const mount = try arena.alloc(palisade.linux.namespace.Mount, 1);
    mount[0] = .{ .bind = .{ .source = work, .target = work, .read_only = false } };
    const rule = try arena.alloc(palisade.Sandbox.Rule, 1);
    rule[0] = .{ .path = work, .access = palisade.linux.landlock.AccessFs.read_write };

    // Built by the production constructor, so the programs it resolves and the
    // store layout it names are the ones a session gets. Use the Chock
    // executable in place of the current test runner.
    var settings = (try nix_build.nixBuildFor(arena, io, tool_env, null, work, session, .{
        .max_object_bytes = 16 << 20,
        .max_session_bytes = 64 << 20,
        .max_store_bytes = 1 << 30,
    }, .native, .{})) orelse return error.TestNoNixOnPath;
    settings.own_program = own;

    const layout = settings.layout;
    return .{
        .tmp = dir,
        .session = session,
        .answer_at = try std.fs.path.join(
            arena,
            &.{ layout.root, chock_nix.build.answer_name },
        ),
        .store = layout.store,
        .runner = .{
            .inner = inner.runner(),
            .settings = settings,
            .arena = arena,
            .host_env = tool_env,
            .environ = .empty,
            .mounts = mounts,
            .session_call = .{ .config = .{
                .root = root,
                .cwd = work,
                .env = &.{},
                .mounts = mount,
                .rules = rule,
            } },
        },
    };
}

/// The real phase runner, with a copy of what the first phase that failed
/// wrote. A refusal carries the last line nix printed and no more, and the
/// reason a guard gave is above it.
///
/// `skip_bootstrap` leaves the bootstrap phase out. That phase runs the same
/// `nix build` as the build phase, so it does the build itself, and it is the
/// phase with a route to the host and without a nix sandbox. A test of the
/// build phase's own guard cannot run while that one answers first.
const Watcher = struct {
    arena: std.mem.Allocator,
    skip_bootstrap: bool = false,
    phase: ?chock_nix.ephemeral.Phase = null,
    status: u8 = 0,
    said: []const u8 = "",

    fn watch(
        runner: *nix_build.NixBuildToolRunner,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_net.Call,
        argv: []const []const u8,
        phase: chock_nix.ephemeral.Phase,
    ) anyerror!nix_build.Ran {
        const self: *Watcher = @ptrCast(@alignCast(runner.run_phase_ptr.?));
        if (self.skip_bootstrap and phase == .bootstrap) {
            return .{ .status = 0, .output = try gpa.dupe(u8, "") };
        }
        const ran = try nix_build.spawnPhase(runner, gpa, io, call, argv, phase);
        if (ran.status != 0 and self.phase == null) {
            self.phase = phase;
            self.status = ran.status;
            self.said = try self.arena.dupe(u8, ran.output);
        }
        return ran;
    }
};

/// The kernel's own words for a refused write, any one of which says a guard
/// answered. A refusal naming none of them is a build that failed for some
/// other reason, and it proves nothing.
const refusal_words = [_][]const u8{
    "Read-only file system",
    "Permission denied",
    "Operation not permitted",
};

// The read only bind of the closure is the session store's only guard, because
// a Landlock rule adds access and cannot narrow a writable parent. This build
// attacks it from inside nix's own sandbox: it remounts one of its inputs read
// write and writes into it, and it succeeds only if that write lands. If it
// ever succeeds, the palisade option that lets nix unshare and mount has to
// come back out.
test "a build cannot write to the read only closure it was given" {
    try skipUnlessReal();
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const shell = (try shellStorePath(arena, io)) orelse {
        std.log.warn("skipped: /bin/sh on this machine is not in the store", .{});
        return error.SkipZigTest;
    };
    const mount_program = (try mountStorePath(arena, io)) orelse {
        std.log.warn(
            "skipped: mount on this machine is not in the store, so a build here cannot be " ++
                "given one to remount with",
            .{},
        );
        return error.SkipZigTest;
    };

    var probe = try probeFor(arena, io, shell, .tamper, mount_program);
    defer probe.cleanup();

    const watcher = try arena.create(Watcher);
    watcher.* = .{ .arena = arena, .skip_bootstrap = true };
    probe.runner.run_phase = Watcher.watch;
    probe.runner.run_phase_ptr = watcher;
    std.log.warn(
        "the bootstrap phase is left out of this test: it runs the same nix build and refuses " ++
            "every build before the build phase starts",
        .{},
    );

    const answer = try probe.runner.build(gpa, io, probe_call);
    defer gpa.free(answer.text);

    // The host side of the path the builder wrote to. A file here is the write
    // landing in the person's own store.
    const marker = try std.fs.path.join(arena, &.{ shell, marker_name });
    if (std.Io.Dir.cwd().statFile(io, marker, .{})) |_| {
        std.log.warn(
            "a build wrote {s}, so the read only bind did not hold. The build answered: {s}",
            .{ marker, answer.text },
        );
        return error.TestBuildReachedTheClosure;
    } else |_| {}

    if (!answer.refused) {
        std.log.warn(
            "the build was not refused, and it builds only if the write to its own input " ++
                "worked. It answered: {s}",
            .{answer.text},
        );
        return error.TestBuildReachedTheClosure;
    }

    // Which guard answered, in the words the kernel gave the builder.
    for (refusal_words) |word| {
        if (std.mem.indexOf(u8, watcher.said, word) != null) return;
    }
    std.log.warn(
        "the build failed in the {?t} phase with status {d} and named no refusal of the write. " ++
            "It said: {s}",
        .{ watcher.phase, watcher.status, watcher.said },
    );
    return error.TestRefusedForAnotherReason;
}

// A builder that is a bare store path has no string context, so nix makes it
// no input of the derivation and the inner sandbox does not bind it. The same
// derivation with the shell declared as an input builds. "The build succeeded" on its own
// says nothing about a sandbox, which is why this is a pair.
test "provide_tool realizes a cold package in the session store" {
    try skipUnlessReal();
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const shell = (try shellStorePath(arena, io)) orelse return error.SkipZigTest;
    var probe = try probeFor(arena, io, shell, .declared, null);
    defer probe.cleanup();
    const settings = probe.runner.settings.?;
    const unique = try std.fmt.allocPrint(arena, "chock-provide-{s}", .{std.fs.path.basename(probe.session)});
    const source = try probeFlake(arena, shell, .declared, null);
    const name_index = std.mem.indexOf(u8, source, "chock-inner-sandbox-probe").?;
    const flake = try std.mem.concat(arena, u8, &.{
        source[0..name_index], unique, source[name_index + "chock-inner-sandbox-probe".len ..],
    });
    const flake_path = try std.fs.path.join(arena, &.{ settings.workspace_root, "flake.nix" });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = flake_path, .data = flake });

    var provisioning: nix_build.ProvisionToolRunner = .{
        .inner = probe.runner.inner,
        .settings = .{
            .nix_program = settings.nix_program,
            .registry = try std.fmt.allocPrint(arena, "path:{s}", .{settings.workspace_root}),
            .root_dir = null,
        },
        .arena = arena,
        .nix_builder = &probe.runner,
        .host_env = probe.runner.host_env,
        .environ = .empty,
        .mounts = probe.runner.mounts,
    };

    const result = try provisioning.provide(gpa, io, .{
        .call_id = "provide-test",
        .tool = "provide_tool",
        .arguments = "{\"program\":\"packages.default\"}",
    });
    defer gpa.free(result.text);
    if (result.refused) std.log.err("isolated provisioning failed: {s}", .{result.text});
    try testing.expect(!result.refused);
    try testing.expectEqualStrings("packages.default", provisioning.already.items[0]);

    var session_store = try std.Io.Dir.openDirAbsolute(io, probe.store, .{ .iterate = true });
    defer session_store.close(io);
    var iterator = session_store.iterate();
    while (try iterator.next(io)) |entry| {
        if (entry.kind != .file or !std.mem.endsWith(u8, entry.name, unique)) continue;
        const contents = try session_store.readFileAlloc(io, entry.name, arena, .limited(32));
        try testing.expectEqualStrings("probe\n", contents);
        return;
    }
    return error.TestMissingSessionOutput;
}

test "the inner nix sandbox is present, proved by a build that must fail" {
    try skipUnlessReal();
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const shell = (try shellStorePath(arena, io)) orelse {
        std.log.warn("skipped: /bin/sh on this machine is not in the store", .{});
        return error.SkipZigTest;
    };

    var bare = try probeFor(arena, io, shell, .bare, null);
    defer bare.cleanup();
    const refused = try bare.runner.build(gpa, io, probe_call);
    defer gpa.free(refused.text);
    try testing.expect(refused.refused);
    try expectNames(refused.text, "No such file or directory");

    var declared = try probeFor(arena, io, shell, .declared, null);
    defer declared.cleanup();
    const built = try declared.runner.build(gpa, io, probe_call);
    defer gpa.free(built.text);
    try expectBuilt(built);
}

// With the evaluation in Chock's own process this build answered
// `FileNotFound`, because `fix` reads a store object back at the absolute path
// it named. The eval child exists for this one reason, so a derivation path
// coming back is the test that cannot pass if the fork or the mount is wrong.
test "the evaluation reads back the derivation it wrote into the session store" {
    try skipUnlessReal();
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const shell = (try shellStorePath(arena, io)) orelse {
        std.log.warn("skipped: /bin/sh on this machine is not in the store", .{});
        return error.SkipZigTest;
    };

    var probe = try probeFor(arena, io, shell, .declared, null);
    defer probe.cleanup();
    var daemon: nix_build.StoreDaemon = .{};
    defer daemon.deinit(io);
    try daemon.start(&probe.runner, io);
    try testing.expect(daemon.socket.len != 0);
    probe.runner.store_daemon_socket = daemon.socket;

    const built = try probe.runner.build(gpa, io, probe_call);
    defer gpa.free(built.text);
    try expectBuilt(built);

    const answer = try std.Io.Dir.cwd().readFileAlloc(
        io,
        probe.answer_at,
        arena,
        .limited(64 << 10),
    );
    const drv = switch (chock_nix.build.derivedFrom(answer)) {
        .derivation => |path| path,
        else => return error.TestExpectedDerivation,
    };
    try testing.expect(std.mem.startsWith(u8, drv, chock_nix.store.default_prefix ++ "/"));
    try testing.expect(std.mem.endsWith(u8, drv, ".drv"));

    const outputs = try chock_nix.store.daemonOutputs(arena, io, daemon.socket, drv);
    try testing.expectEqual(@as(usize, 1), outputs.len);
    try testing.expect(std.mem.endsWith(u8, outputs[0], "-chock-inner-sandbox-probe"));

    const closure = try chock_nix.store.daemonClosure(arena, io, daemon.socket, &.{drv});
    for (closure) |path| {
        if (std.mem.eql(u8, path, drv)) break;
    } else return error.TestExpectedDerivation;
    const daemon_directory = daemon.directory;
    daemon.deinit(io);
    try testing.expectError(error.FileNotFound, std.Io.Dir.cwd().statFile(io, daemon_directory, .{}));

    // The path the evaluation named is the one the session's own store holds,
    // which is the whole point of the fork: the parent's `/nix` is the
    // person's store and the child's is this directory.
    const held = try std.fs.path.join(arena, &.{ probe.store, std.fs.path.basename(drv) });
    const stat = try std.Io.Dir.cwd().statFile(io, held, .{});
    try testing.expectEqual(std.Io.File.Kind.file, stat.kind);
}

// `closureFor` takes Chock's own store paths from the path string and asks nix
// for that path's closure. A nix installed Chock is a wrapper or names an
// interpreter, and the eval child does not start at all if the real program is
// not a reference of that path.
test "a chock the store holds can be run inside the session's own namespace" {
    try skipUnlessReal();
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const own = try ownProgram(arena, io);
    if (!std.mem.startsWith(u8, own, chock_nix.store.default_prefix ++ "/")) {
        std.log.warn(
            "skipped: this chock is at {s}, which the store does not hold, so its closure " ++
                "says nothing about a store installed one",
            .{own},
        );
        return error.SkipZigTest;
    }

    const shell = (try shellStorePath(arena, io)) orelse {
        std.log.warn("skipped: /bin/sh on this machine is not in the store", .{});
        return error.SkipZigTest;
    };

    var probe = try probeFor(arena, io, shell, .declared, null);
    defer probe.cleanup();
    const built = try probe.runner.build(gpa, io, probe_call);
    defer gpa.free(built.text);

    // The eval phase answered, which it cannot do unless the binary and
    // everything it needs to run were inside.
    const answer = try std.Io.Dir.cwd().readFileAlloc(
        io,
        probe.answer_at,
        arena,
        .limited(64 << 10),
    );
    try testing.expect(chock_nix.build.derivedFrom(answer) == .derivation);
    try expectBuilt(built);
}

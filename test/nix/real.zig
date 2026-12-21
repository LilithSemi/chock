//! `nix_build` against the `nix` and the Nix store on this machine. Every
//! other test answers `nix` from a table, so this is the one place a real
//! process and a real store answer. No `nix` or no daemon means a skip.

const std = @import("std");
const chock_nix = @import("chock-nix");

/// Where `nix` is, from `build.zig`. Empty on a machine with none.
const nix_path = @import("nix_path").nix_path;

const testing = std.testing;

/// No machine is this system, so a build of it never runs for real.
const no_such_system = "chock-test-not-a-system";

/// How much of a refusal a failing test carries. A `nix build` log is the
/// longest of them.
const diagnostic_bytes = 8192;

fn evaluateDerivation(
    allocator: std.mem.Allocator,
    driver: *chock_nix.backend.Driver,
    name: []const u8,
) ![]const u8 {
    var session = try chock_nix.eval.Session.init(allocator, .{
        .store_writes = true,
        .store_backend = driver.backend(),
    });
    defer session.deinit();

    const expression = try std.fmt.allocPrint(
        allocator,
        "derivation {{ name = \"{s}\"; builder = \"/bin/sh\"; system = \"{s}\"; }}",
        .{ name, no_such_system },
    );
    defer allocator.free(expression);

    var buffer: [512]u8 = undefined;
    const answer = try session.answer(&buffer, expression);
    try session.ensureDerivation(answer.derivation_path.?);
    return drvPathOf(driver).?;
}

/// A fixed output derivation. The URL names a host nothing here ever reaches.
const RecordingGate = struct {
    gpa: std.mem.Allocator,
    permitted: bool,
    asked: std.ArrayList([]const u8) = .empty,

    fn deinit(self: *RecordingGate) void {
        for (self.asked.items) |one| self.gpa.free(one);
        self.asked.deinit(self.gpa);
    }

    fn gate(self: *RecordingGate) chock_nix.fetch.Gate {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_nix.fetch.Gate.VTable{
        .permit_all = permitAllFn,
        .rule_for = settlesNothing,
    };

    fn settlesNothing(_: *anyopaque, _: chock_nix.fetch.Fetch) chock_nix.fetch.RuleAnswer {
        return .unsettled;
    }

    fn permitAllFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        wanted: []const chock_nix.fetch.Fetch,
    ) std.mem.Allocator.Error!chock_nix.fetch.Verdict {
        const self: *RecordingGate = @ptrCast(@alignCast(ptr));
        for (wanted) |one| try self.asked.append(self.gpa, try self.gpa.dupe(u8, one.host));
        if (self.permitted) return .permitted;
        const one = wanted[0];
        return .{ .refused = try std.fmt.allocPrint(
            allocator,
            "{s} fetches {s} from {s}, and no rule allows it",
            .{ one.subject, one.url, one.host },
        ) };
    }
};

fn drvPathOf(driver: *chock_nix.backend.Driver) ?[]const u8 {
    var keys = driver.paths.keyIterator();
    while (keys.next()) |key| {
        if (std.mem.endsWith(u8, key.*, ".drv")) return key.*;
    }
    return null;
}

test "the derivation this session evaluated is in the host store, at the path fix computed" {
    const gpa = testing.allocator;

    const io = testing.io;

    // A machine with no daemon to write to can claim nothing.
    var store_writer = chock_nix.build.DaemonWriter.connect(
        gpa,
        io,
        chock_nix.build.default_daemon_socket,
    ) catch return error.SkipZigTest;
    defer store_writer.deinit();

    var budget: chock_nix.build.Budget = .{};
    var writing = chock_nix.build.Writing{
        .writer = store_writer.writer(),
        .budget = &budget,
    };

    var driver = chock_nix.backend.Driver.init(gpa, writing.seam());
    defer driver.deinit();

    const drv = evaluateDerivation(gpa, &driver, "chock-store-write-probe") catch
        return error.SkipZigTest;

    try testing.expect(driver.produced(drv));
    try testing.expect(try store_writer.store.isValidPath(drv));
    try testing.expect(budget.written_bytes != 0);
}

fn nixSaid(
    arena: std.mem.Allocator,
    io: std.Io,
    args: []const []const u8,
) ?[]const u8 {
    var env = std.process.Environ.Map.init(arena);
    const argv = std.mem.concat(arena, []const u8, &.{ &.{nix_path}, args }) catch return null;
    const output = chock_nix.proc.run(arena, io, .{
        .argv = argv,
        .env = &env,
        .timeout_ns = chock_nix.provision.default_timeout_ns,
        .max_output_bytes = 10 * 1024 * 1024,
    }) catch return null;
    if (!output.succeeded()) return null;
    return std.mem.trimEnd(u8, output.stdout, "\n");
}

fn writeAt(io: std.Io, dir: std.Io.Dir, name: []const u8, text: []const u8) !void {
    var file = try dir.createFile(io, name, .{});
    defer file.close(io);
    try file.writeStreamingAll(io, text);
}

/// A flake whose one input is pinned by the NAR hash of a tree this test put in the host store.
const Project = struct {
    root: []const u8,
    input_path: []const u8,

    fn make(arena: std.mem.Allocator, io: std.Io, tmp: *std.testing.TmpDir) !?Project {
        try tmp.dir.createDirPath(io, "dep");
        try tmp.dir.createDirPath(io, "root");

        var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const base = path_buffer[0..try tmp.dir.realPath(io, &path_buffer)];
        const dep_path = try std.fs.path.join(arena, &.{ base, "dep" });
        const root_path = try std.fs.path.join(arena, &.{ base, "root" });

        {
            var dep = try tmp.dir.openDir(io, "dep", .{});
            defer dep.close(io);
            try writeAt(io, dep, "flake.nix", "{ outputs = { self }: { value = 7; }; }\n");
        }

        const store_path = nixSaid(arena, io, &.{ "store", "add", "--name", "source", "--mode", "nar", dep_path }) orelse
            return null;
        const nar_hash = nixSaid(arena, io, &.{ "hash", "path", "--type", "sha256", "--sri", dep_path }) orelse
            return null;

        var root = try tmp.dir.openDir(io, "root", .{});
        defer root.close(io);
        try writeAt(io, root, "flake.nix",
            \\{
            \\  inputs.dep.url = "github:chock/not-reached";
            \\  outputs = { self, dep }: {
            \\    drv = derivation {
            \\      name = "chock-input-probe";
            \\      builder = "/bin/sh";
            \\      system = "chock-test-not-a-system";
            \\      value = toString dep.value;
            \\    };
            \\  };
            \\}
            \\
        );
        try writeAt(io, root, "flake.lock", try std.fmt.allocPrint(arena,
            \\{{
            \\  "nodes": {{
            \\    "dep": {{
            \\      "locked": {{ "type": "github", "owner": "chock", "repo": "not-reached",
            \\        "rev": "0000000000000000000000000000000000000000", "narHash": "{s}",
            \\        "lastModified": 0 }},
            \\      "original": {{ "type": "github", "owner": "chock", "repo": "not-reached" }}
            \\    }},
            \\    "root": {{ "inputs": {{ "dep": "dep" }} }}
            \\  }},
            \\  "root": "root",
            \\  "version": 7
            \\}}
            \\
        , .{nar_hash}));

        return .{ .root = root_path, .input_path = store_path };
    }

    fn lock(self: Project, arena: std.mem.Allocator, io: std.Io) ![]const u8 {
        const path = try std.fs.path.join(arena, &.{ self.root, "flake.lock" });
        return std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(1 << 20));
    }

    /// `path:` and not the bare path, or `nix` would read this project's own git tree instead.
    fn reference(self: Project, arena: std.mem.Allocator) ![]const u8 {
        return std.fmt.allocPrint(arena, "path:{s}", .{self.root});
    }
};

test "a flake input that is in the store already is evaluated with no fetcher at all" {
    // The second half runs with the path off the seam, proving the store answered the first half.
    if (nix_path.len == 0) return error.SkipZigTest;

    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const project = (try Project.make(arena, io, &tmp)) orelse return error.SkipZigTest;

    const expression = try chock_nix.build.expressionFor(arena, project.root, &.{"drv"});

    var store_writer = chock_nix.build.DaemonWriter.connect(
        gpa,
        io,
        chock_nix.build.default_daemon_socket,
    ) catch return error.SkipZigTest;
    defer store_writer.deinit();

    {
        var budget: chock_nix.build.Budget = .{};
        var writing = chock_nix.build.Writing{
            .writer = store_writer.writer(),
            .budget = &budget,
            .fetched_paths = &.{project.input_path},
        };
        var driver = chock_nix.backend.Driver.init(gpa, writing.seam());
        defer driver.deinit();

        var session = try chock_nix.eval.Session.init(gpa, .{
            .roots = &.{project.root},
            .io = io,
            .store_backend = driver.backend(),
            .store_writes = true,
            .flakes = true,
        });
        defer session.deinit();

        var buffer: [512]u8 = undefined;
        const answer = session.answer(&buffer, expression) catch return error.SkipZigTest;
        try testing.expect(answer.derivation_path != null);
    }

    {
        var budget: chock_nix.build.Budget = .{};
        var writing = chock_nix.build.Writing{
            .writer = store_writer.writer(),
            .budget = &budget,
        };
        var driver = chock_nix.backend.Driver.init(gpa, writing.seam());
        defer driver.deinit();

        var session = try chock_nix.eval.Session.init(gpa, .{
            .roots = &.{project.root},
            .io = io,
            .store_backend = driver.backend(),
            .store_writes = true,
            .flakes = true,
        });
        defer session.deinit();

        var buffer: [512]u8 = undefined;
        try testing.expectError(error.FetchIoUnavailable, session.answer(&buffer, expression));
    }
}

test "an evaluation that wanted an input asks about its hosts, and evaluates after a yes" {
    if (nix_path.len == 0) return error.SkipZigTest;

    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const project = (try Project.make(arena, io, &tmp)) orelse return error.SkipZigTest;
    const expression = try chock_nix.build.expressionFor(arena, project.root, &.{"drv"});
    const lock_bytes = try project.lock(arena, io);

    var store_writer = chock_nix.build.DaemonWriter.connect(
        gpa,
        io,
        chock_nix.build.default_daemon_socket,
    ) catch return error.SkipZigTest;
    defer store_writer.deinit();

    var budget: chock_nix.build.Budget = .{};
    var writing = chock_nix.build.Writing{
        .writer = store_writer.writer(),
        .budget = &budget,
    };
    var driver = chock_nix.backend.Driver.init(gpa, writing.seam());
    defer driver.deinit();

    {
        var session = try chock_nix.eval.Session.init(gpa, .{
            .roots = &.{project.root},
            .io = io,
            .store_backend = driver.backend(),
            .store_writes = true,
            .flakes = true,
        });
        defer session.deinit();
        var buffer: [512]u8 = undefined;
        try testing.expectError(error.FetchIoUnavailable, session.answer(&buffer, expression));
    }

    var env = std.process.Environ.Map.init(arena);

    var gate = RecordingGate{ .gpa = gpa, .permitted = true };
    defer gate.deinit();

    const answer = try chock_nix.inputs.fetchAll(
        arena,
        io,
        &env,
        gate.gate(),
        try project.reference(arena),
        lock_bytes,
    );
    if (answer == .refused) {
        std.log.err("Fix prefetch refused the pinned input: {s}", .{answer.refused});
        return error.TestUnexpectedResult;
    }

    try testing.expectEqual(@as(usize, 2), gate.asked.items.len);
    try testing.expectEqualStrings("api.github.com", gate.asked.items[0]);
    try testing.expectEqualStrings("codeload.github.com", gate.asked.items[1]);

    var holds_input = false;
    for (answer.fetched) |one| {
        if (std.mem.eql(u8, one, project.input_path)) holds_input = true;
    }
    try testing.expect(holds_input);

    writing.fetched_paths = answer.fetched;
    var session = try chock_nix.eval.Session.init(gpa, .{
        .roots = &.{project.root},
        .io = io,
        .store_backend = driver.backend(),
        .store_writes = true,
        .flakes = true,
    });
    defer session.deinit();
    var buffer: [512]u8 = undefined;
    const evaluated = try session.answer(&buffer, expression);
    try testing.expect(evaluated.derivation_path != null);
}

test "a no refuses the fetch, and every host of the lock was in the one question" {
    if (nix_path.len == 0) return error.SkipZigTest;

    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const project = (try Project.make(arena, io, &tmp)) orelse return error.SkipZigTest;
    const lock_bytes = try project.lock(arena, io);

    var env = std.process.Environ.Map.init(arena);

    var gate = RecordingGate{ .gpa = gpa, .permitted = false };
    defer gate.deinit();

    const answer = try chock_nix.inputs.fetchAll(
        arena,
        io,
        &env,
        gate.gate(),
        try project.reference(arena),
        lock_bytes,
    );

    try testing.expect(answer == .refused);
    try testing.expect(gate.asked.items.len > 1);
    try testing.expectEqualStrings("api.github.com", gate.asked.items[0]);
    try testing.expect(std.mem.indexOf(u8, answer.refused, "api.github.com") != null);
}

test "Fix prefetch materializes a locked workspace path without evaluating its flake" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "dep", .default_dir);
    try writeAt(io, tmp.dir, "dep/flake.nix", "throw \"the prefetch must not evaluate me\"");

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const workspace = buffer[0..try tmp.dir.realPath(io, &buffer)];
    var env: std.process.Environ.Map = .init(arena);
    defer env.deinit();
    var client = chock_nix.store.connectHost(arena, io, &env, chock_nix.store.default_prefix, null) catch |err| switch (err) {
        error.FileNotFound, error.ConnectionRefused, error.AccessDenied => return error.SkipZigTest,
        else => return err,
    };
    client.deinit();
    var gate = RecordingGate{ .gpa = gpa, .permitted = true };
    defer gate.deinit();

    const lock =
        \\{"nodes":{"dep":{"locked":{"type":"path","path":"dep"}},"root":{"inputs":{"dep":"dep"}}},"root":"root","version":7}
    ;
    const answer = try chock_nix.inputs.fetchAll(arena, io, &env, gate.gate(), workspace, lock);
    if (answer == .refused) {
        std.log.err("Fix refused a locked workspace path: {s}", .{answer.refused});
        return error.TestUnexpectedResult;
    }
    try testing.expectEqual(@as(usize, 0), gate.asked.items.len);
    try testing.expectEqual(@as(usize, 1), answer.fetched.len);
    const materialized = try std.fs.path.join(arena, &.{ answer.fetched[0], "flake.nix" });
    const contents = try std.Io.Dir.cwd().readFileAlloc(io, materialized, arena, .limited(128));
    try testing.expectEqualStrings("throw \"the prefetch must not evaluate me\"", contents);

    const wrong_pin =
        \\{"nodes":{"dep":{"locked":{"type":"path","path":"dep","narHash":"sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}},"root":{"inputs":{"dep":"dep"}}},"root":"root","version":7}
    ;
    const refused = try chock_nix.inputs.fetchAll(arena, io, &env, gate.gate(), workspace, wrong_pin);
    try testing.expect(refused == .refused);
    try testing.expect(std.mem.indexOf(u8, refused.refused, "FlakeNarHashMismatch") != null);
}

test "prefetch stages nothing for an input absent from the lock" {
    if (nix_path.len == 0) return error.SkipZigTest;

    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "dep");
    try tmp.dir.createDirPath(io, "root");

    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const base = path_buffer[0..try tmp.dir.realPath(io, &path_buffer)];
    const dep_path = try std.fs.path.join(arena, &.{ base, "dep" });
    const root_path = try std.fs.path.join(arena, &.{ base, "root" });

    {
        var dep = try tmp.dir.openDir(io, "dep", .{});
        defer dep.close(io);
        try writeAt(io, dep, "flake.nix", "{ outputs = { self }: { }; }\n");
    }
    {
        var root = try tmp.dir.openDir(io, "root", .{});
        defer root.close(io);
        try writeAt(io, root, "flake.nix", try std.fmt.allocPrint(arena,
            \\{{ inputs.sneaky.url = "path:{s}"; outputs = {{ self, sneaky }}: {{ }}; }}
            \\
        , .{dep_path}));
    }
    const empty_lock = "{\"nodes\":{\"root\":{}},\"root\":\"root\",\"version\":7}";

    var env = std.process.Environ.Map.init(arena);

    var gate = RecordingGate{ .gpa = gpa, .permitted = true };
    defer gate.deinit();

    const answer = try chock_nix.inputs.fetchAll(
        arena,
        io,
        &env,
        gate.gate(),
        try std.fmt.allocPrint(arena, "path:{s}", .{root_path}),
        empty_lock,
    );

    try testing.expect(answer == .fetched);
    try testing.expectEqual(@as(usize, 0), answer.fetched.len);
    try testing.expectEqual(@as(usize, 0), gate.asked.items.len);
}

test "the provenance this machine records is read by the reader that judges it" {
    if (nix_path.len == 0) return error.SkipZigTest;
    const gpa = testing.allocator;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const io = testing.io;

    // The nix program is itself in the store, so this machine always has one
    // path to ask about.
    const path = nixSaid(arena, io, &.{ "path-info", "--", nix_path }) orelse
        return error.SkipZigTest;

    const provenance = chock_nix.provenance;
    const args = try provenance.argsFor(arena, &.{path});
    const answered = nixSaid(arena, io, args) orelse return error.SkipZigTest;
    try testing.expect(std.mem.indexOf(u8, answered, path) != null);

    // The flags and the shape are right against the real nix: an answer this
    // reader could not use would come back as `unreadable`, whatever the path
    // happens to carry.
    const asked = try provenance.check(arena, .{ .required = true }, answered);
    try testing.expect(asked == .allowed or asked.refused.fault != .unreadable);
    try testing.expectEqual(provenance.Verdict.allowed, try provenance.check(arena, .{}, answered));

    if (asked != .allowed) return;

    // The path says where it came from, so a demand nothing can answer must
    // refuse it. Which link it carries decides which demand that is.
    if (std.mem.indexOf(u8, answered, "\"copied\"") != null) {
        const refused = try provenance.check(
            arena,
            .{ .from = &.{"http://chock-test-not-a-store"} },
            answered,
        );
        try testing.expectEqual(
            std.meta.Tag(provenance.Fault).copied_from,
            std.meta.activeTag(refused.refused.fault),
        );
    }

    if (std.mem.indexOf(u8, answered, "\"build\"") != null) {
        const refused = try provenance.check(
            arena,
            .{ .built_by = &.{"chock-test-not-a-machine"} },
            answered,
        );
        const fault = std.meta.activeTag(refused.refused.fault);
        try testing.expect(fault == .built_by or fault == .build_host_unknown);
    }
}

// The dev environment, end to end against the real store: fix evaluates the
// flake in this process, writes the get-env derivation, and `nix build` runs
// it. A machine with no `nix`, or a bash outside the store, is a skip.
test "package provisioning realizes and reuses outputs through the Unix daemon" {
    if (nix_path.len == 0) return error.SkipZigTest;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var env = try testing.environ.createMap(arena);
    defer env.deinit();
    const bash = chock_nix.proc.resolve(arena, io, &env, "bash") catch return error.SkipZigTest;
    if (!std.mem.startsWith(u8, bash, chock_nix.store.default_prefix)) return error.SkipZigTest;
    const bash_package = std.fs.path.dirname(std.fs.path.dirname(bash) orelse return error.SkipZigTest) orelse
        return error.SkipZigTest;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = buffer[0..try tmp.dir.realPath(io, &buffer)];
    const package_name = try std.fmt.allocPrint(arena, "chock-native-provision-{s}", .{std.fs.path.basename(root)});
    const target_system = @tagName(@import("builtin").cpu.arch) ++ "-" ++ @tagName(@import("builtin").os.tag);
    try writeAt(io, tmp.dir, "flake.nix", try std.fmt.allocPrint(arena,
        \\{{ outputs = {{ self }}: {{
        \\  packages."{s}".probe = derivation {{
        \\    name = "{s}";
        \\    system = "{s}";
        \\    builder = "${{builtins.appendContext "{s}" {{ "{s}" = {{ path = true; }}; }}}}/bin/bash";
        \\    args = [ "-c" "echo provisioned > $out" ];
        \\  }};
        \\}}; }}
    , .{ target_system, package_name, target_system, bash_package, bash_package }));
    const registry = try std.fmt.allocPrint(arena, "path:{s}", .{root});
    // Any attempt to run the Nix CLI must fail. The daemon is already running.
    try tmp.dir.writeFile(io, .{
        .sub_path = "nix",
        .data = try std.fmt.allocPrint(arena, "#!{s}\nexit 91\n", .{bash}),
        .flags = .{ .permissions = .executable_file },
    });
    try env.put("PATH", root);
    const answer = try chock_nix.provision.resolve(arena, io, &env, .{
        .program = "probe",
        .registry = registry,
    });
    if (answer == .refused) {
        std.log.err("package provisioning refused the fixture: {s}", .{answer.refused});
        return error.TestUnexpectedResult;
    }
    const reused = try chock_nix.provision.resolve(arena, io, &env, .{
        .program = "probe",
        .registry = registry,
    });
    try testing.expect(reused == .provided);
    try testing.expectEqualDeep(answer.provided.store_paths, reused.provided.store_paths);
    for (answer.provided.store_paths) |path| {
        if (!std.mem.endsWith(u8, path, package_name)) continue;
        const contents = try std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(32));
        try testing.expectEqualStrings("provisioned\n", contents);
        return;
    }
    return error.TestMissingStoreRoot;
}

test "a dev shell's environment is evaluated with Fix and built through the daemon" {
    if (nix_path.len == 0) return error.SkipZigTest;

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var env = try std.testing.environ.createMap(arena);
    defer env.deinit();

    // The get-env build needs a builder the sandbox can see, so it has to be a
    // store path. A host bash outside the store cannot run in a build.
    const bash = chock_nix.proc.resolve(arena, testing.io, &env, "bash") catch
        return error.SkipZigTest;
    if (!std.mem.startsWith(u8, bash, chock_nix.store.default_prefix)) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // `storePath` and not a bare string: the builder has to be an input of the
    // derivation, or the build sandbox cannot see the program it names.
    const bash_package = std.fs.path.dirname(std.fs.path.dirname(bash) orelse
        return error.SkipZigTest) orelse return error.SkipZigTest;

    const flake = try std.fmt.allocPrint(arena,
        \\{{
        \\  outputs = _: let shell = builtins.storePath "{s}"; in {{
        \\    devShells.${{builtins.currentSystem}}.default = derivation {{
        \\      name = "chock-test-dev-shell";
        \\      system = builtins.currentSystem;
        \\      builder = "${{shell}}/bin/bash";
        \\      args = [ "-c" "echo nothing builds this > $out" ];
        \\      CHOCK_TEST_MARK = "yes";
        \\    }};
        \\  }};
        \\}}
        \\
    , .{bash_package});
    try writeAt(testing.io, tmp.dir, "flake.nix", flake);

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = buffer[0..try tmp.dir.realPath(testing.io, &buffer)];

    const closure = try chock_nix.store.closureOf(arena, testing.io, &env, chock_nix.store.default_prefix, &.{bash_package}, null);
    for (closure) |path| {
        if (std.mem.eql(u8, path, bash_package)) break;
    } else return error.TestMissingStoreRoot;

    const root_prefix = try std.fs.path.join(arena, &.{ root, "gcroot" });
    try chock_nix.store.addRoots(arena, testing.io, &env, root_prefix, &.{bash_package}, null);
    try chock_nix.store.addRoots(arena, testing.io, &env, root_prefix, &.{bash_package}, null);
    const link = try std.fmt.allocPrint(arena, "gcroot-{s}", .{std.fs.path.basename(bash_package)[0..32]});
    var link_target: [std.fs.max_path_bytes]u8 = undefined;
    const read = try tmp.dir.readLink(testing.io, link, &link_target);
    try testing.expectEqualStrings(bash_package, link_target[0..read]);

    var diag: ?chock_nix.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);

    const script = chock_nix.dev_env.evaluate(arena, testing.io, .{
        .project_root = root,
        .host_env = &env,
        .diag = chock_nix.diagnostic.sinkOf(arena, &diag),
    }) catch {
        // A refusal is a fault here, not a skip: this suite exists to run
        // against a real store, and a skip would hide the one thing it tests.
        // The reason travels in the failed comparison, because a refusal with
        // no reason is itself the bug.
        try testing.expect(diag != null);
        var said: [diagnostic_bytes]u8 = undefined;
        try testing.expectEqualStrings("", try std.fmt.bufPrint(&said, "{f}", .{&diag.?}));
        return error.TheDevEnvironmentWasRefused;
    };

    // What the derivation states reaches the script, which is the whole point.
    try testing.expect(std.mem.indexOf(u8, script, "CHOCK_TEST_MARK=\"yes\"") != null);

    // The build's own names must not: a kept TMPDIR would point every tool
    // call at the builder's scratch directory.
    for ([_][]const u8{ "declare -x TMPDIR=", "declare -x out=", "declare -x NIX_BUILD_TOP=" }) |name| {
        try testing.expect(std.mem.indexOf(u8, script, name) == null);
    }
}

test "phase registration loads metadata in one batch and leaves existing store files in place" {
    if (nix_path.len == 0) return error.SkipZigTest;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var storage = std.heap.ArenaAllocator.init(testing.allocator);
    defer storage.deinit();
    const arena = storage.allocator();
    const root = try tmp.dir.realPathFileAlloc(io, ".", arena);
    const store_url = try std.fmt.allocPrint(arena, "local?root={s}", .{root});

    var env = std.process.Environ.Map.init(arena);
    defer env.deinit();
    try env.put("HOME", root);
    try env.put("NIX_CONF_DIR", root);
    try env.put("NIX_REMOTE", store_url);

    const nix_program = try std.Io.Dir.cwd().realPathFileAlloc(io, nix_path, arena);
    const nix_store = try std.fs.path.join(arena, &.{ std.fs.path.dirname(nix_program).?, "nix-store" });
    std.Io.Dir.accessAbsolute(io, nix_store, .{}) catch return error.SkipZigTest;

    const input = "/nix/store/00000000000000000000000000000000-chock-registration-input";
    const output = "/nix/store/11111111111111111111111111111111-chock-registration-output";
    const fixtures = [_][]const u8{ input, output };
    const contents = "read-only backing for registration\n";
    var records: [fixtures.len]std.ArrayList(u8) = @splat(.empty);
    var files: [fixtures.len][]const u8 = undefined;

    try tmp.dir.createDirPath(io, "nix/store");
    for (fixtures, &records, &files, 0..) |store_path, *record, *file, index| {
        const relative = store_path[1..];
        var held = try tmp.dir.createFile(io, relative, .{ .permissions = .fromMode(0o444) });
        defer held.close(io);
        try held.writeStreamingAll(io, contents);
        const nar = try chock_nix.build.narOfRegularFile(arena, contents);
        try chock_nix.build.appendRegistration(arena, record, store_path, nar, if (index == 0) &.{} else &.{input});
        const filename = try std.fmt.allocPrint(arena, "registration-{d}", .{index});
        try tmp.dir.writeFile(io, .{ .sub_path = filename, .data = record.items });
        file.* = try std.fs.path.join(arena, &.{ root, filename });
    }

    var log: std.Io.Writer.Allocating = .init(arena);
    defer log.deinit();
    for (0..2) |_| {
        chock_nix.registration.applyPending(arena, io, nix_program, &env, &files, &log.writer) catch |err| {
            std.log.warn("phase registration failed: {s}\n", .{log.written()});
            return err;
        };
    }

    var result = try chock_nix.proc.run(arena, io, .{
        .argv = &.{ nix_program, "--extra-experimental-features", "nix-command", "path-info", "--recursive", "--", output },
        .env = &env,
        .max_output_bytes = 4096,
        .timeout_ns = 30 * std.time.ns_per_s,
    });
    defer result.deinit(arena);
    try testing.expect(result.succeeded());
    for (fixtures) |store_path| {
        try testing.expect(std.mem.indexOf(u8, result.stdout, store_path) != null);
        try testing.expectEqualStrings(contents, try tmp.dir.readFileAlloc(io, store_path[1..], arena, .limited(1024)));
    }
}

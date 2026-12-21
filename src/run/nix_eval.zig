//! Evaluate one expression in a fresh sandboxed Chock process.

const std = @import("std");
const builtin = @import("builtin");
const chock_net = @import("chock-net");
const palisade = @import("palisade");
const chock_core = @import("chock-core");
const chock_nix = @import("chock-nix");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");

const tty = @import("../tty.zig");
const run = @import("../run.zig");
const reaches = run.reaches;
const run_limits = @import("limits.zig");
const resolveNixCaps = run_limits.resolveNixCaps;
const applyNixCaps = run_limits.applyNixCaps;
const start = run.start;

const testing = std.testing;
const run_testing = @import("testing.zig");
const RecordingToolRunner = run_testing.RecordingToolRunner;

pub const NixEvalToolRunner = struct {
    inner: chock_core.Loop.ToolRunner,
    settings: ?NixEval,

    pub fn runner(self: *NixEvalToolRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    pub fn dispatchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        const self: *NixEvalToolRunner = @ptrCast(@alignCast(ptr));
        if (!std.mem.eql(u8, call.tool, @tagName(chock_core.tools.Tool.nix_eval))) {
            return self.inner.dispatch(gpa, io, call, action);
        }

        const answer = try self.evaluate(gpa, io, call);
        return .{
            .call_id = try gpa.dupe(u8, call.call_id),
            .output = answer.text,
            .is_error = answer.refused,
            .truncated = false,
        };
    }

    const Answer = struct { text: []u8, refused: bool };

    pub fn evaluate(
        self: *NixEvalToolRunner,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
    ) std.mem.Allocator.Error!Answer {
        const settings = self.settings orelse return .{
            .text = try gpa.dupe(u8, nix_eval_is_off),
            .refused = true,
        };

        const parsed = std.json.parseFromSlice(
            chock_core.tools.NixEvalArgs,
            gpa,
            call.arguments,
            .{ .ignore_unknown_fields = true },
        ) catch return .{
            .text = try gpa.dupe(u8, "the arguments of nix_eval did not parse. Send one field, " ++
                "\"expression\", holding the expression alone."),
            .refused = true,
        };
        defer parsed.deinit();

        return settings.execute(settings, gpa, io, parsed.value.expression);
    }
};

pub const NixEval = struct {
    workspace_root: []const u8,
    caps: chock_policy.nix.Resolved,
    sandbox: ?palisade.Sandbox.Config = null,
    executable: ?[]const u8 = null,
    execute: *const fn (NixEval, std.mem.Allocator, std.Io, []const u8) std.mem.Allocator.Error!NixEvalToolRunner.Answer = NixEval.run,

    fn run(
        self: NixEval,
        gpa: std.mem.Allocator,
        io: std.Io,
        expression: []const u8,
    ) std.mem.Allocator.Error!NixEvalToolRunner.Answer {
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const base = self.sandbox orelse return refusal(gpa, nix_eval_is_off);
        if (expression.len > max_expression_bytes) return refusal(gpa, "the Nix expression is too large to send to the evaluator.");
        const payload = try std.json.Stringify.valueAlloc(arena, expression, .{});
        if (payload.len > max_request_bytes) return refusal(gpa, "the Nix expression is too large to send to the evaluator.");

        var exe_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const exe = self.executable orelse blk: {
            const len = std.process.executablePath(io, &exe_buffer) catch |err|
                return sandboxRefusal(gpa, err);
            break :blk exe_buffer[0..len];
        };
        var config = evalSandbox(arena, io, base, exe) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return sandboxRefusal(gpa, err),
        };
        const no_input = std.Io.Dir.openFileAbsolute(io, "/dev/null", .{}) catch |err|
            return sandboxRefusal(gpa, err);
        defer no_input.close(io);
        config.stdin_fd = no_input.handle;

        const cap = try std.fmt.allocPrint(arena, "{d}", .{self.caps.max_object_bytes});
        const captured = chock_core.tools.spawnCapturing(
            gpa,
            io,
            chock_core.tools.driverNow(),
            .{ .config = config },
            &.{ exe, worker_command, config.cwd, cap, payload },
            chock_core.tools.default_timeout_ns,
            max_answer_bytes,
            null,
            null,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return sandboxRefusal(gpa, err),
        };
        errdefer gpa.free(captured.output);
        if (!captured.timed_out and !captured.truncated and captured.term == .exited) {
            switch (captured.term.exited) {
                0 => return .{ .text = captured.output, .refused = false },
                worker_refused => return .{ .text = captured.output, .refused = true },
                else => {},
            }
        }
        const answer = try refusal(gpa, if (captured.timed_out)
            "the Nix evaluator timed out."
        else
            "the Nix evaluator ended without a complete answer.");
        gpa.free(captured.output);
        return answer;
    }

    fn driverFor(self: NixEval, gpa: std.mem.Allocator) chock_nix.backend.Driver {
        var driver = chock_nix.backend.Driver.init(gpa, chock_nix.backend.Seam.refusing);
        applyNixCaps(&driver, self.caps);
        return driver;
    }

    fn evaluateExpression(
        self: NixEval,
        gpa: std.mem.Allocator,
        io: std.Io,
        expression: []const u8,
    ) std.mem.Allocator.Error!NixEvalToolRunner.Answer {
        var driver = self.driverFor(gpa);
        defer driver.deinit();

        var session = chock_nix.eval.Session.init(gpa, .{
            .roots = &.{self.workspace_root},
            .io = io,
            .store_backend = driver.backend(),
        }) catch |err| return .{
            .text = try std.fmt.allocPrint(
                gpa,
                "the evaluator could not be started ({t}), so nothing was evaluated.",
                .{err},
            ),
            .refused = true,
        };
        defer session.deinit();

        const origin = try std.fs.path.join(gpa, &.{ self.workspace_root, ".chock-nix-eval" });
        defer gpa.free(origin);
        try session.engine.setBasePathToFileDir(origin);

        const buffer = try gpa.alloc(u8, chock_core.tools.max_nix_eval_bytes);
        defer gpa.free(buffer);

        const answer = session.answer(buffer, expression) catch |err| return .{
            .text = try nixEvalRefusal(gpa, &session, &driver, self.workspace_root, expression, err),
            .refused = true,
        };

        if (answer.derivation_path) |path| return .{
            .text = try std.fmt.allocPrint(
                gpa,
                "{s}\n\nThat is a derivation, and {s} is its derivation file. Nothing was " ++
                    "built: nix_eval evaluates and never builds.",
                .{ answer.text, path },
            ),
            .refused = false,
        };
        return .{ .text = try gpa.dupe(u8, answer.text), .refused = false };
    }
};

fn nixEvalRefusal(
    gpa: std.mem.Allocator,
    session: *chock_nix.eval.Session,
    driver: *chock_nix.backend.Driver,
    workspace_root: []const u8,
    expression: []const u8,
    err: anyerror,
) std.mem.Allocator.Error![]u8 {
    if (driver.lastError()) |said| return std.fmt.allocPrint(
        gpa,
        "the expression asked a Nix store for something, and this session has none: {s}. " ++
            "nix_eval works out what a derivation is and never builds one, so importing the " ++
            "result of a build cannot work here. Ask about the derivation itself, such as its " ++
            "drvPath, or do the work another way.",
        .{said},
    );

    if (err == error.WriteFailed) return std.fmt.allocPrint(
        gpa,
        "the value is longer than {d} bytes rendered, so nothing came back. Ask for the part " ++
            "of it you need, such as one attribute or builtins.attrNames of the set.",
        .{chock_core.tools.max_nix_eval_bytes},
    );

    if (err == error.RestrictedInPureEval) return std.fmt.allocPrint(
        gpa,
        "the expression reads something a pure evaluation may not: a path outside the " ++
            "workspace, the environment, or a channel. Only files under {s} can be read, and " ++
            "the workspace is the only tree there is.",
        .{workspace_root},
    );

    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(gpa);
    try text.print(gpa, "the expression was not evaluated ({t}).", .{err});

    var said: std.Io.Writer.Allocating = .init(gpa);
    defer said.deinit();
    session.writeDiagnostics(&said.writer, expression) catch {};
    if (said.written().len != 0) try text.print(gpa, "\n{s}", .{said.written()});
    return text.toOwnedSlice(gpa);
}

pub const worker_command = "--internal-nix-eval";
const worker_refused: u8 = 42;
const max_expression_bytes = 64 << 10;
const max_request_bytes = 96 << 10;
const max_answer_bytes = 32 << 10;

pub fn workerMain(init: std.process.Init, args: []const []const u8) !u8 {
    if (args.len != 3 or !std.fs.path.isAbsolute(args[0]) or args[2].len > max_request_bytes) return 2;
    const cap = std.fmt.parseInt(u64, args[1], 10) catch return 2;
    const arena = init.arena.allocator();
    const expression = std.json.parseFromSliceLeaky([]const u8, arena, args[2], .{}) catch return 2;
    if (expression.len > max_expression_bytes) return 2;
    var caps = default_nix_caps;
    caps.max_object_bytes = cap;
    const answer = try (NixEval{ .workspace_root = args[0], .caps = caps }).evaluateExpression(arena, init.io, expression);
    if (answer.text.len > max_answer_bytes) {
        try std.Io.File.stdout().writeStreamingAll(init.io, "the evaluator diagnostic exceeded its output limit.");
        return worker_refused;
    }
    try std.Io.File.stdout().writeStreamingAll(init.io, answer.text);
    return if (answer.refused) worker_refused else 0;
}

fn evalSandbox(
    arena: std.mem.Allocator,
    io: std.Io,
    base: palisade.Sandbox.Config,
    exe: []const u8,
) !palisade.Sandbox.Config {
    var mounts: std.ArrayList(palisade.linux.namespace.Mount) = .empty;
    var rules: std.ArrayList(palisade.Sandbox.Rule) = .empty;
    try rules.append(arena, .{ .path = base.cwd, .access = .{ .read_file = true, .read_dir = true } });
    for (base.mounts) |mount| switch (mount) {
        .bind => |bind| if (chock_net.vm_shares.underneath(bind.target, base.cwd)) {
            try mounts.append(arena, .{ .bind = .{ .source = bind.source, .target = bind.target, .read_only = true } });
        },
        .overlay => |overlay| if (std.mem.eql(u8, overlay.target, base.cwd)) {
            try mounts.append(arena, mount);
        },
        .deny => |deny| if (chock_net.vm_shares.underneath(deny.target, base.cwd)) {
            try mounts.append(arena, mount);
        },
        .proc, .devpts => {},
    };

    try bindExecutable(arena, &mounts, &rules, exe, exe);
    const env = if (builtin.os.tag == .linux)
        try linuxRuntime(arena, io, exe, &mounts, &rules)
    else
        &.{};

    var limits = base.limits;
    limits.mapped_memory_bytes = chock_nix.eval.mapped_memory_bytes;
    return .{
        .root = base.root,
        .cwd = base.cwd,
        .env = env,
        .mounts = mounts.items,
        .rules = rules.items,
        .network = .none,
        .limits = limits,
        .containment = base.containment,
        .seccomp_options = base.seccomp_options,
        .min_landlock_abi = base.min_landlock_abi,
        .deny_notice = base.deny_notice,
    };
}

fn bindExecutable(
    arena: std.mem.Allocator,
    mounts: *std.ArrayList(palisade.linux.namespace.Mount),
    rules: *std.ArrayList(palisade.Sandbox.Rule),
    source: []const u8,
    target: []const u8,
) std.mem.Allocator.Error!void {
    try mounts.append(arena, .{ .bind = .{ .source = source, .target = target, .read_only = true } });
    try rules.append(arena, .{ .path = target, .access = palisade.linux.landlock.AccessFs.read_only_file });
}

pub fn linuxRuntime(
    arena: std.mem.Allocator,
    io: std.Io,
    exe: []const u8,
    mounts: *std.ArrayList(palisade.linux.namespace.Mount),
    rules: *std.ArrayList(palisade.Sandbox.Rule),
) ![]const []const u8 {
    const binary = try std.Io.Dir.openFileAbsolute(io, exe, .{});
    defer binary.close(io);
    var buffer: [4096]u8 = undefined;
    var reader = binary.reader(io, &buffer);
    const header = try std.elf.Header.read(&reader.interface);
    var headers = header.iterateProgramHeaders(&reader);
    var interpreter: ?[]const u8 = null;
    while (try headers.next()) |program| {
        if (program.type != .INTERP) continue;
        if (program.filesz < 2 or program.filesz > std.fs.max_path_bytes) return error.BadInterpreter;
        try reader.seekTo(program.offset);
        const bytes = try arena.alloc(u8, @intCast(program.filesz));
        try reader.interface.readSliceAll(bytes);
        if (bytes[bytes.len - 1] != 0 or !std.fs.path.isAbsolute(bytes[0 .. bytes.len - 1])) return error.BadInterpreter;
        interpreter = bytes[0 .. bytes.len - 1];
        break;
    }
    const target = interpreter orelse return &.{};
    const loader = try std.Io.Dir.cwd().realPathFileAlloc(io, target, arena);
    try bindExecutable(arena, mounts, rules, loader, target);

    // Bind only loaded shared libraries, omitting every other host mapping.
    const maps_file = try std.Io.Dir.openFileAbsolute(io, "/proc/self/maps", .{});
    defer maps_file.close(io);
    var maps_reader = maps_file.readerStreaming(io, &buffer);
    const maps = try maps_reader.interface.allocRemaining(arena, .limited(1 << 20));
    var libraries: std.StringHashMapUnmanaged(void) = .empty;
    var directories: std.StringArrayHashMapUnmanaged(void) = .empty;
    var lines = std.mem.splitScalar(u8, maps, '\n');
    while (lines.next()) |line| {
        const offset = std.mem.indexOfScalar(u8, line, '/') orelse continue;
        const path = line[offset..];
        if (std.mem.eql(u8, path, target) or std.mem.eql(u8, path, loader)) continue;
        if (std.mem.indexOf(u8, std.fs.path.basename(path), ".so") == null or std.mem.endsWith(u8, path, " (deleted)")) continue;
        const library = try libraries.getOrPut(arena, path);
        if (library.found_existing) continue;
        try bindExecutable(arena, mounts, rules, path, path);
        try directories.put(arena, std.fs.path.dirname(path).?, {});
    }
    if (directories.count() == 0) return &.{};
    const path_list = try std.mem.join(arena, ":", directories.keys());
    const variables = try arena.alloc([]const u8, 1);
    variables[0] = try std.fmt.allocPrint(arena, "LD_LIBRARY_PATH={s}", .{path_list});
    return variables;
}

fn refusal(gpa: std.mem.Allocator, text: []const u8) std.mem.Allocator.Error!NixEvalToolRunner.Answer {
    return .{ .text = try gpa.dupe(u8, text), .refused = true };
}

fn sandboxRefusal(gpa: std.mem.Allocator, err: anyerror) std.mem.Allocator.Error!NixEvalToolRunner.Answer {
    return .{
        .text = try std.fmt.allocPrint(gpa, "the isolated Nix evaluator could not be started ({t}).", .{err}),
        .refused = true,
    };
}

const nix_eval_is_off = "nothing was evaluated: this session cannot evaluate a Nix expression. " ++
    "Work from what is in the project instead.";

fn testNixEvalRunner(
    inner: chock_core.Loop.ToolRunner,
    root: []const u8,
    caps: chock_policy.nix.Resolved,
) NixEvalToolRunner {
    return .{ .inner = inner, .settings = .{ .workspace_root = root, .caps = caps, .execute = NixEval.evaluateExpression } };
}

const default_nix_caps = chock_policy.nix.Resolved{
    .max_object_bytes = chock_policy.nix.default_max_object_bytes,
    .max_session_bytes = chock_policy.nix.default_max_session_bytes,
    .max_store_bytes = chock_policy.nix.default_max_store_bytes,
};

fn evaluateThrough(
    gpa: std.mem.Allocator,
    runner: *NixEvalToolRunner,
    expression: []const u8,
) !chock_proto.event.ToolResult {
    const arguments = try std.json.Stringify.valueAlloc(
        gpa,
        .{ .expression = expression },
        .{},
    );
    defer gpa.free(arguments);
    return runner.runner().dispatch(gpa, std.testing.io, .{
        .call_id = "c1",
        .tool = "nix_eval",
        .arguments = arguments,
    }, "");
}

test "the evaluator renders an expression for the tool result" {
    const gpa = std.testing.allocator;

    var context = chock_core.tools.Context{};
    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var nix_eval = testNixEvalRunner(recorder.runner(), "/nowhere", default_nix_caps);

    const result = try evaluateThrough(gpa, &nix_eval, "{ a = 1; b = \"two\"; }");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try std.testing.expect(!result.is_error);
    try std.testing.expectEqualStrings("{ a = 1; b = \"two\"; }", result.output);
    try std.testing.expectEqual(@as(usize, 0), recorder.calls);
}

test "a derivation answers its derivation path, and says that nothing was built" {
    const gpa = std.testing.allocator;

    var context = chock_core.tools.Context{};
    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var nix_eval = testNixEvalRunner(recorder.runner(), "/nowhere", default_nix_caps);

    const result = try evaluateThrough(gpa, &nix_eval,
        \\derivation { name = "x"; builder = "/bin/sh"; system = "x86_64-linux"; }
    );
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try std.testing.expect(!result.is_error);
    try std.testing.expect(std.mem.indexOf(
        u8,
        result.output,
        "/nix/store/97qlv6h78lxlm9zc8849ahsbcklhsi2y-x.drv",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "is a derivation") != null);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "never builds") != null);
}

test "import from derivation is refused, and the refusal names the derivation" {
    const gpa = std.testing.allocator;

    var context = chock_core.tools.Context{};
    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var nix_eval = testNixEvalRunner(recorder.runner(), "/nowhere", default_nix_caps);

    const result = try evaluateThrough(gpa, &nix_eval,
        \\import (derivation { name = "y"; builder = "/bin/sh"; system = "x86_64-linux"; })
    );
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try std.testing.expect(result.is_error);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "-y.drv") != null);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "drvPath") != null);
}

test "an expression that reads a path outside the workspace is refused" {
    const gpa = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var file = try tmp.dir.createFile(std.testing.io, "note.txt", .{});
        defer file.close(std.testing.io);
        try file.writeStreamingAll(std.testing.io, "hello");
    }
    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = root_buffer[0..try tmp.dir.realPath(std.testing.io, &root_buffer)];

    var context = chock_core.tools.Context{};
    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var nix_eval = testNixEvalRunner(recorder.runner(), root, default_nix_caps);

    const inside = try std.fmt.allocPrint(gpa, "builtins.readFile {s}/note.txt", .{root});
    defer gpa.free(inside);
    const read = try evaluateThrough(gpa, &nix_eval, inside);
    defer gpa.free(read.call_id);
    defer gpa.free(read.output);
    try std.testing.expect(!read.is_error);
    try std.testing.expectEqualStrings("\"hello\"", read.output);

    const outside = try evaluateThrough(gpa, &nix_eval, "builtins.readFile /etc/hostname");
    defer gpa.free(outside.call_id);
    defer gpa.free(outside.output);
    try std.testing.expect(outside.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outside.output, root) != null);
}

test "the object cap a project names reaches the driver an evaluation answers through" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var project_tmp = std.testing.tmpDir(.{});
    defer project_tmp.cleanup();
    var config_tmp = std.testing.tmpDir(.{});
    defer config_tmp.cleanup();

    {
        var file = try project_tmp.dir.createFile(io, chock_policy.limits.file_name, .{});
        defer file.close(io);
        try file.writeStreamingAll(io, ".{ .nix = .{ .max_object_bytes = \"4KiB\" } }");
    }
    {
        var file = try config_tmp.dir.createFile(io, chock_policy.limits.operator_file_name, .{});
        defer file.close(io);
        try file.writeStreamingAll(io, ".{ .nix = .{ .max_session_bytes = \"8MiB\" } }");
    }

    var project_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const project_len = try project_tmp.dir.realPath(io, &project_buffer);
    var config_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const config_len = try config_tmp.dir.realPath(io, &config_buffer);

    const resolved = try resolveNixCaps(
        arena,
        io,
        project_buffer[0..project_len],
        config_buffer[0..config_len],
        null,
    );
    try std.testing.expectEqual(@as(u64, 4 << 10), resolved.max_object_bytes);
    try std.testing.expectEqual(@as(u64, 8 << 20), resolved.max_session_bytes);

    const settings = NixEval{ .workspace_root = "/nowhere", .caps = resolved };
    var driver = settings.driverFor(gpa);
    defer driver.deinit();
    try std.testing.expectEqual(@as(usize, 4 << 10), driver.max_object_bytes);

    const quiet = NixEval{ .workspace_root = "/nowhere", .caps = default_nix_caps };
    var quiet_driver = quiet.driverFor(gpa);
    defer quiet_driver.deinit();
    try std.testing.expectEqual(
        chock_nix.backend.default_max_object_bytes,
        quiet_driver.max_object_bytes,
    );
}

test "nix_eval answers through a store that takes no object, so it writes nothing to the host store" {
    const gpa = std.testing.allocator;

    const settings = NixEval{ .workspace_root = "/nowhere", .caps = default_nix_caps };
    var driver = settings.driverFor(gpa);
    defer driver.deinit();
    try std.testing.expect(driver.seam.vtable.add_object == null);
    try std.testing.expect(driver.seam.vtable.build_paths == null);

    try std.testing.expect(driver.seam.vtable.read_file == null);
}

test "a nix block that does not parse stops the session rather than evaluating under another number" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var project_tmp = std.testing.tmpDir(.{});
    defer project_tmp.cleanup();
    var config_tmp = std.testing.tmpDir(.{});
    defer config_tmp.cleanup();

    {
        var file = try project_tmp.dir.createFile(io, chock_policy.limits.file_name, .{});
        defer file.close(io);
        try file.writeStreamingAll(io, ".{ .nix = .{ .max_object_bytes = \"50%\" } }");
    }

    var project_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const project_len = try project_tmp.dir.realPath(io, &project_buffer);
    var config_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const config_len = try config_tmp.dir.realPath(io, &config_buffer);

    try std.testing.expectError(error.Reported, resolveNixCaps(
        arena,
        io,
        project_buffer[0..project_len],
        config_buffer[0..config_len],
        null,
    ));

    try std.testing.expect(std.mem.indexOf(u8, said.err(), "chock.zon") != null);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "max_object_bytes") != null);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "50%") != null);
}

test "a session that cannot evaluate refuses the call and never says it evaluated" {
    const gpa = std.testing.allocator;

    var context = chock_core.tools.Context{};
    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var nix_eval = NixEvalToolRunner{ .inner = recorder.runner(), .settings = null };

    const result = try evaluateThrough(gpa, &nix_eval, "1 + 1");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try std.testing.expect(result.is_error);
    try std.testing.expectEqualStrings(nix_eval_is_off, result.output);
    try std.testing.expectEqual(@as(usize, 0), recorder.calls);

    const other = try nix_eval.runner().dispatch(gpa, std.testing.io, .{
        .call_id = "c2",
        .tool = "read_file",
        .arguments = "{\"path\":\"a\"}",
    }, "");
    defer gpa.free(other.call_id);
    defer gpa.free(other.output);
    try std.testing.expectEqual(@as(usize, 1), recorder.calls);
}

test "the tool is offered only to a session that can evaluate" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const without = try chock_core.tools.Registry.definitions(arena, .{
        .adapter = .openai_compatible,
    });
    for (without) |def| try std.testing.expect(!std.mem.eql(u8, def.name, "nix_eval"));

    const with = try chock_core.tools.Registry.definitions(arena, .{
        .adapter = .openai_compatible,
        .nix_eval = true,
    });
    var saw = false;
    for (with) |def| {
        if (std.mem.eql(u8, def.name, "nix_eval")) saw = true;
    }
    try std.testing.expect(saw);
}

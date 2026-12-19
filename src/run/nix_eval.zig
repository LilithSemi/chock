//! The nix_eval tool. A session evaluates an expression in this process, and
//! answers the rendered value without building anything.

const std = @import("std");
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

        return settings.run(gpa, io, parsed.value.expression);
    }
};

const NixEval = struct {
    workspace_root: []const u8,
    caps: chock_policy.nix.Resolved,

    fn driverFor(self: NixEval, gpa: std.mem.Allocator) chock_nix.backend.Driver {
        var driver = chock_nix.backend.Driver.init(gpa, chock_nix.backend.Seam.refusing);
        applyNixCaps(&driver, self.caps);
        return driver;
    }

    fn run(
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

const nix_eval_is_off = "nothing was evaluated: this session cannot evaluate a Nix expression. " ++
    "Work from what is in the project instead.";

fn testNixEvalRunner(
    inner: chock_core.Loop.ToolRunner,
    root: []const u8,
    caps: chock_policy.nix.Resolved,
) NixEvalToolRunner {
    return .{ .inner = inner, .settings = .{ .workspace_root = root, .caps = caps } };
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

test "an expression is evaluated in this process and the rendered value reaches the model" {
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

//! The tools that act on the work itself: the commit, the question to the
//! person, the session title, and giving a task up.

const std = @import("std");
const chock_proto = @import("chock-proto");
const chock_provider = @import("chock-provider");

const tools = @import("../tools.zig");
const task_table = @import("../tasks.zig");
const ask_mod = @import("../ask.zig");
const commit_mod = @import("../commit.zig");
const handback_mod = @import("../handback.zig");
const event = chock_proto.event;
const message = chock_provider.message;

const Loop = @import("../Loop.zig");
const Deps = Loop.Deps;
const Error = Loop.Error;
const appendAndApply = Loop.appendAndApply;
const run = Loop.run;
const ActionArbiter = @import("policy_actions.zig").ActionArbiter;
const fetchRefusal = @import("web.zig").fetchRefusal;
const spawnRefusal = @import("spawn.zig").spawnRefusal;

const testing = std.testing;
const loop_testing = @import("testing.zig");
const FakeClient = loop_testing.FakeClient;
const FakeToolRunner = loop_testing.FakeToolRunner;
const FakeTurn = loop_testing.FakeTurn;
const testDeps = loop_testing.testDeps;

pub const cancel_tool_name = @tagName(tools.Tool.cancel_work);

pub const run_command_tool_name = @tagName(tools.Tool.run_command);

pub fn runCancelWork(
    allocator: std.mem.Allocator,
    io: std.Io,
    deps: Deps,
    call: event.ToolCall,
) Error!event.ToolResult {
    const parsed = std.json.parseFromSlice(
        tools.CancelWorkArgs,
        allocator,
        call.arguments,
        .{ .ignore_unknown_fields = true },
    ) catch return spawnRefusal(allocator, call, try allocator.dupe(
        u8,
        cancel_tool_name ++ " needs a JSON object with the field: \"id\"",
    ));
    defer parsed.deinit();

    const id = parsed.value.id;
    const canceled = if (std.mem.startsWith(u8, id, "task-"))
        if (deps.tasks) |table| table.cancel(allocator, io, id) else false
    else if (deps.children) |children|
        children.cancelChild(allocator, io, id)
    else
        false;

    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = if (canceled)
            try std.fmt.allocPrint(allocator, "canceled {s}; its terminal completion will follow", .{id})
        else
            try std.fmt.allocPrint(
                allocator,
                "nothing was canceled: {s} is not unfinished work leased to this session owner",
                .{id},
            ),
        .is_error = !canceled,
        .truncated = false,
    };
}

pub const commit_tool_name = @tagName(tools.Tool.git_commit);

pub fn runGitCommit(
    allocator: std.mem.Allocator,
    io: std.Io,
    deps: Deps,
    call: event.ToolCall,
) Error!event.ToolResult {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const parsed = std.json.parseFromSlice(
        tools.GitCommitArgs,
        arena,
        call.arguments,
        .{ .ignore_unknown_fields = true },
    ) catch return fetchRefusal(allocator, call, try allocator.dupe(
        u8,
        commit_tool_name ++ " needs a JSON object with the field \"message\", and optionally " ++
            "\"paths\" holding the paths to commit.",
    ));

    if (commit_mod.messageIsBlank(parsed.value.message)) return fetchRefusal(
        allocator,
        call,
        try allocator.dupe(u8, commit_mod.message_is_blank),
    );

    // Checked before the host is asked, because a path that climbs out of the project
    // is the agent's mistake and naming it back is the whole of the answer.
    if (parsed.value.paths) |paths| for (paths) |path| {
        if (tools.leavesProject(path, deps.project_root)) return fetchRefusal(
            allocator,
            call,
            try commit_mod.pathLeavesProject(allocator, path),
        );
    };

    const committer = deps.committer orelse return fetchRefusal(
        allocator,
        call,
        try allocator.dupe(u8, commit_mod.has_no_committer),
    );

    const answer = try committer.commit(arena, io, .{
        .message = parsed.value.message,
        .paths = parsed.value.paths,
    });
    return switch (answer) {
        .refused => |why| fetchRefusal(allocator, call, try allocator.dupe(u8, why)),
        .made => |made| .{
            .call_id = try allocator.dupe(u8, call.call_id),
            .output = try commit_mod.textForModel(allocator, made),
            .is_error = false,
            .truncated = false,
        },
    };
}

pub const ask_tool_name = @tagName(tools.Tool.ask_user);

pub fn runAskUser(
    allocator: std.mem.Allocator,
    io: std.Io,
    deps: Deps,
    call: event.ToolCall,
) Error!event.ToolResult {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const parsed = std.json.parseFromSlice(
        tools.AskUserArgs,
        arena,
        call.arguments,
        .{ .ignore_unknown_fields = true },
    ) catch return askRefusal(allocator, call, try allocator.dupe(
        u8,
        ask_tool_name ++ " needs a JSON object with a \"question\" field holding what you want " ++
            "to know, and an optional \"options\" field holding a list of answers you would take.",
    ));

    const question = ask_mod.Question{
        .text = parsed.value.question,
        .options = parsed.value.options orelse &.{},
    };
    if (ask_mod.check(question)) |why| {
        return askRefusal(allocator, call, try allocator.dupe(u8, why));
    }

    const asker = deps.asker orelse return askRefusal(
        allocator,
        call,
        try allocator.dupe(u8, ask_mod.has_no_asker),
    );

    const answer = try asker.ask(allocator, io, question);
    defer switch (answer) {
        .answered => |said| allocator.free(said),
        else => {},
    };
    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = try ask_mod.resultText(allocator, answer),
        .is_error = ask_mod.isError(answer),
        .truncated = false,
    };
}

pub fn askRefusal(
    allocator: std.mem.Allocator,
    call: event.ToolCall,
    output: []u8,
) std.mem.Allocator.Error!event.ToolResult {
    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = output,
        .is_error = true,
        .truncated = false,
    };
}

pub const title_tool_name = @tagName(tools.Tool.set_title);

pub const max_title_bytes: usize = 120;

pub fn runSetTitle(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
    call: event.ToolCall,
) Error!event.ToolResult {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const parsed = std.json.parseFromSlice(
        tools.SetTitleArgs,
        arena,
        call.arguments,
        .{ .ignore_unknown_fields = true },
    ) catch return titleRefusal(allocator, call, try allocator.dupe(
        u8,
        title_tool_name ++ " needs a JSON object with one field, \"title\", holding a few words " ++
            "on one line.",
    ));

    const title = std.mem.trim(u8, parsed.value.title, " \t");
    if (titleRefusalText(title)) |why| {
        return titleRefusal(allocator, call, try allocator.dupe(u8, why));
    }

    _ = try appendAndApply(allocator, io, locked, session, deps, .{
        .session_title = .{ .title = title },
    });

    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = try std.fmt.allocPrint(
            allocator,
            "This session is now called: {s}\nCall " ++ title_tool_name ++ " again if the work " ++
                "turns out to be something else, and the later name is the one a person sees.",
            .{title},
        ),
        .is_error = false,
        .truncated = false,
    };
}

pub fn titleRefusalText(title: []const u8) ?[]const u8 {
    if (title.len == 0) return "this session was not named: \"title\" was empty. Write what the " ++
        "session is about, in a few words.";
    if (title.len > max_title_bytes) return "this session was not named: a title is longer than " ++
        max_title_text ++ " bytes. It is read at the end of a row beside the session's " ++
        "identifier and its time, so name the work in a few words and say the detail in your " ++
        "answer.";
    for (title) |byte| {
        if (byte == '\n' or byte == '\r') return "this session was not named: a title is one " ++
            "line, and this one has a line break in it. Put the whole name on one line.";
        if (byte < 0x20 or byte == 0x7F) return "this session was not named: a title is plain " ++
            "text, and this one has a control character in it. Send the words alone.";
    }
    if (!std.unicode.utf8ValidateSlice(title)) return "this session was not named: a title has " ++
        "to be text, and these bytes are not valid UTF-8. Send the words alone.";
    return null;
}

pub const max_title_text = std.fmt.comptimePrint("{d}", .{max_title_bytes});

pub fn titleRefusal(
    allocator: std.mem.Allocator,
    call: event.ToolCall,
    output: []u8,
) std.mem.Allocator.Error!event.ToolResult {
    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = output,
        .is_error = true,
        .truncated = false,
    };
}

pub const FakeTaskRunner = struct {
    output: []const u8,

    pub fn runner(self: *FakeTaskRunner) task_table.Runner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = task_table.Runner.VTable{ .run = runFn };

    pub fn runFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        loop_io: std.Io,
        request: *const task_table.Request,
    ) task_table.Outcome {
        _ = loop_io;
        _ = request;
        const self: *FakeTaskRunner = @ptrCast(@alignCast(ptr));
        return .{
            .status = .exited,
            .code = 2,
            .output = allocator.dupe(u8, self.output) catch "",
        };
    }
};

test "a finished background task is recorded as an event and delivered as a message" {
    const allocator = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const path_len = try tmp.dir.realPath(io, &path_buffer);
    const tasks_dir = try std.fmt.allocPrint(allocator, "{s}/tasks", .{path_buffer[0..path_len]});
    defer allocator.free(tasks_dir);
    try std.Io.Dir.createDirAbsolute(io, tasks_dir, .default_dir);

    var fake_task = FakeTaskRunner{ .output = "the build failed\n" };
    var table = task_table.Table{ .gpa = allocator, .dir = tasks_dir, .runner = fake_task.runner() };
    defer table.deinit();

    const argv = [_][]const u8{ "make", "-j8" };
    _ = try table.start(io, .{
        .call = .{ .config = .{ .root = "/root", .mounts = &.{}, .rules = &.{}, .cwd = "/project", .env = &.{} } },
        .argv = &argv,
    });
    table.waitAll();

    var backing = try chock_proto.storage.Memory.init(allocator, "01TASK");
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .text = "I read the output" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "unused" };
    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.tasks = &table;

    try run(allocator, io, deps);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();

    const output_path = try task_table.sandboxPathFor(allocator, tasks_dir, "task-01");
    defer allocator.free(output_path);

    var record_id: ?u64 = null;
    var delivery_id: ?u64 = null;
    var assistant_id: ?u64 = null;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .task_complete => |done| {
                try testing.expectEqualStrings("task-01", done.task_id);
                try testing.expectEqualStrings("make -j8", done.command);
                try testing.expectEqual(event.TaskStatus.exited, done.status);
                try testing.expectEqual(@as(i64, 2), done.code);
                try testing.expectEqualStrings(output_path, done.output_path);
                try testing.expectEqual(@as(u64, "the build failed\n".len), done.output_bytes);
                record_id = parsed.value.id;
            },
            .message => |m| switch (m.role) {
                .user => {
                    try testing.expect(std.mem.indexOf(u8, m.content[0].text, "task-01") != null);
                    try testing.expect(std.mem.indexOf(u8, m.content[0].text, "exited with status 2") != null);
                    try testing.expect(std.mem.indexOf(u8, m.content[0].text, output_path) != null);
                    try testing.expect(std.mem.indexOf(u8, m.content[0].text, "the build failed") == null);
                    delivery_id = parsed.value.id;
                },
                .assistant => assistant_id = parsed.value.id,
                else => {},
            },
            else => {},
        }
    }

    try testing.expect(record_id != null);
    try testing.expect(delivery_id != null);
    try testing.expect(record_id.? < delivery_id.?);
    try testing.expect(assistant_id != null);
    try testing.expect(delivery_id.? < assistant_id.?);

    const again = try table.take(allocator, io);
    defer task_table.freeCompletions(allocator, again);
    try testing.expectEqual(@as(usize, 0), again.len);
}

pub const FakeCommitter = struct {
    allocator: std.mem.Allocator,
    calls: usize = 0,
    message: []u8 = &.{},
    paths: usize = 0,
    took_every_change: bool = false,

    pub fn deinit(self: *FakeCommitter) void {
        self.allocator.free(self.message);
    }

    pub fn committer(self: *FakeCommitter) commit_mod.Committer {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = commit_mod.Committer.VTable{ .commit = commitFn };

    pub fn commitFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        ask: commit_mod.Ask,
    ) commit_mod.Error!commit_mod.Answer {
        _ = io;
        const self: *FakeCommitter = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        self.allocator.free(self.message);
        self.message = try self.allocator.dupe(u8, ask.message);
        self.took_every_change = ask.paths == null;
        self.paths = if (ask.paths) |paths| paths.len else 0;
        return .{ .made = .{
            .id = try gpa.dupe(u8, "0123456789abcdef0123456789abcdef01234567"),
            .branch = try gpa.dupe(u8, "chock/01S"),
            .files = 1,
        } };
    }
};

pub fn driveCommit(
    allocator: std.mem.Allocator,
    io: std.Io,
    id: []const u8,
    arguments: []const u8,
    fake_committer: ?*FakeCommitter,
) !struct { refused: bool, output: []u8, action_calls: usize } {
    var backing = try chock_proto.storage.Memory.init(allocator, id);
    const store = backing.storage();
    defer store.close(io);

    var fake_client = FakeClient{ .turns = &.{
        .{ .deltas = &.{.{ .tool_call = .{
            .index = 0,
            .id = "call1",
            .name = commit_tool_name,
            .arguments = arguments,
        } }} },
        .{ .deltas = &.{.{ .text = "done" }} },
    } };
    var fake_tools = FakeToolRunner{ .output = "the sandboxed tool runner, never reached" };
    var judge = ActionArbiter{};

    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.arbiter = judge.arbiter();
    if (fake_committer) |one| deps.committer = one.committer();
    try run(allocator, io, deps);

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .tool_result => |result| return .{
                .refused = result.is_error,
                .output = try allocator.dupe(u8, result.output),
                .action_calls = judge.calls,
            },
            else => {},
        }
    }
    return error.NoToolResult;
}

test "a git_commit call is gated under git.commit and reaches the committer" {
    const allocator = testing.allocator;
    var fake = FakeCommitter{ .allocator = allocator };
    defer fake.deinit();

    const outcome = try driveCommit(
        allocator,
        testing.io,
        "01COMMITGATE",
        "{\"message\":\"fix the leak in the reader\",\"paths\":[\"a.txt\",\"dir\"]}",
        &fake,
    );
    defer allocator.free(outcome.output);

    try testing.expect(!outcome.refused);
    try testing.expectEqual(@as(usize, 1), fake.calls);
    try testing.expectEqualStrings("fix the leak in the reader", fake.message);
    try testing.expectEqual(@as(usize, 2), fake.paths);
    try testing.expect(std.mem.indexOf(u8, outcome.output, "chock/01S") != null);
}

test "no paths at all asks the committer for every change" {
    const allocator = testing.allocator;
    var fake = FakeCommitter{ .allocator = allocator };
    defer fake.deinit();

    const outcome = try driveCommit(
        allocator,
        testing.io,
        "01COMMITALL",
        "{\"message\":\"take the lot\"}",
        &fake,
    );
    defer allocator.free(outcome.output);

    try testing.expect(!outcome.refused);
    try testing.expect(fake.took_every_change);
}

test "a blank message is refused and the committer is never asked" {
    const allocator = testing.allocator;
    for ([_][]const u8{
        "{\"message\":\"\"}",
        "{\"message\":\"   \"}",
        "{\"message\":\"\\n\\n\"}",
    }, 0..) |arguments, i| {
        var fake = FakeCommitter{ .allocator = allocator };
        defer fake.deinit();

        var id_buffer: [12]u8 = undefined;
        const id = try std.fmt.bufPrint(&id_buffer, "01COMMITBL{d}", .{i});
        const outcome = try driveCommit(allocator, testing.io, id, arguments, &fake);
        defer allocator.free(outcome.output);

        try testing.expect(outcome.refused);
        try testing.expectEqual(@as(usize, 0), fake.calls);
        try testing.expectEqualStrings(commit_mod.message_is_blank, outcome.output);
    }
}

test "a path that climbs out of the project is refused and names itself back" {
    const allocator = testing.allocator;
    var fake = FakeCommitter{ .allocator = allocator };
    defer fake.deinit();

    const outcome = try driveCommit(
        allocator,
        testing.io,
        "01COMMITESC",
        "{\"message\":\"sneak\",\"paths\":[\"a.txt\",\"../elsewhere/b.txt\"]}",
        &fake,
    );
    defer allocator.free(outcome.output);

    try testing.expect(outcome.refused);
    try testing.expectEqual(@as(usize, 0), fake.calls);
    try testing.expect(std.mem.indexOf(u8, outcome.output, "../elsewhere/b.txt") != null);
}

test "a session with no committer says so rather than failing silently" {
    const allocator = testing.allocator;
    const outcome = try driveCommit(
        allocator,
        testing.io,
        "01COMMITNONE",
        "{\"message\":\"anything\"}",
        null,
    );
    defer allocator.free(outcome.output);

    try testing.expect(outcome.refused);
    try testing.expectEqualStrings(commit_mod.has_no_committer, outcome.output);
}

pub const FakeHandback = struct {
    allocator: std.mem.Allocator,
    result: handback_mod.Result = .{ .carried = false, .output = &.{} },
    text: []const u8 = "nothing was carried back",
    carried: bool = false,
    calls: usize = 0,
    reason: []u8 = &.{},
    call_id: []u8 = &.{},

    pub fn deinit(self: *FakeHandback) void {
        self.allocator.free(self.reason);
        self.allocator.free(self.call_id);
    }

    pub fn handback(self: *FakeHandback) handback_mod.Handback {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = handback_mod.Handback.VTable{ .apply = applyFn };

    pub fn applyFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        locked: *handback_mod.Locked,
        ask: handback_mod.Ask,
    ) std.mem.Allocator.Error!handback_mod.Result {
        _ = io;
        _ = locked;
        const self: *FakeHandback = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        self.allocator.free(self.reason);
        self.reason = try self.allocator.dupe(u8, ask.reason);
        self.allocator.free(self.call_id);
        self.call_id = try self.allocator.dupe(u8, ask.tool_call_id);
        return .{ .carried = self.carried, .output = try gpa.dupe(u8, self.text) };
    }
};

pub const FakeAsker = struct {
    allocator: std.mem.Allocator,
    kind: std.meta.Tag(ask_mod.Answer) = .answered,
    said: []const u8 = "use the staging database",
    calls: usize = 0,
    question: []u8 = &.{},
    options: usize = 0,

    pub fn deinit(self: *FakeAsker) void {
        self.allocator.free(self.question);
    }

    pub fn asker(self: *FakeAsker) ask_mod.Asker {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = ask_mod.Asker.VTable{ .ask = askFn };

    pub fn askFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        question: ask_mod.Question,
    ) ask_mod.Error!ask_mod.Answer {
        _ = io;
        const self: *FakeAsker = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        self.allocator.free(self.question);
        self.question = try self.allocator.dupe(u8, question.text);
        self.options = question.options.len;
        return switch (self.kind) {
            .answered => .{ .answered = try gpa.dupe(u8, self.said) },
            .declined => .declined,
            .nobody => .nobody,
            .timed_out => .timed_out,
            .stopped => .stopped,
        };
    }
};

pub const AskRun = struct {
    outputs: []const []const u8,
    refused: []const bool,
    approvals: usize,
};

pub fn runAskSession(
    allocator: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    calls: []const []const u8,
    asker: ?ask_mod.Asker,
) !AskRun {
    var backing = try chock_proto.storage.Memory.init(allocator, "01ASKRUN");
    const store = backing.storage();
    defer store.close(io);

    const turns = try arena.alloc(FakeTurn, calls.len + 1);
    for (calls, 0..) |arguments, index| {
        const deltas = try arena.alloc(chock_provider.Client.Delta, 1);
        deltas[0] = .{ .tool_call = .{
            .index = 0,
            .id = try std.fmt.allocPrint(arena, "ask{d}", .{index}),
            .name = ask_tool_name,
            .arguments = arguments,
        } };
        turns[index] = .{ .deltas = deltas };
    }
    const last = try arena.alloc(chock_provider.Client.Delta, 1);
    last[0] = .{ .text = "that is what the user said" };
    turns[calls.len] = .{ .deltas = last };

    var fake_client = FakeClient{ .turns = turns };
    var fake_tools = FakeToolRunner{ .output = "a tool runner ran something" };
    var deps = testDeps(fake_client.client(), store, fake_tools.runner());
    deps.asker = asker;
    try run(allocator, io, deps);

    if (fake_tools.calls != 0) return error.AskReachedTheToolRunner;

    const outputs = try arena.alloc([]const u8, calls.len);
    const refused = try arena.alloc(bool, calls.len);
    var found: usize = 0;
    var approvals: usize = 0;

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .approval_request => approvals += 1,
            .tool_result => |result| {
                if (!std.mem.startsWith(u8, result.call_id, "ask")) continue;
                outputs[found] = try arena.dupe(u8, result.output);
                refused[found] = result.is_error;
                found += 1;
            },
            else => {},
        }
    }
    if (found != calls.len) return error.MissingAskResult;
    return .{ .outputs = outputs, .refused = refused, .approvals = approvals };
}

test "an ask_user call reaches the person and the answer comes back as the tool result" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var fake = FakeAsker{ .allocator = allocator, .said = "use the staging database" };
    defer fake.deinit();

    const outcome = try runAskSession(allocator, arena, io, &.{
        \\{"question":"which database should I write to?","options":["staging","production"]}
    }, fake.asker());

    try testing.expectEqual(@as(usize, 1), fake.calls);
    try testing.expectEqualStrings("which database should I write to?", fake.question);
    try testing.expectEqual(@as(usize, 2), fake.options);

    try testing.expect(!outcome.refused[0]);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[0], "use the staging database") != null);
    try testing.expect(std.mem.startsWith(u8, outcome.outputs[0], "[chock: the user answered.]"));

    try testing.expectEqual(@as(usize, 0), outcome.approvals);
}

test "a session with nobody to ask says so at once and does not stall" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const outcome = try runAskSession(allocator, arena, io, &.{
        \\{"question":"which database should I write to?"}
        ,
        "not json at all",
        \\{"question":"   "}
        ,
    }, null);

    try testing.expect(outcome.refused[0]);
    try testing.expectEqualStrings(ask_mod.has_no_asker, outcome.outputs[0]);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[0], "Do not ask again") != null);

    try testing.expect(outcome.refused[1]);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "\"question\"") != null);

    try testing.expect(outcome.refused[2]);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[2], "was empty") != null);

    try testing.expectEqual(@as(usize, 0), outcome.approvals);
}

test "an ask that nobody answered is an error result the model can act on" {
    const allocator = testing.allocator;
    const io = testing.io;

    const cases = [_]struct { kind: std.meta.Tag(ask_mod.Answer), says: []const u8 }{
        .{ .kind = .declined, .says = "chose to say nothing" },
        .{ .kind = .timed_out, .says = "nobody answered it in time" },
        .{ .kind = .stopped, .says = "session is stopping" },
    };

    for (cases) |case| {
        var arena_state = std.heap.ArenaAllocator.init(allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        var fake = FakeAsker{ .allocator = allocator, .kind = case.kind };
        defer fake.deinit();

        const outcome = try runAskSession(allocator, arena, io, &.{
            \\{"question":"which database?"}
        }, fake.asker());

        try testing.expectEqual(@as(usize, 1), fake.calls);
        try testing.expect(std.mem.indexOf(u8, outcome.outputs[0], case.says) != null);
        try testing.expectEqual(case.kind != .declined, outcome.refused[0]);
    }
}

pub const TitleRun = struct {
    outputs: []const []const u8,
    refused: []const bool,
    written: []const []const u8,
};

pub fn runTitleSession(
    allocator: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    calls: []const []const u8,
) !TitleRun {
    var backing = try chock_proto.storage.Memory.init(allocator, "01TITLERUN");
    const store = backing.storage();
    defer store.close(io);

    const turns = try arena.alloc(FakeTurn, calls.len + 1);
    for (calls, 0..) |arguments, index| {
        const deltas = try arena.alloc(chock_provider.Client.Delta, 1);
        deltas[0] = .{ .tool_call = .{
            .index = 0,
            .id = try std.fmt.allocPrint(arena, "title{d}", .{index}),
            .name = title_tool_name,
            .arguments = arguments,
        } };
        turns[index] = .{ .deltas = deltas };
    }
    const last = try arena.alloc(chock_provider.Client.Delta, 1);
    last[0] = .{ .text = "the session is named" };
    turns[calls.len] = .{ .deltas = last };

    var fake_client = FakeClient{ .turns = turns };
    var fake_tools = FakeToolRunner{ .output = "a tool runner ran something" };
    const deps = testDeps(fake_client.client(), store, fake_tools.runner());
    try run(allocator, io, deps);

    if (fake_tools.calls != 0) return error.TitleReachedTheToolRunner;

    const outputs = try arena.alloc([]const u8, calls.len);
    const refused = try arena.alloc(bool, calls.len);
    var found: usize = 0;
    var written: std.ArrayList([]const u8) = .empty;

    var replay = try store.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .session_title => |named| try written.append(arena, try arena.dupe(u8, named.title)),
            .tool_result => |result| {
                if (!std.mem.startsWith(u8, result.call_id, "title")) continue;
                outputs[found] = try arena.dupe(u8, result.output);
                refused[found] = result.is_error;
                found += 1;
            },
            else => {},
        }
    }
    if (found != calls.len) return error.MissingTitleResult;
    return .{
        .outputs = outputs,
        .refused = refused,
        .written = try written.toOwnedSlice(arena),
    };
}

test "a set_title call names the session, and the name is in the log the listing folds" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const outcome = try runTitleSession(allocator, arena, io, &.{
        \\{"title":"port the parser to the new lexer"}
    });

    try testing.expect(!outcome.refused[0]);
    try testing.expectEqual(@as(usize, 1), outcome.written.len);
    try testing.expectEqualStrings("port the parser to the new lexer", outcome.written[0]);
    try testing.expect(std.mem.indexOf(
        u8,
        outcome.outputs[0],
        "This session is now called: port the parser to the new lexer",
    ) != null);

    const trimmed = try runTitleSession(allocator, arena, io, &.{
        \\{"title":"  port the parser to the new lexer \t"}
    });
    try testing.expectEqualStrings("port the parser to the new lexer", trimmed.written[0]);
}

test "a later title supersedes an earlier one, and the log still holds both" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const outcome = try runTitleSession(allocator, arena, io, &.{
        \\{"title":"read the parser tests"}
        ,
        \\{"title":"port the parser to the new lexer"}
    });

    try testing.expect(!outcome.refused[0] and !outcome.refused[1]);
    try testing.expectEqual(@as(usize, 2), outcome.written.len);
    try testing.expectEqualStrings("read the parser tests", outcome.written[0]);
    try testing.expectEqualStrings("port the parser to the new lexer", outcome.written[1]);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[0], "again") != null);
}

test "a title that is not one short line of plain text is refused and nothing is written" {
    const allocator = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const long = @as([(max_title_bytes + 1)]u8, @splat('e'));
    const too_long = try std.fmt.allocPrint(arena, "{{\"title\":\"{s}\"}}", .{long});

    const cases = [_][]const u8{
        \\{"title":""}
        ,
        \\{"title":"   "}
        ,
        \\{"steps":[]}
        ,
        too_long,
        \\{"title":"read the tests\n01M0TMATKB6M4H3GY35KYA68QR  finished"}
        ,
        \\{"title":"read \u001b[2J the tests \u0007"}
        ,
    };
    const outcome = try runTitleSession(allocator, arena, io, &cases);

    try testing.expectEqual(@as(usize, 0), outcome.written.len);
    for (outcome.refused) |one| try testing.expect(one);

    try testing.expect(std.mem.indexOf(u8, outcome.outputs[0], "was empty") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[1], "was empty") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[2], "\"title\"") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[3], "longer than") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[4], "one line") != null);
    try testing.expect(std.mem.indexOf(u8, outcome.outputs[5], "control character") != null);

    const at_bound = @as([max_title_bytes]u8, @splat('e'));
    const allowed = try std.fmt.allocPrint(arena, "{{\"title\":\"{s}\"}}", .{at_bound});
    const kept = try runTitleSession(allocator, arena, io, &.{allowed});
    try testing.expect(!kept.refused[0]);
    try testing.expectEqual(@as(usize, 1), kept.written.len);

    try testing.expect(titleRefusalText("\xff\xfe name") != null);
    try testing.expect(titleRefusalText("an ordinary name") == null);
}

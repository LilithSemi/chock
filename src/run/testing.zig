//! Fakes that more than one subject's tests need. A fake lives here only when
//! two or more files use it.

const std = @import("std");
const testing = std.testing;
const chock_auth = @import("chock-auth");
const chock_core = @import("chock-core");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const chock_workspace = @import("chock-workspace");
const GitToolRunner = @import("git_credentials.zig").GitToolRunner;

pub const CountingToolRunner = struct {
    calls: usize = 0,
    last_arguments: []const u8 = "",

    pub fn runner(self: *CountingToolRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatch };

    pub fn dispatch(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        _ = action;
        _ = io;
        const self: *CountingToolRunner = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        self.last_arguments = call.arguments;
        return .{
            .call_id = try gpa.dupe(u8, call.call_id),
            .output = try gpa.dupe(u8, "the real git ran"),
            .is_error = false,
            .truncated = false,
        };
    }
};
pub const CountingArbiter = struct {
    permitted: bool,
    asks: usize = 0,

    action: Kept(64) = .{},
    tool: Kept(64) = .{},
    detail: Kept(512) = .{},
    source: Kept(64) = .{},

    pub fn Kept(comptime size: usize) type {
        return struct {
            bytes: [size]u8 = undefined,
            len: usize = 0,

            pub fn set(self: *@This(), text: []const u8) void {
                self.len = @min(text.len, size);
                @memcpy(self.bytes[0..self.len], text[0..self.len]);
            }

            pub fn read(self: *const @This()) []const u8 {
                return self.bytes[0..self.len];
            }
        };
    }

    pub fn asker(self: *CountingArbiter, locked: *chock_core.arbiter.Locked) chock_core.arbiter.Asker {
        return .{ .arbiter = .{ .ptr = self, .vtable = &vtable }, .locked = locked };
    }

    const vtable = chock_core.arbiter.Arbiter.VTable{ .decide = decideFn };

    pub fn decideFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        locked: *chock_core.arbiter.Locked,
        ask: chock_core.arbiter.Ask,
    ) chock_core.arbiter.Answer {
        _ = gpa;
        _ = io;
        _ = locked;
        const self: *CountingArbiter = @ptrCast(@alignCast(ptr));
        self.asks += 1;
        self.action.set(ask.action);
        self.tool.set(ask.tool);
        self.detail.set(ask.detail);
        self.source.set(ask.source);
        return .{
            .permitted = self.permitted,
            .outcome = if (self.permitted) "allowed_by_policy" else "refused_by_user",
        };
    }
};
pub const PermittingLog = struct {
    var anchor: u8 = 0;

    backing: chock_proto.storage.Memory,
    store: chock_proto.storage.Storage = undefined,
    locked: chock_core.arbiter.Locked = undefined,

    pub fn init(gpa: std.mem.Allocator) !PermittingLog {
        return .{ .backing = try chock_proto.storage.Memory.init(gpa, "01RUNTEST") };
    }

    pub fn arm(self: *PermittingLog, io: std.Io) !void {
        self.store = self.backing.storage();
        self.locked = try self.store.lock(io);
    }

    pub fn asker(self: *PermittingLog) chock_core.arbiter.Asker {
        return .{
            .arbiter = .{ .ptr = &anchor, .vtable = &vtable },
            .locked = &self.locked,
        };
    }

    const vtable = chock_core.arbiter.Arbiter.VTable{ .decide = decideFn };

    pub fn decideFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        locked: *chock_core.arbiter.Locked,
        ask: chock_core.arbiter.Ask,
    ) chock_core.arbiter.Answer {
        _ = ptr;
        _ = gpa;
        _ = io;
        _ = locked;
        _ = ask;
        return .{ .permitted = true, .outcome = "allowed_by_policy" };
    }

    pub fn deinit(self: *PermittingLog, io: std.Io) void {
        self.locked.unlock(io) catch {};
        self.store.close(io);
    }
};
pub const KeptSecret = struct {
    name: []const u8 = "",
    value: []const u8 = "",

    pub fn secrets(self: *KeptSecret) chock_auth.store.Secrets {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_auth.store.Secrets.VTable{ .get = getFn, .put = putFn };

    pub fn getFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        name: []const u8,
        diag: ?*?chock_auth.store.Diagnostic,
    ) chock_auth.store.Error!?[]u8 {
        _ = io;
        _ = diag;
        const self: *KeptSecret = @ptrCast(@alignCast(ptr));
        if (!std.mem.eql(u8, self.name, name)) return null;
        return try gpa.dupe(u8, self.value);
    }

    pub fn putFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        name: []const u8,
        value: []const u8,
        diag: ?*?chock_auth.store.Diagnostic,
    ) chock_auth.store.Error!void {
        _ = gpa;
        _ = io;
        _ = diag;
        const self: *KeptSecret = @ptrCast(@alignCast(ptr));
        self.name = name;
        self.value = value;
    }
};
pub fn driveGitRunner(
    gpa: std.mem.Allocator,
    io: std.Io,
    arbitrator: *CountingArbiter,
    inner: *CountingToolRunner,
    arguments: []const u8,
) !chock_proto.event.ToolResult {
    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var shim = GitToolRunner{ .inner = inner.runner(), .asker = arbitrator.asker(&log.locked) };
    return shim.runner().dispatch(gpa, io, .{
        .call_id = "call1",
        .tool = "run_command",
        .arguments = arguments,
    }, "");
}
pub const GrantReadingRunner = struct {
    seam: chock_core.tool_secrets.Seam,
    slots: []const chock_core.redact.Secret,

    calls: usize = 0,
    granted: usize = 0,
    saw_env: [4][128]u8 = undefined,
    saw_env_len: [4]usize = .{ 0, 0, 0, 0 },
    saw_env_count: usize = 0,
    saw_files: usize = 0,
    saw_file_variable: [4][64]u8 = undefined,
    saw_file_variable_len: [4]usize = .{ 0, 0, 0, 0 },
    saw_file_value: [4][128]u8 = undefined,
    saw_file_value_len: [4]usize = .{ 0, 0, 0, 0 },
    saw_used: usize = 0,
    slot_held: bool = false,
    released: usize = 0,

    pub fn runner(self: *GrantReadingRunner) chock_core.Loop.ToolRunner {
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
        _ = io;
        const self: *GrantReadingRunner = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        defer {
            self.seam.release(call.call_id);
            self.released += 1;
        }

        if (self.seam.grant(call.tool, action, call.call_id)) |given| {
            self.granted += 1;
            self.saw_used = given.used.len;
            self.saw_env_count = given.env.len;
            self.saw_files = given.files.len;
            for (given.env, 0..) |entry, index| {
                if (index >= self.saw_env_len.len) break;
                const kept = @min(entry.len, self.saw_env[index].len);
                @memcpy(self.saw_env[index][0..kept], entry[0..kept]);
                self.saw_env_len[index] = kept;
            }
            for (given.files, 0..) |one, index| {
                if (index >= self.saw_files) break;
                if (index >= self.saw_file_value_len.len) break;
                const name_kept = @min(one.variable.len, self.saw_file_variable[index].len);
                @memcpy(self.saw_file_variable[index][0..name_kept], one.variable[0..name_kept]);
                self.saw_file_variable_len[index] = name_kept;
                const kept = @min(one.value.len, self.saw_file_value[index].len);
                @memcpy(self.saw_file_value[index][0..kept], one.value[0..kept]);
                self.saw_file_value_len[index] = kept;
            }
            for (self.slots) |slot| {
                if (slot.value.len != 0) self.slot_held = true;
            }
        }

        return .{
            .call_id = try gpa.dupe(u8, call.call_id),
            .output = try gpa.dupe(u8, "ran"),
            .is_error = false,
            .truncated = false,
        };
    }

    pub fn envAt(self: *const GrantReadingRunner, index: usize) []const u8 {
        return self.saw_env[index][0..self.saw_env_len[index]];
    }

    pub fn fileVariable(self: *const GrantReadingRunner, index: usize) []const u8 {
        return self.saw_file_variable[index][0..self.saw_file_variable_len[index]];
    }

    pub fn fileValue(self: *const GrantReadingRunner, index: usize) []const u8 {
        return self.saw_file_value[index][0..self.saw_file_value_len[index]];
    }
};
pub const ProbeHost = struct {
    text: []const u8,
    is_error: bool,
    calls: usize = 0,

    pub fn host(self: *ProbeHost) chock_core.mcp.Host {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.mcp.Host.VTable{ .list = listFn, .call = callFn };

    pub fn listFn(
        ptr: *anyopaque,
        arena: std.mem.Allocator,
        io: std.Io,
        budget_ns: u64,
    ) chock_core.mcp.Error![]const chock_core.mcp.Declared {
        _ = ptr;
        _ = arena;
        _ = io;
        _ = budget_ns;
        return &.{};
    }

    pub fn callFn(
        ptr: *anyopaque,
        arena: std.mem.Allocator,
        io: std.Io,
        name: []const u8,
        arguments: []const u8,
        budget_ns: u64,
    ) chock_core.mcp.Error!chock_core.mcp.Outcome {
        _ = arena;
        _ = io;
        _ = name;
        _ = arguments;
        _ = budget_ns;
        const self: *ProbeHost = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        return .{ .text = self.text, .is_error = self.is_error };
    }
};
pub const PluginProbeHost = struct {
    text: []const u8,
    is_error: bool,
    calls: usize = 0,
    last_index: u32 = std.math.maxInt(u32),

    pub fn host(self: *PluginProbeHost) chock_core.plugin.Host {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.plugin.Host.VTable{ .call = callFn };

    pub fn callFn(
        ptr: *anyopaque,
        arena: std.mem.Allocator,
        io: std.Io,
        index: u32,
        name: []const u8,
        arguments: []const u8,
        budget_ns: u64,
    ) chock_core.plugin.Error!chock_core.plugin.Outcome {
        _ = arena;
        _ = io;
        _ = name;
        _ = arguments;
        _ = budget_ns;
        const self: *PluginProbeHost = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        self.last_index = index;
        return .{ .text = self.text, .is_error = self.is_error };
    }
};
pub const AllowEverything = struct {
    pub fn decider(self: *AllowEverything) chock_core.mcp.Decider {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.mcp.Decider.VTable{ .decide = decideFn };

    pub fn decideFn(ptr: *anyopaque, tool: []const u8, action: []const u8) chock_policy.table.Decision {
        _ = ptr;
        _ = tool;
        _ = action;
        return .allow;
    }
};

pub const RecordingToolRunner = struct {
    context: *const chock_core.tools.Context,
    tool_env: *const std.process.Environ.Map,
    calls: usize = 0,
    last_store_paths: []const []const u8 = &.{},
    last_read_only_mounts: []const chock_core.tools.ToolchainMount = &.{},
    last_path: []const u8 = "",

    pub fn runner(self: *RecordingToolRunner) chock_core.Loop.ToolRunner {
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
        _ = action;
        _ = io;
        const self: *RecordingToolRunner = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        self.last_store_paths = self.context.store_paths;
        self.last_read_only_mounts = self.context.read_only_mounts;
        self.last_path = self.tool_env.get("PATH") orelse "";
        return .{
            .call_id = try gpa.dupe(u8, call.call_id),
            .output = try gpa.dupe(u8, "ran"),
            .is_error = false,
            .truncated = false,
        };
    }
};

pub fn writeChockZon(io: std.Io, dir: std.Io.Dir, source: []const u8) !void {
    var file = try dir.createFile(io, chock_policy.workspace.file_name, .{ .truncate = true });
    defer file.close(io);
    try file.writeStreamingAll(io, source);
}

pub const RecordingObserver = struct {
    gpa: std.mem.Allocator,
    said: std.ArrayList(u8) = .empty,

    pub fn deinit(self: *RecordingObserver) void {
        self.said.deinit(self.gpa);
    }

    pub fn observer(self: *RecordingObserver) chock_core.Loop.Observer {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.Observer.VTable{
        .onEvent = onEventFn,
        .onPiece = onPieceFn,
        .onNotice = onNoticeFn,
    };

    pub fn onEventFn(ptr: *anyopaque, id: u64, ev: chock_proto.event.Event) void {
        const self: *RecordingObserver = @ptrCast(@alignCast(ptr));
        self.said.print(self.gpa, "event {d} {s}\n", .{ id, @tagName(ev) }) catch {};
    }

    pub fn onPieceFn(ptr: *anyopaque, piece: chock_core.Loop.Piece) void {
        const self: *RecordingObserver = @ptrCast(@alignCast(ptr));
        switch (piece) {
            .text => |text| self.said.print(self.gpa, "text {s}\n", .{text}) catch {},
            .reasoning => |text| self.said.print(self.gpa, "reasoning {s}\n", .{text}) catch {},
        }
    }

    pub fn onNoticeFn(ptr: *anyopaque, text: []const u8) void {
        const self: *RecordingObserver = @ptrCast(@alignCast(ptr));
        self.said.print(self.gpa, "notice {s}\n", .{text}) catch {};
    }
};

pub fn makeGitProject(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    project: []const u8,
) !void {
    const steps: []const []const []const u8 = &.{
        &.{"init"},
        &.{ "config", "user.email", "test@example.com" },
        &.{ "config", "user.name", "Test" },
    };
    for (steps) |argv| {
        var output = try chock_workspace.git.run(arena, io, env, project, argv, null);
        defer output.deinit(arena);
        try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, output.term);
    }

    const tracked = try std.fmt.allocPrint(arena, "{s}/tracked.txt", .{project});
    {
        var handle = try std.Io.Dir.createFileAbsolute(io, tracked, .{});
        defer handle.close(io);
        try handle.writeStreamingAll(io, "hello\n");
    }

    const commits: []const []const []const u8 = &.{
        &.{ "add", "tracked.txt" },
        &.{ "commit", "-m", "first commit" },
    };
    for (commits) |argv| {
        var output = try chock_workspace.git.run(arena, io, env, project, argv, null);
        defer output.deinit(arena);
        try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, output.term);
    }
}

/// Counts what reaches it and answers nothing of its own: the serve runner is
/// what these tests are about.
pub const PassedToolRunner = struct {
    calls: usize = 0,

    pub fn runner(self: *PassedToolRunner) chock_core.Loop.ToolRunner {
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
        _ = .{ io, action };
        const self: *PassedToolRunner = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        return .{
            .call_id = try gpa.dupe(u8, call.call_id),
            .output = try gpa.dupe(u8, "passed through"),
            .is_error = false,
            .truncated = false,
        };
    }
};

//! The language server a write goes past. What the server said rides back on the
//! same tool result, and a call that is not a write is passed straight through.

const std = @import("std");
const chock_core = @import("chock-core");
const chock_proto = @import("chock-proto");

const testing = std.testing;

pub const DiagnosticToolRunner = struct {
    inner: chock_core.Loop.ToolRunner,
    session: *chock_core.lsp.Session,

    pub fn runner(self: *DiagnosticToolRunner) chock_core.Loop.ToolRunner {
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
        const self: *DiagnosticToolRunner = @ptrCast(@alignCast(ptr));
        const result = try self.inner.dispatch(gpa, io, call, action);

        if (result.is_error) return result;

        errdefer {
            gpa.free(result.call_id);
            gpa.free(result.output);
        }

        const path = (try chock_core.tools.writtenPathIn(gpa, call.tool, call.arguments)) orelse
            return result;
        defer gpa.free(path);

        const block = (try self.session.afterWrite(gpa, io, path)) orelse return result;
        defer gpa.free(block);

        const joined = try std.mem.concat(gpa, u8, &.{ result.output, block });
        gpa.free(result.output);

        var with_diagnostics = result;
        with_diagnostics.output = joined;
        return with_diagnostics;
    }
};

const StubToolRunner = struct {
    output: []const u8 = "wrote src/main.zig, 12 bytes, file_hash 0123456789abcdef\n",
    is_error: bool = false,
    calls: usize = 0,

    fn runner(self: *StubToolRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    fn dispatchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        _ = action;
        _ = io;
        const self: *StubToolRunner = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        return .{
            .call_id = try gpa.dupe(u8, call.call_id),
            .output = try gpa.dupe(u8, self.output),
            .is_error = self.is_error,
            .truncated = false,
        };
    }
};

const StubServer = struct {
    diagnostic: chock_core.lsp.Diagnostic = .{
        .path = "src/main.zig",
        .line = 12,
        .column = 5,
        .severity = .err,
        .message = "expected type 'u8', found 'void'",
    },
    calls: usize = 0,

    fn server(self: *StubServer) chock_core.lsp.Server {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.lsp.Server.VTable{ .diagnose = diagnoseFn };

    fn diagnoseFn(
        ptr: *anyopaque,
        arena: std.mem.Allocator,
        io: std.Io,
        ask: chock_core.lsp.Ask,
    ) std.mem.Allocator.Error!chock_core.lsp.Answer {
        _ = io;
        _ = ask;
        const self: *StubServer = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        const list = try arena.alloc(chock_core.lsp.Diagnostic, 1);
        list[0] = self.diagnostic;
        return .{ .reported = list };
    }
};

test "a write that worked carries what the language server said, on the same result" {
    const gpa = testing.allocator;

    for ([_][]const u8{ "write_file", "edit_file" }) |tool| {
        var inner = StubToolRunner{};
        var stub = StubServer{};
        var session = chock_core.lsp.Session{
            .program = "zls",
            .suffixes = &.{".zig"},
            .server = stub.server(),
        };
        var diagnosing = DiagnosticToolRunner{ .inner = inner.runner(), .session = &session };

        const result = try diagnosing.runner().dispatch(gpa, testing.io, .{
            .call_id = "call1",
            .tool = tool,
            .arguments = "{\"path\":\"src/main.zig\",\"content\":\"x\",\"old_string\":\"a\",\"new_string\":\"b\"}",
        }, "");
        defer gpa.free(result.call_id);
        defer gpa.free(result.output);

        try testing.expect(std.mem.startsWith(u8, result.output, "wrote src/main.zig"));
        try testing.expect(std.mem.indexOf(u8, result.output, "1 problem after this edit") != null);
        try testing.expect(std.mem.indexOf(u8, result.output, "src/main.zig:12:5: error:") != null);
        try testing.expectEqual(@as(usize, 1), stub.calls);
    }
}

test "a session with no language server hands back the tool result byte for byte" {
    const gpa = testing.allocator;

    var inner = StubToolRunner{};
    var session = chock_core.lsp.Session{};
    var diagnosing = DiagnosticToolRunner{ .inner = inner.runner(), .session = &session };

    const result = try diagnosing.runner().dispatch(gpa, testing.io, .{
        .call_id = "call1",
        .tool = "write_file",
        .arguments = "{\"path\":\"src/main.zig\",\"content\":\"x\"}",
    }, "");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expectEqualStrings(inner.output, result.output);
    try testing.expect(!result.is_error);
}

test "a refused write and a call that is not a write are both passed straight through" {
    const gpa = testing.allocator;

    {
        var inner = StubToolRunner{
            .output = "old_string does not appear in src/main.zig, so nothing was written",
            .is_error = true,
        };
        var stub = StubServer{};
        var session = chock_core.lsp.Session{ .suffixes = &.{".zig"}, .server = stub.server() };
        var diagnosing = DiagnosticToolRunner{ .inner = inner.runner(), .session = &session };

        const result = try diagnosing.runner().dispatch(gpa, testing.io, .{
            .call_id = "call1",
            .tool = "edit_file",
            .arguments = "{\"path\":\"src/main.zig\",\"old_string\":\"a\",\"new_string\":\"b\"}",
        }, "");
        defer gpa.free(result.call_id);
        defer gpa.free(result.output);

        try testing.expectEqualStrings(inner.output, result.output);
        try testing.expect(result.is_error);
        try testing.expectEqual(@as(usize, 0), stub.calls);
    }

    for ([_][]const u8{ "read_file", "grep", "glob", "list_directory", "run_command" }) |tool| {
        var inner = StubToolRunner{ .output = "the tool's own answer" };
        var stub = StubServer{};
        var session = chock_core.lsp.Session{ .suffixes = &.{".zig"}, .server = stub.server() };
        var diagnosing = DiagnosticToolRunner{ .inner = inner.runner(), .session = &session };

        const result = try diagnosing.runner().dispatch(gpa, testing.io, .{
            .call_id = "call1",
            .tool = tool,
            .arguments = "{\"path\":\"src/main.zig\",\"pattern\":\"x\",\"argv\":[\"zig\",\"build\"]}",
        }, "");
        defer gpa.free(result.call_id);
        defer gpa.free(result.output);

        try testing.expectEqualStrings("the tool's own answer", result.output);
        try testing.expectEqual(@as(usize, 0), stub.calls);
    }
}

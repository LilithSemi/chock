//! Logs and workspaces the sessions tests build, and the console they answer a
//! question with.

const std = @import("std");
const chock_proto = @import("chock-proto");
const event = chock_proto.event;
const chain = chock_proto.chain;

const approval = @import("../approval.zig");
const sessions_cmd = @import("../sessions.zig");
const log_suffix = sessions_cmd.log_suffix;
const readLog = sessions_cmd.readLog;
const work_suffix = sessions_cmd.work_suffix;
const writeLog = sessions_cmd.writeLog;

pub const FakeConsole = struct {
    gpa: std.mem.Allocator,
    replies: []const approval.Console.Read,
    lines: []const []const u8 = &.{},
    reads: usize = 0,
    lines_taken: usize = 0,
    shown: std.ArrayList(u8) = .empty,

    pub fn console(self: *FakeConsole) approval.Console {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = approval.Console.VTable{ .write = writeFn, .read = readFn };

    pub fn deinit(self: *FakeConsole) void {
        self.shown.deinit(self.gpa);
    }

    pub fn writeFn(ptr: *anyopaque, io: std.Io, bytes: []const u8) void {
        _ = io;
        const self: *FakeConsole = @ptrCast(@alignCast(ptr));
        self.shown.appendSlice(self.gpa, bytes) catch {};
    }

    pub fn readFn(ptr: *anyopaque, io: std.Io, buffer: []u8, budget_ms: u64) approval.Console.Read {
        _ = io;
        _ = budget_ms;
        const self: *FakeConsole = @ptrCast(@alignCast(ptr));
        const index = @min(self.reads, self.replies.len - 1);
        self.reads += 1;
        switch (self.replies[index]) {
            .bytes => {
                if (self.lines_taken >= self.lines.len) return .ended;
                const line = self.lines[self.lines_taken];
                self.lines_taken += 1;
                std.debug.assert(line.len <= buffer.len);
                @memcpy(buffer[0..line.len], line);
                return .{ .bytes = line.len };
            },
            else => |other| return other,
        }
    }
};

pub fn makeLog(
    arena: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    id: []const u8,
    events: []const event.Event,
) !void {
    std.Io.Dir.createDirAbsolute(io, dir, .default_dir) catch |err| switch (err) {
        error.PathAlreadyExists => {},
        else => return err,
    };
    const path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}" ++ log_suffix, .{ dir, id }, 0);

    const log = try chock_proto.log.Log.open(io, path, id);
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(io);

    var locked = try store.lock(io);
    defer locked.unlock(io) catch {};
    _ = try locked.append(arena, io, .{ .session_start = .{
        .agent_kind = "coder",
        .model_alias = "main",
        .parent_session = "",
    } }, 0);
    for (events) |one| _ = try locked.append(arena, io, one, 0);
}

pub fn makeWorkspace(arena: std.mem.Allocator, io: std.Io, dir: []const u8, id: []const u8) ![]const u8 {
    const work = try std.fmt.allocPrint(arena, "{s}/{s}" ++ work_suffix, .{ dir, id });
    try std.Io.Dir.createDirAbsolute(io, work, .default_dir);
    const file = try std.fmt.allocPrint(arena, "{s}/agent-wrote-this.txt", .{work});
    var handle = try std.Io.Dir.createFileAbsolute(io, file, .{});
    defer handle.close(io);
    try handle.writeStreamingAll(io, "1234567890");
    return file;
}

pub fn readLogLineAt(arena: std.mem.Allocator, io: std.Io, path: [:0]const u8, offset: u64) ![]u8 {
    var backing = chock_proto.storage.JsonLines{
        .log = try chock_proto.log.Log.open(io, path, ""),
    };
    const store = backing.storage();
    defer store.close(io);
    var replay = try store.replay(arena, io, offset);
    defer replay.deinit();
    const parsed = (try replay.next(io)).?;
    defer parsed.deinit();
    return arena.dupe(u8, replay.line());
}

pub fn editLog(
    arena: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    id: []const u8,
    find: []const u8,
    replacement: []const u8,
) !void {
    std.debug.assert(find.len == replacement.len);
    const bytes = try readLog(arena, io, dir, id);
    const at = std.mem.indexOf(u8, bytes, find).?;
    @memcpy(bytes[at..][0..replacement.len], replacement);
    try writeLog(arena, io, dir, id, bytes);
}

pub fn tearLog(arena: std.mem.Allocator, io: std.Io, dir: []const u8, id: []const u8) !u64 {
    const bytes = try readLog(arena, io, dir, id);
    const at = bytes.len;
    const torn = try std.fmt.allocPrint(arena, "{s}{{\"id\":0,\"sessi", .{bytes});
    try writeLog(arena, io, dir, id, torn);
    return at;
}

pub fn repairLog(
    arena: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    id: []const u8,
    find: []const u8,
    replacement: []const u8,
) !void {
    std.debug.assert(find.len == replacement.len);
    const bytes = try readLog(arena, io, dir, id);
    const at = std.mem.indexOf(u8, bytes, find).?;
    @memcpy(bytes[at..][0..replacement.len], replacement);

    const marker = "\"prev\":\"";
    var start: usize = 0;
    var previous: ?chain.Digest = null;
    while (std.mem.indexOfScalarPos(u8, bytes, start, '\n')) |end| {
        if (previous) |digest| {
            if (std.mem.indexOf(u8, bytes[start..end], marker)) |found| {
                @memcpy(bytes[start + found + marker.len ..][0..chain.digest_len], &digest);
            }
        }
        previous = chain.of(bytes[start..end]);
        start = end + 1;
    }
    try writeLog(arena, io, dir, id, bytes);
}

pub fn makeCountedLog(
    arena: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    id: []const u8,
    count: usize,
) !void {
    const events = try arena.alloc(event.Event, count);
    for (events, 0..) |*one, i| {
        const text = try std.fmt.allocPrint(arena, "event number {d}", .{i});
        const content = try arena.alloc(event.ContentPart, 1);
        content[0] = .{ .text = text };
        one.* = .{ .message = .{ .role = .user, .content = content } };
    }
    try makeLog(arena, io, dir, id, events);
}

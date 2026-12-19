//! Fakes the chock-nix tests share. A fake answers from a table, and the table
//! is what a test says nix did.

const std = @import("std");

const provision = @import("provision.zig");
const proc = @import("proc.zig");

pub const FakeRunner = struct {
    gpa: std.mem.Allocator,
    answers: []const Answer,
    calls: usize = 0,
    seen: std.ArrayList(Seen) = .empty,

    pub const Answer = struct {
        code: u8 = 0,
        stdout: []const u8 = "",
        stderr: []const u8 = "",
    };

    pub const Seen = struct {
        program: provision.Program,
        args: []const []const u8,
        pins: usize,
        stdin: []const u8,
    };

    pub fn deinit(self: *FakeRunner) void {
        for (self.seen.items) |one| {
            for (one.args) |arg| self.gpa.free(arg);
            self.gpa.free(one.args);
            self.gpa.free(one.stdin);
        }
        self.seen.deinit(self.gpa);
    }

    pub fn runner(self: *FakeRunner) provision.Runner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = provision.Runner.VTable{ .run = runFn };

    fn runFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        call: provision.Invocation,
    ) provision.Error!proc.Output {
        _ = io;
        const self: *FakeRunner = @ptrCast(@alignCast(ptr));
        std.debug.assert(self.calls < self.answers.len);

        const args = try self.gpa.alloc([]const u8, call.args.len);
        for (call.args, args) |from, *to| to.* = try self.gpa.dupe(u8, from);
        try self.seen.append(self.gpa, .{
            .program = call.program,
            .args = args,
            .pins = call.pins.len,
            .stdin = try self.gpa.dupe(u8, call.stdin),
        });

        const answer = self.answers[self.calls];
        self.calls += 1;
        return .{
            .term = .{ .exited = answer.code },
            .stdout = try allocator.dupe(u8, answer.stdout),
            .stderr = try allocator.dupe(u8, answer.stderr),
        };
    }
};

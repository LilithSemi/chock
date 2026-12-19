//! Runs a program on the host and reads what it wrote. Every command

const std = @import("std");

const diagnostic = @import("diagnostic.zig");
pub const Diagnostic = diagnostic.Diagnostic;

pub const Error = error{
    ProgramNotFound,
    OutputTooLong,
    TimedOut,
    Unexpected,
    OutOfMemory,
};

pub const Output = struct {
    term: std.process.Child.Term,
    stdout: []u8,
    stderr: []u8,

    pub fn deinit(self: *Output, allocator: std.mem.Allocator) void {
        allocator.free(self.stdout);
        allocator.free(self.stderr);
        self.* = undefined;
    }

    pub fn succeeded(self: Output) bool {
        return switch (self.term) {
            .exited => |code| code == 0,
            else => false,
        };
    }
};

pub const Options = struct {
    argv: []const []const u8,
    env: ?*const std.process.Environ.Map = null,
    cwd: ?[]const u8 = null,
    max_output_bytes: usize = 8 * 1024 * 1024,
    timeout_ns: ?u64 = null,
    stdin: []const u8 = "",
    diag: ?diagnostic.Sink = null,
};

pub fn run(allocator: std.mem.Allocator, io: std.Io, options: Options) Error!Output {
    std.debug.assert(options.argv.len != 0);
    std.debug.assert(std.fs.path.isAbsolute(options.argv[0]));

    var child = std.process.spawn(io, .{
        .argv = options.argv,
        .cwd = if (options.cwd) |dir| .{ .path = dir } else .inherit,
        .environ_map = options.env,
        .stdin = if (options.stdin.len == 0) .ignore else .pipe,
        .stdout = .pipe,
        .stderr = .pipe,
    }) catch |err| switch (err) {
        error.FileNotFound => return error.ProgramNotFound,
        error.OutOfMemory => return error.OutOfMemory,
        else => |e| {
            // The name is copied, not borrowed: argv[0] can live in an arena the caller destroys as this error travels up.
            try diagnostic.noteNamed(options.diag, .program_not_started, options.argv[0], e);
            return error.Unexpected;
        },
    };
    errdefer child.kill(io);

    // The feeder takes the pipe, because `wait` and `kill` both close whatever
    // the child still holds and a second close of the same descriptor can take
    // down a file another fiber opened in between.
    const to_feed = child.stdin;
    child.stdin = null;

    var feed_failed: std.atomic.Value(bool) = .init(false);
    var feeder = if (to_feed) |file| io.concurrent(feedStdin, .{
        io,
        file,
        options.stdin,
        &feed_failed,
    }) catch |err| switch (err) {
        // Nothing holds the pipe now that the child does not, so it closes here
        // or it leaks.
        error.ConcurrencyUnavailable => {
            file.close(io);
            return error.Unexpected;
        },
    } else null;
    defer {
        if (feeder) |*future| future.cancel(io);
    }

    var timed_out: std.atomic.Value(bool) = .init(false);
    var timer = if (options.timeout_ns) |timeout_ns|
        io.concurrent(killAfter, .{ io, &child, &timed_out, timeout_ns }) catch null
    else
        null;
    defer {
        if (timer) |*future| _ = future.cancel(io);
    }

    const streams = readPipes(allocator, io, &child, options.max_output_bytes) catch |err| {
        if (timer) |*future| _ = future.cancel(io);
        timer = null;
        if (timed_out.load(.acquire)) return error.TimedOut;
        return err;
    };
    errdefer {
        allocator.free(streams.stdout);
        allocator.free(streams.stderr);
    }

    if (timer) |*future| _ = future.cancel(io);
    timer = null;
    if (timed_out.load(.acquire)) return error.TimedOut;

    const term = child.wait(io) catch |err| {
        try diagnostic.noteNamed(options.diag, .program_wait_failed, options.argv[0], err);
        return error.Unexpected;
    };

    // The flag is only true once the feeder has stopped, and a child that
    // exited gives its writer EPIPE, so this await returns.
    if (feeder) |*future| {
        future.await(io);
        feeder = null;
    }

    // A program that read only part of its input is a fault here, although a
    // program that stops reading early is within its rights elsewhere: the one
    // caller feeds a database dump, and a short dump loads as a working one.
    if (feed_failed.load(.acquire)) {
        try diagnostic.noteNamed(options.diag, .program_wait_failed, options.argv[0], error.WriteFailed);
        return error.Unexpected;
    }

    return .{ .term = term, .stdout = streams.stdout, .stderr = streams.stderr };
}

/// A closure's database dump runs to megabytes, which is over a pipe's buffer,
/// so writing it before reading stdout would stop both sides. The close is the
/// reader's end of input, and this fiber owns the pipe.
fn feedStdin(io: std.Io, file: std.Io.File, bytes: []const u8, failed: *std.atomic.Value(bool)) void {
    std.Io.File.writeStreamingAll(file, io, bytes) catch failed.store(true, .release);
    file.close(io);
}

fn killAfter(
    io: std.Io,
    child: *std.process.Child,
    timed_out: *std.atomic.Value(bool),
    timeout_ns: u64,
) void {
    std.Io.sleep(io, .fromNanoseconds(@intCast(timeout_ns)), .awake) catch return;
    timed_out.store(true, .release);
    child.kill(io);
}

fn readPipes(
    allocator: std.mem.Allocator,
    io: std.Io,
    child: *std.process.Child,
    limit: usize,
) Error!struct { stdout: []u8, stderr: []u8 } {
    var stderr_future = io.concurrent(readStream, .{ allocator, io, child.stderr.?, limit }) catch |err| switch (err) {
        error.ConcurrencyUnavailable => return error.Unexpected,
    };
    errdefer if (stderr_future.cancel(io)) |slice| allocator.free(slice) else |_| {};

    const stdout = try readStream(allocator, io, child.stdout.?, limit);
    errdefer allocator.free(stdout);
    const stderr = try stderr_future.await(io);

    return .{ .stdout = stdout, .stderr = stderr };
}

fn readStream(allocator: std.mem.Allocator, io: std.Io, file: std.Io.File, limit: usize) Error![]u8 {
    var file_reader: std.Io.File.Reader = .initStreaming(file, io, &.{});
    return file_reader.interface.allocRemaining(allocator, .limited(limit)) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.StreamTooLong => error.OutputTooLong,
        else => error.Unexpected,
    };
}

pub fn resolve(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    name: []const u8,
) Error![]u8 {
    const path_value = env.get("PATH") orelse return error.ProgramNotFound;
    var it = std.mem.tokenizeScalar(u8, path_value, ':');
    while (it.next()) |dir| {
        const candidate = try std.fs.path.join(allocator, &.{ dir, name });
        const stat = std.Io.Dir.cwd().statFile(io, candidate, .{}) catch {
            allocator.free(candidate);
            continue;
        };
        if (stat.kind == .directory) {
            allocator.free(candidate);
            continue;
        }
        return candidate;
    }
    return error.ProgramNotFound;
}

test "resolve finds a program on PATH and refuses one that is not there" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(std.testing.io, &buffer);
    const dir_path = buffer[0..len];

    {
        var file = try tmp.dir.createFile(std.testing.io, "a-program", .{});
        defer file.close(std.testing.io);
    }

    var env = std.process.Environ.Map.init(allocator);
    defer env.deinit();
    try env.put("PATH", dir_path);

    const found = try resolve(allocator, std.testing.io, &env, "a-program");
    defer allocator.free(found);
    try std.testing.expect(std.mem.endsWith(u8, found, "/a-program"));

    try std.testing.expectError(
        error.ProgramNotFound,
        resolve(allocator, std.testing.io, &env, "not-a-program"),
    );
}

test "resolve skips a directory that shares the program's name" {
    const allocator = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(std.testing.io, &buffer);
    const dir_path = buffer[0..len];

    try tmp.dir.createDir(std.testing.io, "shadow", .default_dir);
    var shadow = try tmp.dir.openDir(std.testing.io, "shadow", .{});
    defer shadow.close(std.testing.io);
    try shadow.createDir(std.testing.io, "a-program", .default_dir);

    var real = try tmp.dir.openDir(std.testing.io, ".", .{});
    defer real.close(std.testing.io);
    {
        var file = try real.createFile(std.testing.io, "a-program", .{});
        defer file.close(std.testing.io);
    }

    const shadow_first = try std.fmt.allocPrint(allocator, "{s}/shadow:{s}", .{ dir_path, dir_path });
    defer allocator.free(shadow_first);

    var env = std.process.Environ.Map.init(allocator);
    defer env.deinit();
    try env.put("PATH", shadow_first);

    const found = try resolve(allocator, std.testing.io, &env, "a-program");
    defer allocator.free(found);
    try std.testing.expect(std.mem.indexOf(u8, found, "/shadow/") == null);
}

test "a program that cannot be started names the fault, and it reaches the caller" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(std.testing.io, &buffer);
    const a_directory = buffer[0..len];

    var diag: ?Diagnostic = null;
    defer if (diag) |*d| d.deinit(allocator);
    const result = run(allocator, std.testing.io, .{
        .argv = &.{a_directory},
        .diag = diagnostic.sinkOf(allocator, &diag),
    });
    if (result) |output| {
        var owned = output;
        owned.deinit(allocator);
        return error.SkipZigTest;
    } else |err| {
        try std.testing.expectEqual(@as(anyerror, error.Unexpected), err);
        try std.testing.expectEqualStrings(a_directory, diag.?.program_not_started.name);

        var line_buffer: [std.fs.max_path_bytes + 64]u8 = undefined;
        const line = try std.fmt.bufPrint(&line_buffer, "{f}", .{&diag.?});
        try std.testing.expect(std.mem.startsWith(u8, line, "spawning "));
    }
}

test "a caller that wants no diagnostic gets the same error and stores nothing" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(std.testing.io, &buffer);

    const result = run(allocator, std.testing.io, .{ .argv = &.{buffer[0..len]} });
    if (result) |output| {
        var owned = output;
        owned.deinit(allocator);
        return error.SkipZigTest;
    } else |err| {
        try std.testing.expectEqual(@as(anyerror, error.Unexpected), err);
    }
}

test "a host process is killed when its deadline expires" {
    const allocator = std.testing.allocator;
    var env = try std.testing.environ.createMap(allocator);
    defer env.deinit();

    const sleep = resolve(allocator, std.testing.io, &env, "sleep") catch return error.SkipZigTest;
    defer allocator.free(sleep);

    try std.testing.expectError(error.TimedOut, run(allocator, std.testing.io, .{
        .argv = &.{ sleep, "10" },
        .timeout_ns = 10 * std.time.ns_per_ms,
    }));
}

test "a program is fed more than a pipe holds, and reads all of it" {
    const allocator = std.testing.allocator;
    var env = try std.testing.environ.createMap(allocator);
    defer env.deinit();

    const cat = resolve(allocator, std.testing.io, &env, "cat") catch return error.SkipZigTest;
    defer allocator.free(cat);

    // Over any pipe buffer, so the writer blocks until the reader drains it.
    // A feeder on the calling fiber would stop here for good. This host gives a
    // pipe 1 MiB, and 64 KiB is the usual, so the size is above both.
    const fed = try allocator.alloc(u8, 4 * 1024 * 1024);
    defer allocator.free(fed);
    for (fed, 0..) |*byte, index| byte.* = @truncate(index);

    var output = try run(allocator, std.testing.io, .{
        .argv = &.{cat},
        .stdin = fed,
        .timeout_ns = 30 * std.time.ns_per_s,
    });
    defer output.deinit(allocator);

    try std.testing.expect(output.succeeded());
    try std.testing.expectEqualSlices(u8, fed, output.stdout);
}

test "a program that reads none of its input is a fault, not a success" {
    const allocator = std.testing.allocator;
    var env = try std.testing.environ.createMap(allocator);
    defer env.deinit();

    const program = resolve(allocator, std.testing.io, &env, "true") catch return error.SkipZigTest;
    defer allocator.free(program);

    const fed = try allocator.alloc(u8, 4 * 1024 * 1024);
    defer allocator.free(fed);
    @memset(fed, 'x');

    // Fail closed. The one caller feeds a database dump, and nix-store reads
    // every byte of one, so a reader that takes none of it did not get a dump.
    try std.testing.expectError(error.Unexpected, run(allocator, std.testing.io, .{
        .argv = &.{program},
        .stdin = fed,
        .timeout_ns = 30 * std.time.ns_per_s,
    }));
}

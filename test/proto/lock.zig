//! The one log lock test that needs a real second process. flock locks an open
//! file description, so two `Log` values in one test binary would contend for
//! real and show nothing about two processes.

const std = @import("std");
const chock_proto = @import("chock-proto");

// The default test runner panics on argv it does not know, so build.zig embeds the helper path.
const lock_helper_path = @import("lock_helper_path").lock_helper_path;

/// Goes through `std.Io`, since a raw `std.os.linux.read` sends a syscall number that means something else on macOS.
fn readOneByte(io: std.Io, file: std.Io.File) bool {
    var byte: [1]u8 = undefined;
    while (true) {
        const count = file.readStreaming(io, &.{&byte}) catch return false;
        if (count == 0) continue;
        return count == 1;
    }
}

test "a second process cannot take the lock while the first holds it" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var dir_path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_path = try chock_proto.log.absoluteDirPath(std.testing.io, &dir_path_buffer, tmp.dir);
    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&path_buffer, "{s}/second-process-lock", .{dir_path}, 0);

    // Make the file and its header first, or the helper's open races this one.
    {
        var seed = try chock_proto.log.Log.open(std.testing.io, path, "01TESTSESSION");
        seed.close(std.testing.io);
    }

    var child = try std.process.spawn(std.testing.io, .{
        .argv = &.{ lock_helper_path, path },
        .stdin = .pipe,
        .stdout = .pipe,
        .stderr = .ignore,
    });

    // Wait for the helper, or this runs ahead of its own flock call.
    try std.testing.expect(readOneByte(std.testing.io, child.stdout.?));

    var second = try chock_proto.log.Log.open(std.testing.io, path, "01TESTSESSION");
    defer second.close(std.testing.io);
    try std.testing.expectError(error.Busy, second.lock(std.testing.io));

    try child.stdin.?.writeStreamingAll(std.testing.io, "g");

    const term = try child.wait(std.testing.io);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, term);
}

const scanned_roots = [_][]const u8{ "lib", "src", "test" };

const spawned_programs = [_][]const u8{
    // `main` points `src/tty.zig`'s streams at the process's own descriptors, so it may name standard error.
    "src/main.zig",
    // The phase worker streams Nix build logs on its captured error descriptor.
    "src/derive.zig",
    "test/sandbox/probe.zig",
    "test/sandbox/probe/",
    "test/workspace/escape_probe.zig",
    "test/workspace/overlay_helper.zig",
    "test/core/tools_probe.zig",
    "test/core/lsp_probe.zig",
    "test/core/lsp_zls_probe.zig",
    "test/core/tree_child.zig",
    "test/core/subagent_child.zig",
    "test/proto/lock_helper.zig",
};

/// Each of these owns descriptor 1, for a protocol it speaks or for a terminal
/// this process holds. Every other place writes through `tty`, which gives a
/// test nothing, because under `zig build` descriptor 1 is the runner's pipe.
const own_stdout_programs = [_][]const u8{
    "src/main.zig",
    // These internal workers send their results over a dedicated stdout pipe.
    "src/derive.zig",
    "src/run/nix_eval.zig",
    "src/tty.zig",
    "src/ui.zig",
    "src/login.zig",
    "src/askpass.zig",
    "src/acp.zig",
    "test/redteam/main.zig",
    "test/proto/lock_helper.zig",
};

/// Each string is built from pieces so this file does not hold the text it looks for.
const banned_calls = [_][]const u8{
    "std.debug." ++ "print(",
    "stderr" ++ "()",
};

const own_stdout_call = "stdout" ++ "()";

/// `\\` matters because `test/core/tools.zig` holds the source of a program that does print.
fn isCommentOrStringLine(line: []const u8) bool {
    const text = std.mem.trimStart(u8, line, " \t");
    return std.mem.startsWith(u8, text, "//") or std.mem.startsWith(u8, text, "\\\\");
}

/// A name that ends in a slash stands for a whole directory, because a program
/// that outgrew one file is still one program.
fn isListed(path: []const u8, list: []const []const u8) bool {
    for (list) |name| {
        if (std.mem.endsWith(u8, name, "/")) {
            if (std.mem.startsWith(u8, path, name)) return true;
            continue;
        }
        if (std.mem.eql(u8, name, path)) return true;
    }
    return false;
}

fn scan(
    allocator: std.mem.Allocator,
    io: std.Io,
    calls: []const []const u8,
    allowed: []const []const u8,
    names: []const u8,
    found: *std.ArrayList(u8),
) !void {
    for (scanned_roots) |root| {
        var dir = std.Io.Dir.cwd().openDir(io, root, .{ .iterate = true }) catch
            return error.TheSourceTreeIsNotWhereThisTestWasStarted;
        defer dir.close(io);

        var walker = try dir.walk(allocator);
        defer walker.deinit();

        while (try walker.next(io)) |entry| {
            if (entry.kind != .file) continue;
            if (!std.mem.endsWith(u8, entry.path, ".zig")) continue;

            const path = try std.fs.path.join(allocator, &.{ root, entry.path });
            defer allocator.free(path);
            if (isListed(path, allowed)) continue;

            const text = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(4 * 1024 * 1024));
            defer allocator.free(text);

            var number: usize = 0;
            var lines = std.mem.splitScalar(u8, text, '\n');
            while (lines.next()) |line| {
                number += 1;
                if (isCommentOrStringLine(line)) continue;
                for (calls) |call| {
                    if (std.mem.indexOf(u8, line, call) == null) continue;
                    try found.print(allocator, "{s}:{d} names {s}\n", .{ path, number, names });
                }
            }
        }
    }
}

test "no source line outside main names standard error, which is the spelling half of the rule" {
    const allocator = std.testing.allocator;

    var found: std.ArrayList(u8) = .empty;
    defer found.deinit(allocator);

    try scan(allocator, std.testing.io, &banned_calls, &spawned_programs, "standard error", &found);
    try std.testing.expectEqualStrings("", found.items);
}

test "no source line outside the few that own descriptor 1 names standard output" {
    const allocator = std.testing.allocator;

    var found: std.ArrayList(u8) = .empty;
    defer found.deinit(allocator);

    try scan(
        allocator,
        std.testing.io,
        &.{own_stdout_call},
        &own_stdout_programs,
        "standard output",
        &found,
    );
    try std.testing.expectEqualStrings("", found.items);
}

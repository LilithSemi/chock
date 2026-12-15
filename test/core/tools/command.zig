//! Running a program: where it runs, what it may be, and what happens when it outlives its bound.
//!
//! Every test here goes through the probe in `test/core/tools.zig`, which
//! runs one real tool call in a real sandbox and reads back what it did.

const std = @import("std");
const palisade = @import("palisade");
const chock_core = @import("chock-core");
const chock_workspace = @import("chock-workspace");
const Workspace = chock_workspace.Workspace;
const git = chock_workspace.git;

const harness = @import("../tools.zig");
const GitProject = harness.GitProject;
const PlainProject = harness.PlainProject;
const Scratchpad = harness.Scratchpad;
const ToolchainCache = harness.ToolchainCache;
const allowScratchCleanup = harness.allowScratchCleanup;
const argvJson = harness.argvJson;
const captureRefs = harness.captureRefs;
const countRealObjects = harness.countRealObjects;
const findOnHostPath = harness.findOnHostPath;
const hostHasTrustStore = harness.hostHasTrustStore;
const runToolCall = harness.runToolCall;
const runToolCallWith = harness.runToolCallWith;
const writeFile = harness.writeFile;
const testing = std.testing;

test "run_command runs in the workspace and returns what the program wrote" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const hello_path = try std.fs.path.join(allocator, &.{ ov.project, "hello.txt" });
    defer allocator.free(hello_path);
    try writeFile(std.testing.io, hello_path, "workspace content\n");

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    var outcome = try runToolCall(allocator, &workspace, root_tmp, "run_command", "{\"argv\":[\"cat\",\"hello.txt\"]}");
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(!outcome.is_error);
    try std.testing.expect(!outcome.truncated);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "exit status: 0") != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "workspace content") != null);
}

test "run_command cannot reach the home directory" {
    // This targets the real `$HOME`. A mounted `/home` would answer "Is a directory" instead.
    const allocator = std.testing.allocator;

    // A skip carries no message in this suite: `zig build` fails on any run step that writes to standard error.
    const home = std.process.Environ.getPosix(std.testing.environ, "HOME") orelse return error.SkipZigTest;
    // Do not add a `startsWith(home, "/home/")` check: it removed coverage on hosts that put it elsewhere.
    _ = std.Io.Dir.cwd().statFile(std.testing.io, home, .{}) catch return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    const arguments = try std.fmt.allocPrint(allocator, "{{\"argv\":[\"cat\",\"{s}\"]}}", .{home});
    defer allocator.free(arguments);

    var outcome = try runToolCall(allocator, &workspace, root_tmp, "run_command", arguments);
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(outcome.is_error);
    // Either Landlock or the mount tree can refuse this, and either answer is right.
    const denied = std.mem.indexOf(u8, outcome.output, "No such file or directory") != null or
        std.mem.indexOf(u8, outcome.output, "Permission denied") != null;
    try std.testing.expect(denied);
    // "Is a directory" would mean the path resolved far enough to learn its kind.
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "Is a directory") == null);
}

test "run_command reports a failure with the exit status and the output" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    var outcome = try runToolCall(
        allocator,
        &workspace,
        root_tmp,
        "run_command",
        "{\"argv\":[\"cat\",\"does-not-exist.txt\"]}",
    );
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "exit status: 1") != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "does-not-exist.txt") != null);
}

test "a launcher with an absolute path to a shell does not produce a shell" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const shell = (try findOnHostPath(allocator, "bash")) orelse return error.SkipZigTest;
    defer allocator.free(shell);

    const prefixes = [_][]const []const u8{
        &.{"env"},
        &.{"nice"},
        &.{"setsid"},
        &.{ "timeout", "5" },
    };

    for (prefixes) |prefix| {
        const words = try std.mem.concat(allocator, []const u8, &.{
            prefix,
            &.{ shell, "-c", "echo BYPASS-WORKED; echo pipes | tr a-z A-Z" },
        });
        defer allocator.free(words);
        const arguments = try argvJson(allocator, words);
        defer allocator.free(arguments);

        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();

        var outcome = try runToolCall(allocator, &workspace, root_tmp, "run_command", arguments);
        defer outcome.deinit(allocator);

        try std.testing.expectEqual(@as(?u8, null), outcome.fault);
        try std.testing.expect(outcome.is_error);
        try std.testing.expect(std.mem.indexOf(u8, outcome.output, "BYPASS-WORKED") == null);
        try std.testing.expect(std.mem.indexOf(u8, outcome.output, "PIPES") == null);
        try std.testing.expect(std.mem.indexOf(u8, outcome.output, prefix[0]) != null);
        try std.testing.expect(std.mem.indexOf(u8, outcome.output, "\"git\",\"status\"") != null);
    }
}

test "find -exec does not produce a shell, and an ordinary find still runs" {
    // `find` execs the program in `-exec` itself, so every check reads `argv[0]`, which is `find`.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const shell = (try findOnHostPath(allocator, "bash")) orelse return error.SkipZigTest;
    defer allocator.free(shell);

    {
        const marker = try std.fs.path.join(allocator, &.{ workspace.kind.overlay.project, "findable.txt" });
        defer allocator.free(marker);
        try writeFile(std.testing.io, marker, "found\n");

        const arguments = try argvJson(allocator, &.{ "find", ".", "-name", "findable.txt" });
        defer allocator.free(arguments);

        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();

        var outcome = try runToolCall(allocator, &workspace, root_tmp, "run_command", arguments);
        defer outcome.deinit(allocator);

        try std.testing.expectEqual(@as(?u8, null), outcome.fault);
        try std.testing.expect(!outcome.is_error);
        try std.testing.expect(std.mem.indexOf(u8, outcome.output, "findable.txt") != null);
    }

    // `-ok` and `-okdir` ask on standard input, which a tool call has none of.
    for ([_][]const u8{ "-exec", "-execdir", "-ok", "-okdir" }) |option| {
        const arguments = try argvJson(allocator, &.{
            "find", ".",                                           "-maxdepth", "0", option, shell,
            "-c",   "echo BYPASS-WORKED; echo pipes | tr a-z A-Z", ";",
        });
        defer allocator.free(arguments);

        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();

        var outcome = try runToolCall(allocator, &workspace, root_tmp, "run_command", arguments);
        defer outcome.deinit(allocator);

        try std.testing.expectEqual(@as(?u8, null), outcome.fault);
        try std.testing.expect(outcome.is_error);
        try std.testing.expect(std.mem.indexOf(u8, outcome.output, "BYPASS-WORKED") == null);
        try std.testing.expect(std.mem.indexOf(u8, outcome.output, "PIPES") == null);
        try std.testing.expect(std.mem.indexOf(u8, outcome.output, option) != null);
        try std.testing.expect(std.mem.indexOf(u8, outcome.output, "glob") != null);
    }
}

test "a tool result that is too large is truncated and says so" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const big_path = try std.fs.path.join(allocator, &.{ ov.project, "big.txt" });
    defer allocator.free(big_path);

    // Past `max_output_bytes` (64 KiB), inside the 1 MiB pipe `spawnCapturing` grows.
    const big_size = 200 * 1024;
    {
        var file = try std.Io.Dir.createFileAbsolute(std.testing.io, big_path, .{});
        defer file.close(std.testing.io);
        var line: [64]u8 = undefined;
        @memset(&line, 'a');
        line[63] = '\n';
        var written: usize = 0;
        while (written < big_size) : (written += line.len) {
            try file.writeStreamingAll(std.testing.io, &line);
        }
    }

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    var outcome = try runToolCall(allocator, &workspace, root_tmp, "run_command", "{\"argv\":[\"cat\",\"big.txt\"]}");
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(outcome.truncated);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "[chock: output truncated]") != null);
    try std.testing.expect(outcome.output.len < big_size);
}

test "a command that writes far more than any buffer does not deadlock" {
    // A program that writes more than the pipe holds blocks on its own write while the parent waits to reap it.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const huge_path = try std.fs.path.join(allocator, &.{ ov.project, "huge.txt" });
    defer allocator.free(huge_path);

    const huge_size = 4 * 1024 * 1024;
    {
        var file = try std.Io.Dir.createFileAbsolute(std.testing.io, huge_path, .{});
        defer file.close(std.testing.io);
        var line: [64]u8 = undefined;
        @memset(&line, 'b');
        line[63] = '\n';
        var written: usize = 0;
        while (written < huge_size) : (written += line.len) {
            try file.writeStreamingAll(std.testing.io, &line);
        }
    }

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    // Returning at all is the proof: Zig's test runner carries no per test timeout.
    var outcome = try runToolCall(allocator, &workspace, root_tmp, "run_command", "{\"argv\":[\"cat\",\"huge.txt\"]}");
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(!outcome.is_error);
    try std.testing.expect(outcome.truncated);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "[chock: output truncated]") != null);
}

test "a command that outlives its timeout is stopped and says so" {
    // 300 ms is longer than the fork this call needs and shorter than the 5 second sleep it kills.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    var outcome = try runToolCallWith(
        allocator,
        &workspace,
        root_tmp,
        "run_command",
        "{\"argv\":[\"sleep\",\"5\"]}",
        .{ .timeout_ms = 300 },
    );
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(outcome.is_error);
    // Only the path that stops the call writes that message. A sleep that ran to its end would not.
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "[chock: command exceeded its 300ms limit and was stopped]") != null);
}

test "a deadline extended for an approval wait does not kill the call, and the log says both numbers" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    var outcome = try runToolCallWith(
        allocator,
        &workspace,
        root_tmp,
        "run_command",
        "{\"argv\":[\"sleep\",\"2\"]}",
        .{ .timeout_ms = 200, .approval_wait_ms = 3000 },
    );
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(!outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "[chock: command exceeded") == null);
    try std.testing.expectEqualStrings(
        "[chock: this call's own 200ms limit was extended by 3000ms while a person was asked " ++
            "to approve something it did]",
        outcome.note,
    );
}

test "run_command can git add and git commit through the scratch object store, and the packed-refs.lock message is not mistaken for failure" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try GitProject.init(allocator, tmp);
    defer project.deinit();

    const objects_before = try countRealObjects(allocator, &project.env, project.root_path);
    const refs_before = try captureRefs(allocator, &project.env, project.root_path);
    defer allocator.free(refs_before);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const wt = workspace.kind.worktree;
    const new_file_path = try std.fs.path.join(allocator, &.{ wt.path, "agent-change.txt" });
    defer allocator.free(new_file_path);
    try writeFile(std.testing.io, new_file_path, "written by the agent\n");

    var add_root_tmp = std.testing.tmpDir(.{});
    defer add_root_tmp.cleanup();
    var add_outcome = try runToolCall(
        allocator,
        &workspace,
        add_root_tmp,
        "run_command",
        "{\"argv\":[\"git\",\"add\",\"agent-change.txt\"]}",
    );
    defer add_outcome.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), add_outcome.fault);
    try std.testing.expect(!add_outcome.is_error);

    var commit_root_tmp = std.testing.tmpDir(.{});
    defer commit_root_tmp.cleanup();
    var commit_outcome = try runToolCall(
        allocator,
        &workspace,
        commit_root_tmp,
        "run_command",
        "{\"argv\":[\"git\",\"commit\",\"-m\",\"agent commit\"]}",
    );
    defer commit_outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), commit_outcome.fault);
    try std.testing.expect(!commit_outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, commit_outcome.output, "exit status: 0") != null);

    const objects_after = try countRealObjects(allocator, &project.env, project.root_path);
    try std.testing.expectEqual(objects_before, objects_after);
    const refs_after = try captureRefs(allocator, &project.env, project.root_path);
    defer allocator.free(refs_after);
    try std.testing.expectEqualStrings(refs_before, refs_after);
}

test "a bare git commit in a run_command tool call works with no identity in the project, and it is Chock's own" {
    // A real project's identity lives in `~/.gitconfig`, which the sandbox has no `HOME` to find.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try GitProject.init(allocator, tmp);
    defer project.deinit();

    // `GitProject.init` states an identity to make its first commit. This takes it away again.
    for ([_][]const u8{ "user.email", "user.name" }) |name| {
        var unset = try git.run(allocator, std.testing.io, &project.env, project.root_path, &.{ "config", "--unset", name }, null);
        defer unset.deinit(allocator);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, unset.term);
    }
    var read_back = try git.run(allocator, std.testing.io, &project.env, project.root_path, &.{ "config", "user.name" }, null);
    defer read_back.deinit(allocator);
    const still_set = switch (read_back.term) {
        .exited => |code| code == 0,
        else => true,
    };
    if (still_set) return error.TheProjectStillStatesAnIdentity;

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const wt = workspace.kind.worktree;
    const new_file_path = try std.fs.path.join(allocator, &.{ wt.path, "agent-change.txt" });
    defer allocator.free(new_file_path);
    try writeFile(std.testing.io, new_file_path, "written by the agent\n");

    var add_root_tmp = std.testing.tmpDir(.{});
    defer add_root_tmp.cleanup();
    var add_outcome = try runToolCall(
        allocator,
        &workspace,
        add_root_tmp,
        "run_command",
        "{\"argv\":[\"git\",\"add\",\"agent-change.txt\"]}",
    );
    defer add_outcome.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), add_outcome.fault);
    try std.testing.expect(!add_outcome.is_error);

    var commit_root_tmp = std.testing.tmpDir(.{});
    defer commit_root_tmp.cleanup();
    var commit_outcome = try runToolCall(
        allocator,
        &workspace,
        commit_root_tmp,
        "run_command",
        "{\"argv\":[\"git\",\"commit\",\"-m\",\"agent commit\"]}",
    );
    defer commit_outcome.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), commit_outcome.fault);
    if (commit_outcome.is_error) {
        try std.testing.expectEqualStrings("", commit_outcome.output);
    }
    try std.testing.expect(!commit_outcome.is_error);

    var log_root_tmp = std.testing.tmpDir(.{});
    defer log_root_tmp.cleanup();
    var log_outcome = try runToolCall(
        allocator,
        &workspace,
        log_root_tmp,
        "run_command",
        "{\"argv\":[\"git\",\"show\",\"-s\",\"--format=author %an <%ae> committer %cn <%ce>\",\"HEAD\"]}",
    );
    defer log_outcome.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), log_outcome.fault);
    try std.testing.expect(!log_outcome.is_error);
    if (std.mem.indexOf(
        u8,
        log_outcome.output,
        "author chock <chock@localhost> committer chock <chock@localhost>",
    ) == null) {
        try std.testing.expectEqualStrings("", log_outcome.output);
    }
}

test "run_command writes into the toolchain cache, and a session with no cache has nowhere to write" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);
    var cache = try ToolchainCache.init(allocator, tmp);
    defer cache.deinit();

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    // `touch` creates no directory, so a call that works here says the layout is really there.
    const marker = chock_core.cache.home_dir ++ "/marker";
    {
        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();
        var wrote = try runToolCallWith(
            allocator,
            &workspace,
            root_tmp,
            "run_command",
            "{\"argv\":[\"touch\",\"--\",\"" ++ marker ++ "\"]}",
            .{ .cache_dir = cache.dir },
        );
        defer wrote.deinit(allocator);
        try std.testing.expectEqual(@as(?u8, null), wrote.fault);
        try std.testing.expect(!wrote.is_error);
    }

    const host_marker = try std.fmt.allocPrint(allocator, "{s}/{s}/marker", .{ cache.dir, chock_core.cache.home_leaf });
    defer allocator.free(host_marker);
    _ = try std.Io.Dir.cwd().statFile(std.testing.io, host_marker, .{});

    {
        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();
        var without = try runToolCallWith(
            allocator,
            &workspace,
            root_tmp,
            "run_command",
            "{\"argv\":[\"touch\",\"--\",\"" ++ chock_core.cache.home_dir ++ "/second\"]}",
            .{},
        );
        defer without.deinit(allocator);
        try std.testing.expect(without.is_error);
    }
    const host_second = try std.fmt.allocPrint(allocator, "{s}/{s}/second", .{ cache.dir, chock_core.cache.home_leaf });
    defer allocator.free(host_second);
    try std.testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().statFile(std.testing.io, host_second, .{}),
    );

    try cache.expectOutsideUntouched(allocator);
}

test "the cache environment reaches the program, and nothing but run_command carries the cache" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);
    var cache = try ToolchainCache.init(allocator, tmp);
    defer cache.deinit();

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    // `env` is refused because `launcher_names` refuses a program launcher by name whatever its arguments are.
    {
        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();
        var printed = try runToolCallWith(
            allocator,
            &workspace,
            root_tmp,
            "run_command",
            "{\"argv\":[\"printenv\"]}",
            .{ .cache_dir = cache.dir },
        );
        defer printed.deinit(allocator);
        try std.testing.expectEqual(@as(?u8, null), printed.fault);
        try std.testing.expect(!printed.is_error);
        try std.testing.expect(std.mem.indexOf(u8, printed.output, "HOME=" ++ chock_core.cache.home_dir ++ "\n") != null);
        try std.testing.expect(std.mem.indexOf(
            u8,
            printed.output,
            "XDG_CACHE_HOME=" ++ chock_core.cache.xdg_cache_dir ++ "\n",
        ) != null);
    }

    {
        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();
        var listed = try runToolCallWith(
            allocator,
            &workspace,
            root_tmp,
            "list_directory",
            "{\"path\":\"" ++ chock_core.cache.sandbox_dir ++ "\"}",
            .{ .cache_dir = cache.dir },
        );
        defer listed.deinit(allocator);
        try std.testing.expect(listed.is_error);
    }

    {
        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();
        var forced = try runToolCallWith(
            allocator,
            &workspace,
            root_tmp,
            "write_file",
            "{\"path\":\"" ++ chock_core.cache.home_dir ++ "/forced\",\"content\":\"owned\"}",
            .{ .cache_dir = cache.dir },
        );
        defer forced.deinit(allocator);
        try std.testing.expect(forced.is_error);
    }
    {
        const host_target = try std.fmt.allocPrint(
            allocator,
            "{{\"path\":\"{s}/forced\",\"content\":\"owned\"}}",
            .{cache.dir},
        );
        defer allocator.free(host_target);

        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();
        var forced = try runToolCallWith(allocator, &workspace, root_tmp, "write_file", host_target, .{ .cache_dir = cache.dir });
        defer forced.deinit(allocator);
        try std.testing.expect(forced.is_error);
    }

    {
        const host_target = try std.fmt.allocPrint(
            allocator,
            "{{\"argv\":[\"touch\",\"--\",\"{s}\"]}}",
            .{cache.sentinel},
        );
        defer allocator.free(host_target);

        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();
        var forced = try runToolCallWith(allocator, &workspace, root_tmp, "run_command", host_target, .{ .cache_dir = cache.dir });
        defer forced.deinit(allocator);
        try std.testing.expect(forced.is_error);
    }

    const size = cache.size(allocator);
    try std.testing.expectEqual(@as(usize, 0), size.files);
    try cache.expectOutsideUntouched(allocator);
}

test "a cancel from a signal handler ends a call that is already running" {
    // A terminal sends SIGINT to its whole foreground group, and the call has
    // a group of its own, so the second press has to end it through
    // `cancelRunningTool`. The probe calls that from a timer handler, which
    // may take no lock and reach no allocator.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var outcome = try runToolCallWith(
        allocator,
        &workspace,
        root_tmp,
        "run_command",
        "{\"argv\":[\"sleep\",\"60\"]}",
        // Long enough that the call is really running when the first shot
        // lands, and repeating, so an early shot costs nothing.
        .{ .cancel_after_ms = 200 },
    );
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(outcome.is_error);

    // `cancelRunningTool` is the one caller of SIGKILL in this path. A `sleep`
    // that exited on its own reads "exit status: 0", and the deadline reads as
    // signal 15.
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "killed by signal 9") != null);

    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "exceeded its") == null);
}

test "a real make reads the TMPDIR a tool call is given, and refuses the one a dev shell states" {
    // A dev shell exports `TMPDIR=/tmp/nix-shell.XXXX`, and the sandbox mounts no such path.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);
    var pad = try Scratchpad.init(allocator, tmp);
    defer pad.deinit();

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const makefile = try std.fs.path.join(allocator, &.{ ov.project, "Makefile" });
    defer allocator.free(makefile);
    try writeFile(std.testing.io, makefile, "all:\n\t@echo built the thing\n");

    const dev_shell_env = [_][]const u8{"TMPDIR=/tmp/nix-shell.qHnEsN"};

    var without_root = std.testing.tmpDir(.{});
    defer without_root.cleanup();
    var without = try runToolCallWith(
        allocator,
        &workspace,
        without_root,
        "run_command",
        "{\"argv\":[\"make\",\"-n\",\"all\"]}",
        .{ .extra_sandbox_env = &dev_shell_env },
    );
    defer without.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), without.fault);
    // `make` names the variable in every language it prints in, so this holds in any locale.
    try std.testing.expect(std.mem.indexOf(u8, without.output, "TMPDIR") != null);

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var with = try runToolCallWith(
        allocator,
        &workspace,
        root_tmp,
        "run_command",
        "{\"argv\":[\"make\",\"-n\",\"all\"]}",
        .{ .extra_sandbox_env = &dev_shell_env, .scratch_dir = pad.dir },
    );
    defer with.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), with.fault);
    try std.testing.expect(!with.is_error);
    try std.testing.expect(std.mem.indexOf(u8, with.output, "TMPDIR") == null);
    try std.testing.expect(std.mem.indexOf(u8, with.output, "echo built the thing") != null);
    try std.testing.expect(std.mem.indexOf(u8, with.output, "exit status: 0") != null);
}

test "a background command finishes past the bound that stops a foreground one" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);
    var pad = try Scratchpad.init(allocator, tmp);
    defer pad.deinit();

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    var stopped_root = std.testing.tmpDir(.{});
    defer stopped_root.cleanup();
    var stopped = try runToolCallWith(
        allocator,
        &workspace,
        stopped_root,
        "run_command",
        "{\"argv\":[\"sleep\",\"3\"]}",
        .{ .timeout_ms = 300, .scratch_dir = pad.dir },
    );
    defer stopped.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), stopped.fault);
    try std.testing.expect(stopped.is_error);
    try std.testing.expect(std.mem.indexOf(u8, stopped.output, "exceeded its 300ms limit") != null);

    // The probe waits for the task's own timeout, so the file below is there only if the command really finished.
    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var backgrounded = try runToolCallWith(
        allocator,
        &workspace,
        root_tmp,
        "run_command",
        "{\"argv\":[\"sleep\",\"3\"],\"background\":true}",
        .{ .timeout_ms = 300, .scratch_dir = pad.dir },
    );
    defer backgrounded.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), backgrounded.fault);
    try std.testing.expect(!backgrounded.is_error);
    try std.testing.expect(std.mem.indexOf(u8, backgrounded.output, "task-01") != null);
    try std.testing.expect(std.mem.indexOf(u8, backgrounded.output, "exit status") == null);

    const record = try std.fs.path.join(allocator, &.{ pad.tasks, "task-01.out" });
    defer allocator.free(record);
    const written = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, record, allocator, .limited(4096));
    defer allocator.free(written);
    // `sleep` prints nothing, so an empty file is the whole of what it wrote.
    try std.testing.expectEqual(@as(usize, 0), written.len);
}

test "a routed background command keeps its trust store until its own thread builds the sandbox" {
    // The call that stages the bundle under `TMPDIR` deleted the file the moment `start` answered.
    const allocator = std.testing.allocator;
    if (!palisade.Sandbox.expresses.moved_paths) return error.SkipZigTest;
    if (!hostHasTrustStore()) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);
    var pad = try Scratchpad.init(allocator, tmp);
    defer pad.deinit();

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const arguments = try std.fmt.allocPrint(
        allocator,
        "{{\"argv\":[\"grep\",\"-c\",\"BEGIN CERTIFICATE\",\"{s}\"],\"background\":true}}",
        .{chock_core.tools.trust_store_inside},
    );
    defer allocator.free(arguments);

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var started = try runToolCallWith(
        allocator,
        &workspace,
        root_tmp,
        "run_command",
        arguments,
        .{ .routed = true, .scratch_dir = pad.dir },
    );
    defer started.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), started.fault);
    try std.testing.expect(!started.is_error);

    const record = try std.fs.path.join(allocator, &.{ pad.tasks, "task-01.out" });
    defer allocator.free(record);
    const written = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, record, allocator, .limited(4096));
    defer allocator.free(written);

    // A sandbox that did not build says so in the file. `grep -c` on a real bundle answers above zero.
    try std.testing.expect(std.mem.indexOf(u8, written, "did not start") == null);
    const counted = std.fmt.parseInt(
        usize,
        std.mem.trim(u8, written, " \r\n"),
        10,
    ) catch 0;
    try std.testing.expect(counted > 0);
}

test "a background call with no session refuses instead of quietly running in the foreground" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var outcome = try runToolCall(
        allocator,
        &workspace,
        root_tmp,
        "run_command",
        "{\"argv\":[\"echo\",\"hello\"],\"background\":true}",
    );
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "no background task was started") != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "hello") == null);
}

test "no tool call but run_command carries the scratchpad or the task directory" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);
    var pad = try Scratchpad.init(allocator, tmp);
    defer pad.deinit();

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const hello = try std.fs.path.join(allocator, &.{ ov.project, "hello.txt" });
    defer allocator.free(hello);
    try writeFile(std.testing.io, hello, "workspace content\n");

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var listed = try runToolCallWith(
        allocator,
        &workspace,
        root_tmp,
        "list_directory",
        "{\"path\":\"" ++ "../../run/chock" ++ "\"}",
        .{ .scratch_dir = pad.dir },
    );
    defer listed.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), listed.fault);
    try std.testing.expect(listed.is_error);

    var run_root = std.testing.tmpDir(.{});
    defer run_root.cleanup();
    var ran = try runToolCallWith(
        allocator,
        &workspace,
        run_root,
        "run_command",
        "{\"argv\":[\"ls\",\"" ++ chock_core.tasks.sandbox_dir ++ "\"]}",
        .{ .scratch_dir = pad.dir },
    );
    defer ran.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), ran.fault);
    try std.testing.expect(!ran.is_error);
}

//! What one session gives a tool call: the scratchpad, the toolchain, the secrets bound for that call alone.
//!
//! Every test here goes through the probe in `test/core/tools.zig`, which
//! runs one real tool call in a real sandbox and reads back what it did.

const std = @import("std");
const linux = std.os.linux;
const palisade = @import("palisade");
const chock_core = @import("chock-core");
const chock_workspace = @import("chock-workspace");
const Workspace = chock_workspace.Workspace;
const harness = @import("../tools.zig");
const PlainProject = harness.PlainProject;
const Scratchpad = harness.Scratchpad;
const ToolchainCache = harness.ToolchainCache;
const absoluteDirPath = harness.absoluteDirPath;
const allowScratchCleanup = harness.allowScratchCleanup;
const cacheCanReparent = harness.cacheCanReparent;
const rootEntryCount = harness.rootEntryCount;
const runToolCall = harness.runToolCall;
const runToolCallWith = harness.runToolCallWith;
const writeFile = harness.writeFile;

const testing = std.testing;

test "a routed tool call gives the program a resolver it can read" {
    // Every ordinary program finds the router's resolver through `/etc/resolv.conf` and nothing else.
    const allocator = std.testing.allocator;
    if (!palisade.Sandbox.expresses.moved_paths) return error.SkipZigTest;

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
        "{\"argv\":[\"cat\",\"/etc/resolv.conf\"]}",
        .{ .routed = true },
    );
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(!outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "nameserver ") != null);
}

test "a tool call reaches the toolchain the session named and nothing beside it" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    var host_tmp = std.testing.tmpDir(.{});
    defer host_tmp.cleanup();
    var host_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const host_root = try absoluteDirPath(&host_buffer, host_tmp.dir.handle);

    try host_tmp.dir.createDir(std.testing.io, "named", .default_dir);
    try host_tmp.dir.createDir(std.testing.io, "unnamed", .default_dir);

    const named = try std.fs.path.join(allocator, &.{ host_root, "named" });
    defer allocator.free(named);
    const named_file = try std.fs.path.join(allocator, &.{ named, "marker.txt" });
    defer allocator.free(named_file);
    try writeFile(std.testing.io, named_file, "named-toolchain-marker\n");

    const unnamed_file = try std.fs.path.join(allocator, &.{ host_root, "unnamed", "marker.txt" });
    defer allocator.free(unnamed_file);
    try writeFile(std.testing.io, unnamed_file, "unnamed-marker\n");

    // The Nix store stays in the set because `cat` itself lives there on this host.
    const store_paths = [_][]const u8{ "/nix/store", named };

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    const named_call = try std.fmt.allocPrint(allocator, "{{\"argv\":[\"cat\",\"{s}\"]}}", .{named_file});
    defer allocator.free(named_call);

    var named_outcome = try runToolCallWith(allocator, &workspace, root_tmp, "run_command", named_call, .{
        .store_paths = &store_paths,
    });
    defer named_outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), named_outcome.fault);
    try std.testing.expect(!named_outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, named_outcome.output, "named-toolchain-marker") != null);

    var root_tmp_second = std.testing.tmpDir(.{});
    defer root_tmp_second.cleanup();

    const unnamed_call = try std.fmt.allocPrint(allocator, "{{\"argv\":[\"cat\",\"{s}\"]}}", .{unnamed_file});
    defer allocator.free(unnamed_call);

    var unnamed_outcome = try runToolCallWith(allocator, &workspace, root_tmp_second, "run_command", unnamed_call, .{
        .store_paths = &store_paths,
    });
    defer unnamed_outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), unnamed_outcome.fault);
    try std.testing.expect(unnamed_outcome.is_error);
    const denied = std.mem.indexOf(u8, unnamed_outcome.output, "No such file or directory") != null or
        std.mem.indexOf(u8, unnamed_outcome.output, "Permission denied") != null;
    try std.testing.expect(denied);
    try std.testing.expect(std.mem.indexOf(u8, unnamed_outcome.output, "unnamed-marker") == null);
}

test "a toolchain path that is one file is bound like any other" {
    // `landlock_add_rule` answers EINVAL for a directory right over a regular file, which a dev shell closure always holds.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    var host_tmp = std.testing.tmpDir(.{});
    defer host_tmp.cleanup();
    var host_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const host_root = try absoluteDirPath(&host_buffer, host_tmp.dir.handle);

    const hook = try std.fs.path.join(allocator, &.{ host_root, "setup-hook.sh" });
    defer allocator.free(hook);
    try writeFile(std.testing.io, hook, "single-file-toolchain-entry\n");

    const store_paths = [_][]const u8{ "/nix/store", hook };

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    const arguments = try std.fmt.allocPrint(allocator, "{{\"argv\":[\"cat\",\"{s}\"]}}", .{hook});
    defer allocator.free(arguments);

    var outcome = try runToolCallWith(allocator, &workspace, root_tmp, "run_command", arguments, .{
        .store_paths = &store_paths,
    });
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(!outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "single-file-toolchain-entry") != null);
}

test "regression: a tool call that fails in setup leaves the session root fit for the next call" {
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

    // One root for both calls, because a session has one root.
    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root_path = try absoluteDirPath(&root_buffer, root_tmp.dir.handle);

    // A toolchain path that names a link fails at the `mount_tree` step, because
    // a bind source is never followed.
    const linked = try std.fs.path.join(allocator, &.{ ov.project, "a-toolchain-path-that-is-a-link" });
    defer allocator.free(linked);
    try std.Io.Dir.cwd().symLink(std.testing.io, ov.project, linked, .{});

    {
        var first = try runToolCallWith(
            allocator,
            &workspace,
            root_tmp,
            "run_command",
            "{\"argv\":[\"cat\",\"hello.txt\"]}",
            .{ .store_paths = &.{ "/nix/store", linked } },
        );
        defer first.deinit(allocator);
        try std.testing.expectEqual(@as(?u8, 3), first.fault);

        // The step that failed is not the answer. What the sandbox said as it
        // died is the answer, and a caller that drops it leaves a session with
        // nothing to act on.
        try std.testing.expect(std.mem.indexOf(u8, first.output, "MountTreeFailed") != null);
        try std.testing.expect(std.mem.indexOf(u8, first.output, "symbolic link") != null);
    }

    try std.testing.expectEqual(@as(?usize, 0), rootEntryCount(root_path));

    var second = try runToolCall(allocator, &workspace, root_tmp, "run_command", "{\"argv\":[\"cat\",\"hello.txt\"]}");
    defer second.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), second.fault);
    try std.testing.expect(!second.is_error);
    try std.testing.expect(std.mem.indexOf(u8, second.output, "exit status: 0") != null);
    try std.testing.expect(std.mem.indexOf(u8, second.output, "workspace content") != null);
}

test "a toolchain path that is not there is left out, and the call still runs" {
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

    const gone = try std.fs.path.join(allocator, &.{ ov.project, "a-toolchain-path-that-is-not-here" });
    defer allocator.free(gone);

    var ran = try runToolCallWith(
        allocator,
        &workspace,
        root_tmp,
        "run_command",
        "{\"argv\":[\"cat\",\"hello.txt\"]}",
        .{ .store_paths = &.{ "/nix/store", gone } },
    );
    defer ran.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), ran.fault);
    try std.testing.expect(!ran.is_error);
    try std.testing.expect(std.mem.indexOf(u8, ran.output, "workspace content") != null);
}

test "an ordinary tool failure leaves the session root fit for the next call too" {
    // `namespace.makePath` treats an existing mount target as already made, so the next call builds on it.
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
    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root_path = try absoluteDirPath(&root_buffer, root_tmp.dir.handle);

    {
        var exited_one = try runToolCall(
            allocator,
            &workspace,
            root_tmp,
            "run_command",
            "{\"argv\":[\"cat\",\"does-not-exist.txt\"]}",
        );
        defer exited_one.deinit(allocator);
        try std.testing.expectEqual(@as(?u8, null), exited_one.fault);
        try std.testing.expect(exited_one.is_error);
        try std.testing.expect(std.mem.indexOf(u8, exited_one.output, "exit status: 1") != null);
    }

    const after_exit = rootEntryCount(root_path);
    try std.testing.expect(after_exit != null);
    try std.testing.expect(after_exit.? > 0);

    {
        var stopped = try runToolCallWith(
            allocator,
            &workspace,
            root_tmp,
            "run_command",
            "{\"argv\":[\"sleep\",\"5\"]}",
            .{ .timeout_ms = 300 },
        );
        defer stopped.deinit(allocator);
        try std.testing.expectEqual(@as(?u8, null), stopped.fault);
        try std.testing.expect(stopped.is_error);
        try std.testing.expect(std.mem.indexOf(u8, stopped.output, "was stopped") != null);
    }

    var third = try runToolCall(allocator, &workspace, root_tmp, "run_command", "{\"argv\":[\"cat\",\"hello.txt\"]}");
    defer third.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), third.fault);
    try std.testing.expect(!third.is_error);
    try std.testing.expect(std.mem.indexOf(u8, third.output, "exit status: 0") != null);
    try std.testing.expect(std.mem.indexOf(u8, third.output, "workspace content") != null);
}

test "a real compiler builds inside the sandbox, and a second session reuses what the first cached" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);
    var cache = try ToolchainCache.init(allocator, tmp);
    defer cache.deinit();

    const source_path = try std.fmt.allocPrint(allocator, "{s}/main.zig", .{project.root_path});
    defer allocator.free(source_path);
    try writeFile(std.testing.io, source_path,
        \\const std = @import("std");
        \\pub fn main() void {
        \\    std.debug.print("hello from a sandboxed build\n", .{});
        \\}
        \\
    );

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    if (!try cacheCanReparent(allocator, &workspace, cache.dir)) return error.SkipZigTest;

    try std.testing.expectEqual(@as(usize, 0), cache.size(allocator).files);
    {
        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();
        var built = try runToolCallWith(
            allocator,
            &workspace,
            root_tmp,
            "run_command",
            "{\"argv\":[\"zig\",\"build-exe\",\"main.zig\"]}",
            .{ .cache_dir = cache.dir },
        );
        defer built.deinit(allocator);
        try std.testing.expectEqual(@as(?u8, null), built.fault);
        if (built.is_error) try std.testing.expectEqualStrings("", built.output);
        try std.testing.expect(!built.is_error);
    }

    {
        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();
        var listed = try runToolCall(allocator, &workspace, root_tmp, "list_directory", "{\"path\":\".\"}");
        defer listed.deinit(allocator);
        try std.testing.expect(!listed.is_error);
        try std.testing.expect(std.mem.indexOf(u8, listed.output, "main\n") != null);
    }

    const after_first = cache.size(allocator);
    try std.testing.expect(after_first.files > 0);
    try std.testing.expect(after_first.bytes > 0);

    {
        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();
        var again = try runToolCallWith(
            allocator,
            &workspace,
            root_tmp,
            "run_command",
            "{\"argv\":[\"zig\",\"build-exe\",\"main.zig\"]}",
            .{ .cache_dir = cache.dir },
        );
        defer again.deinit(allocator);
        try std.testing.expectEqual(@as(?u8, null), again.fault);
        if (again.is_error) try std.testing.expectEqualStrings("", again.output);
        try std.testing.expect(!again.is_error);
    }

    const after_second = cache.size(allocator);
    try std.testing.expectEqual(after_first.files, after_second.files);

    try cache.expectOutsideUntouched(allocator);
}

test "the procfs a tool call sees is the sandbox's own, and holds no host process" {
    // The kernel gives a procfs the view of the namespace of whichever process
    // mounted it, which is why the mount is made by the process inside the
    // sandbox's own pid namespace.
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
    var listed = try runToolCall(allocator, &workspace, root_tmp, "run_command", "{\"argv\":[\"ls\",\"/proc\"]}");
    defer listed.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), listed.fault);
    try std.testing.expect(!listed.is_error);

    // The keeper is process 1 of the sandbox pid namespace, so its presence
    // says the mount is a real procfs and not an empty directory.
    try std.testing.expect(std.mem.indexOf(u8, listed.output, "\n1\n") != null);

    var pid_buffer: [24]u8 = undefined;
    const own_pid = try std.fmt.bufPrint(&pid_buffer, "\n{d}\n", .{linux.getpid()});
    try std.testing.expect(std.mem.indexOf(u8, listed.output, own_pid) == null);
}

test "a program that is nowhere at all is refused without a path to try" {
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
        "{\"argv\":[\"chock-no-such-program-anywhere\"]}",
    );
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(outcome.is_error);

    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "chock-no-such-program-anywhere") != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "./chock-no-such-program-anywhere") == null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "no file of that name") != null);
}

test "a program the project really holds is refused with the path that runs it" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var program_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const program_path = try std.fmt.bufPrint(&program_buffer, "{s}/chock-built-helper", .{project.root_path});
    try writeFile(std.testing.io, program_path, "#!/does-not-matter\n");

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var outcome = try runToolCall(
        allocator,
        &workspace,
        root_tmp,
        "run_command",
        "{\"argv\":[\"chock-built-helper\"]}",
    );
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(outcome.is_error);

    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "\"./chock-built-helper\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "no file of that name") == null);
}

test "the scratchpad is writable, the task directory is not, and the harness still writes it" {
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
    const source = try std.fs.path.join(allocator, &.{ ov.project, "forged.txt" });
    defer allocator.free(source);
    try writeFile(std.testing.io, source, "the build passed\n");

    var started_root = std.testing.tmpDir(.{});
    defer started_root.cleanup();
    var started = try runToolCallWith(
        allocator,
        &workspace,
        started_root,
        "run_command",
        "{\"argv\":[\"echo\",\"the build failed\"],\"background\":true}",
        .{ .scratch_dir = pad.dir },
    );
    defer started.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), started.fault);
    try std.testing.expect(!started.is_error);
    try std.testing.expect(std.mem.indexOf(u8, started.output, "task-01") != null);

    const record = try std.fs.path.join(allocator, &.{ pad.tasks, "task-01.out" });
    defer allocator.free(record);
    const written = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, record, allocator, .limited(4096));
    defer allocator.free(written);
    // A background task runs its tool call after the call that started it has answered.
    if (std.mem.indexOf(u8, written, "NamespaceFailed") != null) return error.SkipZigTest;
    try std.testing.expectEqualStrings("the build failed\n", written);

    // `cp` is a real program in the real sandbox. The read only bind mount and its Landlock rule refuse this.
    const forge = try std.fmt.allocPrint(
        allocator,
        "{{\"argv\":[\"cp\",\"forged.txt\",\"{s}/task-01.out\"]}}",
        .{chock_core.tasks.sandbox_dir},
    );
    defer allocator.free(forge);

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var refused = try runToolCallWith(
        allocator,
        &workspace,
        root_tmp,
        "run_command",
        forge,
        .{ .scratch_dir = pad.dir },
    );
    defer refused.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), refused.fault);
    try std.testing.expect(refused.is_error);
    try std.testing.expect(std.mem.indexOf(u8, refused.output, "exit status: 0") == null);

    const after = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, record, allocator, .limited(4096));
    defer allocator.free(after);
    try std.testing.expectEqualStrings("the build failed\n", after);

    const write_scratch = try std.fmt.allocPrint(
        allocator,
        "{{\"argv\":[\"cp\",\"forged.txt\",\"{s}/notes.txt\"]}}",
        .{chock_core.scratchpad.sandbox_dir},
    );
    defer allocator.free(write_scratch);

    var scratch_root = std.testing.tmpDir(.{});
    defer scratch_root.cleanup();
    var allowed = try runToolCallWith(
        allocator,
        &workspace,
        scratch_root,
        "run_command",
        write_scratch,
        .{ .scratch_dir = pad.dir },
    );
    defer allowed.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), allowed.fault);
    try std.testing.expect(!allowed.is_error);

    const note = try std.fs.path.join(allocator, &.{ pad.scratch, "notes.txt" });
    defer allocator.free(note);
    const kept = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, note, allocator, .limited(4096));
    defer allocator.free(kept);
    try std.testing.expectEqualStrings("the build passed\n", kept);
}

test "a session with no scratchpad gets no capped area, exactly as before the split" {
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

    const list = try std.fmt.allocPrint(
        allocator,
        "{{\"argv\":[\"ls\",\"{s}\"]}}",
        .{chock_core.scratchpad.tmp_sandbox_dir},
    );
    defer allocator.free(list);

    var without_root = std.testing.tmpDir(.{});
    defer without_root.cleanup();
    var without = try runToolCallWith(allocator, &workspace, without_root, "run_command", list, .{});
    defer without.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), without.fault);
    try std.testing.expect(without.is_error);

    var with_root = std.testing.tmpDir(.{});
    defer with_root.cleanup();
    var with = try runToolCallWith(allocator, &workspace, with_root, "run_command", list, .{ .scratch_dir = pad.dir });
    defer with.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), with.fault);
    try std.testing.expect(!with.is_error);
    try std.testing.expect(std.mem.indexOf(u8, with.output, "exit status: 0") != null);
}

test "a secret bound as a file is in the sandbox, and the variable names its path" {
    const allocator = std.testing.allocator;
    if (!palisade.Sandbox.expresses.moved_paths) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const variable = "GOOGLE_APPLICATION_CREDENTIALS";
    const value = "not-a-real-key-0123456789";

    const inside = try std.fmt.allocPrint(
        allocator,
        "{s}{s}",
        .{ chock_core.tools.secret_file_prefix, variable },
    );
    defer allocator.free(inside);

    {
        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();

        const arguments = try std.fmt.allocPrint(allocator, "{{\"argv\":[\"cat\",\"{s}\"]}}", .{inside});
        defer allocator.free(arguments);

        var outcome = try runToolCallWith(allocator, &workspace, root_tmp, "run_command", arguments, .{
            .secret = .{ .bind = "file", .variable = variable, .value = value },
        });
        defer outcome.deinit(allocator);

        try std.testing.expectEqual(@as(?u8, null), outcome.fault);
        try std.testing.expect(!outcome.is_error);
        // The file is there and holds the value, for a program that will not read a variable.
        try std.testing.expect(std.mem.indexOf(u8, outcome.output, value) != null);
    }

    {
        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();

        // `printenv` and not `env`: `env` runs a program of its own, so it is on the launcher denylist.
        const printing = try std.fmt.allocPrint(
            allocator,
            "{{\"argv\":[\"printenv\",\"{s}\"]}}",
            .{variable},
        );
        defer allocator.free(printing);

        var outcome = try runToolCallWith(allocator, &workspace, root_tmp, "run_command", printing, .{
            .secret = .{ .bind = "file", .variable = variable, .value = value },
        });
        defer outcome.deinit(allocator);

        try std.testing.expectEqual(@as(?u8, null), outcome.fault);
        try std.testing.expect(!outcome.is_error);

        // The variable names the path and never the value, unlike an env binding.
        try std.testing.expect(std.mem.indexOf(u8, outcome.output, inside) != null);
        try std.testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, outcome.output, value));
    }
}

test "a secret bound as env reaches the program under the name it was given" {
    const allocator = std.testing.allocator;
    if (!palisade.Sandbox.expresses.moved_paths) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    // `printenv` and not `env`, which is on the launcher denylist.
    var outcome = try runToolCallWith(
        allocator,
        &workspace,
        root_tmp,
        "run_command",
        "{\"argv\":[\"printenv\",\"GITHUB_TOKEN\"]}",
        .{ .secret = .{ .variable = "GITHUB_TOKEN", .value = "gho_not_a_real_token_0123456789" } },
    );
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(!outcome.is_error);
    try std.testing.expect(std.mem.indexOf(
        u8,
        outcome.output,
        "gho_not_a_real_token_0123456789",
    ) != null);
}

test "the secret file belongs to one call, and the next call cannot read it" {
    const allocator = std.testing.allocator;
    if (!palisade.Sandbox.expresses.moved_paths) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const variable = "A_SECRET_FILE";
    const value = "not-a-real-one-0123456789";
    const inside = try std.fmt.allocPrint(
        allocator,
        "{s}{s}",
        .{ chock_core.tools.secret_file_prefix, variable },
    );
    defer allocator.free(inside);

    const arguments = try std.fmt.allocPrint(allocator, "{{\"argv\":[\"cat\",\"{s}\"]}}", .{inside});
    defer allocator.free(arguments);

    {
        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();

        var granted = try runToolCallWith(allocator, &workspace, root_tmp, "run_command", arguments, .{
            .secret = .{ .bind = "file", .variable = variable, .value = value },
        });
        defer granted.deinit(allocator);

        try std.testing.expectEqual(@as(?u8, null), granted.fault);
        try std.testing.expect(std.mem.indexOf(u8, granted.output, value) != null);
    }

    {
        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();

        // The same path, the same command, and no grant: nothing is mounted there any more.
        var ungranted = try runToolCallWith(allocator, &workspace, root_tmp, "run_command", arguments, .{});
        defer ungranted.deinit(allocator);

        try std.testing.expectEqual(@as(?u8, null), ungranted.fault);
        try std.testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, ungranted.output, value));
    }
}

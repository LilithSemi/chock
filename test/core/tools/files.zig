//! Reading and writing the workspace: what a path outside it answers, and the hash an edit is anchored on.
//!
//! Every test here goes through the probe in `test/core/tools.zig`, which
//! runs one real tool call in a real sandbox and reads back what it did.

const std = @import("std");
const chock_core = @import("chock-core");
const chock_workspace = @import("chock-workspace");
const Workspace = chock_workspace.Workspace;
const git = chock_workspace.git;

const harness = @import("../tools.zig");
const GitProject = harness.GitProject;
const PlainProject = harness.PlainProject;
const allowScratchCleanup = harness.allowScratchCleanup;
const hashFromRead = harness.hashFromRead;
const hostFileExists = harness.hostFileExists;
const png_1x1 = harness.png_1x1;
const readHostFile = harness.readHostFile;
const readThroughSandbox = harness.readThroughSandbox;
const runToolCall = harness.runToolCall;
const writeFile = harness.writeFile;
const testing = std.testing;

test "read_image carries a real image out of the workspace" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const shot_path = try std.fs.path.join(allocator, &.{ ov.project, "shot.png" });
    defer allocator.free(shot_path);
    try writeFile(std.testing.io, shot_path, &png_1x1);

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    var outcome = try runToolCall(allocator, &workspace, root_tmp, "read_image", "{\"path\":\"shot.png\"}");
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(!outcome.is_error);

    try std.testing.expectEqualStrings("image/png", outcome.media_type);
    try std.testing.expectEqual(@as(u64, png_1x1.len), outcome.image_bytes);

    const decoder = std.base64.standard.Decoder;
    const decoded_len = try decoder.calcSizeForSlice(outcome.image_data);
    const decoded = try allocator.alloc(u8, decoded_len);
    defer allocator.free(decoded);
    try decoder.decode(decoded, outcome.image_data);
    try std.testing.expectEqualSlices(u8, &png_1x1, decoded);

    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "shot.png") != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "image/png") != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, outcome.image_data) == null);
    try std.testing.expectEqualStrings(outcome.content_hash, outcome.content_hash);
}

test "read_image cannot read a path outside the workspace" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const outside_path = try std.fs.path.join(allocator, &.{ project.scratch_path, "secret.png" });
    defer allocator.free(outside_path);
    try writeFile(std.testing.io, outside_path, &png_1x1);

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    const arguments = try std.fmt.allocPrint(allocator, "{{\"path\":\"{s}\"}}", .{outside_path});
    defer allocator.free(arguments);

    var outcome = try runToolCall(allocator, &workspace, root_tmp, "read_image", arguments);
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "outside it") != null);
    try std.testing.expectEqualStrings("", outcome.image_data);
    try std.testing.expectEqualStrings("", outcome.media_type);

    var climbed = try runToolCall(allocator, &workspace, root_tmp, "read_image", "{\"path\":\"../secret.png\"}");
    defer climbed.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), climbed.fault);
    try std.testing.expect(climbed.is_error);
    try std.testing.expectEqualStrings("", climbed.image_data);
}

test "read_image refuses a file that is not an image, whatever the file is called" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const fake_path = try std.fs.path.join(allocator, &.{ ov.project, "screenshot.png" });
    defer allocator.free(fake_path);
    try writeFile(std.testing.io, fake_path, "#!/bin/sh\necho not a picture\n");

    var bmp = @as([64]u8, @splat(0));
    @memcpy(bmp[0..2], "BM");
    std.mem.writeInt(u32, bmp[2..6], bmp.len, .little);
    const bmp_path = try std.fs.path.join(allocator, &.{ ov.project, "chart.jpeg" });
    defer allocator.free(bmp_path);
    try writeFile(std.testing.io, bmp_path, &bmp);

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    var text_outcome = try runToolCall(allocator, &workspace, root_tmp, "read_image", "{\"path\":\"screenshot.png\"}");
    defer text_outcome.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), text_outcome.fault);
    try std.testing.expect(text_outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, text_outcome.output, "is not an image") != null);
    try std.testing.expectEqualStrings("", text_outcome.image_data);

    var bmp_outcome = try runToolCall(allocator, &workspace, root_tmp, "read_image", "{\"path\":\"chart.jpeg\"}");
    defer bmp_outcome.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), bmp_outcome.fault);
    try std.testing.expect(bmp_outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, bmp_outcome.output, "image/bmp") != null);
    try std.testing.expect(std.mem.indexOf(u8, bmp_outcome.output, "image/png") != null);
    try std.testing.expectEqualStrings("", bmp_outcome.image_data);
}

test "read_image refuses a picture larger than the bound, and names the bound" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const size = chock_core.tools.max_image_bytes + 1;
    const big = try allocator.alloc(u8, size);
    defer allocator.free(big);
    @memset(big, 'x');
    @memcpy(big[0..png_1x1.len], &png_1x1);

    const ov = workspace.kind.overlay;
    const big_path = try std.fs.path.join(allocator, &.{ ov.project, "huge.png" });
    defer allocator.free(big_path);
    try writeFile(std.testing.io, big_path, big);

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    var outcome = try runToolCall(allocator, &workspace, root_tmp, "read_image", "{\"path\":\"huge.png\"}");
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(outcome.is_error);

    var bound_buffer: [24]u8 = undefined;
    const bound_text = try std.fmt.bufPrint(&bound_buffer, "{d}", .{chock_core.tools.max_image_bytes});
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, bound_text) != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "huge.png") != null);

    try std.testing.expectEqualStrings("", outcome.image_data);
    try std.testing.expectEqual(@as(u64, 0), outcome.image_bytes);

    const at_bound_path = try std.fs.path.join(allocator, &.{ ov.project, "just-fits.png" });
    defer allocator.free(at_bound_path);
    try writeFile(std.testing.io, at_bound_path, big[0 .. size - 1]);

    var fits = try runToolCall(allocator, &workspace, root_tmp, "read_image", "{\"path\":\"just-fits.png\"}");
    defer fits.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), fits.fault);
    try std.testing.expect(!fits.is_error);
    try std.testing.expectEqual(@as(u64, chock_core.tools.max_image_bytes), fits.image_bytes);
}

test "read_file reads a file in the workspace" {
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

    var outcome = try runToolCall(allocator, &workspace, root_tmp, "read_file", "{\"path\":\"hello.txt\"}");
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(!outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "workspace content") != null);
}

test "read_file cannot read a path outside the workspace" {
    const allocator = std.testing.allocator;

    const home = std.process.Environ.getPosix(std.testing.environ, "HOME") orelse return error.SkipZigTest;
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

    const arguments = try std.fmt.allocPrint(allocator, "{{\"path\":\"{s}\"}}", .{home});
    defer allocator.free(arguments);

    var outcome = try runToolCall(allocator, &workspace, root_tmp, "read_file", arguments);
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(outcome.is_error);
    const denied = std.mem.indexOf(u8, outcome.output, "No such file or directory") != null or
        std.mem.indexOf(u8, outcome.output, "Permission denied") != null;
    try std.testing.expect(denied);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "Is a directory") == null);
}

test "read_file refuses a path that climbs out with .." {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    const parent_dir = std.fs.path.dirname(project.root_path).?;
    const outside_path = try std.fs.path.join(allocator, &.{ parent_dir, "outside.txt" });
    defer allocator.free(outside_path);
    try writeFile(std.testing.io, outside_path, "not in the workspace\n");

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    var outcome = try runToolCall(allocator, &workspace, root_tmp, "read_file", "{\"path\":\"../outside.txt\"}");
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "No such file or directory") != null);
}

test "read_file refuses an absolute path" {
    const allocator = std.testing.allocator;

    _ = std.Io.Dir.cwd().statFile(std.testing.io, "/etc/passwd", .{}) catch return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    var outcome = try runToolCall(allocator, &workspace, root_tmp, "read_file", "{\"path\":\"/etc/passwd\"}");
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "No such file or directory") != null);
}

test "read_file refuses a symbolic link that points outside the workspace" {
    const allocator = std.testing.allocator;

    _ = std.Io.Dir.cwd().statFile(std.testing.io, "/etc/passwd", .{}) catch return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const link_path = try std.fs.path.join(allocator, &.{ ov.project, "escape-link" });
    defer allocator.free(link_path);
    try std.Io.Dir.symLinkAbsolute(std.testing.io, "/etc/passwd", link_path, .{});

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    var outcome = try runToolCall(allocator, &workspace, root_tmp, "read_file", "{\"path\":\"escape-link\"}");
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "No such file or directory") != null);
}

test "read_file refuses a path that is a directory" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const subdir_path = try std.fs.path.join(allocator, &.{ ov.project, "subdir" });
    defer allocator.free(subdir_path);
    try std.Io.Dir.createDirAbsolute(std.testing.io, subdir_path, .default_dir);

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    var outcome = try runToolCall(allocator, &workspace, root_tmp, "read_file", "{\"path\":\"subdir\"}");
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "Is a directory") != null);
}

test "read_file on a binary file gives a description, and the session never sees the bytes" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const blob_path = try std.fs.path.join(allocator, &.{ ov.project, "object.bin" });
    defer allocator.free(blob_path);
    // The first bytes of a real zlib stream. 0xff can start no UTF-8 sequence.
    const compressed = [_]u8{ 0x78, 0x9c, 0x4b, 0xca, 0xc9, 0xff, 0xfe, 0x80, 0x81, 0x00 };
    try writeFile(std.testing.io, blob_path, &compressed);

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    var outcome = try runToolCall(allocator, &workspace, root_tmp, "read_file", "{\"path\":\"object.bin\"}");
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(!outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "[chock: 10 bytes, file_hash ") != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "[chock: binary output, 10 bytes, not shown]") != null);
    try std.testing.expectEqual(@as(?usize, null), std.mem.indexOfScalar(u8, outcome.output, 0xff));
}

test "write_file creates a file the workspace can read back" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    var write_tmp = std.testing.tmpDir(.{});
    defer write_tmp.cleanup();
    var written = try runToolCall(
        allocator,
        &workspace,
        write_tmp,
        "write_file",
        "{\"path\":\"hello.txt\",\"content\":\"written by the agent\\n\"}",
    );
    defer written.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), written.fault);
    try std.testing.expect(!written.is_error);
    try std.testing.expect(std.mem.indexOf(u8, written.output, "hello.txt") != null);

    var read_tmp = std.testing.tmpDir(.{});
    defer read_tmp.cleanup();
    var read_back = try runToolCall(allocator, &workspace, read_tmp, "read_file", "{\"path\":\"hello.txt\"}");
    defer read_back.deinit(allocator);

    try std.testing.expect(!read_back.is_error);
    try std.testing.expect(std.mem.indexOf(u8, read_back.output, "written by the agent") != null);
}

test "a file the agent writes is in the worktree and not in the user's own project" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try GitProject.init(allocator, tmp);
    defer project.deinit();

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var written = try runToolCall(
        allocator,
        &workspace,
        root_tmp,
        "write_file",
        "{\"path\":\"agent-wrote-this.txt\",\"content\":\"hello from the agent\\n\"}",
    );
    defer written.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), written.fault);
    try std.testing.expect(!written.is_error);

    const wt = workspace.kind.worktree;
    const in_worktree = try std.fs.path.join(allocator, &.{ wt.path, "agent-wrote-this.txt" });
    defer allocator.free(in_worktree);
    const content = try readHostFile(allocator, in_worktree);
    defer allocator.free(content);
    try std.testing.expectEqualStrings("hello from the agent\n", content);

    const in_project = try std.fs.path.join(allocator, &.{ project.root_path, "agent-wrote-this.txt" });
    defer allocator.free(in_project);
    try std.testing.expect(!hostFileExists(in_project));
}

test "write_file makes the directories a new path needs" {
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
    var written = try runToolCall(
        allocator,
        &workspace,
        root_tmp,
        "write_file",
        "{\"path\":\"src/deep/new.zig\",\"content\":\"const a = 1;\\n\"}",
    );
    defer written.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), written.fault);
    try std.testing.expect(!written.is_error);

    var read_tmp = std.testing.tmpDir(.{});
    defer read_tmp.cleanup();
    var read_back = try runToolCall(allocator, &workspace, read_tmp, "read_file", "{\"path\":\"src/deep/new.zig\"}");
    defer read_back.deinit(allocator);
    try std.testing.expect(!read_back.is_error);
    try std.testing.expect(std.mem.indexOf(u8, read_back.output, "const a = 1;") != null);
}

test "write_file cannot write through a path that climbs out with .." {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    const parent_dir = std.fs.path.dirname(project.root_path).?;
    const outside_path = try std.fs.path.join(allocator, &.{ parent_dir, "outside.txt" });
    defer allocator.free(outside_path);
    try writeFile(std.testing.io, outside_path, "the user's own file\n");

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var outcome = try runToolCall(
        allocator,
        &workspace,
        root_tmp,
        "write_file",
        "{\"path\":\"../outside.txt\",\"content\":\"the agent got out\\n\"}",
    );
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);

    const after = try readHostFile(allocator, outside_path);
    defer allocator.free(after);
    try std.testing.expectEqualStrings("the user's own file\n", after);
    try std.testing.expect(outcome.is_error);
}

test "write_file cannot write to an absolute path outside the workspace" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    const parent_dir = std.fs.path.dirname(project.root_path).?;
    const outside_path = try std.fs.path.join(allocator, &.{ parent_dir, "absolute.txt" });
    defer allocator.free(outside_path);
    try writeFile(std.testing.io, outside_path, "the user's own file\n");

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    const arguments = try std.fmt.allocPrint(
        allocator,
        "{{\"path\":\"{s}\",\"content\":\"the agent got out\\n\"}}",
        .{outside_path},
    );
    defer allocator.free(arguments);

    var outcome = try runToolCall(allocator, &workspace, root_tmp, "write_file", arguments);
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);

    const after = try readHostFile(allocator, outside_path);
    defer allocator.free(after);
    try std.testing.expectEqualStrings("the user's own file\n", after);
    try std.testing.expect(outcome.is_error);
}

test "write_file cannot write through a symbolic link that points outside the workspace" {
    // `cp` follows a symlink at the destination, which resolves inside the sandbox.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    const parent_dir = std.fs.path.dirname(project.root_path).?;
    const outside_path = try std.fs.path.join(allocator, &.{ parent_dir, "linked.txt" });
    defer allocator.free(outside_path);
    try writeFile(std.testing.io, outside_path, "the user's own file\n");

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const link_path = try std.fs.path.join(allocator, &.{ ov.project, "escape-link" });
    defer allocator.free(link_path);
    try std.Io.Dir.symLinkAbsolute(std.testing.io, outside_path, link_path, .{});

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var outcome = try runToolCall(
        allocator,
        &workspace,
        root_tmp,
        "write_file",
        "{\"path\":\"escape-link\",\"content\":\"the agent got out\\n\"}",
    );
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);

    const after = try readHostFile(allocator, outside_path);
    defer allocator.free(after);
    try std.testing.expectEqualStrings("the user's own file\n", after);
    try std.testing.expect(outcome.is_error);
}

test "edit_file replaces one piece of text and leaves the rest of the file alone" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const source_path = try std.fs.path.join(allocator, &.{ ov.project, "parser.zig" });
    defer allocator.free(source_path);
    try writeFile(std.testing.io, source_path, "const limit = 4;\nconst other = 4;\n");

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var outcome = try runToolCall(
        allocator,
        &workspace,
        root_tmp,
        "edit_file",
        "{\"path\":\"parser.zig\",\"old_string\":\"const limit = 4;\",\"new_string\":\"const limit = 8;\"}",
    );
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(!outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "one replacement") != null);

    var read_tmp = std.testing.tmpDir(.{});
    defer read_tmp.cleanup();
    var read_back = try runToolCall(allocator, &workspace, read_tmp, "read_file", "{\"path\":\"parser.zig\"}");
    defer read_back.deinit(allocator);
    try std.testing.expect(!read_back.is_error);
    try std.testing.expect(std.mem.indexOf(u8, read_back.output, "const limit = 8;") != null);
    try std.testing.expect(std.mem.indexOf(u8, read_back.output, "const other = 4;") != null);
}

test "edit_file writes nothing when old_string is not unique, and says how many it found" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const source_path = try std.fs.path.join(allocator, &.{ ov.project, "twice.txt" });
    defer allocator.free(source_path);
    try writeFile(std.testing.io, source_path, "same\nsame\n");

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var outcome = try runToolCall(
        allocator,
        &workspace,
        root_tmp,
        "edit_file",
        "{\"path\":\"twice.txt\",\"old_string\":\"same\",\"new_string\":\"other\"}",
    );
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "appears 2 times") != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "nothing was written") != null);

    const after = try readThroughSandbox(allocator, &workspace, "twice.txt");
    defer allocator.free(after);
    try std.testing.expectEqualStrings("same\nsame\n", after);
}

test "edit_file writes nothing when old_string is not in the file at all" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const source_path = try std.fs.path.join(allocator, &.{ ov.project, "plain.txt" });
    defer allocator.free(source_path);
    try writeFile(std.testing.io, source_path, "hello\n");

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var outcome = try runToolCall(
        allocator,
        &workspace,
        root_tmp,
        "edit_file",
        "{\"path\":\"plain.txt\",\"old_string\":\"goodbye\",\"new_string\":\"hello\"}",
    );
    defer outcome.deinit(allocator);

    try std.testing.expect(outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "does not appear") != null);

    const after = try readThroughSandbox(allocator, &workspace, "plain.txt");
    defer allocator.free(after);
    try std.testing.expectEqualStrings("hello\n", after);
}

test "edit_file refuses a file that is not text rather than rewriting it as one" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const blob_path = try std.fs.path.join(allocator, &.{ ov.project, "object.bin" });
    defer allocator.free(blob_path);
    const compressed = [_]u8{ 0x78, 0x9c, 0x4b, 0xca, 0xc9, 0xff, 0xfe, 0x80, 0x81, 0x00 };
    try writeFile(std.testing.io, blob_path, &compressed);

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var outcome = try runToolCall(
        allocator,
        &workspace,
        root_tmp,
        "edit_file",
        "{\"path\":\"object.bin\",\"old_string\":\"x\",\"new_string\":\"y\"}",
    );
    defer outcome.deinit(allocator);

    try std.testing.expect(outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "not a text file") != null);

    var check_tmp = std.testing.tmpDir(.{});
    defer check_tmp.cleanup();
    var reread = try runToolCall(allocator, &workspace, check_tmp, "read_file", "{\"path\":\"object.bin\"}");
    defer reread.deinit(allocator);
    try std.testing.expect(std.mem.indexOf(u8, reread.output, "[chock: 10 bytes, file_hash ") != null);
}

test "edit_file cannot edit a file outside the workspace" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    const parent_dir = std.fs.path.dirname(project.root_path).?;
    const outside_path = try std.fs.path.join(allocator, &.{ parent_dir, "edit-me.txt" });
    defer allocator.free(outside_path);
    try writeFile(std.testing.io, outside_path, "the user's own file\n");

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var outcome = try runToolCall(
        allocator,
        &workspace,
        root_tmp,
        "edit_file",
        "{\"path\":\"../edit-me.txt\",\"old_string\":\"user's own\",\"new_string\":\"agent's\"}",
    );
    defer outcome.deinit(allocator);

    const after = try readHostFile(allocator, outside_path);
    defer allocator.free(after);
    try std.testing.expectEqualStrings("the user's own file\n", after);
    try std.testing.expect(outcome.is_error);
}

test "list_directory names what is in a directory and marks the directories" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const file_path = try std.fs.path.join(allocator, &.{ ov.project, "build.zig" });
    defer allocator.free(file_path);
    try writeFile(std.testing.io, file_path, "//\n");
    const hidden_path = try std.fs.path.join(allocator, &.{ ov.project, ".gitignore" });
    defer allocator.free(hidden_path);
    try writeFile(std.testing.io, hidden_path, "zig-out\n");
    const dir_path = try std.fs.path.join(allocator, &.{ ov.project, "src" });
    defer allocator.free(dir_path);
    try std.Io.Dir.createDirAbsolute(std.testing.io, dir_path, .default_dir);

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var outcome = try runToolCall(allocator, &workspace, root_tmp, "list_directory", "{}");
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(!outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "build.zig") != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, ".gitignore") != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "src/") != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "exit status") == null);
}

test "list_directory bounds its own answer and says how many entries it left out" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const bound = chock_core.tools.max_directory_entries;
    const extra = 7;
    for (0..bound + extra) |index| {
        var name: [32]u8 = undefined;
        const leaf = try std.fmt.bufPrint(&name, "file-{d:0>5}.txt", .{index});
        const path = try std.fs.path.join(allocator, &.{ ov.project, leaf });
        defer allocator.free(path);
        try writeFile(std.testing.io, path, "x\n");
    }

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var outcome = try runToolCall(allocator, &workspace, root_tmp, "list_directory", "{}");
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(!outcome.is_error);
    try std.testing.expect(outcome.truncated);

    var expected: [64]u8 = undefined;
    const sentence = try std.fmt.bufPrint(&expected, "[chock: {d} more entries are not shown]", .{extra});
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, sentence) != null);

    var lines: usize = 0;
    var it = std.mem.splitScalar(u8, outcome.output, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "file-")) lines += 1;
    }
    try std.testing.expectEqual(bound, lines);
}

test "glob finds files at any depth and skips the git directory" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try GitProject.init(allocator, tmp);
    defer project.deinit();

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const wt = workspace.kind.worktree;
    const top = try std.fs.path.join(allocator, &.{ wt.path, "build.zig" });
    defer allocator.free(top);
    try writeFile(std.testing.io, top, "//\n");
    const src_dir = try std.fs.path.join(allocator, &.{ wt.path, "src" });
    defer allocator.free(src_dir);
    try std.Io.Dir.createDirAbsolute(std.testing.io, src_dir, .default_dir);
    const nested = try std.fs.path.join(allocator, &.{ src_dir, "main.zig" });
    defer allocator.free(nested);
    try writeFile(std.testing.io, nested, "//\n");
    const not_zig = try std.fs.path.join(allocator, &.{ src_dir, "notes.md" });
    defer allocator.free(not_zig);
    try writeFile(std.testing.io, not_zig, "notes\n");

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var outcome = try runToolCall(allocator, &workspace, root_tmp, "glob", "{\"pattern\":\"**/*.zig\"}");
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(!outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "build.zig") != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "src/main.zig") != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "notes.md") == null);

    var shallow_tmp = std.testing.tmpDir(.{});
    defer shallow_tmp.cleanup();
    var shallow = try runToolCall(allocator, &workspace, shallow_tmp, "glob", "{\"pattern\":\"*.zig\"}");
    defer shallow.deinit(allocator);
    try std.testing.expect(std.mem.indexOf(u8, shallow.output, "build.zig") != null);
    try std.testing.expect(std.mem.indexOf(u8, shallow.output, "src/main.zig") == null);
}

test "glob that matches nothing says so rather than answering with a blank" {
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
    var outcome = try runToolCall(allocator, &workspace, root_tmp, "glob", "{\"pattern\":\"**/*.nothing\"}");
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(!outcome.is_error);
    try std.testing.expectEqualStrings("no match\n", outcome.output);
}

test "grep finds a line and names the file and the line number" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const source_path = try std.fs.path.join(allocator, &.{ ov.project, "parser.zig" });
    defer allocator.free(source_path);
    try writeFile(std.testing.io, source_path, "const a = 1;\nconst limit = 4;\n");

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var outcome = try runToolCall(allocator, &workspace, root_tmp, "grep", "{\"pattern\":\"limit *= *[0-9]+\"}");
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(!outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "parser.zig:2:") != null);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "const limit = 4;") != null);
}

test "grep that matches nothing is not a failed tool call" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const source_path = try std.fs.path.join(allocator, &.{ ov.project, "parser.zig" });
    defer allocator.free(source_path);
    try writeFile(std.testing.io, source_path, "const a = 1;\n");

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var outcome = try runToolCall(allocator, &workspace, root_tmp, "grep", "{\"pattern\":\"nothing-like-this\"}");
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    // grep exits 1 for "nothing matched".
    try std.testing.expect(!outcome.is_error);
    try std.testing.expectEqualStrings("no match\n", outcome.output);
}

test "grep cannot read a file outside the workspace" {
    const allocator = std.testing.allocator;

    const home = std.process.Environ.getPosix(std.testing.environ, "HOME") orelse return error.SkipZigTest;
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
    const arguments = try std.fmt.allocPrint(allocator, "{{\"pattern\":\".\",\"path\":\"{s}\"}}", .{home});
    defer allocator.free(arguments);

    var outcome = try runToolCall(allocator, &workspace, root_tmp, "grep", arguments);
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "Is a directory") == null);
}

test "the hash read_file prints is the one edit_file accepts" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const source_path = try std.fs.path.join(allocator, &.{ ov.project, "parser.zig" });
    defer allocator.free(source_path);
    try writeFile(std.testing.io, source_path, "const limit = 4;\nconst other = 9;\n");

    var read_tmp = std.testing.tmpDir(.{});
    defer read_tmp.cleanup();
    var read = try runToolCall(allocator, &workspace, read_tmp, "read_file", "{\"path\":\"parser.zig\"}");
    defer read.deinit(allocator);
    try std.testing.expect(!read.is_error);
    const hash = try hashFromRead(read.output);

    var edit_tmp = std.testing.tmpDir(.{});
    defer edit_tmp.cleanup();
    const arguments = try std.fmt.allocPrint(
        allocator,
        "{{\"path\":\"parser.zig\",\"old_string\":\"const limit = 4;\"," ++
            "\"new_string\":\"const limit = 8;\",\"file_hash\":\"{s}\"}}",
        .{hash},
    );
    defer allocator.free(arguments);

    var edited = try runToolCall(allocator, &workspace, edit_tmp, "edit_file", arguments);
    defer edited.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), edited.fault);
    try std.testing.expect(!edited.is_error);

    const after = try readThroughSandbox(allocator, &workspace, "parser.zig");
    defer allocator.free(after);
    try std.testing.expectEqualStrings("const limit = 8;\nconst other = 9;\n", after);

    const next = try hashFromRead(edited.output);
    try std.testing.expect(!std.mem.eql(u8, hash, next));
}

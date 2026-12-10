//! Reads of files that a repository's author controls. A link is never
//! followed, so a project file cannot point at a file of the person who runs
//! chock.

const std = @import("std");

pub const OpenError = error{ IsLink, NotRegular } || std.Io.File.OpenError || std.Io.File.StatError;

/// Opens `path` without following a link at its last component. The kind is
/// read from the open descriptor, so the file that passed the check is the
/// file that is read.
pub fn open(io: std.Io, path: []const u8) OpenError!std.Io.File {
    return openAs(io, path, .read_only);
}

/// The same open for a file that is written in place and never created.
pub fn openForWrite(io: std.Io, path: []const u8) OpenError!std.Io.File {
    return openAs(io, path, .write_only);
}

fn openAs(io: std.Io, path: []const u8, mode: std.Io.Dir.OpenFileOptions.Mode) OpenError!std.Io.File {
    var file = std.Io.Dir.cwd().openFile(io, path, .{
        .mode = mode,
        .follow_symlinks = false,
        .allow_directory = false,
    }) catch |err| switch (err) {
        error.SymLinkLoop => return error.IsLink,
        else => |other| return other,
    };
    errdefer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file) return error.NotRegular;
    return file;
}

pub fn readAlloc(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    limit: std.Io.Limit,
) ![]u8 {
    return readAllocSentinel(allocator, io, path, limit, null);
}

pub fn readAllocSentinel(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    limit: std.Io.Limit,
    comptime sentinel: ?u8,
) !(if (sentinel) |s| [:s]u8 else []u8) {
    const file = try open(io, path);
    defer file.close(io);
    var reader = file.reader(io, &.{});
    return reader.interface.allocRemainingAlignedSentinel(allocator, limit, .of(u8), sentinel) catch |err| switch (err) {
        error.ReadFailed => return reader.err.?,
        error.OutOfMemory, error.StreamTooLong => |other| return other,
    };
}

/// True where the fault is a project file that is a link or not a regular
/// file.
pub fn isRefused(err: anyerror) bool {
    return err == error.IsLink or err == error.NotRegular;
}

/// Says why a project file could not be read. A refused link gets the way out.
pub fn printReadFailure(writer: *std.Io.Writer, name: []const u8, err: anyerror) std.Io.Writer.Error!void {
    if (isRefused(err)) return writer.print(
        "{s}: the file is a link or not a regular file, so it is not read. A project file is " ++
            "read in place only. Copy the file into the project to use it",
        .{name},
    );
    return writer.print("{s}: the file could not be read: {t}", .{ name, err });
}

const testing = std.testing;

test "a regular file is read" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "a", .data = "hello" });
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(testing.io, &buffer);
    const path = try std.fs.path.join(testing.allocator, &.{ buffer[0..len], "a" });
    defer testing.allocator.free(path);
    const bytes = try readAlloc(testing.allocator, testing.io, path, .limited(16));
    defer testing.allocator.free(bytes);
    try testing.expectEqualStrings("hello", bytes);
}

test "a refused link says to copy the file in" {
    var buffer: [256]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    try printReadFailure(&writer, "mcp.zon", error.IsLink);
    try testing.expect(std.mem.indexOf(u8, writer.buffered(), "Copy the file into the project") != null);
    try testing.expect(std.mem.startsWith(u8, writer.buffered(), "mcp.zon: "));
}

test "a link and a directory are refused" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "a", .data = "hello" });
    try tmp.dir.symLink(testing.io, "a", "link", .{});
    try tmp.dir.createDirPath(testing.io, "dir");
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(testing.io, &buffer);
    const link = try std.fs.path.join(testing.allocator, &.{ buffer[0..len], "link" });
    defer testing.allocator.free(link);
    const dir = try std.fs.path.join(testing.allocator, &.{ buffer[0..len], "dir" });
    defer testing.allocator.free(dir);
    try testing.expectError(error.IsLink, readAlloc(testing.allocator, testing.io, link, .limited(16)));
    try testing.expectError(error.IsDir, readAlloc(testing.allocator, testing.io, dir, .limited(16)));
}

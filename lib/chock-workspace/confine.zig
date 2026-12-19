//! Writes below a directory handle that never follow a link.

const std = @import("std");

pub const Error = error{
    /// A path part under the root is a link or not a directory.
    NotBelow,
    /// The source is a link or not a regular file.
    NotRegular,
};

/// Opens `sub_path` below `root`, one part at a time, and makes a missing part.
pub fn openDirBelow(io: std.Io, root: std.Io.Dir, sub_path: []const u8) !std.Io.Dir {
    var current = try root.openDir(io, ".", .{ .follow_symlinks = false });
    errdefer current.close(io);
    var parts = std.mem.tokenizeScalar(u8, sub_path, '/');
    while (parts.next()) |part| {
        if (std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return error.NotBelow;
        const next = current.openDir(io, part, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => made: {
                try current.createDir(io, part, .default_dir);
                break :made try current.openDir(io, part, .{ .follow_symlinks = false });
            },
            error.NotDir, error.SymLinkLoop => return error.NotBelow,
            else => |e| return e,
        };
        current.close(io);
        current = next;
    }
    return current;
}

/// Copies a regular file from `source_dir` to `dest_rel` below `dest_root`.
/// A link or a special file at the source is refused, and a link at the
/// destination is replaced and not written through.
pub fn copyFileBelow(
    io: std.Io,
    source_dir: std.Io.Dir,
    source_name: []const u8,
    dest_root: std.Io.Dir,
    dest_rel: []const u8,
) !void {
    const file = source_dir.openFile(io, source_name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.SymLinkLoop => return error.NotRegular,
        else => |e| return e,
    };
    defer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file) return error.NotRegular;

    var parent = try openDirBelow(io, dest_root, std.fs.path.dirname(dest_rel) orelse "");
    defer parent.close(io);
    var atomic = try parent.createFileAtomic(io, std.fs.path.basename(dest_rel), .{
        .permissions = stat.permissions,
        .replace = true,
    });
    defer atomic.deinit(io);

    var reader: std.Io.File.Reader = .init(file, io, &.{});
    reader.size = stat.size;
    var buffer: [1024]u8 = undefined;
    var writer = atomic.file.writer(io, &buffer);
    _ = writer.interface.sendFileAll(&reader, .unlimited) catch |err| switch (err) {
        error.ReadFailed => return reader.err.?,
        error.WriteFailed => return writer.err.?,
    };
    try writer.flush();
    try atomic.replace(io);
}

/// Makes the link `dest_rel` below `dest_root` and replaces what stood there.
pub fn linkBelow(
    io: std.Io,
    dest_root: std.Io.Dir,
    dest_rel: []const u8,
    link_text: []const u8,
) !void {
    var parent = try openDirBelow(io, dest_root, std.fs.path.dirname(dest_rel) orelse "");
    defer parent.close(io);
    const name = std.fs.path.basename(dest_rel);
    parent.deleteFile(io, name) catch |err| switch (err) {
        error.FileNotFound => {},
        else => |e| return e,
    };
    try parent.symLink(io, link_text, name, .{});
}

const testing = std.testing;

test "a part that is a link is refused" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var outside = testing.tmpDir(.{});
    defer outside.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const length = try outside.dir.realPath(testing.io, &buffer);
    try tmp.dir.symLink(testing.io, buffer[0..length], "L", .{ .is_directory = true });
    try testing.expectError(error.NotBelow, openDirBelow(testing.io, tmp.dir, "L/x"));
    try testing.expectError(error.FileNotFound, outside.dir.statFile(testing.io, "x", .{}));
}

test "a link at the destination is replaced and not written through" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "source", .data = "new" });
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "secret", .data = "old" });
    try tmp.dir.symLink(testing.io, "secret", "dest", .{});
    try copyFileBelow(testing.io, tmp.dir, "source", tmp.dir, "dest");
    var buffer: [8]u8 = undefined;
    const secret = try tmp.dir.readFile(testing.io, "secret", &buffer);
    try testing.expectEqualStrings("old", secret);
    const dest = try tmp.dir.readFile(testing.io, "dest", &buffer);
    try testing.expectEqualStrings("new", dest);
}

test "a link at the source is refused" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "secret", .data = "old" });
    try tmp.dir.symLink(testing.io, "secret", "source", .{});
    try testing.expectError(error.NotRegular, copyFileBelow(testing.io, tmp.dir, "source", tmp.dir, "dest"));
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(testing.io, "dest", .{}));
}

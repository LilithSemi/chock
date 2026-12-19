//! Enters a user and mount namespace, mounts a real overlay, and performs file
//! operations against the merged view. A separate binary, since entering a user
//! namespace needs a single threaded caller, unlike the zig test binary.

const std = @import("std");
const linux = std.os.linux;
const palisade = @import("palisade");
const chock_workspace = @import("chock-workspace");
const Overlay = chock_workspace.overlay.Overlay;

pub fn main(init: std.process.Init.Minimal) !u8 {
    var arena_state = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const args = try init.args.toSlice(arena);
    if (args.len < 5) {
        std.debug.print("usage: overlay-helper <project> <upper> <work> <merged> [op ...]\n", .{});
        return 1;
    }

    const ov = Overlay{
        .project = @constCast(args[1]),
        .upper = @constCast(args[2]),
        .work = @constCast(args[3]),
        .merged = @constCast(args[4]),
    };

    // `build.zig`'s `failOnTestStderr` fails the build on any byte a test binary writes to standard error.
    palisade.linux.namespace.enter(.{}, null) catch {
        return palisade.linux.namespace.nothing_measured_exit_status;
    };

    const described = ov.mounts(arena) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Unexpected => {
            std.debug.print("building the overlay descriptor failed\n", .{});
            return 4;
        },
        // These belong to the Darwin driver, to `adopt`, and to `carryOut`.
        error.NoOverlayFilesystem,
        error.ScratchOnAnotherVolume,
        error.ScratchAlreadyExists,
        error.NoOverlayToAdopt,
        error.WorkAlreadyCarriedOut,
        => unreachable,
    };
    const overlay_mount = switch (described[0]) {
        .overlay => |o| o,
        // `Overlay.mounts` always returns exactly one overlay entry.
        .bind, .proc, .devpts, .deny => unreachable,
    };

    palisade.linux.namespace.mountOverlay(arena, .{
        .lower = overlay_mount.lower,
        .upper = overlay_mount.upper,
        .work = overlay_mount.work,
        .target = ov.merged,
    }, null) catch |err| switch (err) {
        error.OverlayNotSupported => {
            std.debug.print("this kernel does not support a rootless overlay mount\n", .{});
            return 3;
        },
        error.NotPermitted => {
            std.debug.print("a component of the overlay's own paths could not be read\n", .{});
            return 5;
        },
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            std.debug.print("mounting the overlay failed: {s}\n", .{@errorName(err)});
            return 4;
        },
    };

    for (args[5..]) |op| {
        applyOp(arena, ov.merged, op) catch |err| {
            std.debug.print("op '{s}' failed: {s}\n", .{ op, @errorName(err) });
            return 6;
        };
    }

    return 0;
}

const OpError = error{ UnknownOp, MissingField, OutOfMemory, OpFailed };

fn applyOp(allocator: std.mem.Allocator, merged: []const u8, op: []const u8) OpError!void {
    var parts = std.mem.splitScalar(u8, op, ':');
    const kind = parts.next() orelse return error.UnknownOp;
    const rel_path = parts.next() orelse return error.MissingField;
    const target_path = std.fs.path.join(allocator, &.{ merged, rel_path }) catch return error.OutOfMemory;

    if (std.mem.eql(u8, kind, "W")) {
        try writeFileRaw(allocator, target_path, parts.rest());
    } else if (std.mem.eql(u8, kind, "D")) {
        try deleteFileRaw(allocator, target_path);
    } else if (std.mem.eql(u8, kind, "L")) {
        try symlinkRaw(allocator, parts.rest(), target_path);
    } else if (std.mem.eql(u8, kind, "M")) {
        try mkdirRaw(allocator, target_path);
    } else if (std.mem.eql(u8, kind, "F")) {
        try mkfifoRaw(allocator, target_path);
    } else if (std.mem.eql(u8, kind, "R")) {
        try rmdirRaw(allocator, target_path);
    } else {
        return error.UnknownOp;
    }
}

fn writeFileRaw(allocator: std.mem.Allocator, path: []const u8, contents: []const u8) OpError!void {
    const path_z = allocator.dupeSentinel(u8, path, 0) catch return error.OutOfMemory;
    const fd_rc = linux.open(path_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
    if (linux.errno(fd_rc) != .SUCCESS) return error.OpFailed;
    const fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(fd);
    if (contents.len == 0) return;
    const written = linux.write(fd, contents.ptr, contents.len);
    if (linux.errno(written) != .SUCCESS or written != contents.len) return error.OpFailed;
}

fn deleteFileRaw(allocator: std.mem.Allocator, path: []const u8) OpError!void {
    const path_z = allocator.dupeSentinel(u8, path, 0) catch return error.OutOfMemory;
    if (linux.errno(linux.unlink(path_z.ptr)) != .SUCCESS) return error.OpFailed;
}

fn symlinkRaw(allocator: std.mem.Allocator, link_target: []const u8, link_path: []const u8) OpError!void {
    const target_z = allocator.dupeSentinel(u8, link_target, 0) catch return error.OutOfMemory;
    const path_z = allocator.dupeSentinel(u8, link_path, 0) catch return error.OutOfMemory;
    if (linux.errno(linux.symlink(target_z.ptr, path_z.ptr)) != .SUCCESS) return error.OpFailed;
}

fn mkdirRaw(allocator: std.mem.Allocator, path: []const u8) OpError!void {
    const path_z = allocator.dupeSentinel(u8, path, 0) catch return error.OutOfMemory;
    if (linux.errno(linux.mkdir(path_z.ptr, 0o755)) != .SUCCESS) return error.OpFailed;
}

fn mkfifoRaw(allocator: std.mem.Allocator, path: []const u8) OpError!void {
    const path_z = allocator.dupeSentinel(u8, path, 0) catch return error.OutOfMemory;
    if (linux.errno(linux.mknod(path_z.ptr, linux.S.IFIFO | 0o644, 0)) != .SUCCESS) return error.OpFailed;
}

fn rmdirRaw(allocator: std.mem.Allocator, path: []const u8) OpError!void {
    const path_z = allocator.dupeSentinel(u8, path, 0) catch return error.OutOfMemory;
    if (linux.errno(linux.rmdir(path_z.ptr)) != .SUCCESS) return error.OpFailed;
}

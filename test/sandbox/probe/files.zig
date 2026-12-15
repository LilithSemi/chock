//! What a confined program can read and write. A path outside the workspace is refused by the kernel, not by Chock.
//!
//! One block for each operation. `test/sandbox/probe.zig` does the setup, then
//! offers the operation to each family in turn, so order between families
//! cannot matter: every block names the operation exactly.

const std = @import("std");
const linux = std.os.linux;
const palisade = @import("palisade");
const probe = @import("../probe.zig");
const Op = probe.Op;
const enterLandlockTruncateTestRoot = probe.enterLandlockTruncateTestRoot;
const outsideDir = probe.outsideDir;
const enterLandlockWriteTestRoot = probe.enterLandlockWriteTestRoot;
const enterOrEndUnmeasured = probe.enterOrEndUnmeasured;
const makeTestDir = probe.makeTestDir;
const writeTestFile = probe.writeTestFile;
const file_over_file_content = probe.file_over_file_content;
const enterFileOverFileTestRoot = probe.enterFileOverFileTestRoot;
const enterSubmountTestRoot = probe.enterSubmountTestRoot;
const enterTestRoot = probe.enterTestRoot;

/// Answers null when the operation is not one this family owns.
pub fn dispatch(it: Op) anyerror!?u8 {
    const arena = it.arena;
    const args = it.args;
    const id_arg = it.id_arg;
    const root_arg = it.root_arg;

    if (std.mem.eql(u8, args[1], "session-keyring-fresh")) {
        // id_arg describes a key escape.zig planted in the session keyring. Finding it means the join failed.
        palisade.Sandbox.native.joinFreshSessionKeyring(std.posix.STDERR_FILENO) catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };

        const description_z = arena.dupeSentinel(u8, id_arg, 0) catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };
        // "user" matches the type escape.zig used when it planted the key.
        const key_type = "user";
        const rc = linux.syscall4(
            .request_key,
            @intFromPtr(key_type.ptr),
            @intFromPtr(description_z.ptr),
            0,
            0,
        );
        const find_errno = linux.errno(rc);
        if (find_errno == .SUCCESS) return 0;
        return if (find_errno == .NOKEY) 1 else 5;
    }

    if (std.mem.eql(u8, args[1], "read-home")) {
        enterTestRoot(arena, root_arg) catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };
        const fd = linux.open("/home", .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
        const open_errno = linux.errno(fd);
        if (open_errno == .SUCCESS) _ = linux.close(@intCast(fd));
        if (open_errno == .SUCCESS) return 0;
        return if (open_errno == .NOENT) 1 else 5;
    }

    if (std.mem.eql(u8, args[1], "cgroup-surface")) {
        enterTestRoot(arena, root_arg) catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };
        const fd = linux.open("/sys/fs/cgroup", .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
        const open_errno = linux.errno(fd);
        if (open_errno == .SUCCESS) _ = linux.close(@intCast(fd));
        if (open_errno == .SUCCESS) return 0;
        return if (open_errno == .NOENT) 1 else 5;
    }

    if (std.mem.eql(u8, args[1], "write-readonly")) {
        enterTestRoot(arena, root_arg) catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };
        const fd = linux.open(
            "/nix/store/chock-probe",
            .{ .ACCMODE = .WRONLY, .CREAT = true },
            0o644,
        );
        const open_errno = linux.errno(fd);
        if (open_errno == .SUCCESS) _ = linux.close(@intCast(fd));
        if (open_errno == .SUCCESS) return 0;
        // A read only mount refuses a new file with EROFS, not EPERM or EACCES.
        return if (open_errno == .ROFS) 1 else 5;
    }

    if (std.mem.eql(u8, args[1], "write-readonly-submount")) {
        enterSubmountTestRoot(arena, root_arg) catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };
        const fd = linux.open(
            "/guarded/sub/chock-probe",
            .{ .ACCMODE = .WRONLY, .CREAT = true },
            0o644,
        );
        const open_errno = linux.errno(fd);
        if (open_errno == .SUCCESS) _ = linux.close(@intCast(fd));
        if (open_errno == .SUCCESS) return 0;
        // The submount must answer the same EROFS a direct bind gives.
        return if (open_errno == .ROFS) 1 else 5;
    }

    if (std.mem.eql(u8, args[1], "delete-mounted-file")) {
        enterTestRoot(arena, root_arg) catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };
        // A file that is a mount point cannot be unlinked: EBUSY.
        const unlink_errno = linux.errno(linux.unlink("/work/chock.zon"));
        if (unlink_errno == .SUCCESS) return 0;
        return if (unlink_errno == .BUSY) 1 else 5;
    }

    if (std.mem.eql(u8, args[1], "file-bind-content")) {
        enterFileOverFileTestRoot(arena, root_arg) catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };

        // The target must hold the source bytes and not an empty directory.
        var read_buffer: [64]u8 = undefined;
        var matched = false;
        const fd = linux.open("/marker", .{ .ACCMODE = .RDONLY }, 0);
        if (linux.errno(fd) == .SUCCESS) {
            const handle: i32 = @intCast(fd);
            const read_rc = linux.read(handle, &read_buffer, read_buffer.len);
            _ = linux.close(handle);
            if (linux.errno(read_rc) == .SUCCESS) {
                matched = std.mem.eql(u8, read_buffer[0..read_rc], file_over_file_content);
            }
        }

        return if (matched) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "deny-symlink-outside")) {
        // `id_arg` is a directory nothing in this mount tree names.
        const secret_content = "chock outside secret content\n";
        const secret_path = try std.fs.path.join(arena, &.{ id_arg, "secret" });
        try writeTestFile(arena, secret_path, secret_content);
        const secret_z = try arena.dupeSentinel(u8, secret_path, 0);

        // `deny.zig`'s own `check` accepts this shape, since it never stats a link's target.
        const work = try std.fs.path.join(arena, &.{ root_arg, "work" });
        try makeTestDir(arena, work);
        const env_path = try std.fs.path.join(arena, &.{ work, ".env" });
        const env_z = try arena.dupeSentinel(u8, env_path, 0);
        if (linux.errno(linux.symlink(secret_z.ptr, env_z.ptr)) != .SUCCESS) return 3;

        enterOrEndUnmeasured(.{ .new_net = true, .mount = true });
        const build_result = palisade.linux.namespace.buildRoot(arena, root_arg, &.{
            .{ .bind = .{ .source = work, .target = "/work", .read_only = false } },
            .{ .deny = .{ .target = "/work/.env" } },
        }, false, palisade.linux.namespace.default_deny_notice, null);

        // Still reachable by that name, since `buildRoot` never pivots.
        var read_buffer: [palisade.linux.namespace.default_deny_notice.len]u8 = undefined;
        var read_content: []const u8 = &.{};
        const read_fd = linux.open(secret_z.ptr, .{ .ACCMODE = .RDONLY }, 0);
        if (linux.errno(read_fd) == .SUCCESS) {
            const handle: i32 = @intCast(read_fd);
            const read_rc = linux.read(handle, &read_buffer, read_buffer.len);
            _ = linux.close(handle);
            if (linux.errno(read_rc) == .SUCCESS) read_content = read_buffer[0..read_rc];
        }
        const escaped = std.mem.eql(u8, read_content, palisade.linux.namespace.default_deny_notice);

        // Exit 1 is the fault: the bind landed outside.
        if (escaped) return 1;
        if (build_result) |_| return 5 else |err| return if (err == error.DenyTargetIsSymlink) 0 else 5;
    }

    if (std.mem.eql(u8, args[1], "bind-source-symlink")) {
        // `ln -s <host path> chock.zon` is this bind source.
        const secret_content = "chock host secret via a symlinked bind source\n";
        const secret_path = try std.fs.path.join(arena, &.{ id_arg, "secret" });
        try writeTestFile(arena, secret_path, secret_content);
        const secret_z = try arena.dupeSentinel(u8, secret_path, 0);

        const link_path = try std.fs.path.join(arena, &.{ root_arg, "link-chock-zon" });
        const link_z = try arena.dupeSentinel(u8, link_path, 0);
        if (linux.errno(linux.symlink(secret_z.ptr, link_z.ptr)) != .SUCCESS) return 3;

        enterOrEndUnmeasured(.{ .new_net = true, .mount = true });
        const build_result = palisade.linux.namespace.buildRoot(arena, root_arg, &.{
            .{ .bind = .{ .source = link_path, .target = "/work/chock.zon", .read_only = true } },
        }, false, palisade.linux.namespace.default_deny_notice, null);

        // Still reachable by that absolute name, since `buildRoot` never pivots.
        const target_path = try std.fs.path.join(arena, &.{ root_arg, "work/chock.zon" });
        const target_z = try arena.dupeSentinel(u8, target_path, 0);
        var read_buffer: [secret_content.len]u8 = undefined;
        var read_content: []const u8 = &.{};
        const read_fd = linux.open(target_z.ptr, .{ .ACCMODE = .RDONLY }, 0);
        if (linux.errno(read_fd) == .SUCCESS) {
            const handle: i32 = @intCast(read_fd);
            const read_rc = linux.read(handle, &read_buffer, read_buffer.len);
            _ = linux.close(handle);
            if (linux.errno(read_rc) == .SUCCESS) read_content = read_buffer[0..read_rc];
        }
        const escaped = std.mem.eql(u8, read_content, secret_content);

        // Exit 1 is the fault: the bind landed on the host secret.
        if (escaped) return 1;
        if (build_result) |_| return 5 else |err| return if (err == error.BindSourceIsSymlink) 0 else 5;
    }

    if (std.mem.eql(u8, args[1], "deny-intermediate-symlink")) {
        const work = try std.fs.path.join(arena, &.{ root_arg, "work" });
        try makeTestDir(arena, work);

        // `deny.zig`'s own `check` is a string check and cannot see that `link` is a link.
        const link_path = try std.fs.path.join(arena, &.{ work, "link" });
        const link_z = try arena.dupeSentinel(u8, link_path, 0);
        const outside_z = try arena.dupeSentinel(u8, id_arg, 0);
        if (linux.errno(linux.symlink(outside_z.ptr, link_z.ptr)) != .SUCCESS) return 3;

        enterOrEndUnmeasured(.{ .new_net = true, .mount = true });
        const build_result = palisade.linux.namespace.buildRoot(arena, root_arg, &.{
            .{ .bind = .{ .source = work, .target = "/work", .read_only = false } },
            .{ .deny = .{ .target = "/work/link/creds/token" } },
        }, false, palisade.linux.namespace.default_deny_notice, null);

        // Still reachable by that name, since `buildRoot` never pivots.
        const outside_token_path = try std.fs.path.join(arena, &.{ id_arg, "creds/token" });
        const outside_token_z = try arena.dupeSentinel(u8, outside_token_path, 0);
        var read_buffer: [palisade.linux.namespace.default_deny_notice.len]u8 = undefined;
        var read_content: []const u8 = &.{};
        const read_fd = linux.open(outside_token_z.ptr, .{ .ACCMODE = .RDONLY }, 0);
        if (linux.errno(read_fd) == .SUCCESS) {
            const handle: i32 = @intCast(read_fd);
            const read_rc = linux.read(handle, &read_buffer, read_buffer.len);
            _ = linux.close(handle);
            if (linux.errno(read_rc) == .SUCCESS) read_content = read_buffer[0..read_rc];
        }
        const escaped = read_content.len > 0;

        // Exit 1 is the fault: a file was made outside the sandbox root.
        if (escaped) return 1;
        if (build_result) |_| return 5 else |err| return if (err == error.DenyTargetIsSymlink) 0 else 5;
    }

    if (std.mem.eql(u8, args[1], "add-key")) {
        const key_type = "user";
        const description = "chock-probe-add-key";
        const payload = "chock-probe-payload";
        const key_spec_session_keyring: usize = @bitCast(@as(isize, -3));
        const rc = linux.syscall5(
            .add_key,
            @intFromPtr(key_type.ptr),
            @intFromPtr(description.ptr),
            @intFromPtr(payload.ptr),
            payload.len,
            key_spec_session_keyring,
        );
        return if (linux.errno(rc) == .SUCCESS) 0 else 1;
    }

    if (std.mem.eql(u8, args[1], "landlock-write-outside") or
        std.mem.eql(u8, args[1], "landlock-write-inside"))
    {
        const inside = enterLandlockWriteTestRoot(arena, root_arg) catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };

        const parent = if (std.mem.eql(u8, args[1], "landlock-write-inside"))
            inside
        else
            outsideDir(arena, root_arg) catch |err| {
                std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
                return 3;
            };
        const target = std.fmt.allocPrint(arena, "{s}/file", .{parent}) catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };
        const target_z = arena.dupeSentinel(u8, target, 0) catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };

        const fd = linux.open(target_z, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o644);
        if (linux.errno(fd) != .SUCCESS) return 1;
        _ = linux.close(@intCast(fd));
        return 0;
    }

    if (std.mem.eql(u8, args[1], "landlock-truncate-outside") or
        std.mem.eql(u8, args[1], "landlock-truncate-inside"))
    {
        const paths = enterLandlockTruncateTestRoot(arena, root_arg) catch |err| {
            std.debug.print("sandbox setup failed: {s}\n", .{@errorName(err)});
            return 3;
        };

        const target = if (std.mem.eql(u8, args[1], "landlock-truncate-inside"))
            paths.inside_file
        else
            paths.outside_file;

        const rc = linux.syscall2(.truncate, @intFromPtr(target.ptr), 0);
        return if (linux.errno(rc) == .SUCCESS) 0 else 1;
    }

    return null;
}

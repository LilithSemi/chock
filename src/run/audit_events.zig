//! What a session writes down about its own confinement. The supervisor's
//! layers, the calls the sandbox watched, and the network a run reached.

const std = @import("std");
const chock_proto = @import("chock-proto");
const palisade = @import("palisade");

const tty = @import("../tty.zig");
const reaches = @import("../run.zig").reaches;

const testing = std.testing;

pub fn logNetworkSummary(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    granted: usize,
    refused: usize,
    diagnostic_text: []const u8,
) void {
    const ev = networkSummaryEvent(granted, refused, diagnostic_text) orelse return;

    var locked = storage.lock(io) catch |err| {
        tty.print(
            .warn,
            "chock: a tool call's own network summary could not be written to the log: {s}\n",
            .{@errorName(err)},
        );
        return;
    };
    defer locked.unlock(io) catch {};
    _ = locked.append(
        gpa,
        io,
        ev,
        std.Io.Timestamp.now(io, .real).toMilliseconds(),
    ) catch |err| {
        tty.print(
            .warn,
            "chock: a tool call's own network summary could not be written to the log: {s}\n",
            .{@errorName(err)},
        );
    };
}

pub fn logSupervisorAudit(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    audit: *const palisade.Sandbox.SupervisorAudit,
) void {
    var locked = storage.lock(io) catch |err| {
        reportSupervisorRecord(err);
        return;
    };
    defer locked.unlock(io) catch {};
    inline for (comptime std.enums.values(palisade.Sandbox.LayerName)) |layer| {
        if (comptime palisade.Sandbox.failModeFor(.supervisor, layer)) |mode| {
            _ = locked.append(
                gpa,
                io,
                supervisorEvent(layer, mode, audit.counts(layer)),
                std.Io.Timestamp.now(io, .real).toMilliseconds(),
            ) catch |err| reportSupervisorRecord(err);
        }
    }
}

fn reportSupervisorRecord(err: anyerror) void {
    tty.print(
        .warn,
        "chock: whether the process that holds the credential could confine itself " ++
            "could not be written to the log: {s}\n",
        .{@errorName(err)},
    );
}

fn supervisorEvent(
    layer: palisade.Sandbox.LayerName,
    fail_mode: palisade.Sandbox.FailMode,
    counts: palisade.Sandbox.SupervisorAudit.Counts,
) chock_proto.event.Event {
    return .{
        .sandbox_supervisor = .{
            .process = palisade.Sandbox.SupervisorAudit.process_name,
            .layer = layer.wireName(),
            .fail_mode = @tagName(fail_mode),
            .confined = counts.confined,
            .unconfined = counts.unconfined,
            .unreported = counts.unreported,
            .reason = if (counts.first_fault) |fault| @tagName(fault) else "",
        },
    };
}

pub fn logSyscallAudit(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    audit: *palisade.Sandbox.SyscallAudit,
) void {
    var rows: [syscall_row_count]chock_proto.event.SyscallCount = undefined;
    var path_rows: [syscall_row_count]chock_proto.event.UnverifiedPaths = undefined;
    var names: [syscall_name_cap][]const u8 = undefined;
    const ev = syscallEvent(
        audit.counts(),
        audit.pathCounts(),
        &rows,
        &path_rows,
        &names,
    );

    var locked = storage.lock(io) catch |err| {
        reportSyscallRecord(err);
        return;
    };
    defer locked.unlock(io) catch {};
    _ = locked.append(
        gpa,
        io,
        ev,
        std.Io.Timestamp.now(io, .real).toMilliseconds(),
    ) catch |err| reportSyscallRecord(err);
}

fn reportSyscallRecord(err: anyerror) void {
    tty.print(
        .warn,
        "chock: what the sandboxed programs of this session asked the kernel for " ++
            "could not be written to the log: {s}\n",
        .{@errorName(err)},
    );
}

const syscall_row_count = @typeInfo(palisade.linux.seccomp.TrapCall).@"enum".field_names.len;

const syscall_name_cap = palisade.Sandbox.SyscallAudit.name_cap;

fn syscallEvent(
    counts: palisade.Sandbox.SyscallAudit.Counts,
    paths: palisade.Sandbox.SyscallAudit.PathCounts,
    rows: *[syscall_row_count]chock_proto.event.SyscallCount,
    path_rows: *[syscall_row_count]chock_proto.event.UnverifiedPaths,
    names: *[syscall_name_cap][]const u8,
) chock_proto.event.Event {
    var filled: usize = 0;
    inline for (@typeInfo(palisade.linux.seccomp.TrapCall).@"enum".field_names, @typeInfo(palisade.linux.seccomp.TrapCall).@"enum".field_values) |field_name, field_value| {
        const first = filled;
        var kept: u32 = 0;
        while (kept < paths.kept) : (kept += 1) {
            if (paths.name_call[kept] != field_value) continue;
            if (filled >= names.len) break;
            names[filled] = paths.names[kept];
            filled += 1;
        }
        rows[field_value] = .{ .name = field_name, .count = counts.calls[field_value] };
        path_rows[field_value] = .{
            .granted = paths.granted[field_value],
            .ungranted = paths.ungranted[field_value],
            .ungranted_unnamed = paths.ungranted_unnamed[field_value],
            .relative = paths.relative[field_value],
            .unread = paths.unread[field_value],
            .truncated = paths.truncated[field_value],
            .ungranted_names = names[first..filled],
        };
        const row = path_rows[field_value];
        const said_something = row.granted != 0 or row.ungranted != 0 or
            row.ungranted_unnamed != 0 or row.relative != 0 or row.unread != 0 or
            row.truncated != 0 or row.ungranted_names.len != 0;
        if (said_something) rows[field_value].unverified_paths = row;
    }
    return .{
        .sandbox_syscalls = .{
            .mechanism = palisade.Sandbox.SyscallAudit.mechanism_name,
            .observed = counts.observed,
            .unobserved = counts.unobserved,
            .calls = rows,
            .paths_verified = false,
            .path_readers_unreported = paths.readers_unreported,
            .path_readers_absent = paths.readers_absent,
        },
    };
}

fn networkSummaryEvent(
    granted: usize,
    refused: usize,
    diagnostic_text: []const u8,
) ?chock_proto.event.Event {
    if (granted == 0 and refused == 0) return null;
    return .{ .network_summary = .{
        .granted = @intCast(granted),
        .refused = @intCast(refused),
        .diagnostic = diagnostic_text,
    } };
}

test "the supervisor event names the fault, and the audit question is one field" {
    const ev = supervisorEvent(.seccomp, .open, .{
        .confined = 11,
        .unconfined = 2,
        .unreported = 1,
        .first_fault = .no_new_privs_refused,
    });
    try std.testing.expectEqual(chock_proto.event.Kind.sandbox_supervisor, std.meta.activeTag(ev));
    try std.testing.expectEqualStrings("supervisor", ev.sandbox_supervisor.process);
    try std.testing.expectEqualStrings("seccomp", ev.sandbox_supervisor.layer);
    try std.testing.expectEqual(@as(u64, 11), ev.sandbox_supervisor.confined);
    try std.testing.expectEqual(@as(u64, 2), ev.sandbox_supervisor.unconfined);
    try std.testing.expectEqual(@as(u64, 1), ev.sandbox_supervisor.unreported);
    try std.testing.expectEqualStrings("no_new_privs_refused", ev.sandbox_supervisor.reason);
}

test "the event says which way the layer fails, and the answer comes from the sandbox table" {
    const table = palisade.Sandbox.failModeFor(.supervisor, .seccomp).?;
    try std.testing.expectEqual(palisade.Sandbox.FailMode.open, table);
    const open = supervisorEvent(.seccomp, table, .{
        .confined = 1,
        .unconfined = 0,
        .unreported = 0,
        .first_fault = null,
    });
    try std.testing.expectEqualStrings("open", open.sandbox_supervisor.fail_mode);

    const closed = supervisorEvent(.seccomp, .closed, .{
        .confined = 1,
        .unconfined = 0,
        .unreported = 0,
        .first_fault = null,
    });
    try std.testing.expectEqualStrings("closed", closed.sandbox_supervisor.fail_mode);

    for (comptime std.enums.values(palisade.Sandbox.LayerName)) |layer| {
        try std.testing.expectEqual(
            @as(?palisade.Sandbox.FailMode, .closed),
            palisade.Sandbox.failModeFor(.sandboxed, layer),
        );
    }
}

test "every layer the supervisor puts on itself gets a row of its own" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01SUPERVISORLAYERS00000000");
    const storage = backing.storage();
    defer storage.close(io);

    var audit: palisade.Sandbox.SupervisorAudit = .{};
    audit.record(.capabilities, .on);
    audit.record(.landlock, .{ .off = .rejected });
    audit.record(.seccomp, .on);
    logSupervisorAudit(gpa, io, storage, &audit);

    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    var rows: usize = 0;
    var landlock_unconfined: u64 = 0;
    var seccomp_unconfined: u64 = 1;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .sandbox_supervisor) continue;
        rows += 1;
        const said = parsed.value.event.sandbox_supervisor;
        try std.testing.expectEqualStrings("open", said.fail_mode);
        if (std.mem.eql(u8, said.layer, "landlock")) landlock_unconfined = said.unconfined;
        if (std.mem.eql(u8, said.layer, "seccomp")) seccomp_unconfined = said.unconfined;
    }
    try std.testing.expectEqual(@as(usize, 3), rows);
    try std.testing.expectEqual(@as(u64, 1), landlock_unconfined);
    try std.testing.expectEqual(@as(u64, 0), seccomp_unconfined);
}

test "a session where every supervisor confined itself still writes the event" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01SUPERVISORCLEAN000000000");
    const storage = backing.storage();
    defer storage.close(io);

    var audit: palisade.Sandbox.SupervisorAudit = .{};
    audit.record(.seccomp, .on);
    audit.record(.seccomp, .on);
    logSupervisorAudit(gpa, io, storage, &audit);

    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    var found = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .sandbox_supervisor) continue;
        if (!std.mem.eql(u8, parsed.value.event.sandbox_supervisor.layer, "seccomp")) continue;
        found = true;
        const said = parsed.value.event.sandbox_supervisor;
        try std.testing.expectEqual(@as(u64, 2), said.confined);
        try std.testing.expectEqual(@as(u64, 0), said.unconfined);
        try std.testing.expectEqualStrings("", said.reason);
    }
    try std.testing.expect(found);
}

test "the supervisor's own degradation reaches the log, not only the terminal" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01SUPERVISOR00000000000000");
    const storage = backing.storage();
    defer storage.close(io);

    var audit: palisade.Sandbox.SupervisorAudit = .{};
    audit.record(.seccomp, .on);
    audit.record(.seccomp, .{ .off = .not_permitted });
    logSupervisorAudit(gpa, io, storage, &audit);

    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    var found = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .sandbox_supervisor) continue;
        if (!std.mem.eql(u8, parsed.value.event.sandbox_supervisor.layer, "seccomp")) continue;
        found = true;
        const said = parsed.value.event.sandbox_supervisor;
        try std.testing.expectEqual(@as(u64, 1), said.confined);
        try std.testing.expectEqual(@as(u64, 1), said.unconfined);
        try std.testing.expectEqualStrings("seccomp", said.layer);
        try std.testing.expectEqualStrings("not_permitted", said.reason);
    }
    try std.testing.expect(found);
}

test "the syscall event names one row for each call the sandbox can watch, and says nothing was watched" {
    var rows: [syscall_row_count]chock_proto.event.SyscallCount = undefined;
    var path_rows: [syscall_row_count]chock_proto.event.UnverifiedPaths = undefined;
    var names: [syscall_name_cap][]const u8 = undefined;
    const ev = syscallEvent(.{
        .observed = 4,
        .unobserved = 1,
        .calls = .{ 900, 4, 0, 12 },
    }, emptyPathCounts(), &rows, &path_rows, &names);

    try std.testing.expectEqual(chock_proto.event.Kind.sandbox_syscalls, std.meta.activeTag(ev));
    const said = ev.sandbox_syscalls;
    try std.testing.expectEqualStrings("seccomp_user_notif", said.mechanism);
    try std.testing.expectEqual(@as(u64, 4), said.observed);
    try std.testing.expectEqual(@as(u64, 1), said.unobserved);
    try std.testing.expectEqual(syscall_row_count, said.calls.len);

    inline for (@typeInfo(palisade.linux.seccomp.TrapCall).@"enum".field_names, @typeInfo(palisade.linux.seccomp.TrapCall).@"enum".field_values) |field_name, field_value| {
        try std.testing.expectEqualStrings(field_name, said.calls[field_value].name);
    }
    try std.testing.expectEqual(
        @as(u64, 900),
        said.calls[@backingInt(palisade.linux.seccomp.TrapCall.openat)].count,
    );
    try std.testing.expectEqual(
        @as(u64, 0),
        said.calls[@backingInt(palisade.linux.seccomp.TrapCall.connect)].count,
    );
    try std.testing.expectEqual(
        @as(?chock_proto.event.UnverifiedPaths, null),
        said.calls[@backingInt(palisade.linux.seccomp.TrapCall.openat)].unverified_paths,
    );
    try std.testing.expectEqual(false, said.paths_verified);
    try std.testing.expectEqual(@as(u64, 0), said.path_readers_unreported);
}

test "a full path record is still one short line of the session log" {
    const gpa = std.testing.allocator;
    var longest: [palisade.linux.notify.kept_path_bytes]u8 = @splat('n');
    longest[0] = '/';

    var counted = emptyPathCounts();
    counted.kept = syscall_name_cap;
    for (0..syscall_name_cap) |slot| {
        counted.name_call[slot] = @backingInt(palisade.linux.seccomp.TrapCall.openat);
        counted.names[slot] = &longest;
    }
    for (0..palisade.linux.notify.call_count) |slot| {
        counted.granted[slot] = std.math.maxInt(u32);
        counted.ungranted[slot] = std.math.maxInt(u32);
        counted.ungranted_unnamed[slot] = std.math.maxInt(u32);
        counted.relative[slot] = std.math.maxInt(u32);
        counted.unread[slot] = std.math.maxInt(u32);
        counted.truncated[slot] = std.math.maxInt(u32);
    }

    var rows: [syscall_row_count]chock_proto.event.SyscallCount = undefined;
    var path_rows: [syscall_row_count]chock_proto.event.UnverifiedPaths = undefined;
    var names: [syscall_name_cap][]const u8 = undefined;
    const ev = syscallEvent(.{
        .observed = 1000,
        .unobserved = 0,
        .calls = @splat(std.math.maxInt(u32)),
    }, counted, &rows, &path_rows, &names);

    const line = try chock_proto.event.toJson(gpa, .{
        .id = 0,
        .session = "01JQ0000000000000000000000",
        .time_ms = 1_700_000_000_000,
        .event = ev,
    });
    defer gpa.free(line);

    try std.testing.expect(line.len < 2048);
}

fn emptyPathCounts() palisade.Sandbox.SyscallAudit.PathCounts {
    return .{
        .readers_unreported = 0,
        .readers_absent = 0,
        .granted = palisade.linux.notify.empty_counts,
        .ungranted = palisade.linux.notify.empty_counts,
        .ungranted_unnamed = palisade.linux.notify.empty_counts,
        .relative = palisade.linux.notify.empty_counts,
        .unread = palisade.linux.notify.empty_counts,
        .truncated = palisade.linux.notify.empty_counts,
        .kept = 0,
        .name_call = @splat(0),
        .names = @splat(&.{}),
    };
}

test "the syscall event names each call's own paths, and says they are not verified" {
    const openat = @backingInt(palisade.linux.seccomp.TrapCall.openat);
    const execve = @backingInt(palisade.linux.seccomp.TrapCall.execve);

    var counted = emptyPathCounts();
    counted.readers_unreported = 2;
    counted.readers_absent = 1;
    counted.granted[openat] = 812;
    counted.ungranted[openat] = 9;
    counted.ungranted_unnamed[openat] = 6;
    counted.relative[openat] = 71;
    counted.truncated[openat] = 1;
    counted.ungranted[execve] = 1;
    counted.kept = 3;
    counted.name_call[0] = openat;
    counted.names[0] = "/etc/passwd";
    counted.name_call[1] = execve;
    counted.names[1] = "/bin/sh";
    counted.name_call[2] = openat;
    counted.names[2] = "/home/someone/.ssh/id_ed25519";

    var rows: [syscall_row_count]chock_proto.event.SyscallCount = undefined;
    var path_rows: [syscall_row_count]chock_proto.event.UnverifiedPaths = undefined;
    var names: [syscall_name_cap][]const u8 = undefined;
    const ev = syscallEvent(.{
        .observed = 1,
        .unobserved = 0,
        .calls = .{ 821, 1, 0, 0 },
    }, counted, &rows, &path_rows, &names);

    const said = ev.sandbox_syscalls;
    try std.testing.expectEqual(false, said.paths_verified);
    try std.testing.expectEqual(@as(u64, 2), said.path_readers_unreported);
    try std.testing.expectEqual(@as(u64, 1), said.path_readers_absent);

    const opens = said.calls[openat].unverified_paths.?;
    try std.testing.expectEqual(@as(u64, 812), opens.granted);
    try std.testing.expectEqual(@as(u64, 9), opens.ungranted);
    try std.testing.expectEqual(@as(u64, 6), opens.ungranted_unnamed);
    try std.testing.expectEqual(@as(u64, 71), opens.relative);
    try std.testing.expectEqual(@as(u64, 1), opens.truncated);
    try std.testing.expectEqual(@as(usize, 2), opens.ungranted_names.len);
    try std.testing.expectEqualStrings("/etc/passwd", opens.ungranted_names[0]);
    try std.testing.expectEqualStrings("/home/someone/.ssh/id_ed25519", opens.ungranted_names[1]);

    const execs = said.calls[execve].unverified_paths.?;
    try std.testing.expectEqual(@as(usize, 1), execs.ungranted_names.len);
    try std.testing.expectEqualStrings("/bin/sh", execs.ungranted_names[0]);

    try std.testing.expectEqual(
        @as(?chock_proto.event.UnverifiedPaths, null),
        said.calls[@backingInt(palisade.linux.seccomp.TrapCall.connect)].unverified_paths,
    );
}

test "what the sandboxed programs asked the kernel for reaches the log, not only the counter" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01SYSCALLS0000000000000000");
    const storage = backing.storage();
    defer storage.close(io);

    var audit: palisade.Sandbox.SyscallAudit = .{};
    var counts = palisade.linux.notify.empty_counts;
    counts[@backingInt(palisade.linux.seccomp.TrapCall.openat)] = 31;
    counts[@backingInt(palisade.linux.seccomp.TrapCall.execve)] = 1;
    audit.record(.{ .observed = counts });
    audit.record(.unobserved);
    logSyscallAudit(gpa, io, storage, &audit);

    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    var found = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .sandbox_syscalls) continue;
        found = true;
        const said = parsed.value.event.sandbox_syscalls;
        try std.testing.expectEqual(@as(u64, 1), said.observed);
        try std.testing.expectEqual(@as(u64, 1), said.unobserved);
        try std.testing.expectEqualStrings("seccomp_user_notif", said.mechanism);
        for (said.calls) |row| {
            if (std.mem.eql(u8, row.name, "openat")) {
                try std.testing.expectEqual(@as(u64, 31), row.count);
            }
        }
    }
    try std.testing.expect(found);
}

test "a session that watched nothing still writes the event, so an absence is never an answer" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01SYSCALLSQUIET00000000000");
    const storage = backing.storage();
    defer storage.close(io);

    var audit: palisade.Sandbox.SyscallAudit = .{};
    logSyscallAudit(gpa, io, storage, &audit);

    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    var found = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .sandbox_syscalls) continue;
        found = true;
        const said = parsed.value.event.sandbox_syscalls;
        try std.testing.expectEqual(@as(u64, 0), said.observed);
        try std.testing.expectEqual(@as(u64, 0), said.unobserved);
        try std.testing.expectEqual(syscall_row_count, said.calls.len);
    }
    try std.testing.expect(found);
}

test "a session with no network use writes no summary at all" {
    try std.testing.expectEqual(@as(?chock_proto.event.Event, null), networkSummaryEvent(0, 0, ""));
}

test "a session's own network summary carries what the terminal line said, for the log this time" {
    const ev = networkSummaryEvent(3, 1, "the host did not resolve") orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqual(chock_proto.event.Kind.network_summary, std.meta.activeTag(ev));
    try std.testing.expectEqual(@as(u64, 3), ev.network_summary.granted);
    try std.testing.expectEqual(@as(u64, 1), ev.network_summary.refused);
    try std.testing.expectEqualStrings("the host did not resolve", ev.network_summary.diagnostic);
}

test "a tool call's own network reaches the log, not only the terminal" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01NETSUMMARY0000000000000");
    const storage = backing.storage();
    defer storage.close(io);

    logNetworkSummary(gpa, io, storage, 4, 1, "the host did not resolve");

    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    var found = false;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .network_summary) continue;
        found = true;
        try std.testing.expectEqual(@as(u64, 4), parsed.value.event.network_summary.granted);
        try std.testing.expectEqual(@as(u64, 1), parsed.value.event.network_summary.refused);
        try std.testing.expectEqualStrings(
            "the host did not resolve",
            parsed.value.event.network_summary.diagnostic,
        );
    }
    try std.testing.expect(found);
}

test "a session with nothing granted and nothing refused writes no summary to the log either" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01NETSUMMARYNONE00000000000");
    const storage = backing.storage();
    defer storage.close(io);

    logNetworkSummary(gpa, io, storage, 0, 0, "");

    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        try std.testing.expect(parsed.value.event != .network_summary);
    }
}

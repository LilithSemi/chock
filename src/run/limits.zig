//! The numbers a session runs under. A project asks, an operator narrows, and
//! what is left is what the sandbox and the Nix driver are given.

const std = @import("std");
const chock_nix = @import("chock-nix");
const chock_policy = @import("chock-policy");
const palisade = @import("palisade");

const tty = @import("../tty.zig");
const run = @import("../run.zig");
const StartError = run.StartError;
const start = run.start;

const testing = std.testing;

pub fn resolveLimits(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
    config_dir: []const u8,
    org_bundle: ?*const chock_policy.org.Bundle,
) StartError!?chock_policy.limits.Resolved {
    var diag: ?chock_policy.limits.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);

    const project = chock_policy.limits.load(arena, io, project_root, &diag) catch |err|
        return reportLimits(err, &diag);
    const operator = chock_policy.limits.loadOperator(arena, io, config_dir, &diag) catch |err|
        return reportLimits(err, &diag);

    const machine = chock_policy.limits.Machine.read() catch {
        tty.print(
            .warn,
            "chock run: this machine's cpu count and memory could not be read, so the sandbox " ++
                "keeps the built in limits rather than limits sized to it.\n",
            .{},
        );
        return null;
    };

    const ceiling = if (org_bundle) |bundle| bundle.limits else null;
    return chock_policy.limits.foldLayers(project, operator, ceiling, machine);
}

pub fn applyLimits(config: *palisade.Sandbox.Config, resolved: chock_policy.limits.Resolved) void {
    config.limits.processes = resolved.processes;
    config.limits.memory_bytes = resolved.memory_bytes;
}

pub fn resolveNixCaps(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
    config_dir: []const u8,
    org_bundle: ?*const chock_policy.org.Bundle,
) StartError!chock_policy.nix.Resolved {
    var diag: ?chock_policy.nix.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);

    const project = chock_policy.nix.load(arena, io, project_root, &diag) catch |err|
        return reportNixCaps(err, &diag);
    const operator = chock_policy.nix.loadOperator(arena, io, config_dir, &diag) catch |err|
        return reportNixCaps(err, &diag);

    const ceiling = if (org_bundle) |bundle| bundle.nix else null;
    return chock_policy.nix.foldLayers(project, operator, ceiling);
}

pub fn applyNixCaps(driver: *chock_nix.backend.Driver, resolved: chock_policy.nix.Resolved) void {
    driver.max_object_bytes = std.math.cast(usize, resolved.max_object_bytes) orelse
        std.math.maxInt(usize);
}

pub fn reportNixCaps(err: anyerror, diag: *?chock_policy.nix.Diagnostic) StartError {
    if (err == error.OutOfMemory) return error.OutOfMemory;
    if (diag.*) |*d| {
        tty.print(.err, "chock run: the nix block could not be read: {f}\n", .{d});
    } else {
        tty.print(.err, "chock run: the nix block could not be read: {t}\n", .{err});
    }
    return error.Reported;
}

pub fn reportLimits(err: anyerror, diag: *?chock_policy.limits.Diagnostic) StartError {
    if (err == error.OutOfMemory) return error.OutOfMemory;
    if (diag.*) |*d| {
        tty.print(.err, "chock run: the limits block could not be read: {f}\n", .{d});
    } else {
        tty.print(.err, "chock run: the limits block could not be read: {t}\n", .{err});
    }
    return error.Reported;
}

test "the limits a project and an operator name reach the sandbox this run builds" {
    const gpa = testing.allocator;
    const io = testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var project_tmp = testing.tmpDir(.{});
    defer project_tmp.cleanup();
    var config_tmp = testing.tmpDir(.{});
    defer config_tmp.cleanup();

    {
        var file = try project_tmp.dir.createFile(io, chock_policy.limits.file_name, .{});
        defer file.close(io);
        try file.writeStreamingAll(io, ".{ .limits = .{ .processes = 300 } }");
    }
    {
        var file = try config_tmp.dir.createFile(io, chock_policy.limits.operator_file_name, .{});
        defer file.close(io);
        try file.writeStreamingAll(io, ".{ .limits = .{ .memory = \"1GiB\" } }");
    }

    var project_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const project_len = try project_tmp.dir.realPath(io, &project_buffer);
    var config_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const config_len = try config_tmp.dir.realPath(io, &config_buffer);

    const resolved = (try resolveLimits(
        arena,
        io,
        project_buffer[0..project_len],
        config_buffer[0..config_len],
        null,
    )).?;
    try testing.expectEqual(@as(u64, 300), resolved.processes);
    try testing.expectEqual(@as(u64, 1 << 30), resolved.memory_bytes);

    var config = testConfig();
    applyLimits(&config, resolved);
    try testing.expectEqual(@as(?u64, 300), config.limits.processes);
    try testing.expectEqual(@as(?u64, 1 << 30), config.limits.memory_bytes);
}

test "a machine nobody configured still gets a number sized to it, and never a smaller one" {
    const gpa = testing.allocator;
    const io = testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var project_tmp = testing.tmpDir(.{});
    defer project_tmp.cleanup();
    var config_tmp = testing.tmpDir(.{});
    defer config_tmp.cleanup();

    var project_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const project_len = try project_tmp.dir.realPath(io, &project_buffer);
    var config_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const config_len = try config_tmp.dir.realPath(io, &config_buffer);

    const resolved = (try resolveLimits(
        arena,
        io,
        project_buffer[0..project_len],
        config_buffer[0..config_len],
        null,
    )).?;
    try testing.expect(resolved.processes >= chock_policy.limits.default_processes);
    try testing.expect(resolved.memory_bytes >= chock_policy.limits.default_memory_bytes);
    try testing.expect(!resolved.processes_from_org);

    var config = testConfig();
    applyLimits(&config, resolved);
    try testing.expectEqual(@as(?u64, resolved.processes), config.limits.processes);
    try testing.expectEqual(@as(?u64, resolved.memory_bytes), config.limits.memory_bytes);
}

test "a limits block that does not parse stops the session rather than sizing it wrongly" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var project_tmp = testing.tmpDir(.{});
    defer project_tmp.cleanup();
    var config_tmp = testing.tmpDir(.{});
    defer config_tmp.cleanup();

    {
        var file = try project_tmp.dir.createFile(io, chock_policy.limits.file_name, .{});
        defer file.close(io);
        try file.writeStreamingAll(io, ".{ .limits = .{ .processes = \"200%\" } }");
    }

    var project_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const project_len = try project_tmp.dir.realPath(io, &project_buffer);
    var config_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const config_len = try config_tmp.dir.realPath(io, &config_buffer);

    try testing.expectError(error.Reported, resolveLimits(
        arena,
        io,
        project_buffer[0..project_len],
        config_buffer[0..config_len],
        null,
    ));

    try testing.expect(std.mem.indexOf(u8, said.err(), "chock.zon") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "processes") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "200%") != null);
}

fn testConfig() palisade.Sandbox.Config {
    return .{
        .root = "/",
        .mounts = &.{},
        .rules = &.{},
        .cwd = "/",
        .env = &.{},
    };
}

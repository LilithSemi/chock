//! The hardware a project asks a session for. A device needs a policy rule of
//! its own, and what the sandbox enforced is what the log records.

const std = @import("std");
const chock_core = @import("chock-core");
const chock_net = @import("chock-net");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const palisade = @import("palisade");

const tty = @import("../tty.zig");
const run = @import("../run.zig");
const StartError = run.StartError;
const busy_detail = run.busy_detail;

const testing = std.testing;

pub const DevicePolicySeam = struct {
    policy: *const chock_policy.table.Table,
    chain: []const []const u8,
    agent_kind: []const u8,
    model: []const u8,
    declared: []const chock_core.devices.Settings,

    pub fn seam(self: *DevicePolicySeam) chock_core.devices.PolicySeam {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.devices.PolicySeam.VTable{ .permitted = permittedFn };

    pub fn permittedFn(ptr: *anyopaque, action: []const u8) bool {
        const self: *DevicePolicySeam = @ptrCast(@alignCast(ptr));
        return self.decisionFor(action) == .allow;
    }

    pub fn decisionFor(self: *const DevicePolicySeam, action: []const u8) chock_policy.table.Decision {
        var named = false;
        for (self.declared) |one| {
            if (std.mem.eql(u8, one.action, action)) {
                named = true;
                break;
            }
        }
        if (!named) return .ask;

        var fault: ?chock_policy.table.ChainFault = null;
        const decision = self.policy.evaluateChain(self.chain, .{
            .agent_kind = self.agent_kind,
            .model = self.model,
            .tool = chock_policy.devices.policy_tool,
            .action = action,
        }, &fault);
        if (fault) |f| tty.print(.warn, "chock run: {f}\n", .{f});
        return decision;
    }
};

const DeviceWiring = struct {
    seam: ?*DevicePolicySeam = null,
    host: ?*chock_core.devices.HostSource = null,
    device_tree: ?chock_net.DeviceTree = null,
};

pub fn devicesFor(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    policy: *const chock_policy.table.Table,
    chain_links: []const chock_proto.event.SpawnLink,
    agent_kind: []const u8,
    model: []const u8,
    declared: ?[]const chock_core.devices.Settings,
) std.mem.Allocator.Error!DeviceWiring {
    const list = declared orelse return .{};

    const chain = try arena.alloc([]const u8, chain_links.len + 1);
    for (chain_links, chain[0 .. chain.len - 1]) |link, *slot| slot.* = link.agent_kind;
    chain[chain.len - 1] = agent_kind;

    const seam = try arena.create(DevicePolicySeam);
    seam.* = .{
        .policy = policy,
        .chain = chain,
        .agent_kind = agent_kind,
        .model = model,
        .declared = list,
    };

    if (!palisade.Sandbox.expresses.device_passthrough) return .{ .seam = seam };

    const host = try arena.create(chock_core.devices.HostSource);
    host.* = chock_core.devices.HostSource.init(gpa, io, seam.seam());
    return .{
        .seam = seam,
        .host = host,
        .device_tree = .{ .host = "/dev", .inside = "/.chock-device-tree" },
    };
}

test "a project with no devices block builds no seam, no host, and names no tree" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const empty = try chock_policy.table.Table.parse(arena, ".{}", null);
    defer chock_policy.table.Table.destroy(arena, empty);

    const wiring = try devicesFor(arena, gpa, std.testing.io, empty, &.{}, "main", "a-model", null);
    try std.testing.expectEqual(@as(?*DevicePolicySeam, null), wiring.seam);
    try std.testing.expectEqual(@as(?*chock_core.devices.HostSource, null), wiring.host);
    try std.testing.expectEqual(@as(?chock_net.DeviceTree, null), wiring.device_tree);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(std.testing.io, &buffer);
    const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/01JQ.jsonl", .{buffer[0..len]}, 0);
    const log = try chock_proto.log.Log.open(std.testing.io, log_path, "01JQ");
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(std.testing.io);

    try recordDevices(gpa, std.testing.io, store, "01JQATTEMPT", wiring.seam);
    const text = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, log_path, arena, .limited(1 << 20));
    try std.testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, text, "device.exposed"));
}

test "a named device whose rule says allow reaches the sandbox config" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const allowed = try chock_policy.table.Table.parse(arena,
        \\.{ .policy = .{ .rules = .{
        \\    .{ .action = "device.usb.1d50.6018", .tool = "device", .decision = .allow },
        \\    .{ .action = "device.*", .decision = .allow },
        \\} } }
    , null);
    defer chock_policy.table.Table.destroy(arena, allowed);

    const declared: []const chock_core.devices.Settings = &.{
        .{ .action = "device.usb.1d50.6018" },
    };
    const wiring = try devicesFor(arena, gpa, std.testing.io, allowed, &.{}, "main", "a-model", declared);
    defer if (wiring.host) |host| host.deinit();

    const seam = wiring.seam.?;
    try std.testing.expectEqual(chock_policy.table.Decision.allow, seam.decisionFor("device.usb.1d50.6018"));
    try std.testing.expect(seam.seam().permitted("device.usb.1d50.6018"));

    if (palisade.Sandbox.expresses.device_passthrough) {
        try std.testing.expect(wiring.host != null);
        try std.testing.expectEqualStrings("/dev", wiring.device_tree.?.host);
        try std.testing.expectEqualStrings("/.chock-device-tree", wiring.device_tree.?.inside);
    } else {
        try std.testing.expectEqual(@as(?*chock_core.devices.HostSource, null), wiring.host);
        try std.testing.expectEqual(@as(?chock_net.DeviceTree, null), wiring.device_tree);
    }

    try std.testing.expect(!seam.seam().permitted("device.usb.dead.beef"));
}

test "a named device with no policy rule answers ask, is refused, and says to write a rule" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(std.testing.io, gpa);
    defer said.stop(std.testing.io);

    const no_rule = try chock_policy.table.Table.parse(arena, ".{}", null);
    defer chock_policy.table.Table.destroy(arena, no_rule);

    const declared: []const chock_core.devices.Settings = &.{
        .{ .action = "device.tty.serial.DF62585783282137" },
    };
    const wiring = try devicesFor(arena, gpa, std.testing.io, no_rule, &.{}, "main", "a-model", declared);
    defer if (wiring.host) |host| host.deinit();

    const seam = wiring.seam.?;
    try std.testing.expectEqual(chock_policy.table.Decision.ask, seam.decisionFor("device.tty.serial.DF62585783282137"));
    try std.testing.expect(!seam.seam().permitted("device.tty.serial.DF62585783282137"));

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(std.testing.io, &buffer);
    const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/01JQ.jsonl", .{buffer[0..len]}, 0);
    const log = try chock_proto.log.Log.open(std.testing.io, log_path, "01JQ");
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(std.testing.io);

    try recordDevices(gpa, std.testing.io, store, "01JQATTEMPT", wiring.seam);

    try std.testing.expect(std.mem.indexOf(u8, said.err(), "device.tty.serial.DF62585783282137") != null);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "policy.rules") != null);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "allow") != null);
}

test "an org bundle that denies a device wins even when the project itself allows it" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const org_rules = [_]chock_policy.table.Rule{
        .{ .action = "device.usb.1d50.6018", .tool = "device", .decision = .deny },
    };
    const under_org = try chock_policy.table.Table.parseUnder(arena,
        \\.{ .policy = .{ .rules = .{
        \\    .{ .action = "device.usb.1d50.6018", .tool = "device", .decision = .allow },
        \\} } }
    , &org_rules, null);
    defer chock_policy.table.Table.destroy(arena, under_org);

    const declared: []const chock_core.devices.Settings = &.{
        .{ .action = "device.usb.1d50.6018" },
    };
    const wiring = try devicesFor(arena, gpa, std.testing.io, under_org, &.{}, "main", "a-model", declared);
    defer if (wiring.host) |host| host.deinit();

    try std.testing.expectEqual(chock_policy.table.Decision.deny, wiring.seam.?.decisionFor("device.usb.1d50.6018"));
    try std.testing.expect(!wiring.seam.?.seam().permitted("device.usb.1d50.6018"));
}

test "the device.exposed event records what was actually enforced, not what was asked for" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const table = try chock_policy.table.Table.parse(arena,
        \\.{ .policy = .{ .rules = .{
        \\    .{ .action = "device.usb.1d50.6018", .tool = "device", .decision = .allow },
        \\} } }
    , null);
    defer chock_policy.table.Table.destroy(arena, table);

    const declared: []const chock_core.devices.Settings = &.{
        .{ .action = "device.usb.1d50.6018" },
        .{ .action = "device.tty.serial.DF62585783282137" },
    };
    const wiring = try devicesFor(arena, gpa, std.testing.io, table, &.{}, "main", "a-model", declared);
    defer if (wiring.host) |host| host.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(std.testing.io, &buffer);
    const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/01JQ.jsonl", .{buffer[0..len]}, 0);
    const log = try chock_proto.log.Log.open(std.testing.io, log_path, "01JQ");
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(std.testing.io);

    var said: tty.Capture = undefined;
    said.start(std.testing.io, gpa);
    defer said.stop(std.testing.io);

    try recordDevices(gpa, std.testing.io, store, "01JQATTEMPT", wiring.seam);

    const text = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, log_path, arena, .limited(1 << 20));
    try std.testing.expect(std.mem.indexOf(u8, text, "device.exposed") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"action\":\"device.usb.1d50.6018\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"action\":\"device.tty.serial.DF62585783282137\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"decision\":\"allow\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"decision\":\"ask\"") != null);

    const enforced_true = std.mem.indexOf(u8, text, "\"enforced\":true") != null;
    try std.testing.expectEqual(palisade.Sandbox.expresses.device_passthrough, enforced_true);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"enforced\":false") != null);
}

pub fn recordDevices(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    attempt: []const u8,
    seam: ?*const DevicePolicySeam,
) StartError!void {
    const table = seam orelse return;
    if (table.declared.len == 0) return;

    var locked = storage.lock(io) catch |err| return reportDevicesRecord(err);
    defer locked.unlock(io) catch {};
    for (table.declared) |one| {
        const decision = table.decisionFor(one.action);
        _ = locked.append(gpa, io, .{
            .device_exposed = .{
                .attempt = attempt,
                .action = one.action,
                .decision = @tagName(decision),
                .enforced = decision == .allow and palisade.Sandbox.expresses.device_passthrough,
            },
        }, std.Io.Timestamp.now(io, .real).toMilliseconds()) catch |err| return reportDevicesRecord(err);

        if (decision != .allow) tty.print(
            .warn,
            "chock: {s} is not exposed to this session, because this project's policy answers " ++
                "{t} for it. Write a rule under .policy.rules in chock.zon that answers allow for " ++
                "{s} to expose it.\n",
            .{ one.action, decision, one.action },
        );
    }
}

fn reportDevicesRecord(err: anyerror) StartError {
    if (err == error.OutOfMemory) return error.OutOfMemory;
    if (err == error.Busy) {
        tty.print(.err, "chock run: {s}\n", .{busy_detail});
        return error.Reported;
    }
    tty.print(
        .err,
        "chock run: the devices this run declared could not be written to the log: {s}. A " ++
            "session that cannot say what it exposed is one nobody can audit afterwards.\n",
        .{@errorName(err)},
    );
    return error.Reported;
}

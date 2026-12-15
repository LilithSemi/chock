//! The sandbox layers a session header draws. A layer the driver gives but this
//! run could not get reads unavailable, and never on.

const std = @import("std");
const builtin = @import("builtin");
const chock_net = @import("chock-net");
const palisade = @import("palisade");

const ui = @import("../ui.zig");

const testing = std.testing;

pub fn sandboxLayers(
    given: palisade.Sandbox.Guarantees,
    witness: LayerWitness,
    network: palisade.Sandbox.Network,
    workspace: []const u8,
) [layer_names.len]ui.Layer {
    std.debug.assert(witness.unavailable.subsetOf(witness.probed));

    var built: [layer_names.len]ui.Layer = undefined;
    for (layer_names, &built) |named, *slot| {
        const note: []const u8 = switch (named.guarantee) {
            // Chock's own word for the mode, not palisade's tag for it.
            .network_isolated => switch (network) {
                .none => "none",
                .isolated => "filtered",
                .host => "host",
            },
            .bind_mounts => workspace,
            else => "",
        };
        const state: ui.Layer.State = if (!given.contains(named.guarantee))
            .unsupported
        else if (witness.unavailable.contains(named.guarantee))
            .unavailable
        else if (named.guarantee == .network_isolated and network == .host)
            .off
        else
            .on;
        slot.* = .{ .name = named.name, .note = note, .state = state };
    }
    return built;
}

pub const LayerWitness = struct {
    probed: palisade.Sandbox.Guarantees = palisade.Sandbox.Guarantees.empty,
    unavailable: palisade.Sandbox.Guarantees = palisade.Sandbox.Guarantees.empty,

    pub fn saw(self: *LayerWitness, guarantee: palisade.Sandbox.Guarantee, available: bool) void {
        self.probed.insert(guarantee);
        if (!available) self.unavailable.insert(guarantee);
    }
};

pub fn witnessLayers(
    gpa: std.mem.Allocator,
    given: palisade.Sandbox.Guarantees,
) LayerWitness {
    var out = LayerWitness{};
    if (builtin.target.os.tag != .linux) return out;

    if (given.contains(.path_restricted)) {
        if (palisade.linux.landlock.probeAbi()) |_| {
            out.saw(.path_restricted, true);
        } else |_| {
            out.saw(.path_restricted, false);
        }
    }

    const namespaces = palisade.linux.namespace.probeAvailability();
    if (namespaces != .unknown) {
        for ([_]palisade.Sandbox.Guarantee{
            .signal_isolated,
            .ipc_isolated,
            .network_isolated,
        }) |guarantee| {
            if (given.contains(guarantee)) out.saw(guarantee, namespaces.available());
        }
    }

    if (given.contains(.syscall_restricted)) {
        // No trap set here: a user notification with no listener behind it makes the kernel answer every call with ENOSYS.
        if (palisade.linux.seccomp.build(gpa, .{})) |insns| {
            defer gpa.free(insns);
            switch (palisade.linux.seccomp.probeInstall(palisade.linux.bpf.Prog.init(insns))) {
                .ok => out.saw(.syscall_restricted, true),
                .refused => out.saw(.syscall_restricted, false),
                .unknown => {},
            }
        } else |_| {}
    }

    return out;
}

pub const layer_names = [_]struct {
    name: []const u8,
    guarantee: palisade.Sandbox.Guarantee,
}{
    .{ .name = "net", .guarantee = .network_isolated },
    .{ .name = "fs", .guarantee = .bind_mounts },
    .{ .name = "pid", .guarantee = .signal_isolated },
    .{ .name = "ipc", .guarantee = .ipc_isolated },
    .{ .name = "seccomp", .guarantee = .syscall_restricted },
    .{ .name = "landlock", .guarantee = .path_restricted },
};

test "the header names every sandbox layer the driver gives, and says the word off for one it does not" {
    const every = palisade.Sandbox.Guarantees.full;
    const all_seen = LayerWitness{ .probed = every };
    const on = sandboxLayers(every, all_seen, .none, "worktree");
    try std.testing.expectEqual(@as(usize, 6), on.len);
    for (on) |one| try std.testing.expectEqual(ui.Layer.State.on, one.state);
    try std.testing.expectEqualStrings("net", on[0].name);
    try std.testing.expectEqualStrings("none", on[0].note);
    try std.testing.expectEqualStrings("fs", on[1].name);
    try std.testing.expectEqualStrings("worktree", on[1].note);

    const none = sandboxLayers(palisade.Sandbox.Guarantees.empty, all_seen, .none, "worktree");
    for (none) |one| {
        try std.testing.expectEqual(ui.Layer.State.unsupported, one.state);
        try std.testing.expect(one.state.word().len != 0);
    }

    var short = every;
    short.remove(.path_restricted);
    const missing = sandboxLayers(short, all_seen, .none, "worktree");
    for (missing) |one| {
        if (std.mem.eql(u8, one.name, "landlock")) {
            try std.testing.expectEqual(ui.Layer.State.unsupported, one.state);
        } else {
            try std.testing.expectEqual(ui.Layer.State.on, one.state);
        }
    }
}

test "a layer the driver gives but this run could not get reads unavailable, not on" {
    const every = palisade.Sandbox.Guarantees.full;
    var landlock_only = palisade.Sandbox.Guarantees.empty;
    landlock_only.insert(.path_restricted);

    const blocked = sandboxLayers(every, .{ .probed = every, .unavailable = landlock_only }, .none, "worktree");
    for (blocked) |one| {
        if (std.mem.eql(u8, one.name, "landlock")) {
            try std.testing.expectEqual(ui.Layer.State.unavailable, one.state);
            try std.testing.expectEqualStrings("BLOCKED", one.state.word());
        } else {
            try std.testing.expectEqual(ui.Layer.State.on, one.state);
        }
    }

    var short = every;
    short.remove(.path_restricted);
    const never_had = sandboxLayers(short, .{ .probed = every, .unavailable = landlock_only }, .none, "worktree");
    for (never_had) |one| {
        if (std.mem.eql(u8, one.name, "landlock")) {
            try std.testing.expectEqual(ui.Layer.State.unsupported, one.state);
        }
    }
}

test "a layer nothing probed still reads on, because the driver dies rather than run without it" {
    const every = palisade.Sandbox.Guarantees.full;
    const unprobed = sandboxLayers(every, .{}, .none, "worktree");
    for (unprobed) |one| try std.testing.expectEqual(ui.Layer.State.on, one.state);

    var landlock_only = palisade.Sandbox.Guarantees.empty;
    landlock_only.insert(.path_restricted);
    const refused = sandboxLayers(
        every,
        .{ .probed = landlock_only, .unavailable = landlock_only },
        .none,
        "worktree",
    );
    for (refused) |one| {
        if (std.mem.eql(u8, one.name, "landlock")) {
            try std.testing.expectEqual(ui.Layer.State.unavailable, one.state);
        } else {
            try std.testing.expectEqual(ui.Layer.State.on, one.state);
        }
    }
}

test "the header of a normal linux session is six ticks and no other mark" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const layers = sandboxLayers(palisade.Sandbox.Guarantees.full, .{}, .none, "worktree");
    var said: std.ArrayList(u8) = .empty;
    for (layers) |one| {
        if (said.items.len != 0) try said.appendSlice(arena, "  ");
        try said.appendSlice(arena, try ui.layerText(arena, one, false));
    }
    try std.testing.expectEqualStrings(
        "\u{2713} net none  \u{2713} fs worktree  \u{2713} pid  " ++
            "\u{2713} ipc  \u{2713} seccomp  \u{2713} landlock",
        said.items,
    );
}

test "a layer this platform never applies is drawn as missing and never as on" {
    const darwin = palisade.Sandbox.Guarantees.initMany(&.{
        .network_isolated,
        .signal_isolated,
        .ipc_isolated,
        .path_restricted,
    });
    const built = sandboxLayers(darwin, .{}, .none, "worktree");
    for (built) |one| {
        const never = std.mem.eql(u8, one.name, "fs") or std.mem.eql(u8, one.name, "seccomp");
        if (never) {
            try std.testing.expectEqual(ui.Layer.State.unsupported, one.state);
            try std.testing.expectEqualStrings("NONE", one.state.word());
        } else {
            try std.testing.expectEqual(ui.Layer.State.on, one.state);
        }
    }
}

test "this machine really answers for the layers the witness claims to measure" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    const given = palisade.Sandbox.guarantees;
    const seen = witnessLayers(std.testing.allocator, given);

    var stray = seen.unavailable;
    stray = stray.differenceWith(seen.probed);
    try std.testing.expectEqual(@as(usize, 0), stray.count());

    var uninvited = seen.probed;
    uninvited = uninvited.differenceWith(given);
    try std.testing.expectEqual(@as(usize, 0), uninvited.count());

    for ([_]palisade.Sandbox.Guarantee{
        .path_restricted,
        .syscall_restricted,
        .signal_isolated,
        .ipc_isolated,
        .network_isolated,
    }) |guarantee| {
        try std.testing.expect(seen.probed.contains(guarantee));
    }

    try std.testing.expect(!seen.probed.contains(.bind_mounts));
}

test "a session that gave the network layer up says so, and a filtered one does not" {
    const every = palisade.Sandbox.Guarantees.full;

    const seen = LayerWitness{ .probed = every };
    const filtered = sandboxLayers(every, seen, .{ .isolated = chock_net.netns.params }, "overlay");
    try std.testing.expectEqual(ui.Layer.State.on, filtered[0].state);
    try std.testing.expectEqualStrings("filtered", filtered[0].note);

    const host = sandboxLayers(every, seen, .host, "overlay");
    try std.testing.expectEqual(ui.Layer.State.off, host[0].state);
    try std.testing.expectEqualStrings("host", host[0].note);
    try std.testing.expectEqualStrings("OFF", host[0].state.word());
    for (host[1..]) |one| try std.testing.expectEqual(ui.Layer.State.on, one.state);

    try std.testing.expectEqualStrings("overlay", host[1].note);
}

test "the word beside the net layer is the name of the mode, for every mode there is" {
    const every = palisade.Sandbox.Guarantees.full;
    const Tag = @typeInfo(palisade.Sandbox.Network).@"union".tag_type.?;
    // Chock's own words, which are not palisade's tag for every mode.
    for (std.enums.values(Tag)) |tag| {
        const mode: palisade.Sandbox.Network = switch (tag) {
            .none => .none,
            .host => .host,
            .isolated => .{ .isolated = chock_net.netns.params },
        };
        const want = switch (tag) {
            .none => "none",
            .host => "host",
            .isolated => "filtered",
        };
        const built = sandboxLayers(every, .{ .probed = every }, mode, "worktree");
        try std.testing.expectEqualStrings(want, built[0].note);
    }
}

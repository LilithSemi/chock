//! What a session lets Nix fetch. The flake inputs a run resolves before it
//! starts, and the gate a tool call's own fetch goes through.

const std = @import("std");
const chock_broker = @import("chock-broker");
const chock_core = @import("chock-core");
const chock_nix = @import("chock-nix");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");

const tty = @import("../tty.zig");
const run = @import("../run.zig");
const reaches = run.reaches;
const resolveOptionalProgram = @import("nix_build.zig").resolveOptionalProgram;

const testing = std.testing;
const run_testing = @import("testing.zig");
const CountingArbiter = run_testing.CountingArbiter;
const PermittingLog = run_testing.PermittingLog;

pub const FlakeInputs = struct {
    store_paths: []const []const u8 = &.{},
    missing: []const u8 = "",
    wanted: []const chock_nix.fetch.Fetch = &.{},
};

const NixTableReader = struct {
    policy: *const chock_policy.table.Table,
    chain: []const []const u8,
    agent_kind: []const u8,
    model: []const u8,
    tool: []const u8,

    fn decide(
        self: NixTableReader,
        names: chock_broker.network.NixActions,
    ) chock_policy.table.Decision {
        if (self.answer(names.phase)) |settled| return settled;
        return self.answer(names.either_phase) orelse .ask;
    }

    fn answer(self: NixTableReader, action: []const u8) ?chock_policy.table.Decision {
        var fault: ?chock_policy.table.ChainFault = null;
        const answered = self.policy.decideChain(self.chain, .{
            .agent_kind = self.agent_kind,
            .model = self.model,
            .tool = self.tool,
            .action = action,
        }, &fault);
        if (fault) |f| tty.print(.warn, "chock run: {f}\n", .{f});
        return if (answered.named) answered.decision else null;
    }
};

const StartupFetchGate = struct {
    policy: *const chock_policy.table.Table,
    chain: []const []const u8,
    agent_kind: []const u8,
    model: []const u8,

    fn gate(self: *StartupFetchGate) chock_nix.fetch.Gate {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_nix.fetch.Gate.VTable{
        .permit_all = permitAllFn,
        .permit_opaque = permitOpaqueFn,
        .rule_for = ruleForFn,
        .permit_site = permitSiteFn,
    };

    fn reader(self: *const StartupFetchGate) NixTableReader {
        return .{
            .policy = self.policy,
            .chain = self.chain,
            .agent_kind = self.agent_kind,
            .model = self.model,
            .tool = @tagName(chock_core.tools.Tool.nix_build),
        };
    }

    fn permitAllFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        wanted: []const chock_nix.fetch.Fetch,
    ) std.mem.Allocator.Error!chock_nix.fetch.Verdict {
        for (wanted) |one| {
            switch (try permitFn(ptr, allocator, one)) {
                .permitted => {},
                .refused => |why| return .{ .refused = why },
            }
        }
        return .permitted;
    }

    fn permitOpaqueFn(
        _: *anyopaque,
        _: std.mem.Allocator,
        _: []const []const u8,
    ) std.mem.Allocator.Error!chock_nix.fetch.Verdict {
        return .{ .refused = "a flake input is fetched by host and never without one" };
    }

    fn permitSiteFn(
        _: *anyopaque,
        _: std.mem.Allocator,
        _: chock_nix.fetch.MirrorSite,
        _: chock_nix.fetch.Fetch,
    ) std.mem.Allocator.Error!chock_nix.fetch.Verdict {
        return .{ .refused = "a flake input names no mirror set" };
    }

    fn permitFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        one: chock_nix.fetch.Fetch,
    ) std.mem.Allocator.Error!chock_nix.fetch.Verdict {
        const self: *StartupFetchGate = @ptrCast(@alignCast(ptr));

        var scoped: [chock_broker.network.max_action_bytes]u8 = undefined;
        var either: [chock_broker.network.max_action_bytes]u8 = undefined;
        const names = chock_broker.network.nixActionsInto(
            &scoped,
            &either,
            phase,
            one.host,
            one.port,
        ) orelse return .{ .refused = try std.fmt.allocPrint(
            allocator,
            "{s} would be fetched from \"{s}\", which is not a host name a rule can be " ++
                "written for",
            .{ one.subject, one.host },
        ) };

        const decision = self.reader().decide(names);
        if (decision == .allow) return .permitted;

        return .{ .refused = try std.fmt.allocPrint(
            allocator,
            "the input {s} comes from {s}, and this project's policy answers {t} for {s}.",
            .{ one.subject, one.host, decision, names.phase },
        ) };
    }

    fn ruleForFn(ptr: *anyopaque, one: chock_nix.fetch.Fetch) chock_nix.fetch.RuleAnswer {
        const self: *StartupFetchGate = @ptrCast(@alignCast(ptr));
        var scoped: [chock_broker.network.max_action_bytes]u8 = undefined;
        var either: [chock_broker.network.max_action_bytes]u8 = undefined;
        const names = chock_broker.network.nixActionsInto(
            &scoped,
            &either,
            phase,
            one.host,
            one.port,
        ) orelse return .unsettled;
        return ruleAnswerOf(self.reader().decide(names));
    }

    const phase: chock_broker.network.NixPhase = .eval;
};

fn ruleAnswerOf(decision: chock_policy.table.Decision) chock_nix.fetch.RuleAnswer {
    return switch (decision) {
        .allow => .allow,
        .deny => .deny,
        .ask, .agent_review, .agent_then_human => .unsettled,
    };
}

pub fn fetchFlakeInputs(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    policy: *const chock_policy.table.Table,
    project_root: []const u8,
    chain_links: []const chock_proto.event.SpawnLink,
    agent_kind: []const u8,
    model: []const u8,
    proxy: ?[]const u8,
) std.mem.Allocator.Error!FlakeInputs {
    const lock_bytes = (try readProjectLock(arena, io, project_root)) orelse return .{};

    const nix_program = (try resolveOptionalProgram(arena, io, env, "nix")) orelse return .{
        .missing = "nix is not on this machine's PATH, so no flake input was fetched",
    };

    const chain = try arena.alloc([]const u8, chain_links.len + 1);
    for (chain_links, chain[0..chain_links.len]) |link, *slot| slot.* = link.agent_kind;
    chain[chain_links.len] = agent_kind;

    const wanted = switch (try chock_nix.inputs.wantsOf(arena, lock_bytes)) {
        .hosts => |list| list,
        else => &.{},
    };

    var gate = StartupFetchGate{
        .policy = policy,
        .chain = chain,
        .agent_kind = agent_kind,
        .model = model,
    };
    var diag: ?chock_nix.Diagnostic = null;
    var fetch_env = try chock_nix.inputs.fetchEnv(arena, env);
    if (proxy) |url| try chock_nix.inputs.setProxy(&fetch_env, url);
    var host = chock_nix.provision.Host{ .nix_program = nix_program, .env = &fetch_env, .diag = &diag };

    const answer = chock_nix.inputs.fetchAll(
        arena,
        io,
        host.runner(),
        gate.gate(),
        project_root,
        lock_bytes,
    ) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*fault| tty.print(.warn, "chock: {f}\n", .{fault});
        return .{
            .wanted = wanted,
            .missing = "the flake inputs could not be fetched, because nix could not be run",
        };
    };

    switch (answer) {
        .fetched => |paths| {
            if (paths.len != 0) {
                tty.detail("chock: {d} flake input paths are in the store\n", .{paths.len});
            }
            return .{ .store_paths = paths, .wanted = wanted };
        },
        .refused => |why| {
            tty.print(.warn, "chock: {s}\n", .{why});
            return .{ .missing = why, .wanted = wanted };
        },
    }
}

pub fn readProjectLock(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
) std.mem.Allocator.Error!?[]const u8 {
    const path = try std.fs.path.join(arena, &.{ project_root, "flake.lock" });
    return std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        arena,
        .limited(chock_nix.inputs.max_lock_bytes),
    ) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
}

test "project lock discovery preserves allocation failures" {
    var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    try testing.expectError(
        error.OutOfMemory,
        readProjectLock(failing.allocator(), testing.io, "/project"),
    );
}

pub const NixFetchGate = struct {
    const opaque_action = chock_broker.network.nix_opaque_action;

    const many_action = chock_broker.network.nix_action_prefix ++ ".hosts";

    gpa: std.mem.Allocator,
    io: std.Io,
    asker: ?chock_core.arbiter.Asker,
    installable: []const u8,
    call: chock_proto.event.ToolCall,
    kind: Kind = .derivation,
    rule: ?Rule = null,

    pub const Rule = struct {
        policy: *const chock_policy.table.Table,
        chain: []const []const u8,
        agent_kind: []const u8,
        model: []const u8,
    };

    const Kind = enum {
        derivation,
        flake_input,
    };

    pub fn phase(self: *const NixFetchGate) chock_broker.network.NixPhase {
        return switch (self.kind) {
            .derivation => .build,
            .flake_input => .eval,
        };
    }

    pub fn namesOf(
        self: *const NixFetchGate,
        scoped: []u8,
        either: []u8,
        one: chock_nix.fetch.Fetch,
    ) ?chock_broker.network.NixActions {
        return chock_broker.network.nixActionsInto(
            scoped,
            either,
            self.phase(),
            one.host,
            one.port,
        );
    }

    pub fn gate(self: *NixFetchGate) chock_nix.fetch.Gate {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_nix.fetch.Gate.VTable{
        .permit_all = permitAllFn,
        .permit_opaque = permitOpaqueFn,
        .rule_for = ruleForFn,
        .permit_site = permitSiteFn,
    };

    pub fn permitAllFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        wanted: []const chock_nix.fetch.Fetch,
    ) std.mem.Allocator.Error!chock_nix.fetch.Verdict {
        const self: *NixFetchGate = @ptrCast(@alignCast(ptr));

        var asking: std.ArrayList(chock_nix.fetch.Fetch) = .empty;
        defer asking.deinit(self.gpa);

        for (wanted) |one| {
            var scoped: [chock_broker.network.max_action_bytes]u8 = undefined;
            var either: [chock_broker.network.max_action_bytes]u8 = undefined;
            if (self.namesOf(&scoped, &either, one) == null) {
                return .{ .refused = try self.unnameable(allocator, one) };
            }

            if (self.decisionFor(one)) |decision| {
                if (decision != .ask) {
                    switch (try self.decideOne(allocator, one)) {
                        .permitted => continue,
                        .refused => |why| return .{ .refused = why },
                    }
                }
            }
            try asking.append(self.gpa, one);
        }

        if (asking.items.len == 0) return .permitted;
        if (asking.items.len == 1) return self.decideOne(allocator, asking.items[0]);
        return self.decideMany(allocator, asking.items);
    }

    pub fn permitOpaqueFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        subjects: []const []const u8,
    ) std.mem.Allocator.Error!chock_nix.fetch.Verdict {
        const self: *NixFetchGate = @ptrCast(@alignCast(ptr));
        std.debug.assert(subjects.len != 0);

        const summary = if (subjects.len == 1) try std.fmt.allocPrint(
            self.gpa,
            "a Nix build fetches without saying where from",
            .{},
        ) else try std.fmt.allocPrint(
            self.gpa,
            "{d} parts of a Nix build fetch without saying where from",
            .{subjects.len},
        );
        defer self.gpa.free(summary);

        const others = if (subjects.len == 1) try self.gpa.dupe(u8, "") else try std.fmt.allocPrint(
            self.gpa,
            " There are {d} of them in this closure, and this answer covers all of them.",
            .{subjects.len},
        );
        defer self.gpa.free(others);

        const detail = try std.fmt.allocPrint(
            self.gpa,
            "{s} fetches while it builds and names no URL anywhere, so no host of it can be " ++
                "put to a rule. Its output hash still proves the bytes are the ones the " ++
                "derivation expected. What nothing proves is where the request went.{s} The " ++
                "build is {s}.",
            .{ subjects[0], others, self.installable },
        );
        defer self.gpa.free(detail);

        const answer = chock_core.arbiter.Asker.decide(self.asker, self.gpa, self.io, .{
            .action = opaque_action,
            .summary = summary,
            .detail = detail,
            .reason = "",
            .tool = self.call.tool,
            .tool_call_id = self.call.call_id,
            .source = self.requestSource(),
        });
        if (answer.permitted) return .permitted;

        const said = try chock_core.arbiter.refusalText(self.gpa, opaque_action, answer);
        defer self.gpa.free(said);
        return .{ .refused = try allocator.dupe(u8, said) };
    }

    pub fn ruleForFn(ptr: *anyopaque, one: chock_nix.fetch.Fetch) chock_nix.fetch.RuleAnswer {
        const self: *NixFetchGate = @ptrCast(@alignCast(ptr));
        return ruleAnswerOf(self.decisionFor(one) orelse return .unsettled);
    }

    pub fn unnameable(
        self: *NixFetchGate,
        allocator: std.mem.Allocator,
        one: chock_nix.fetch.Fetch,
    ) std.mem.Allocator.Error![]const u8 {
        return switch (self.kind) {
            .derivation => std.fmt.allocPrint(
                allocator,
                "{s} fetches {s}, and \"{s}\" is not a host name a rule can be written " ++
                    "for, so nothing was fetched. Use an input whose host is an ordinary name.",
                .{ one.subject, one.url, one.host },
            ),
            .flake_input => std.fmt.allocPrint(
                allocator,
                "the flake input {s} comes from \"{s}\", which is not a host name a rule " ++
                    "can be written for, so nothing was fetched.",
                .{ one.subject, one.host },
            ),
        };
    }

    pub fn decisionFor(
        self: *NixFetchGate,
        one: chock_nix.fetch.Fetch,
    ) ?chock_policy.table.Decision {
        const rule = self.rule orelse return null;

        var scoped: [chock_broker.network.max_action_bytes]u8 = undefined;
        var either: [chock_broker.network.max_action_bytes]u8 = undefined;
        const names = self.namesOf(&scoped, &either, one) orelse return null;
        return self.readerFor(rule).decide(names);
    }

    pub fn readerFor(self: *const NixFetchGate, rule: Rule) NixTableReader {
        return .{
            .policy = rule.policy,
            .chain = rule.chain,
            .agent_kind = rule.agent_kind,
            .model = rule.model,
            .tool = self.call.tool,
        };
    }

    pub fn permitSiteFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        site: chock_nix.fetch.MirrorSite,
        chosen: chock_nix.fetch.Fetch,
    ) std.mem.Allocator.Error!chock_nix.fetch.Verdict {
        const self: *NixFetchGate = @ptrCast(@alignCast(ptr));

        var buffer: [chock_broker.network.max_mirror_action_bytes]u8 = undefined;
        const action = chock_broker.network.mirrorActionInto(
            &buffer,
            site.site,
            &site.hash(),
        ) orelse return .{ .refused = try std.fmt.allocPrint(
            allocator,
            "{s} fetches {s}, and the site {s} is not a name a rule can be written for, so " ++
                "nothing was built.",
            .{ site.subject, site.url, site.site },
        ) };

        const summary = try std.fmt.allocPrint(
            self.gpa,
            "a Nix build fetches from the {s} mirrors, starting at {s}",
            .{ site.site, chosen.host },
        );
        defer self.gpa.free(summary);

        var detail: std.ArrayList(u8) = .empty;
        defer detail.deinit(self.gpa);
        try detail.print(
            self.gpa,
            "{s} fetches {s}. The mirrors file names {d} mirrors for the site {s}, and {s} is " ++
                "the one this build would use. Yes covers this list, and a bump to it asks " ++
                "again. The build is {s}. Every mirror of the site:\n",
            .{
                site.subject,
                site.url,
                site.mirrors.len,
                site.site,
                chosen.url,
                self.installable,
            },
        );
        for (site.mirrors) |mirror| try detail.print(self.gpa, "  {s}\n", .{mirror.base});

        const answer = chock_core.arbiter.Asker.decide(self.asker, self.gpa, self.io, .{
            .action = action,
            .summary = summary,
            .detail = detail.items,
            .reason = "",
            .tool = self.call.tool,
            .tool_call_id = self.call.call_id,
            .source = self.requestSource(),
        });
        if (answer.permitted) return .permitted;

        const said = try chock_core.arbiter.refusalText(self.gpa, action, answer);
        defer self.gpa.free(said);
        return .{ .refused = try allocator.dupe(u8, said) };
    }

    pub fn requestSource(self: *const NixFetchGate) []const u8 {
        return switch (self.kind) {
            .derivation => "a Nix build",
            .flake_input => "a Nix flake input",
        };
    }

    const hosts_in_summary: usize = 3;

    pub fn decideMany(
        self: *NixFetchGate,
        allocator: std.mem.Allocator,
        wanted: []const chock_nix.fetch.Fetch,
    ) std.mem.Allocator.Error!chock_nix.fetch.Verdict {
        std.debug.assert(wanted.len > 1);

        var summary: std.ArrayList(u8) = .empty;
        defer summary.deinit(self.gpa);
        try summary.print(self.gpa, "a Nix build fetches from {d} hosts: ", .{wanted.len});
        for (wanted[0..@min(wanted.len, hosts_in_summary)], 0..) |one, index| {
            if (index != 0) try summary.appendSlice(self.gpa, ", ");
            try summary.appendSlice(self.gpa, one.host);
        }
        if (wanted.len > hosts_in_summary) {
            try summary.print(self.gpa, " and {d} more", .{wanted.len - hosts_in_summary});
        }

        var detail: std.ArrayList(u8) = .empty;
        defer detail.deinit(self.gpa);
        try detail.print(
            self.gpa,
            "{s} fetches from {d} hosts while it builds. Yes covers these {d} for this build " ++
                "and nothing after it. Every one of them, and the rule this project would " ++
                "write in its own chock.zon to stop being asked:\n",
            .{ self.installable, wanted.len, wanted.len },
        );
        for (wanted) |one| {
            var scoped: [chock_broker.network.max_action_bytes]u8 = undefined;
            var either: [chock_broker.network.max_action_bytes]u8 = undefined;
            const names = self.namesOf(&scoped, &either, one) orelse continue;
            try detail.print(
                self.gpa,
                "  {s}  .{{ .action = \"{s}\", .decision = .allow }},\n",
                .{ one.host, names.phase },
            );
        }

        const answer = chock_core.arbiter.Asker.decide(self.asker, self.gpa, self.io, .{
            .action = many_action,
            .summary = summary.items,
            .detail = detail.items,
            .reason = "",
            .tool = self.call.tool,
            .tool_call_id = self.call.call_id,
            .source = self.requestSource(),
        });
        if (answer.permitted) return .permitted;

        const said = try chock_core.arbiter.refusalText(self.gpa, many_action, answer);
        defer self.gpa.free(said);

        var names: std.ArrayList(u8) = .empty;
        defer names.deinit(self.gpa);
        for (wanted[0..@min(wanted.len, hosts_in_summary)], 0..) |one, index| {
            if (index != 0) try names.appendSlice(self.gpa, ", ");
            try names.appendSlice(self.gpa, one.host);
        }
        return .{ .refused = try std.fmt.allocPrint(
            allocator,
            "this build fetches from {d} hosts, {s} among them, and none of them was reached. {s}",
            .{ wanted.len, names.items, said },
        ) };
    }

    pub fn decideOne(
        self: *NixFetchGate,
        allocator: std.mem.Allocator,
        one: chock_nix.fetch.Fetch,
    ) std.mem.Allocator.Error!chock_nix.fetch.Verdict {
        var scoped: [chock_broker.network.max_action_bytes]u8 = undefined;
        var either: [chock_broker.network.max_action_bytes]u8 = undefined;
        const action = (self.namesOf(&scoped, &either, one) orelse
            return .{ .refused = try self.unnameable(allocator, one) }).phase;

        const summary = switch (self.kind) {
            .derivation => try std.fmt.allocPrint(
                self.gpa,
                "a Nix build fetches from {s}",
                .{one.host},
            ),
            .flake_input => try std.fmt.allocPrint(
                self.gpa,
                "a Nix build needs the flake input {s} from {s}",
                .{ one.subject, one.host },
            ),
        };
        defer self.gpa.free(summary);
        const detail = switch (self.kind) {
            .derivation => try std.fmt.allocPrint(
                self.gpa,
                "{s} fetches {s} while it builds, over port {d}. The build is {s}.",
                .{ one.subject, one.url, one.port, self.installable },
            ),
            .flake_input => try std.fmt.allocPrint(
                self.gpa,
                "the flake input {s} is fetched from {s}, over port {d}, before {s} can be " ++
                    "evaluated at all. This project's own flake.lock is what names it.",
                .{ one.subject, one.host, one.port, self.installable },
            ),
        };
        defer self.gpa.free(detail);

        const answer = chock_core.arbiter.Asker.decide(self.asker, self.gpa, self.io, .{
            .action = action,
            .summary = summary,
            .detail = detail,
            .reason = "",
            .tool = self.call.tool,
            .tool_call_id = self.call.call_id,
            .source = self.requestSource(),
        });
        if (answer.permitted) return .permitted;

        const said = try chock_core.arbiter.refusalText(self.gpa, action, answer);
        defer self.gpa.free(said);
        return .{ .refused = switch (self.kind) {
            .derivation => try std.fmt.allocPrint(
                allocator,
                "{s} fetches {s} from {s} while it builds. {s}",
                .{ one.subject, one.url, one.host, said },
            ),
            .flake_input => try std.fmt.allocPrint(
                allocator,
                "the flake input {s} comes from {s}. {s}",
                .{ one.subject, one.host, said },
            ),
        } };
    }
};

test "a host a Nix build would fetch from is named under nix.net.build, labels reversed" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var gate = NixFetchGate{
        .gpa = gpa,
        .io = std.testing.io,
        .asker = null,
        .installable = "/work#packages.x86_64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
    };

    const said = (try gate.gate().permitAll(arena, &.{.{
        .subject = "b-src.drv",
        .url = "https://files.example.com/src.tar.gz",
        .host = "files.example.com",
        .port = 443,
    }})).refused;
    try std.testing.expect(
        std.mem.indexOf(u8, said, "nix.net.build.com.example.files.443") != null,
    );
    try std.testing.expect(std.mem.indexOf(u8, said, "net.connect") == null);
    try std.testing.expect(std.mem.indexOf(u8, said, "b-src.drv") != null);
    try std.testing.expect(std.mem.indexOf(u8, said, "files.example.com") != null);

    const hostile = (try gate.gate().permitAll(arena, &.{.{
        .subject = "c-src.drv",
        .url = "https://evil.com.example.files/x",
        .host = "evil.com.example.files",
        .port = 443,
    }})).refused;
    try std.testing.expect(
        std.mem.indexOf(u8, hostile, "nix.net.build.files.example.com.evil.443") != null,
    );
    try std.testing.expect(std.mem.indexOf(u8, hostile, "nix.net.build.com.example.") == null);

    const unnameable = (try gate.gate().permitAll(arena, &.{.{
        .subject = "d-src.drv",
        .url = "https://a_b/x",
        .host = "a_b",
        .port = 443,
    }})).refused;
    try std.testing.expect(std.mem.indexOf(u8, unnameable, "nix.net") == null);
    try std.testing.expect(std.mem.indexOf(u8, unnameable, "d-src.drv") != null);
}

test "an input fetch is named under nix.net.eval, and the same host reads differently in each phase" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var input_gate = NixFetchGate{
        .gpa = gpa,
        .io = std.testing.io,
        .asker = null,
        .installable = "/work#packages.x86_64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
        .kind = .flake_input,
    };

    const said = (try input_gate.gate().permitAll(arena, &.{.{
        .subject = "nixpkgs",
        .url = "https://api.github.com",
        .host = "api.github.com",
        .port = 443,
    }})).refused;
    try std.testing.expect(
        std.mem.indexOf(u8, said, "nix.net.eval.com.github.api.443") != null,
    );
    try std.testing.expect(std.mem.indexOf(u8, said, "nix.net.build.") == null);
}

test "a build that fetches with no url is asked under fixed segments, and the words name it" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var gate = NixFetchGate{
        .gpa = gpa,
        .io = std.testing.io,
        .asker = null,
        .installable = "/work#packages.aarch64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
    };

    const said = (try gate.gate().permitOpaque(arena, &.{
        "chock-0.1.0-zig-deps.drv",
        "furo-web-2025.12.19-npm-deps.drv",
    })).refused;
    try std.testing.expect(std.mem.indexOf(u8, said, "nix.net.build.opaque") != null);
    try std.testing.expect(std.mem.indexOf(u8, said, "zig-deps") == null);
    try std.testing.expect(std.mem.indexOf(u8, said, "net.connect") == null);
    try std.testing.expectEqualStrings("nix.net.build.opaque", NixFetchGate.opaque_action);
}

test "a flake input host is asked of the policy table at startup, and ask is off there" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const allowing = try chock_policy.table.Table.parse(
        arena,
        \\.{
        \\    .policy = .{
        \\        .rules = .{
        \\            .{ .action = "nix.net.eval.com.github.api.443", .decision = .allow },
        \\        },
        \\    },
        \\}
    ,
        null,
    );
    var gate = StartupFetchGate{
        .policy = allowing,
        .chain = &.{"agent"},
        .agent_kind = "agent",
        .model = "test-model",
    };
    const wanted = chock_nix.fetch.Fetch{
        .subject = "nixpkgs",
        .url = "https://api.github.com",
        .host = "api.github.com",
        .port = 443,
    };
    try std.testing.expect(try gate.gate().permitAll(arena, &.{wanted}) == .permitted);

    const quiet = try chock_policy.table.Table.parse(arena, ".{}", null);
    var silent = StartupFetchGate{
        .policy = quiet,
        .chain = &.{"agent"},
        .agent_kind = "agent",
        .model = "test-model",
    };
    const said = (try silent.gate().permitAll(arena, &.{wanted})).refused;
    try std.testing.expect(std.mem.indexOf(u8, said, "nixpkgs") != null);
    try std.testing.expect(std.mem.indexOf(u8, said, "api.github.com") != null);
    try std.testing.expect(std.mem.indexOf(u8, said, "nix.net.eval.com.github.api.443") != null);
}

test "a startup refusal is not a permanent no, and a build asks about the input it wanted" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var input_gate = NixFetchGate{
        .gpa = gpa,
        .io = std.testing.io,
        .asker = null,
        .installable = "/work#packages.aarch64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
        .kind = .flake_input,
    };
    const wanted = chock_nix.fetch.Fetch{
        .subject = "flakever",
        .url = "https://api.github.com",
        .host = "api.github.com",
        .port = 443,
    };

    const said = (try input_gate.gate().permitAll(arena, &.{wanted})).refused;
    try std.testing.expect(std.mem.indexOf(u8, said, "flake input flakever") != null);
    try std.testing.expect(std.mem.indexOf(u8, said, "api.github.com") != null);
    try std.testing.expect(std.mem.indexOf(u8, said, "nix.net.eval.com.github.api.443") != null);
    try std.testing.expect(std.mem.indexOf(u8, said, "while it builds") == null);

    const refusal = try chock_nix.inputs.missingRefusal(
        gpa,
        "/work#packages.aarch64-linux.default",
        said,
        &.{wanted},
    );
    defer gpa.free(refusal);
    try std.testing.expect(std.mem.indexOf(u8, refusal, "443 The inputs") == null);
    try std.testing.expect(std.mem.indexOf(u8, refusal, "flakever from api.github.com") != null);
    try std.testing.expect(std.mem.indexOf(u8, refusal, "ask the user") == null);
}

test "a build whose inputs arrived at startup never reaches the question" {
    var budget: chock_nix.build.Budget = .{};
    var nowhere = NowhereWriter{};
    var writing = chock_nix.build.Writing{
        .writer = nowhere.writer(),
        .budget = &budget,
        .fetched_paths = &.{"/nix/store/aaaa-source"},
    };
    const seam = writing.seam();

    try std.testing.expect(try seam.vtable.is_valid_path.?(seam.context, "/nix/store/aaaa-source"));
    try std.testing.expect(!try seam.vtable.is_valid_path.?(seam.context, "/nix/store/bbbb-source"));
}

const NowhereWriter = struct {
    fn writer(self: *NowhereWriter) chock_nix.build.StoreWriter {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable: chock_nix.build.StoreWriter.VTable = .{ .add_object = addObject };

    fn addObject(
        _: *anyopaque,
        allocator: std.mem.Allocator,
        object: chock_nix.backend.AddObject,
    ) anyerror![]u8 {
        return allocator.dupe(u8, object.expectedPath());
    }
};

fn manyHosts(arena: std.mem.Allocator, count: usize) ![]chock_nix.fetch.Fetch {
    const found = try arena.alloc(chock_nix.fetch.Fetch, count);
    for (found, 0..) |*slot, index| {
        const host = try std.fmt.allocPrint(arena, "mirror{d}.example.com", .{index});
        slot.* = .{
            .subject = "b-src.drv",
            .url = try std.fmt.allocPrint(arena, "https://{s}/a.tar.gz", .{host}),
            .host = host,
            .port = 443,
        };
    }
    return found;
}

test "a build that reaches many hosts puts one question, and one host reads as it always did" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var gate = NixFetchGate{
        .gpa = gpa,
        .io = std.testing.io,
        .asker = null,
        .installable = "/work#packages.x86_64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
    };

    const many = (try gate.gate().permitAll(arena, try manyHosts(arena, 12))).refused;
    try std.testing.expect(std.mem.indexOf(u8, many, "nix.net.hosts") != null);
    try std.testing.expect(std.mem.indexOf(u8, many, "12 hosts") != null);
    try std.testing.expect(std.mem.indexOf(u8, many, "mirror0.example.com") != null);

    const alone = (try gate.gate().permitAll(arena, try manyHosts(arena, 1))).refused;
    try std.testing.expect(
        std.mem.indexOf(u8, alone, "nix.net.build.com.example.mirror0.443") != null,
    );
    try std.testing.expect(std.mem.indexOf(u8, alone, "nix.net.hosts") == null);
    try std.testing.expect(std.mem.indexOf(u8, alone, "hosts") == null);
}

test "a host a rule allows is not in the question, and a host a rule denies needs none" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const table = try chock_policy.table.Table.parse(
        arena,
        \\.{
        \\    .policy = .{
        \\        .rules = .{
        \\            .{ .action = "nix.net.build.com.example.mirror0.443", .decision = .allow },
        \\            .{ .action = "nix.net.com.example.mirror1.443", .decision = .allow },
        \\            .{ .action = "nix.net.build.com.example.mirror2.443", .decision = .deny },
        \\        },
        \\    },
        \\}
    ,
        null,
    );

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var arbitrator = CountingArbiter{ .permitted = true };
    var gate = NixFetchGate{
        .gpa = gpa,
        .io = io,
        .asker = arbitrator.asker(&log.locked),
        .installable = "/work#packages.x86_64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
        .rule = .{
            .policy = table,
            .chain = &.{"main"},
            .agent_kind = "main",
            .model = "test-model",
        },
    };

    const all = try manyHosts(arena, 12);
    const without_denied = try arena.alloc(chock_nix.fetch.Fetch, 11);
    @memcpy(without_denied[0..2], all[0..2]);
    @memcpy(without_denied[2..], all[3..]);

    try std.testing.expect(try gate.gate().permitAll(arena, without_denied) == .permitted);
    try std.testing.expectEqual(@as(usize, 3), arbitrator.asks);
    try std.testing.expectEqualStrings("nix.net.hosts", arbitrator.action.read());
    try std.testing.expect(std.mem.indexOf(
        u8,
        arbitrator.detail.read(),
        ".{ .action = \"nix.net.build.com.example.mirror3.443\", .decision = .allow },",
    ) != null);
    try std.testing.expect(std.mem.indexOf(u8, arbitrator.detail.read(), "mirror0") == null);

    var refusing = CountingArbiter{ .permitted = false };
    gate.asker = refusing.asker(&log.locked);
    const denied = (try gate.gate().permitAll(arena, all[2..4])).refused;
    try std.testing.expect(std.mem.indexOf(u8, denied, "mirror2.example.com") != null);
    try std.testing.expect(std.mem.indexOf(u8, denied, "nix.net.hosts") == null);
    try std.testing.expectEqualStrings(
        "nix.net.build.com.example.mirror2.443",
        refusing.action.read(),
    );
    try std.testing.expectEqual(@as(usize, 1), refusing.asks);
}

test "a nix host is read under two names, most specific first" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const table = try chock_policy.table.Table.parse(
        arena,
        \\.{
        \\    .policy = .{
        \\        .rules = .{
        \\            .{ .action = "nix.net.com.example.wide.443", .decision = .allow },
        \\            .{ .action = "nix.net.com.example.both.443", .decision = .allow },
        \\            .{ .action = "nix.net.build.com.example.both.443", .decision = .deny },
        \\            .{ .action = "nix.net.com.example.asked.443", .decision = .allow },
        \\            .{ .action = "nix.net.build.com.example.asked.443", .decision = .ask },
        \\            .{ .action = "nix.net.com.example.narrow.443", .decision = .deny },
        \\            .{ .action = "nix.net.build.com.example.narrow.443", .decision = .allow },
        \\            .{ .action = "nix.net.eval.*", .decision = .allow },
        \\        },
        \\    },
        \\}
    ,
        null,
    );

    const rule = NixFetchGate.Rule{
        .policy = table,
        .chain = &.{"main"},
        .agent_kind = "main",
        .model = "test-model",
    };
    var building = NixFetchGate{
        .gpa = gpa,
        .io = std.testing.io,
        .asker = null,
        .installable = "/work#packages.x86_64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
        .rule = rule,
    };
    var evaluating = building;
    evaluating.kind = .flake_input;

    const wide = chock_nix.fetch.Fetch{
        .subject = "a.drv",
        .url = "https://wide.example.com/a",
        .host = "wide.example.com",
        .port = 443,
    };
    const both = chock_nix.fetch.Fetch{
        .subject = "b.drv",
        .url = "https://both.example.com/a",
        .host = "both.example.com",
        .port = 443,
    };
    const unnamed = chock_nix.fetch.Fetch{
        .subject = "c.drv",
        .url = "https://other.example.com/a",
        .host = "other.example.com",
        .port = 443,
    };

    try std.testing.expectEqual(
        chock_nix.fetch.RuleAnswer.allow,
        building.gate().ruleFor(wide),
    );
    try std.testing.expectEqual(
        chock_nix.fetch.RuleAnswer.allow,
        evaluating.gate().ruleFor(wide),
    );

    try std.testing.expectEqual(
        chock_nix.fetch.RuleAnswer.deny,
        building.gate().ruleFor(both),
    );
    try std.testing.expectEqual(
        chock_nix.fetch.RuleAnswer.allow,
        evaluating.gate().ruleFor(both),
    );

    try std.testing.expectEqual(
        chock_nix.fetch.RuleAnswer.unsettled,
        building.gate().ruleFor(unnamed),
    );

    const reader = NixTableReader{
        .policy = table,
        .chain = &.{"main"},
        .agent_kind = "main",
        .model = "test-model",
        .tool = "nix_build",
    };
    var scoped: [chock_broker.network.max_action_bytes]u8 = undefined;
    var either: [chock_broker.network.max_action_bytes]u8 = undefined;

    const asked = chock_broker.network.nixActionsInto(
        &scoped,
        &either,
        .build,
        "asked.example.com",
        443,
    ).?;
    try std.testing.expectEqual(chock_policy.table.Decision.ask, reader.decide(asked));

    const narrow = chock_broker.network.nixActionsInto(
        &scoped,
        &either,
        .build,
        "narrow.example.com",
        443,
    ).?;
    try std.testing.expectEqual(chock_policy.table.Decision.allow, reader.decide(narrow));
    try std.testing.expectEqual(
        chock_nix.fetch.RuleAnswer.allow,
        building.gate().ruleFor(.{
            .subject = "d.drv",
            .url = "https://narrow.example.com/a",
            .host = "narrow.example.com",
            .port = 443,
        }),
    );

    const nobody = chock_broker.network.nixActionsInto(
        &scoped,
        &either,
        .build,
        "other.example.com",
        443,
    ).?;
    try std.testing.expectEqual(chock_policy.table.Decision.ask, reader.decide(nobody));

    const empty = try chock_policy.table.Table.parse(arena, ".{}", null);
    const shipped = empty.decideChain(&.{"main"}, .{
        .agent_kind = "main",
        .model = "test-model",
        .tool = "nix_build",
        .action = NixFetchGate.opaque_action,
    }, null);
    try std.testing.expect(shipped.named);
    try std.testing.expectEqual(chock_policy.table.Decision.allow, shipped.decision);
}

test "a phase free rule settles a host before the batch question, and never after it" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const table = try chock_policy.table.Table.parse(
        arena,
        \\.{
        \\    .policy = .{
        \\        .rules = .{
        \\            .{ .action = "nix.net.com.example.mirror0.443", .decision = .allow },
        \\        },
        \\    },
        \\}
    ,
        null,
    );

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var arbitrator = CountingArbiter{ .permitted = true };
    var gate = NixFetchGate{
        .gpa = gpa,
        .io = io,
        .asker = arbitrator.asker(&log.locked),
        .installable = "/work#packages.x86_64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
        .rule = .{
            .policy = table,
            .chain = &.{"main"},
            .agent_kind = "main",
            .model = "test-model",
        },
    };

    try std.testing.expect(
        try gate.gate().permitAll(arena, try manyHosts(arena, 4)) == .permitted,
    );
    try std.testing.expectEqual(@as(usize, 2), arbitrator.asks);
    try std.testing.expect(std.mem.indexOf(u8, arbitrator.detail.read(), "mirror0") == null);
}

test "nix.net at deny stops an eval fetch, a build fetch, a mirror set and an opaque fetch" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const table = try chock_policy.table.Table.parse(
        arena,
        \\.{
        \\    .policy = .{
        \\        .rules = .{ .{ .action = "nix.net.*", .decision = .deny } },
        \\    },
        \\}
    ,
        null,
    );

    const rule = NixFetchGate.Rule{
        .policy = table,
        .chain = &.{"main"},
        .agent_kind = "main",
        .model = "test-model",
    };
    var building = NixFetchGate{
        .gpa = gpa,
        .io = std.testing.io,
        .asker = null,
        .installable = "/work#packages.x86_64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
        .rule = rule,
    };
    var evaluating = building;
    evaluating.kind = .flake_input;

    const one = chock_nix.fetch.Fetch{
        .subject = "a.drv",
        .url = "https://files.example.com/a",
        .host = "files.example.com",
        .port = 443,
    };
    try std.testing.expectEqual(
        chock_nix.fetch.RuleAnswer.deny,
        building.gate().ruleFor(one),
    );
    try std.testing.expectEqual(
        chock_nix.fetch.RuleAnswer.deny,
        evaluating.gate().ruleFor(one),
    );

    const mirrors = [_]chock_nix.fetch.Mirror{
        .{ .base = "https://ftpmirror.gnu.org/", .url = "https://ftpmirror.gnu.org/a", .target = null },
    };
    var buffer: [chock_broker.network.max_mirror_action_bytes]u8 = undefined;
    const site_action = chock_broker.network.mirrorActionInto(
        &buffer,
        "gnu",
        &chock_nix.fetch.mirrorSetHash(&mirrors),
    ).?;

    const covered = [_][]const u8{
        site_action,
        NixFetchGate.opaque_action,
        NixFetchGate.many_action,
    };
    for (covered) |action| {
        try std.testing.expectEqual(chock_policy.table.Decision.deny, table.evaluateKindAlone(.{
            .agent_kind = "main",
            .model = "test-model",
            .tool = "nix_build",
            .action = action,
        }));
    }
}

test "a question carries the part of Chock that asked it" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var arbitrator = CountingArbiter{ .permitted = true };
    var gate = NixFetchGate{
        .gpa = gpa,
        .io = io,
        .asker = arbitrator.asker(&log.locked),
        .installable = "/work#packages.x86_64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
    };

    _ = try gate.gate().permitAll(arena, &.{.{
        .subject = "a.drv",
        .url = "https://files.example.com/a",
        .host = "files.example.com",
        .port = 443,
    }});
    try std.testing.expectEqualStrings("a Nix build", arbitrator.source.read());

    _ = try gate.gate().permitOpaque(arena, &.{"a-zig-deps.drv"});
    try std.testing.expectEqualStrings("a Nix build", arbitrator.source.read());

    gate.kind = .flake_input;
    _ = try gate.gate().permitAll(arena, &.{.{
        .subject = "nixpkgs",
        .url = "https://api.github.com",
        .host = "api.github.com",
        .port = 443,
    }});
    try std.testing.expectEqualStrings("a Nix flake input", arbitrator.source.read());

    try std.testing.expectEqualStrings("the sandbox", chock_broker.network.request_source);
    try std.testing.expectEqualStrings("git", chock_broker.git_shim.request_source);
}

test "a git daemon host is named in the build namespace, with its own port" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var gate = NixFetchGate{
        .gpa = gpa,
        .io = std.testing.io,
        .asker = null,
        .installable = "/work#packages.x86_64-linux.default",
        .call = .{ .call_id = "call1", .tool = "nix_build", .arguments = "{}" },
    };

    const said = (try gate.gate().permitAll(arena, &.{.{
        .subject = "a-systemtap.drv",
        .url = "git://sourceware.org/git/systemtap.git",
        .host = "sourceware.org",
        .port = 9418,
    }})).refused;
    try std.testing.expect(
        std.mem.indexOf(u8, said, "nix.net.build.org.sourceware.9418") != null,
    );
}

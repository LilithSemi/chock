//! What a session is configured with before it starts: the policy above the
//! project, the model it may use, and the record of all of it that `start`
//! hands to everything downstream.

const std = @import("std");
const StartError = run.StartError;
const approval = @import("../approval.zig");
const chock_auth = @import("chock-auth");
const chock_broker = @import("chock-broker");
const chock_container = @import("chock-container");
const chock_core = @import("chock-core");
const chock_cost = @import("chock-cost");
const chock_net = @import("chock-net");
const chock_nix = @import("chock-nix");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const chock_provider = @import("chock-provider");
const chock_workspace = @import("chock-workspace");
const handover = @import("../handover.zig");
const main = run.main;
const palisade = @import("palisade");
const session_paths = @import("../session.zig");
const start = run.start;
const tty = @import("../tty.zig");
const run_apply = @import("apply.zig");
const ApplyMode = run_apply.ApplyMode;
const run_nix_build = @import("nix_build.zig");
const NixBuild = run_nix_build.NixBuild;
const Provisioning = run_nix_build.Provisioning;
const Options = @import("options.zig").Options;
const OwnGuest = @import("guest.zig").OwnGuest;
const run_sinks = @import("sinks.zig");
const PlannedSink = run_sinks.PlannedSink;
const SinkLogin = run_sinks.SinkLogin;
const Toolchain = @import("toolchain.zig").Toolchain;
const run = @import("../run.zig");

const testing = std.testing;

pub const Started = struct {
    exe_path: []const u8,
    project_root: []const u8,
    /// The first message an interface is primed with, with a command already
    /// expanded. A session with no interface takes its message another way.
    first_message: []const u8 = "",
    paths: session_paths.Paths,
    session_id: []const u8,
    workspace: chock_workspace.Workspace,
    policy: *const chock_policy.table.Table,
    sandbox_config: palisade.Sandbox.Config,
    dev_shell: ?chock_nix.DevShell,
    image: ?chock_container.Image,
    toolchain: Toolchain,
    sandbox_choice: chock_policy.sandbox.Block,
    state_dir: []const u8,
    own_guest: ?*OwnGuest,
    read_only_mounts: []const chock_core.tools.ToolchainMount,
    skills: chock_core.skills.Found,
    guidance: chock_core.guidance.Found,
    hooks: []const chock_core.hooks.Hook,
    tool_env: *std.process.Environ.Map,
    /// The packages a person named, already built. Every session mounts them
    /// and puts their bin directories on the tool PATH.
    packages: []const chock_nix.provision.Provided = &.{},
    provisioning: ?Provisioning,
    nix_build: ?NixBuild,
    nix_caps: chock_policy.nix.Resolved,
    search: chock_policy.search.Search,
    secrets: chock_policy.secrets.Block,
    style: chock_policy.style.Block,
    store: chock_auth.store.Store,
    search_credential: ?[]const u8,
    backing: *chock_proto.storage.JsonLines,
    storage: chock_proto.storage.Storage,
    base_url: []const u8,
    provider_proxy: ?[]const u8 = null,
    internal_proxy: ?[]const u8 = null,
    adapter: chock_provider.Client.Adapter,
    budget: ?chock_cost.budget.Budget,
    billing: chock_cost.prices.Billing,
    subagents: chock_policy.subagents.Limits,
    apply_mode: ApplyMode,
    identity: chock_policy.identity.Identity,
    /// What this session signs its commits with, when the org policy is bound
    /// and the platform issued this login a key.
    signing: ?chock_broker.git_write.Signing,
    language_server: ?chock_core.lsp_driver.Settings,
    device_source: ?*chock_core.devices.HostSource,
    device_tree: ?chock_net.DeviceTree,
    mcp_servers: ?[]const chock_core.mcp.Settings,
    plugins: ?[]const chock_core.plugin.Settings,
    prompt_project: chock_core.prompt.Project,
    prompt_sources: chock_core.prompt.Sources,
    spawn_chain: []const chock_proto.event.SpawnLink,
    session_config: chock_proto.event.SessionConfig,
    credential: chock_auth.lookup.Resolved,
    model: []const u8,
    model_alias: []const u8,
    system_prompt: []const u8,
    tool_definitions: []chock_core.tools.Definition,
    memory_dir: ?[]const u8,
    notes_at_start: usize,
    cache_dir: ?[]const u8,
    scratch_dir: ?[]const u8,
    scratch_owned: bool,
    tasks_dir: ?[]const u8,
    context_tokens: ?u64,
    context_policy: chock_core.compaction.Policy = .{},
    uncommitted_files: usize,
    approvals: ?*chock_broker.socket.Endpoint,
    handovers: ?*chock_broker.handover.Endpoint,
    attempt: []const u8,
    audit_sinks: []const PlannedSink,
    /// Where a url audit sink borrows a token from.
    audit_login: ?SinkLogin,
    redact: chock_core.redact.Policy,
    redact_values: []const []const u8,
};

pub fn sessionConfig(
    arena: std.mem.Allocator,
    options: Options,
    policy: *const chock_policy.table.Table,
    dev_shell_name: ?[]const u8,
    context_tokens: ?u64,
    sandbox_config: palisade.Sandbox.Config,
    sandbox_driver: chock_policy.sandbox.Driver,
    read_instructions: []const chock_core.instructions.ReadFile,
    context_sources: []const []const u8,
    context_settings: chock_policy.context.Settings,
) std.mem.Allocator.Error!chock_proto.event.SessionConfig {
    var rules: std.ArrayList([]const u8) = .empty;
    for (options.policy_rules) |rule| {
        try rules.append(arena, try std.fmt.allocPrint(arena, "{s}={s}", .{
            rule.action orelse "*",
            @tagName(rule.decision),
        }));
    }

    var files: std.ArrayList([]const u8) = .empty;
    for (read_instructions) |one| {
        try files.append(arena, try std.fmt.allocPrint(arena, "{t} {s} sha256:{s}", .{
            one.layer,
            one.path,
            one.hash,
        }));
    }

    return .{
        .config_hash = if (policy.hasFile())
            try std.fmt.allocPrint(arena, "{x}", .{policy.sourceHash()})
        else
            null,
        .sandbox_hash = try std.fmt.allocPrint(arena, "{x}", .{chock_net.shapeHash(sandbox_config)}),
        .sandbox_driver = sandbox_driver.wireName(),
        .instructions = options.instructions,
        .instruction_files = files.items,
        .context_sources = context_sources,
        .policy_rules = rules.items,
        .dev_shell = dev_shell_name orelse "",
        .allow_dirty = options.allow_dirty,
        .context_limit_tokens = context_tokens,
        .context_policy = .{
            .warn_at_percent = context_settings.warn_at_percent,
            .compact_at_percent = context_settings.compact_at_percent,
            .keep_recent_entries = context_settings.keep_recent_entries,
            .keep_recent_kib = context_settings.keep_recent_kib,
            .summary_max_kib = context_settings.summary_max_kib,
        },
    };
}

pub fn contextPolicy(
    settings: chock_policy.context.Settings,
    context_limit_tokens: ?u64,
) chock_core.compaction.Policy {
    return .{
        .context_limit_tokens = context_limit_tokens,
        .compact_at = @as(f64, @floatFromInt(settings.compact_at_percent)) / 100.0,
        .warn_at = @as(f64, @floatFromInt(settings.warn_at_percent)) / 100.0,
        .keep_recent_entries = settings.keep_recent_entries,
        .keep_recent_max_bytes = @as(usize, settings.keep_recent_kib) * 1024,
        .summary_max_bytes = @as(usize, settings.summary_max_kib) * 1024,
    };
}

pub fn contextSources(
    arena: std.mem.Allocator,
    project: chock_core.prompt.Project,
    sources: chock_core.prompt.Sources,
) std.mem.Allocator.Error![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    try out.append(arena, "harness chock");
    try out.append(arena, "constitution chock");
    if (project.kind.len != 0) {
        try out.append(arena, try std.fmt.allocPrint(arena, "project {s}", .{project.kind}));
    }
    for (sources.instructions.files) |one| {
        try out.append(arena, try std.fmt.allocPrint(arena, "instruction {t} {s}", .{ one.layer, one.path }));
    }
    for (sources.instructions.subtrees) |one| {
        try out.append(arena, try std.fmt.allocPrint(arena, "instruction subtree {s}", .{one.name}));
    }
    for (sources.guidance) |one| {
        try out.append(arena, try std.fmt.allocPrint(arena, "guidance {s}", .{one.name}));
    }
    for (sources.project_guidance) |one| {
        try out.append(arena, try std.fmt.allocPrint(arena, "project guidance {s}", .{one.name}));
    }
    for (sources.skills) |one| {
        try out.append(arena, try std.fmt.allocPrint(arena, "skill {t} {s}", .{ one.layer, one.name }));
    }
    for (sources.memory) |one| {
        try out.append(arena, try std.fmt.allocPrint(arena, "memory {s}", .{one.name}));
    }
    return out.toOwnedSlice(arena);
}

pub fn reportGivenRules(rules: []const chock_policy.table.Rule) void {
    for (rules) |rule| {
        tty.print(
            .warn,
            "chock run: --policy-rule answers {s} for {s}, above this project's chock.zon.\n",
            .{ @tagName(rule.decision), rule.action orelse "*" },
        );
    }
}

pub const PushSource = enum {
    org_bundle,
    policy_rule_flag,
    project_file,
    shipped_default,

    fn text(self: PushSource) []const u8 {
        return switch (self) {
            .org_bundle => "an org bundle",
            .policy_rule_flag => "--policy-rule",
            .project_file => "this project's chock.zon",
            .shipped_default => "the shipped default",
        };
    }
};

pub fn ruleNamesPush(rules: []const chock_policy.table.Rule) bool {
    for (rules) |rule| {
        if (rule.action != null and chock_policy.table.patternMatches(rule.action, "git.push")) return true;
    }
    return false;
}

/// Names the layer that answers `git.push`, by the layer order the table reads.
pub fn pushSource(
    policy: *const chock_policy.table.Table,
    effective: chock_policy.table.Decision,
) PushSource {
    for (policy.org) |rule| {
        if (rule.action != null and chock_policy.table.patternMatches(rule.action, "git.push") and
            rule.decision == effective) return .org_bundle;
    }
    if (ruleNamesPush(policy.given)) return .policy_rule_flag;
    if (ruleNamesPush(policy.policy.rules)) return .project_file;
    return .shipped_default;
}

pub fn reportPushDecision(
    policy: *const chock_policy.table.Table,
    agent_kind: []const u8,
    model: []const u8,
) void {
    const effective = policy.evaluateKindAlone(.{
        .agent_kind = agent_kind,
        .model = model,
        .tool = "run_command",
        .action = "git.push",
    });
    tty.print(
        .plain,
        "chock run: git.push is {s}, from {s}.\n",
        .{ @tagName(effective), pushSource(policy, effective).text() },
    );
}

pub fn loadPolicyUnder(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
    org_bundle: ?*const chock_policy.org.Bundle,
    given: []const chock_policy.table.Rule,
) StartError!*const chock_policy.table.Table {
    const org_rules: []const chock_policy.table.Rule =
        if (org_bundle) |bundle| bundle.rules else &.{};
    const layers = chock_policy.table.Table.Layers{ .given = given, .org = org_rules };

    var policy_diag: ?chock_policy.table.Diagnostic = null;
    defer if (policy_diag) |*d| d.deinit(arena);
    return chock_policy.table.Table.loadLayered(
        arena,
        io,
        project_root,
        layers,
        &policy_diag,
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NoPolicyFile => chock_policy.table.Table.parseLayered(arena, ".{}", layers, null) catch
            return error.OutOfMemory,
        else => {
            if (policy_diag) |*d| {
                tty.print(.err, "chock run: the policy in chock.zon could not be read: {f}\n", .{d});
            } else {
                tty.print(.err, "chock run: the policy in chock.zon could not be read: {t}\n", .{err});
            }
            return error.Reported;
        },
    };
}

pub fn refuseProviderAndModel(
    arena: std.mem.Allocator,
    policy: *const chock_policy.table.Table,
    chain_links: []const chock_proto.event.SpawnLink,
    options: Options,
    instance_name: []const u8,
    model: []const u8,
) StartError!void {
    const rows = chock_policy.access.rowsFor(instance_name, model) catch |err| {
        tty.print(
            .err,
            "chock run: the provider {s} and the model {s} cannot be named in a policy rule: {t}. " ++
                "A provider name and a model id are short names, and neither may hold a \"*\".\n",
            .{ instance_name, model, err },
        );
        return error.Reported;
    };

    const chain = try arena.alloc([]const u8, chain_links.len + 1);
    defer arena.free(chain);
    for (chain_links, chain[0..chain_links.len]) |link, *slot| slot.* = link.agent_kind;
    chain[chain_links.len] = options.agent_kind;

    var fault: ?chock_policy.table.ChainFault = null;
    const decision = chock_policy.access.ceiling(policy, .{
        .chain = chain,
        .agent_kind = options.agent_kind,
        .model_alias = instance_name,
    }, &rows, &fault);
    if (fault) |f| tty.print(.warn, "chock run: {f}\n", .{f});

    if (!chock_policy.access.refusalNeeded(decision)) return;

    tty.print(
        .err,
        "chock run: this session may not use the model {s} at the provider {s}. " ++
            "The policy answers {t} for {s} and {s}.\n",
        .{ model, instance_name, decision, rows.instance(), rows.model() },
    );
    if (chain.len > 1) {
        tty.print(
            .err,
            "  The answer is folded over the whole spawn chain, so an agent holds no model its " ++
                "parent lacks.\n",
            .{},
        );
    }
    return error.Reported;
}

pub fn handoverEndpoint(
    arena: std.mem.Allocator,
    io: std.Io,
    session_dir: []const u8,
    id: []const u8,
) ?*chock_broker.handover.Endpoint {
    const paths = chock_broker.handover.pathsFor(arena, session_dir, id) catch return null;
    const endpoint = arena.create(chock_broker.handover.Endpoint) catch return null;
    var socket_diag: ?chock_broker.Diagnostic = null;
    endpoint.* = chock_broker.handover.Endpoint.open(io, paths, &socket_diag) catch |err| {
        if (socket_diag) |*fault| {
            tty.print(
                .warn,
                "chock run: this session has no handover socket ({f}), so `chock detach` cannot " ++
                    "take it while it runs. Stop it first.\n",
                .{fault},
            );
        } else {
            tty.print(
                .warn,
                "chock run: this session has no handover socket ({s}), so `chock detach` cannot " ++
                    "take it while it runs. Stop it first.\n",
                .{@errorName(err)},
            );
        }
        return null;
    };
    tty.detail("chock: handover {s}\n", .{paths.socket});
    return endpoint;
}

pub fn approvalEndpoint(
    arena: std.mem.Allocator,
    io: std.Io,
    session_dir: []const u8,
    id: []const u8,
) ?*chock_broker.socket.Endpoint {
    const paths = chock_broker.socket.pathsFor(arena, session_dir, id) catch return null;
    const endpoint = arena.create(chock_broker.socket.Endpoint) catch return null;
    var socket_diag: ?chock_broker.Diagnostic = null;
    endpoint.* = chock_broker.socket.Endpoint.open(io, paths, &socket_diag) catch |err| {
        if (socket_diag) |*fault| {
            tty.print(
                .warn,
                "chock run: this session has no approval socket ({f}), so only a person at this " ++
                    "terminal can answer a question it asks.\n",
                .{fault},
            );
        } else {
            tty.print(
                .warn,
                "chock run: this session has no approval socket ({s}), so only a person at this " ++
                    "terminal can answer a question it asks.\n",
                .{@errorName(err)},
            );
        }
        return null;
    };
    tty.detail("chock: approvals {s}\n", .{paths.socket});
    return endpoint;
}

test "the push line names the layer that answers, and the shipped default denies" {
    const gpa = std.testing.allocator;
    const key = chock_policy.table.Key{
        .agent_kind = "main",
        .model = "m",
        .tool = "run_command",
        .action = "git.push",
    };

    const bare = try chock_policy.table.Table.parse(gpa, ".{}", null);
    defer chock_policy.table.Table.destroy(gpa, bare);
    try std.testing.expectEqual(chock_policy.table.Decision.deny, bare.evaluateKindAlone(key));
    try std.testing.expectEqual(PushSource.shipped_default, pushSource(bare, .deny));

    const given = [_]chock_policy.table.Rule{.{ .action = "git.push", .decision = .ask }};
    const flagged = try chock_policy.table.Table.parseLayered(gpa, ".{}", .{ .given = &given }, null);
    defer chock_policy.table.Table.destroy(gpa, flagged);
    try std.testing.expectEqual(PushSource.policy_rule_flag, pushSource(flagged, flagged.evaluateKindAlone(key)));

    const org = [_]chock_policy.table.Rule{.{ .action = "git.push", .decision = .deny }};
    const bundled = try chock_policy.table.Table.parseLayered(gpa, ".{}", .{ .given = &given, .org = &org }, null);
    defer chock_policy.table.Table.destroy(gpa, bundled);
    try std.testing.expectEqual(chock_policy.table.Decision.deny, bundled.evaluateKindAlone(key));
    try std.testing.expectEqual(PushSource.org_bundle, pushSource(bundled, .deny));
}

test "a project cannot widen the models its org narrowed, and the refusal names the row" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const project_allows =
        \\.{
        \\    .policy = .{
        \\        .rules = .{
        \\            .{ .action = "provider.public.gpt-5", .decision = .allow },
        \\        },
        \\    },
        \\}
    ;
    const org_refuses = try chock_policy.org.parse(
        arena,
        ".{ .rules = .{ .{ .action = \"provider.public.*\", .decision = .deny } } }",
        null,
    );

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const written = try tmp.dir.realPath(testing.io, &buffer);
    const project_root = buffer[0..written];
    try tmp.dir.writeFile(testing.io, .{
        .sub_path = chock_policy.table.file_name,
        .data = project_allows,
    });

    const wired = try loadPolicyUnder(arena, testing.io, project_root, org_refuses, &.{});
    const rows = try chock_policy.access.rowsFor("public", "gpt-5");
    const asking = chock_policy.access.Ask{
        .chain = &.{"main"},
        .agent_kind = "main",
        .model_alias = "public",
    };
    try testing.expectEqual(
        chock_policy.table.Decision.deny,
        chock_policy.access.ceiling(wired, asking, &rows, null),
    );
    const unwired = try loadPolicyUnder(arena, testing.io, project_root, null, &.{});
    try testing.expectEqual(
        chock_policy.table.Decision.allow,
        chock_policy.access.ceiling(unwired, asking, &rows, null),
    );

    const bound = try chock_policy.table.Table.parseUnder(arena, project_allows, org_refuses.rules, null);
    try testing.expectError(
        error.Reported,
        refuseProviderAndModel(arena, bound, &.{}, .{}, "public", "gpt-5"),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "may not use the model gpt-5") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "provider.public.gpt-5") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "deny") != null);

    said.clear();
    const alone = try chock_policy.table.Table.parse(arena, project_allows, null);
    try refuseProviderAndModel(arena, alone, &.{}, .{}, "public", "gpt-5");
    try testing.expectEqualStrings("", said.err());

    const silent = try chock_policy.table.Table.parse(arena, ".{}", null);
    try refuseProviderAndModel(arena, silent, &.{}, .{}, "public", "gpt-5");
    try refuseProviderAndModel(arena, silent, &.{}, .{}, "local", "glm4.7-flash");
    try testing.expectEqualStrings("", said.err());

    said.clear();
    try testing.expectError(
        error.Reported,
        refuseProviderAndModel(arena, silent, &.{}, .{}, "pub*", "gpt-5"),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "cannot be named in a policy rule") != null);
}

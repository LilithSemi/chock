//! The nix_build tool and what a session provisions with it. A build is
//! brokered on its derivation hash, and what it produced is mounted by the next
//! tool call.

const std = @import("std");
const chock_broker = @import("chock-broker");
const chock_core = @import("chock-core");
const chock_nix = @import("chock-nix");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const subagent = chock_core.subagent;

const tty = @import("../tty.zig");
const run = @import("../run.zig");
const Options = run.Options;
const StartError = run.StartError;
const applyNixCaps = @import("limits.zig").applyNixCaps;
const start = run.start;
const run_nix_fetch = @import("nix_fetch.zig");
const FlakeInputs = run_nix_fetch.FlakeInputs;
const NixFetchGate = run_nix_fetch.NixFetchGate;
const readProjectLock = run_nix_fetch.readProjectLock;

const testing = std.testing;
const run_testing = @import("testing.zig");
const RecordingToolRunner = run_testing.RecordingToolRunner;

pub const Provisioning = struct {
    nix_program: []const u8,
    nix_store_program: ?[]const u8,
    registry: []const u8,
    root_dir: ?[]const u8,
    provenance: chock_nix.provenance.Expectation = .{},
};

const provision_action = chock_broker.actions.Kind.nix_build.wireName();

pub fn provisionDecision(
    arena: std.mem.Allocator,
    policy: *const chock_policy.table.Table,
    chain_links: []const chock_proto.event.SpawnLink,
    agent_kind: []const u8,
    model: []const u8,
) std.mem.Allocator.Error!chock_policy.table.Decision {
    const chain = try arena.alloc([]const u8, chain_links.len + 1);
    defer arena.free(chain);
    for (chain_links, chain[0..chain_links.len]) |link, *slot| slot.* = link.agent_kind;
    chain[chain_links.len] = agent_kind;

    var fault: ?chock_policy.table.ChainFault = null;
    const decision = policy.evaluateChain(chain, .{
        .agent_kind = agent_kind,
        .model = model,
        .tool = @tagName(chock_core.tools.Tool.provide_tool),
        .action = provision_action,
    }, &fault);
    if (fault) |f| tty.print(.warn, "chock run: {f}\n", .{f});
    return decision;
}

/// The installables a person named, with `--with` or in `.nix.packages`, built
/// before the session starts. The policy for `provide_tool` does not answer
/// here: that rule is for what the agent may add on its own.
pub fn buildNamedPackages(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    given: []const []const u8,
    caps: chock_policy.nix.Resolved,
    root_dir: ?[]const u8,
) StartError![]const chock_nix.provision.Provided {
    const named = try std.mem.concat(arena, []const u8, &.{ given, caps.packages orelse &.{} });
    if (named.len == 0) return &.{};

    const nix_program = (try resolveOptionalProgram(arena, io, env, "nix")) orelse {
        tty.print(
            .err,
            "chock run: {d} packages were named and nix is not on this machine's PATH, so " ++
                "none of them can be built. Install nix, or run chock from a shell that has it.\n",
            .{named.len},
        );
        return error.Reported;
    };
    const nix_store_program = try resolveOptionalProgram(arena, io, env, "nix-store");

    var built: std.ArrayList(chock_nix.provision.Provided) = .empty;
    for (named) |installable| {
        const request = packageRequest(installable, provenanceWanted(caps)) orelse {
            tty.print(
                .err,
                "chock run: --with {s} names no package. Write it as nixpkgs#zig_0_17, or as " ++
                    "a bare name in the default registry.\n",
                .{installable},
            );
            return error.Reported;
        };

        tty.print(.plain, "chock: building {s} with nix, which can take some time\n", .{installable});

        var diag: ?chock_nix.Diagnostic = null;
        var host = chock_nix.provision.Host{ .nix_program = nix_program, .env = env, .diag = &diag };
        const answer = chock_nix.provision.resolve(arena, io, host.runner(), request) catch |err| {
            if (diag) |*fault| tty.print(.err, "chock run: {f}\n", .{fault});
            tty.print(
                .err,
                "chock run: {s} could not be built ({t}), so this session stops.\n",
                .{ installable, err },
            );
            return error.Reported;
        };

        const provided = switch (answer) {
            .refused => |text| {
                tty.print(.err, "chock run: {s} was not built: {s}\n", .{ installable, text });
                return error.Reported;
            },
            .provided => |one| one,
        };

        rootNamedPackage(arena, io, env, nix_store_program, root_dir, provided);
        try built.append(arena, provided);

        tty.print(
            .plain,
            "chock: {s} is in this session's toolchain, {d} store paths\n",
            .{ provided.installable, provided.store_paths.len },
        );
    }

    return built.toOwnedSlice(arena);
}

/// The registry and the attribute in `nixpkgs#zig_0_17`. A name with no flake
/// of its own is an attribute of the default registry.
pub fn packageRequest(
    installable: []const u8,
    wanted: chock_nix.provenance.Expectation,
) ?chock_nix.provision.Request {
    const at = std.mem.indexOfScalar(u8, installable, '#') orelse return .{
        .program = installable,
        .provenance = wanted,
    };
    if (at == 0 or at + 1 == installable.len) return null;
    return .{
        .program = installable[at + 1 ..],
        .registry = installable[0..at],
        .provenance = wanted,
    };
}

/// Hold the built paths against the garbage collector, the way a provisioned
/// program is held. A session whose toolchain is collected under it fails every
/// call after that.
fn rootNamedPackage(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    nix_store_program: ?[]const u8,
    root_dir: ?[]const u8,
    provided: chock_nix.provision.Provided,
) void {
    const program = nix_store_program orelse return;
    const dir = root_dir orelse return;

    var diag: ?chock_nix.Diagnostic = null;
    const prefix = providedRootPrefix(arena, dir, provided.program) catch return;
    chock_nix.store.addRoots(
        arena,
        io,
        program,
        env,
        prefix,
        provided.store_paths,
        &diag,
    ) catch {
        tty.print(
            .warn,
            "chock: {s} could not be held against the garbage collector. A nix-collect-garbage " ++
                "during this session can break it.\n",
            .{provided.program},
        );
    };
}

pub fn provisioningFor(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    policy: *const chock_policy.table.Table,
    options: Options,
    chain_links: []const chock_proto.event.SpawnLink,
    model: []const u8,
    dev_shell_dir: ?[]const u8,
    caps: chock_policy.nix.Resolved,
) std.mem.Allocator.Error!?Provisioning {
    const decision = try provisionDecision(arena, policy, chain_links, options.agent_kind, model);
    if (decision != .allow) {
        tty.detail(
            "chock: provide_tool is off, because this project's policy answers {t} for {s}\n",
            .{ decision, provision_action },
        );
        return null;
    }

    const nix_program = (try resolveOptionalProgram(arena, io, env, "nix")) orelse {
        tty.detail("chock: provide_tool is off, because nix is not on this machine's PATH\n", .{});
        return null;
    };
    const nix_store_program = try resolveOptionalProgram(arena, io, env, "nix-store");
    if (nix_store_program == null or dev_shell_dir == null) {
        tty.print(
            .warn,
            "chock: a provisioned program cannot be held against nix-collect-garbage in this " ++
                "session, so one that runs during it can break the toolchain.\n",
            .{},
        );
    }

    const wanted = provenanceWanted(caps);
    if (!wanted.asksNothing()) {
        tty.detail(
            "chock: a provisioned program is checked against this project's provenance " ++
                "block before it is mounted\n",
            .{},
        );
    }

    return .{
        .nix_program = nix_program,
        .nix_store_program = nix_store_program,
        .registry = chock_nix.provision.default_registry,
        .root_dir = dev_shell_dir,
        .provenance = wanted,
    };
}

/// The nix block's own words, as the reader of a store path's provenance wants
/// them. The two structs are checked against each other by a test below, so a
/// field added to one cannot be dropped here without the suite saying so.
fn provenanceWanted(caps: chock_policy.nix.Resolved) chock_nix.provenance.Expectation {
    const held = caps.provenance orelse return .{};
    return .{
        .required = held.required,
        .from = held.from,
        .built_by = held.built_by,
    };
}

test "what the nix block asks of a tool's provenance is what the reader is given" {
    const fields = @typeInfo(chock_policy.nix.Provenance).@"struct".field_names;
    const wanted = @typeInfo(chock_nix.provenance.Expectation).@"struct".field_names;
    try testing.expectEqual(wanted.len, fields.len);
    inline for (fields, wanted) |one, other| try testing.expectEqualStrings(other, one);

    const asked = provenanceWanted(.{
        .max_object_bytes = 1,
        .max_session_bytes = 2,
        .max_store_bytes = 3,
        .provenance = .{ .required = true, .from = &.{"https://cache.nixos.org"} },
    });
    try testing.expect(asked.required);
    try testing.expectEqualStrings("https://cache.nixos.org", asked.from[0]);
    try testing.expect(!asked.asksNothing());

    const nothing = provenanceWanted(.{
        .max_object_bytes = 1,
        .max_session_bytes = 2,
        .max_store_bytes = 3,
    });
    try testing.expect(nothing.asksNothing());
}

pub const ProvisionToolRunner = struct {
    inner: chock_core.Loop.ToolRunner,
    settings: ?Provisioning,
    arena: std.mem.Allocator,
    host_env: *const std.process.Environ.Map,
    environ: std.process.Environ,
    mounts: *SessionMounts,
    already: std.ArrayList([]const u8) = .empty,

    pub fn runner(self: *ProvisionToolRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    pub fn dispatchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        const self: *ProvisionToolRunner = @ptrCast(@alignCast(ptr));
        if (!std.mem.eql(u8, call.tool, @tagName(chock_core.tools.Tool.provide_tool))) {
            return self.inner.dispatch(gpa, io, call, action);
        }

        const answer = try self.provide(gpa, call);
        return .{
            .call_id = try gpa.dupe(u8, call.call_id),
            .output = answer.text,
            .is_error = answer.refused,
            .truncated = false,
        };
    }

    const Answer = struct { text: []u8, refused: bool };

    pub fn provide(
        self: *ProvisionToolRunner,
        gpa: std.mem.Allocator,
        call: chock_proto.event.ToolCall,
    ) std.mem.Allocator.Error!Answer {
        const settings = self.settings orelse return .{
            .text = try gpa.dupe(u8, provisioning_is_off),
            .refused = true,
        };

        const parsed = std.json.parseFromSlice(
            chock_core.tools.ProvideToolArgs,
            gpa,
            call.arguments,
            .{ .ignore_unknown_fields = true },
        ) catch return .{
            .text = try gpa.dupe(u8, "the arguments of provide_tool did not parse. Send one " ++
                "field, \"program\", holding the package name alone."),
            .refused = true,
        };
        defer parsed.deinit();

        const program = parsed.value.program;
        for (self.already.items) |name| {
            if (!std.mem.eql(u8, name, program)) continue;
            return .{
                .text = try std.fmt.allocPrint(
                    gpa,
                    "{s} is already in this session's toolchain, so nothing was done. Run it.",
                    .{program},
                ),
                .refused = false,
            };
        }

        tty.print(.plain, "chock: resolving {s} with nix, which can take some time\n", .{program});

        const resolved = self.resolveWithNix(settings, program) catch |err| return .{
            .text = try std.fmt.allocPrint(
                gpa,
                "{s} could not be resolved ({t}), so nothing was added to the toolchain. Do the " ++
                    "work with a program the toolchain already has.",
                .{ program, err },
            ),
            .refused = true,
        };

        const provided = switch (resolved) {
            .refused => |text| {
                tty.print(.warn, "chock: {s} was not provisioned\n", .{program});
                return .{ .text = try gpa.dupe(u8, text), .refused = true };
            },
            .provided => |one| one,
        };

        try self.adopt(program, provided);

        tty.print(.plain, "chock: {s} is in the toolchain, {d} store paths, {d} mounted in all\n", .{
            program,
            provided.store_paths.len,
            self.mounts.paths.items.len,
        });

        return .{
            .text = try std.fmt.allocPrint(
                gpa,
                "{s} is now in this session's toolchain, from {s}. Every call after this one can " ++
                    "run it. A background task or a subagent that was already running does not " ++
                    "have it, and it is gone at the end of this session: to keep it, tell the " ++
                    "user to add it to flake.nix.",
                .{ program, provided.installable },
            ),
            .refused = false,
        };
    }

    pub fn adopt(
        self: *ProvisionToolRunner,
        program: []const u8,
        provided: chock_nix.provision.Provided,
    ) std.mem.Allocator.Error!void {
        try self.mounts.adopt(provided);
        try self.already.append(self.arena, try self.arena.dupe(u8, program));
    }

    pub fn resolveWithNix(
        self: *ProvisionToolRunner,
        settings: Provisioning,
        program: []const u8,
    ) chock_nix.provision.Error!chock_nix.provision.Answer {
        var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{ .environ = self.environ });
        defer threaded.deinit();
        const io = threaded.io();

        var run_diag: ?chock_nix.Diagnostic = null;
        defer if (run_diag) |*d| d.deinit(self.arena);
        var host = chock_nix.provision.Host{
            .nix_program = settings.nix_program,
            .env = self.host_env,
            .diag = &run_diag,
        };
        const answer = chock_nix.provision.resolve(self.arena, io, host.runner(), .{
            .program = program,
            .registry = settings.registry,
            .provenance = settings.provenance,
        }) catch |err| {
            if (run_diag) |*fault| tty.print(.warn, "chock: {f}\n", .{fault});
            return err;
        };

        if (answer == .provided) self.rootProvided(io, settings, program, answer.provided);
        return answer;
    }

    pub fn rootProvided(
        self: *ProvisionToolRunner,
        io: std.Io,
        settings: Provisioning,
        program: []const u8,
        provided: chock_nix.provision.Provided,
    ) void {
        const nix_store = settings.nix_store_program orelse return;
        const dir = settings.root_dir orelse return;

        const link_prefix = providedRootPrefix(self.arena, dir, program) catch return;
        var diag: ?chock_nix.Diagnostic = null;
        defer if (diag) |*d| d.deinit(self.arena);
        chock_nix.store.addRoots(
            self.arena,
            io,
            nix_store,
            self.host_env,
            link_prefix,
            provided.store_paths,
            &diag,
        ) catch |err| {
            if (diag) |*fault| {
                tty.print(
                    .warn,
                    "chock: {s} could not be held against the garbage collector ({f}). A " ++
                        "nix-collect-garbage during this session can break it.\n",
                    .{ program, fault },
                );
            } else {
                tty.print(
                    .warn,
                    "chock: {s} could not be held against the garbage collector ({t}). A " ++
                        "nix-collect-garbage during this session can break it.\n",
                    .{ program, err },
                );
            }
        };
    }
};

pub const SessionMounts = struct {
    arena: std.mem.Allocator,
    context: *chock_core.tools.Context,
    tool_env: *std.process.Environ.Map,
    paths: std.ArrayList([]const u8) = .empty,
    mounted: std.StringHashMapUnmanaged(void) = .empty,

    pub fn adopt(
        self: *SessionMounts,
        provided: chock_nix.provision.Provided,
    ) std.mem.Allocator.Error!void {
        for (provided.store_paths) |path| try self.mount(path);
        self.context.store_paths = self.paths.items;
        try self.extendPath(provided.bin_dirs);
    }

    pub fn mount(self: *SessionMounts, path: []const u8) std.mem.Allocator.Error!void {
        const entry = try self.mounted.getOrPut(self.arena, path);
        if (entry.found_existing) return;
        entry.key_ptr.* = path;
        try self.paths.append(self.arena, path);
    }

    pub fn start(self: *SessionMounts, paths: []const []const u8) std.mem.Allocator.Error!void {
        for (paths) |path| try self.mount(path);
    }

    pub fn extendPath(self: *SessionMounts, dirs: []const []const u8) std.mem.Allocator.Error!void {
        var joined: std.ArrayList(u8) = .empty;
        for (dirs) |dir| {
            try joined.appendSlice(self.arena, dir);
            try joined.append(self.arena, ':');
        }
        try joined.appendSlice(self.arena, self.tool_env.get("PATH") orelse "");
        try self.tool_env.put("PATH", joined.items);
    }
};

fn providedRootPrefix(
    arena: std.mem.Allocator,
    dir: []const u8,
    program: []const u8,
) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(arena, "{s}/{s}-provided-{s}", .{
        dir,
        chock_nix.DevShell.root_link_name,
        program,
    });
}

const provisioning_is_off = "no program was provisioned: this session cannot add one. Do the " ++
    "work with a program the toolchain already has, and do not run apt, npm, pip, cargo or " ++
    "brew, because none of them can work in this sandbox.";

pub const NixBuild = struct {
    workspace_root: []const u8,
    caps: chock_policy.nix.Resolved,
    nix_program: []const u8,
    nix_store_program: ?[]const u8,
    root_dir: ?[]const u8,
    store_endpoint: []const u8,
    inputs: FlakeInputs,
};

pub fn nixBuildFor(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    dev_shell_dir: ?[]const u8,
    workspace_root: []const u8,
    caps: chock_policy.nix.Resolved,
    inputs: FlakeInputs,
) std.mem.Allocator.Error!?NixBuild {
    const nix_program = (try resolveOptionalProgram(arena, io, env, "nix")) orelse {
        tty.detail("chock: nix_build is off, because nix is not on this machine's PATH\n", .{});
        return null;
    };
    const nix_store_program = try resolveOptionalProgram(arena, io, env, "nix-store");
    return .{
        .workspace_root = workspace_root,
        .caps = caps,
        .nix_program = nix_program,
        .nix_store_program = nix_store_program,
        .root_dir = dev_shell_dir,
        .store_endpoint = env.get("NIX_DAEMON_SOCKET_PATH") orelse
            chock_nix.build.default_daemon_socket,
        .inputs = inputs,
    };
}

pub fn resolveOptionalProgram(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    name: []const u8,
) std.mem.Allocator.Error!?[]const u8 {
    return chock_nix.proc.resolve(arena, io, env, name) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
}

test "optional program resolution preserves allocation failures" {
    const gpa = testing.allocator;
    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try env.put("PATH", "/bin");

    var failing = testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    try testing.expectError(
        error.OutOfMemory,
        resolveOptionalProgram(failing.allocator(), testing.io, &env, "nix"),
    );
}

pub const NixBuildToolRunner = struct {
    inner: chock_core.Loop.ToolRunner,
    settings: ?NixBuild,
    arena: std.mem.Allocator,
    host_env: *const std.process.Environ.Map,
    environ: std.process.Environ,
    mounts: *SessionMounts,
    builds: usize = 0,
    budget: chock_nix.build.Budget = .{},
    asker: ?chock_core.arbiter.Asker = null,
    rule: ?NixFetchGate.Rule = null,

    pub fn runner(self: *NixBuildToolRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    pub fn giveLocked(self: *NixBuildToolRunner, locked: *chock_core.arbiter.Locked) void {
        if (self.asker) |*one| one.locked = locked;
    }

    const vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    pub fn dispatchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        const self: *NixBuildToolRunner = @ptrCast(@alignCast(ptr));
        if (!std.mem.eql(u8, call.tool, @tagName(chock_core.tools.Tool.nix_build))) {
            return self.inner.dispatch(gpa, io, call, action);
        }

        const answer = try self.build(gpa, io, call);
        return .{
            .call_id = try gpa.dupe(u8, call.call_id),
            .output = answer.text,
            .is_error = answer.refused,
            .truncated = false,
        };
    }

    const Answer = struct { text: []u8, refused: bool };

    pub fn build(
        self: *NixBuildToolRunner,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
    ) std.mem.Allocator.Error!Answer {
        const settings = self.settings orelse return .{
            .text = try gpa.dupe(u8, nix_build_is_off),
            .refused = true,
        };

        const parsed = std.json.parseFromSlice(
            chock_core.tools.NixBuildArgs,
            gpa,
            call.arguments,
            .{ .ignore_unknown_fields = true },
        ) catch return .{
            .text = try gpa.dupe(u8, "the arguments of nix_build did not parse. Send " ++
                "\"attribute\" as a list of names, and \"flake\" only if you mean another " ++
                "flake."),
            .refused = true,
        };
        defer parsed.deinit();

        const attr_path = parsed.value.attribute;
        const flake_ref = parsed.value.flake orelse settings.workspace_root;

        chock_nix.build.checkAttrPath(attr_path) catch |err| return .{
            .text = try chock_nix.build.requestRefusal(gpa, err),
            .refused = true,
        };
        chock_nix.build.checkFlakeRef(flake_ref) catch |err| return .{
            .text = try chock_nix.build.requestRefusal(gpa, err),
            .refused = true,
        };
        if (!isWorkspaceFlake(io, settings.workspace_root, flake_ref)) return .{
            .text = try foreignFlakeRefusal(gpa, flake_ref),
            .refused = true,
        };

        const installable = try chock_nix.build.installableFor(self.arena, flake_ref, attr_path);
        const expression = try chock_nix.build.expressionFor(self.arena, flake_ref, attr_path);

        var driver = chock_nix.backend.Driver.init(gpa, chock_nix.backend.Seam.refusing);
        defer driver.deinit();
        applyNixCaps(&driver, settings.caps);

        var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{ .environ = self.environ });
        defer threaded.deinit();
        const host_io = threaded.io();

        var store_writer = chock_nix.build.DaemonWriter.connect(
            gpa,
            host_io,
            settings.store_endpoint,
        ) catch |err| return .{
            .text = try std.fmt.allocPrint(
                gpa,
                "{s} was not built: the Nix daemon at {s} could not be reached ({t}), and a " ++
                    "build puts the derivation it evaluated in the store through it. Do the " ++
                    "work with what the toolchain already has, and tell the user.",
                .{ installable, settings.store_endpoint, err },
            ),
            .refused = true,
        };
        defer store_writer.deinit();

        self.budget.max_bytes = settings.caps.max_session_bytes;
        var writing = chock_nix.build.Writing{
            .writer = store_writer.writer(),
            .budget = &self.budget,
            .fetched_paths = settings.inputs.store_paths,
        };
        driver.seam = writing.seam();

        var gate = NixFetchGate{
            .gpa = gpa,
            .io = host_io,
            .asker = self.asker,
            .installable = installable,
            .call = call,
            .rule = self.rule,
        };
        var input_gate = NixFetchGate{
            .gpa = gpa,
            .io = host_io,
            .asker = self.asker,
            .installable = installable,
            .call = call,
            .kind = .flake_input,
            .rule = self.rule,
        };

        const drv_path = switch (try self.derivationOf(gpa, io, settings, &driver, expression, installable)) {
            .refused => |text| return .{ .text = text, .refused = true },
            .found => |path| path,
            .inputs_missing => blk: {
                const now = try self.fetchInputs(host_io, settings, input_gate.gate(), installable);
                if (now.store_paths.len == 0) return .{
                    .text = try chock_nix.inputs.missingRefusal(
                        gpa,
                        installable,
                        now.missing,
                        now.wanted,
                    ),
                    .refused = true,
                };

                writing.fetched_paths = now.store_paths;
                if (self.settings) |*one| one.inputs = now;

                break :blk switch (try self.derivationOf(gpa, io, settings, &driver, expression, installable)) {
                    .refused => |text| return .{ .text = text, .refused = true },
                    .found => |path| path,
                    .inputs_missing => return .{
                        .text = try chock_nix.inputs.missingRefusal(
                            gpa,
                            installable,
                            "the inputs this project's lock names were fetched and the " ++
                                "evaluation still wanted one that is not among them.",
                            now.wanted,
                        ),
                        .refused = true,
                    },
                };
            },
        };

        tty.print(.plain, "chock: building {s} with nix, which can take some time\n", .{installable});

        const answer = self.realiseWithNix(host_io, settings, &driver, gate.gate(), .{
            .derivation_path = drv_path,
            .installable = installable,
        }) catch |err| return .{
            .text = try std.fmt.allocPrint(
                gpa,
                "{s} could not be built ({t}), so nothing was built. Do the work with what the " ++
                    "toolchain already has.",
                .{ installable, err },
            ),
            .refused = true,
        };

        const built = switch (answer) {
            .refused => |text| {
                tty.print(.warn, "chock: {s} was not built\n", .{installable});
                return .{ .text = try gpa.dupe(u8, text), .refused = true };
            },
            .built => |one| one,
        };

        try self.mounts.adopt(built.provided);

        tty.print(.plain, "chock: {s} is built, {d} store paths, {d} mounted in all\n", .{
            installable,
            built.provided.store_paths.len,
            self.mounts.paths.items.len,
        });

        return .{ .text = try builtText(gpa, installable, built), .refused = false };
    }

    const Derivation = union(enum) {
        found: []const u8,
        refused: []u8,
        inputs_missing,
    };

    pub fn fetchInputs(
        self: *NixBuildToolRunner,
        io: std.Io,
        settings: NixBuild,
        gate: chock_nix.fetch.Gate,
        installable: []const u8,
    ) std.mem.Allocator.Error!FlakeInputs {
        const lock_bytes = (try readProjectLock(self.arena, io, settings.workspace_root)) orelse return .{
            .missing = "there is no flake.lock in the workspace, so nothing says where its " ++
                "inputs come from.",
        };

        const wanted = switch (try chock_nix.inputs.wantsOf(self.arena, lock_bytes)) {
            .hosts => |list| list,
            else => &.{},
        };

        tty.print(
            .plain,
            "chock: {s} needs a flake input that is not in the store yet\n",
            .{installable},
        );

        var diag: ?chock_nix.Diagnostic = null;
        defer if (diag) |*one| one.deinit(self.arena);
        var fetch_env = try chock_nix.inputs.fetchEnv(self.arena, self.host_env);
        var host = chock_nix.provision.Host{
            .nix_program = settings.nix_program,
            .env = &fetch_env,
            .diag = &diag,
        };

        const answer = chock_nix.inputs.fetchAll(
            self.arena,
            io,
            host.runner(),
            gate,
            settings.workspace_root,
            lock_bytes,
        ) catch {
            if (diag) |*fault| tty.print(.warn, "chock: {f}\n", .{fault});
            return .{
                .wanted = wanted,
                .missing = "nix could not be run, so the inputs were not fetched.",
            };
        };

        return switch (answer) {
            .fetched => |paths| .{ .store_paths = paths, .wanted = wanted },
            .refused => |why| .{ .wanted = wanted, .missing = why },
        };
    }

    pub fn derivationOf(
        self: *NixBuildToolRunner,
        gpa: std.mem.Allocator,
        io: std.Io,
        settings: NixBuild,
        driver: *chock_nix.backend.Driver,
        expression: []const u8,
        installable: []const u8,
    ) std.mem.Allocator.Error!Derivation {
        var session = chock_nix.eval.Session.init(gpa, .{
            .roots = &.{settings.workspace_root},
            .io = io,
            .store_backend = driver.backend(),
            .store_writes = true,
            .flakes = true,
        }) catch |err| return .{ .refused = try std.fmt.allocPrint(
            gpa,
            "the evaluator could not be started ({t}), so nothing was built.",
            .{err},
        ) };
        defer session.deinit();

        const buffer = try gpa.alloc(u8, chock_core.tools.max_nix_eval_bytes);
        defer gpa.free(buffer);

        const answer = session.answer(buffer, expression) catch |err| {
            if (err == error.FetchIoUnavailable) return .inputs_missing;
            return .{
                .refused = try nixBuildRefusal(gpa, &session, driver, installable, expression, err),
            };
        };

        const drv_path = answer.derivation_path orelse return .{ .refused = try std.fmt.allocPrint(
            gpa,
            "{s} is not a derivation, so there is nothing to build. It evaluated to {s}. Name " ++
                "an attribute that is a package.",
            .{ installable, answer.text },
        ) };

        session.ensureDerivation(drv_path) catch |err| {
            if (err == error.FetchIoUnavailable) return .inputs_missing;
            return .{
                .refused = try nixBuildRefusal(gpa, &session, driver, installable, expression, err),
            };
        };

        return .{ .found = try self.arena.dupe(u8, drv_path) };
    }

    pub fn realiseWithNix(
        self: *NixBuildToolRunner,
        io: std.Io,
        settings: NixBuild,
        driver: *chock_nix.backend.Driver,
        gate: chock_nix.fetch.Gate,
        request: chock_nix.build.Request,
    ) chock_nix.build.Error!chock_nix.build.Answer {
        var run_diag: ?chock_nix.Diagnostic = null;
        defer if (run_diag) |*d| d.deinit(self.arena);
        var host = chock_nix.provision.Host{
            .nix_program = settings.nix_program,
            .env = self.host_env,
            .diag = &run_diag,
        };

        const answer = chock_nix.build.realise(
            self.arena,
            io,
            host.runner(),
            driver,
            gate,
            request,
        ) catch |err| {
            if (run_diag) |*fault| tty.print(.warn, "chock: {f}\n", .{fault});
            return err;
        };

        if (answer == .built) self.rootBuilt(io, settings, request.installable, answer.built);
        return answer;
    }

    pub fn rootBuilt(
        self: *NixBuildToolRunner,
        io: std.Io,
        settings: NixBuild,
        installable: []const u8,
        built: chock_nix.build.Built,
    ) void {
        const nix_store = settings.nix_store_program orelse return;
        const dir = settings.root_dir orelse return;

        const link_prefix = builtRootPrefix(self.arena, dir, self.builds) catch return;
        self.builds += 1;

        var diag: ?chock_nix.Diagnostic = null;
        defer if (diag) |*d| d.deinit(self.arena);
        chock_nix.store.addRoots(
            self.arena,
            io,
            nix_store,
            self.host_env,
            link_prefix,
            built.provided.store_paths,
            &diag,
        ) catch {
            tty.print(
                .warn,
                "chock: {s} could not be held against the garbage collector. A " ++
                    "nix-collect-garbage during this session can break it.\n",
                .{installable},
            );
        };
    }
};

fn isWorkspaceFlake(io: std.Io, workspace_root: []const u8, flake_ref: []const u8) bool {
    if (!std.mem.startsWith(u8, flake_ref, workspace_root)) return false;
    const rest = flake_ref[workspace_root.len..];
    if (rest.len != 0 and rest[0] != '/') return false;
    return chock_nix.inputs.resolvesWithin(io, workspace_root, flake_ref);
}

fn foreignFlakeRefusal(
    gpa: std.mem.Allocator,
    flake_ref: []const u8,
) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(
        gpa,
        "nothing was built: {s} is not the project you are working in, and it would have to be " ++
            "fetched before it could be evaluated. This session fetches no flake but this " ++
            "project's own. Leave \"flake\" out to build an attribute of the project, or add " ++
            "what you need to its flake inputs and ask the user to run it again.",
        .{flake_ref},
    );
}

fn builtText(
    gpa: std.mem.Allocator,
    installable: []const u8,
    built: chock_nix.build.Built,
) std.mem.Allocator.Error![]u8 {
    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(gpa);

    try text.print(gpa, "{s} was built. It produced", .{installable});
    for (built.out_paths) |path| try text.print(gpa, " {s}", .{path});
    try text.appendSlice(gpa, ". Every call after this one can read those paths and run what " ++
        "is in their bin directories, by the program name alone. A background task or a " ++
        "subagent that was already running does not have them, and they are gone at the end " ++
        "of this session.");
    return text.toOwnedSlice(gpa);
}

fn builtRootPrefix(
    arena: std.mem.Allocator,
    dir: []const u8,
    index: usize,
) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(arena, "{s}/{s}-built-{d}", .{
        dir,
        chock_nix.DevShell.root_link_name,
        index,
    });
}

fn nixBuildRefusal(
    gpa: std.mem.Allocator,
    session: *chock_nix.eval.Session,
    driver: *chock_nix.backend.Driver,
    installable: []const u8,
    expression: []const u8,
    err: anyerror,
) std.mem.Allocator.Error![]u8 {
    if (try chock_nix.build.writeRefusal(gpa, installable, err)) |said| return said;

    if (driver.lastError()) |said| return std.fmt.allocPrint(
        gpa,
        "{s} was not built, because evaluating it asked a store for something this session " ++
            "will not do: {s}. Reading the result of one build to work out another, which is " ++
            "what importing a derivation does, is refused here. Build the thing itself.",
        .{ installable, said },
    );

    if (err == error.RestrictedInPureEval) return std.fmt.allocPrint(
        gpa,
        "{s} was not built: evaluating it reads something a pure evaluation may not, such as " ++
            "a path outside the workspace, the environment, or a flake input that is not " ++
            "already on this machine. Build an attribute of the project you are working in.",
        .{installable},
    );

    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(gpa);
    try text.print(gpa, "{s} was not built, because it did not evaluate ({t}).", .{ installable, err });

    var said: std.Io.Writer.Allocating = .init(gpa);
    defer said.deinit();
    session.writeDiagnostics(&said.writer, expression) catch {};
    if (said.written().len != 0) try text.print(gpa, "\n{s}", .{said.written()});
    return text.toOwnedSlice(gpa);
}

const nix_build_is_off = "nothing was built: this session cannot build with Nix, because there " ++
    "is no nix on this machine. Do the work with what the toolchain already has.";

test "a program taken into the toolchain is mounted by the next tool call, and not by the one before" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();
    try tool_env.put("PATH", "/nix/store/aaa-coreutils/bin");

    var context = chock_core.tools.Context{ .store_paths = &.{"/nix/store/aaa-coreutils"} };
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var mounts = SessionMounts{
        .arena = arena_state.allocator(),
        .context = &context,
        .tool_env = &tool_env,
    };
    var provisioning = ProvisionToolRunner{
        .inner = recorder.runner(),
        .settings = null,
        .arena = arena_state.allocator(),
        .host_env = &tool_env,
        .environ = .empty,
        .mounts = &mounts,
    };
    try mounts.start(context.store_paths);
    const runner = provisioning.runner();

    const call = chock_proto.event.ToolCall{
        .call_id = "c1",
        .tool = "run_command",
        .arguments = "{\"argv\":[\"rg\"]}",
    };

    const before = try runner.dispatch(gpa, std.testing.io, call, "");
    gpa.free(before.call_id);
    gpa.free(before.output);
    try std.testing.expectEqual(@as(usize, 1), recorder.last_store_paths.len);
    try std.testing.expectEqualStrings("/nix/store/aaa-coreutils/bin", recorder.last_path);

    const store_paths = [_][]const u8{
        "/nix/store/bbb-ripgrep",
        "/nix/store/ccc-pcre2",
    };
    const bin_dirs = [_][]const u8{"/nix/store/bbb-ripgrep/bin"};
    try provisioning.adopt("ripgrep", .{
        .program = "ripgrep",
        .installable = "nixpkgs#ripgrep",
        .bin_dirs = &bin_dirs,
        .store_paths = &store_paths,
    });

    const after = try runner.dispatch(gpa, std.testing.io, call, "");
    gpa.free(after.call_id);
    gpa.free(after.output);
    try std.testing.expectEqual(@as(usize, 3), recorder.last_store_paths.len);
    try std.testing.expectEqualStrings("/nix/store/aaa-coreutils", recorder.last_store_paths[0]);
    try std.testing.expectEqualStrings("/nix/store/ccc-pcre2", recorder.last_store_paths[2]);
    try std.testing.expectEqualStrings(
        "/nix/store/bbb-ripgrep/bin:/nix/store/aaa-coreutils/bin",
        recorder.last_path,
    );

    try std.testing.expectEqual(@as(usize, 2), recorder.calls);
}

test "what a build produced is mounted by the next tool call, and not by the one before" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();
    try tool_env.put("PATH", "/nix/store/aaa-devshell/bin");

    var context = chock_core.tools.Context{ .store_paths = &.{"/nix/store/aaa-devshell"} };
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var mounts = SessionMounts{
        .arena = arena_state.allocator(),
        .context = &context,
        .tool_env = &tool_env,
    };
    try mounts.start(context.store_paths);

    var nix_build = NixBuildToolRunner{
        .inner = recorder.runner(),
        .settings = null,
        .arena = arena_state.allocator(),
        .host_env = &tool_env,
        .environ = .empty,
        .mounts = &mounts,
    };
    var provisioning = ProvisionToolRunner{
        .inner = nix_build.runner(),
        .settings = null,
        .arena = arena_state.allocator(),
        .host_env = &tool_env,
        .environ = .empty,
        .mounts = &mounts,
    };
    const runner = provisioning.runner();

    const call = chock_proto.event.ToolCall{
        .call_id = "c1",
        .tool = "run_command",
        .arguments = "{\"argv\":[\"myproject\"]}",
    };

    const before = try runner.dispatch(gpa, std.testing.io, call, "");
    gpa.free(before.call_id);
    gpa.free(before.output);
    try std.testing.expectEqual(@as(usize, 1), recorder.last_store_paths.len);

    const closure = [_][]const u8{ "/nix/store/aaa-devshell", "/nix/store/bbb-myproject" };
    try mounts.adopt(.{
        .program = "/work#packages.x86_64-linux.default",
        .installable = "/work#packages.x86_64-linux.default",
        .bin_dirs = &.{"/nix/store/bbb-myproject/bin"},
        .store_paths = &closure,
    });

    const after = try runner.dispatch(gpa, std.testing.io, call, "");
    gpa.free(after.call_id);
    gpa.free(after.output);

    try std.testing.expectEqual(@as(usize, 2), recorder.last_store_paths.len);
    try std.testing.expectEqualStrings("/nix/store/bbb-myproject", recorder.last_store_paths[1]);
    try std.testing.expectEqualStrings(
        "/nix/store/bbb-myproject/bin:/nix/store/aaa-devshell/bin",
        recorder.last_path,
    );
    try std.testing.expectEqual(@as(usize, 2), recorder.calls);
}

test "nix_build builds this project and refuses a flake reference that is not it" {
    const gpa = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "work/sub");
    try tmp.dir.createDirPath(std.testing.io, "workspace");
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const base = buffer[0..try tmp.dir.realPath(std.testing.io, &buffer)];
    const work = try std.fs.path.join(gpa, &.{ base, "work" });
    defer gpa.free(work);
    const sub = try std.fs.path.join(gpa, &.{ base, "work", "sub" });
    defer gpa.free(sub);
    const sibling = try std.fs.path.join(gpa, &.{ base, "workspace" });
    defer gpa.free(sibling);
    const climbs = try std.fs.path.join(gpa, &.{ base, "work", "..", "workspace" });
    defer gpa.free(climbs);

    try std.testing.expect(isWorkspaceFlake(std.testing.io, work, work));
    try std.testing.expect(isWorkspaceFlake(std.testing.io, work, sub));
    try std.testing.expect(!isWorkspaceFlake(std.testing.io, work, sibling));
    try std.testing.expect(!isWorkspaceFlake(std.testing.io, work, climbs));
    try std.testing.expect(!isWorkspaceFlake(std.testing.io, work, "github:NixOS/nixpkgs"));

    const said = try foreignFlakeRefusal(gpa, "github:NixOS/nixpkgs");
    defer gpa.free(said);
    try std.testing.expect(std.mem.indexOf(u8, said, "github:NixOS/nixpkgs") != null);
}

test "a program out of a build asks under exec.nix.store, and the dev shell's own still asks under exec.devshell" {
    const startup_closure = [_][]const u8{"/nix/store/aaa-devshell"};

    var buffer: [chock_core.tools.Tool.max_action_bytes]u8 = undefined;
    try std.testing.expectEqualStrings(
        "exec.devshell.aaa-devshell.bin.zig",
        chock_core.tools.Tool.run_command.actionInto(
            &buffer,
            "/nix/store/aaa-devshell/bin/zig",
            "",
            &startup_closure,
        ).?,
    );

    var built_buffer: [chock_core.tools.Tool.max_action_bytes]u8 = undefined;
    try std.testing.expectEqualStrings(
        "exec.nix.store.bbb-myproject.bin.myproject",
        chock_core.tools.Tool.run_command.actionInto(
            &built_buffer,
            "/nix/store/bbb-myproject/bin/myproject",
            "",
            &startup_closure,
        ).?,
    );
}

test "a session that cannot provision refuses the call and names no package manager as a way out" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();

    var context = chock_core.tools.Context{};
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var mounts = SessionMounts{
        .arena = arena_state.allocator(),
        .context = &context,
        .tool_env = &tool_env,
    };
    var provisioning = ProvisionToolRunner{
        .inner = recorder.runner(),
        .settings = null,
        .arena = arena_state.allocator(),
        .host_env = &tool_env,
        .environ = .empty,
        .mounts = &mounts,
    };

    const result = try provisioning.runner().dispatch(gpa, std.testing.io, .{
        .call_id = "c1",
        .tool = "provide_tool",
        .arguments = "{\"program\":\"ripgrep\"}",
    }, "");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try std.testing.expect(result.is_error);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "cannot add one") != null);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "apt") != null);
    try std.testing.expectEqual(@as(usize, 0), recorder.calls);
}

test "asking twice for the same program builds nothing the second time" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();
    try tool_env.put("PATH", "/nix/store/aaa/bin");

    var context = chock_core.tools.Context{};
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var mounts = SessionMounts{
        .arena = arena_state.allocator(),
        .context = &context,
        .tool_env = &tool_env,
    };
    var provisioning = ProvisionToolRunner{
        .inner = recorder.runner(),
        .settings = .{
            .nix_program = "/nowhere/nix",
            .nix_store_program = null,
            .registry = "nixpkgs",
            .root_dir = null,
        },
        .arena = arena_state.allocator(),
        .host_env = &tool_env,
        .environ = .empty,
        .mounts = &mounts,
    };
    try provisioning.adopt("ripgrep", .{
        .program = "ripgrep",
        .installable = "nixpkgs#ripgrep",
        .bin_dirs = &.{},
        .store_paths = &.{},
    });

    const result = try provisioning.runner().dispatch(gpa, std.testing.io, .{
        .call_id = "c1",
        .tool = "provide_tool",
        .arguments = "{\"program\":\"ripgrep\"}",
    }, "");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try std.testing.expect(!result.is_error);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "already in this session") != null);
}

test "the policy key is the broker's own nix.build, and a project that said nothing cannot provision" {
    try std.testing.expectEqualStrings("nix.build", provision_action);

    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const empty = try chock_policy.table.Table.parse(arena, ".{}", null);
    defer chock_policy.table.Table.destroy(arena, empty);
    try std.testing.expectEqual(
        chock_policy.table.Decision.ask,
        try provisionDecision(arena, empty, &.{}, "main", "a-model"),
    );

    const allowed = try chock_policy.table.Table.parse(arena,
        \\.{ .policy = .{ .rules = .{
        \\    .{ .action = "nix.build", .decision = .allow },
        \\} } }
    , null);
    defer chock_policy.table.Table.destroy(arena, allowed);
    try std.testing.expectEqual(
        chock_policy.table.Decision.allow,
        try provisionDecision(arena, allowed, &.{}, "main", "a-model"),
    );

    const child_only = try chock_policy.table.Table.parse(arena,
        \\.{ .policy = .{ .rules = .{
        \\    .{ .agent_kind = "reviewer", .action = "nix.build", .decision = .allow },
        \\    .{ .agent_kind = "main", .action = "nix.build", .decision = .deny },
        \\} } }
    , null);
    defer chock_policy.table.Table.destroy(arena, child_only);
    const chain = [_]chock_proto.event.SpawnLink{.{ .agent_kind = "main", .reason = "review it" }};
    try std.testing.expectEqual(
        chock_policy.table.Decision.deny,
        try provisionDecision(arena, child_only, &chain, "reviewer", "a-model"),
    );
}

test "a provisioned closure that overlaps the dev shell's is mounted once and not twice" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    var tool_env = std.process.Environ.Map.init(gpa);
    defer tool_env.deinit();

    var context = chock_core.tools.Context{};
    var recorder = RecordingToolRunner{ .context = &context, .tool_env = &tool_env };

    var mounts = SessionMounts{
        .arena = arena_state.allocator(),
        .context = &context,
        .tool_env = &tool_env,
    };
    var provisioning = ProvisionToolRunner{
        .inner = recorder.runner(),
        .settings = null,
        .arena = arena_state.allocator(),
        .host_env = &tool_env,
        .environ = .empty,
        .mounts = &mounts,
    };

    const dev_shell = [_][]const u8{
        "/nix/store/aaa-glibc",
        "/nix/store/bbb-zig",
    };
    try mounts.start(&dev_shell);

    const closure = [_][]const u8{
        "/nix/store/aaa-glibc",
        "/nix/store/ccc-ripgrep",
    };
    try provisioning.adopt("ripgrep", .{
        .program = "ripgrep",
        .installable = "nixpkgs#ripgrep",
        .bin_dirs = &.{},
        .store_paths = &closure,
    });

    try std.testing.expectEqual(@as(usize, 3), context.store_paths.len);
    var glibc: usize = 0;
    for (context.store_paths) |path| {
        if (std.mem.eql(u8, path, "/nix/store/aaa-glibc")) glibc += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), glibc);

    const second = [_][]const u8{ "/nix/store/aaa-glibc", "/nix/store/ddd-fd" };
    try provisioning.adopt("fd", .{
        .program = "fd",
        .installable = "nixpkgs#fd",
        .bin_dirs = &.{},
        .store_paths = &second,
    });
    try std.testing.expectEqual(@as(usize, 4), context.store_paths.len);
}

test "two provisioned programs get two sets of garbage collector roots, and the dev shell releases both" {
    const gpa = std.testing.allocator;

    const first = try providedRootPrefix(gpa, "/state/dev-shell/proj", "ripgrep");
    defer gpa.free(first);
    const second = try providedRootPrefix(gpa, "/state/dev-shell/proj", "fd");
    defer gpa.free(second);
    try std.testing.expect(!std.mem.eql(u8, first, second));

    const leaf = std.fs.path.basename(first);
    try std.testing.expect(std.mem.startsWith(u8, leaf, chock_nix.DevShell.root_link_name));
    try std.testing.expectEqualStrings("gcroot-provided-ripgrep", leaf);
}

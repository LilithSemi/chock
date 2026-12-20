//! The nix_build tool and what a session provisions with it. A build runs in
//! three sandboxes of its own, against a Nix store the session owns, asks no
//! daemon of the host for anything, and what it produced is mounted by the
//! next tool call.

const std = @import("std");
const builtin = @import("builtin");
const chock_broker = @import("chock-broker");
const chock_core = @import("chock-core");
const chock_net = @import("chock-net");
const chock_nix = @import("chock-nix");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const palisade = @import("palisade");
const subagent = chock_core.subagent;

const tty = @import("../tty.zig");
const run = @import("../run.zig");
const Options = run.Options;
const StartError = run.StartError;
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

    const exe = ownExePath(arena, io) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            tty.print(.err, "chock run: the package evaluator could not start ({t}).\n", .{err});
            return error.Reported;
        },
    };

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

        const target = try chock_nix.provision.installableFor(arena, request.registry, request.program);
        const recipe = evaluatePackageChild(arena, io, env, exe, target, .startup) catch |err| {
            tty.print(.err, "chock run: {s} could not be evaluated ({t}).\n", .{ target, err });
            return error.Reported;
        };
        const parsed = switch (recipe) {
            .recipe => |value| value,
            .refused => |reason| {
                tty.print(.err, "chock run: {s} could not be evaluated. {s}\n", .{ target, reason });
                return error.Reported;
            },
        };
        var host = chock_nix.provision.Host{ .env = env };
        const answer = chock_nix.provision.realizePackage(arena, io, host.runner(), env, request, target, parsed) catch |err| {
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

        rootNamedPackage(arena, io, env, root_dir, provided);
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
    const request: chock_nix.provision.Request = if (std.mem.indexOfScalar(u8, installable, '#')) |at| .{
        .program = installable[at + 1 ..],
        .registry = installable[0..at],
        .provenance = wanted,
    } else .{
        .program = installable,
        .provenance = wanted,
    };
    if (request.registry.len == 0) return null;
    chock_nix.provision.checkName(request.program) catch return null;
    return request;
}

/// Hold the built paths against the garbage collector, the way a provisioned
/// program is held. A session whose toolchain is collected under it fails every
/// call after that.
fn rootNamedPackage(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    root_dir: ?[]const u8,
    provided: chock_nix.provision.Provided,
) void {
    const dir = root_dir orelse return;

    var diag: ?chock_nix.Diagnostic = null;
    const prefix = providedRootPrefix(arena, dir, provided.program) catch return;
    chock_nix.store.addRoots(
        arena,
        io,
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

const EvaluatedPackage = union(enum) {
    recipe: chock_nix.provision.Recipe,
    refused: []const u8,
};

fn evaluatePackageChild(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    exe: []const u8,
    installable: []const u8,
    lookup: chock_nix.provision.PackageLookup,
) chock_nix.provision.Error!EvaluatedPackage {
    const mode = switch (lookup) {
        .offline => "--package",
        .startup => "--startup-package",
    };
    var evaluated = chock_nix.proc.run(arena, io, .{
        .argv = &.{ exe, "derive", mode, installable },
        .env = env,
        .max_output_bytes = 64 * 1024,
        .timeout_ns = chock_nix.provision.default_timeout_ns,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.TimedOut => return error.RunnerTimedOut,
        else => return error.RunnerFailed,
    };
    defer evaluated.deinit(arena);
    if (!evaluated.succeeded()) return .{
        .refused = try arena.dupe(u8, chock_nix.provision.lastLine(evaluated.stderr)),
    };
    const parsed = std.json.parseFromSliceLeaky(chock_nix.provision.Recipe, arena, evaluated.stdout, .{
        .allocate = .alloc_always,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.RunnerFailed,
    };
    return .{ .recipe = parsed };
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
    if (dev_shell_dir == null) {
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

/// Why a build cannot run on this machine, and null where it can. A session's
/// store is a bind mount, and the sandbox nix gives a builder is a user
/// namespace. Darwin has neither, so a build there has no store of its own and
/// no inner sandbox. The microvm driver answers with a linux guest, which has
/// both.
fn platformRefusal(
    gpa: std.mem.Allocator,
    driver: chock_policy.sandbox.Driver,
    os: std.Target.Os.Tag,
) std.mem.Allocator.Error!?[]u8 {
    if (driver == .microvm) return null;
    if (os != .macos) return null;
    return try gpa.dupe(
        u8,
        "nix_build is refused: a build needs a store of its own, which is a bind mount, " ++
            "and the sandbox nix gives a builder, which is a user namespace. macos has " ++
            "neither. Set the sandbox driver to microVM, which gives a linux guest where " ++
            "both work. Tell the user, and do the rest of the work without a nix build.",
    );
}

test "darwin refuses a build unless the guest is the driver" {
    const gpa = testing.allocator;
    const answer = try platformRefusal(gpa, .native, .macos);
    defer gpa.free(answer.?);
    try testing.expect(std.mem.indexOf(u8, answer.?, "microVM") != null);
    try testing.expect(std.mem.indexOf(u8, answer.?, "bind mount") != null);

    // The guest is a real Linux kernel, so the whole design applies there.
    try testing.expectEqual(@as(?[]const u8, null), try platformRefusal(gpa, .microvm, .macos));
    try testing.expectEqual(@as(?[]const u8, null), try platformRefusal(gpa, .native, .linux));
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
    nix_builder: ?*NixBuildToolRunner = null,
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

        const answer = try self.provide(gpa, io, call);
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
        io: std.Io,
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

        const installable = switch (resolved) {
            .refused => |text| {
                tty.print(.warn, "chock: {s} was not provisioned\n", .{program});
                return .{ .text = try gpa.dupe(u8, text), .refused = true };
            },
            .provided => |provided| adopted: {
                try self.adopt(program, provided);
                break :adopted provided.installable;
            },
            .unrealized => |pending| adopted: {
                const builder = self.nix_builder orelse return .{
                    .text = try gpa.dupe(u8, "This package requires a build, and the session has no isolated Nix worker."),
                    .refused = true,
                };
                const built = try builder.buildProvision(gpa, io, call, pending, settings.provenance);
                if (built.refused) return .{ .text = built.text, .refused = true };
                gpa.free(built.text);
                try self.already.append(self.arena, try self.arena.dupe(u8, program));
                break :adopted pending.installable;
            },
        };

        return .{
            .text = try std.fmt.allocPrint(
                gpa,
                "{s} is now in this session's toolchain, from {s}. Every call after this one can " ++
                    "run it. A background task or a subagent that was already running does not " ++
                    "have it, and it is gone at the end of this session: to keep it, tell the " ++
                    "user to add it to flake.nix.",
                .{ program, installable },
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

    const PendingProvision = struct {
        installable: []const u8,
        recipe: chock_nix.provision.PreparedPackage,
    };

    const Resolution = union(enum) {
        provided: chock_nix.provision.Provided,
        refused: []const u8,
        unrealized: PendingProvision,
    };

    pub fn resolveWithNix(
        self: *ProvisionToolRunner,
        settings: Provisioning,
        program: []const u8,
    ) chock_nix.provision.Error!Resolution {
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
        const request: chock_nix.provision.Request = .{
            .program = program,
            .registry = settings.registry,
            .provenance = settings.provenance,
        };
        chock_nix.provision.checkName(program) catch return .{
            .refused = "Send the package name alone, such as ripgrep.",
        };
        const installable = try chock_nix.provision.installableFor(self.arena, settings.registry, program);
        chock_nix.store.requireUnixDaemon(self.host_env) catch return .{
            .refused = "Package provisioning requires a Unix-domain Nix daemon socket.",
        };
        const exe = ownExePath(self.arena, io) catch return error.RunnerFailed;
        const program_path = if (self.nix_builder) |builder|
            if (builder.settings) |config| config.own_program else exe
        else
            exe;
        const evaluated = try evaluatePackageChild(self.arena, io, self.host_env, program_path, installable, .offline);
        const parsed = switch (evaluated) {
            .recipe => |value| value,
            .refused => |why| return .{
                .refused = try std.fmt.allocPrint(self.arena, "{s} is unavailable for offline evaluation. {s}", .{ installable, why }),
            },
        };
        const recipe = chock_nix.provision.inspectPackage(self.arena, io, self.host_env, parsed) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.RunnerFailed,
        } orelse return .{ .refused = "This package has no selected store outputs." };
        const cached = recipe.cached orelse return .{ .unrealized = .{ .installable = installable, .recipe = recipe } };
        return switch (try chock_nix.provision.providedFromOutputs(self.arena, io, host.runner(), request, installable, cached)) {
            .refused => |said| .{ .refused = said },
            .provided => |provided| result: {
                self.rootProvided(io, settings, program, provided);
                break :result .{ .provided = provided };
            },
        };
    }

    pub fn rootProvided(
        self: *ProvisionToolRunner,
        io: std.Io,
        settings: Provisioning,
        program: []const u8,
        provided: chock_nix.provision.Provided,
    ) void {
        const dir = settings.root_dir orelse return;

        const link_prefix = providedRootPrefix(self.arena, dir, program) catch return;
        var diag: ?chock_nix.Diagnostic = null;
        defer if (diag) |*d| d.deinit(self.arena);
        chock_nix.store.addRoots(
            self.arena,
            io,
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
    /// Each path bound from one place at another name, which is what a build's
    /// own output needs: it lives in the session's store and everything linked
    /// against it looks for it under `/nix/store`.
    mapped: std.ArrayList(chock_core.tools.ToolchainMount) = .empty,
    mapped_targets: std.StringHashMapUnmanaged(void) = .empty,
    /// Whether what the session started with has been taken in. The dev shell
    /// and the skills travel the same field, so losing them would unmount both.
    kept_start: bool = false,

    /// Takes in what a build produced: each output and its runtime closure, by
    /// the channel that can carry it, and each output's bin directory on the
    /// tool PATH.
    pub fn adoptBuilt(
        self: *SessionMounts,
        mapped: []const chock_core.tools.ToolchainMount,
        host_paths: []const []const u8,
        bin_dirs: []const []const u8,
    ) std.mem.Allocator.Error!void {
        if (!self.kept_start) {
            for (self.context.read_only_mounts) |one| try self.mapMount(one);
            self.kept_start = true;
        }
        for (mapped) |one| try self.mapMount(one);
        for (host_paths) |one| try self.mount(one);

        self.context.read_only_mounts = self.mapped.items;
        self.context.store_paths = self.paths.items;
        try self.extendPath(bin_dirs);
    }

    fn mapMount(
        self: *SessionMounts,
        one: chock_core.tools.ToolchainMount,
    ) std.mem.Allocator.Error!void {
        const entry = try self.mapped_targets.getOrPut(self.arena, one.target);
        if (entry.found_existing) return;
        entry.key_ptr.* = one.target;
        try self.mapped.append(self.arena, one);
    }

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
    /// The same binary under another name, so it is the one beside nix and
    /// never whatever a PATH search finds.
    /// Chock's own program, which the eval phase runs. It is found once here,
    /// beside the other two, because executable discovery in a test binary
    /// returns the test runner's path.
    own_program: []const u8,
    root_dir: ?[]const u8,
    /// The store this session builds in, which is `/nix` inside a phase.
    layout: chock_nix.ephemeral.Layout,
    /// Which sandbox a tool call gets. A build needs a linux kernel, so this is
    /// what says whether macos has one.
    sandbox_driver: chock_policy.sandbox.Driver,
    inputs: FlakeInputs,
};

pub fn nixBuildFor(
    arena: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    dev_shell_dir: ?[]const u8,
    workspace_root: []const u8,
    session_dir: []const u8,
    caps: chock_policy.nix.Resolved,
    sandbox_driver: chock_policy.sandbox.Driver,
    inputs: FlakeInputs,
) std.mem.Allocator.Error!?NixBuild {
    const found = (try resolveOptionalProgram(arena, io, env, "nix")) orelse {
        tty.detail("chock: nix_build is off, because nix is not on this machine's PATH\n", .{});
        return null;
    };
    // The path nix really lives at. A profile names it through a symbolic
    // link, which a bind refuses, and the real path is a store path, which is
    // what puts nix's own closure inside a phase.
    const nix_program = try realProgram(arena, io, found);
    const own_program = ownExePath(arena, io) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            tty.detail(
                "chock: nix_build is off, because chock could not read its own executable path ({t})\n",
                .{err},
            );
            return null;
        },
    };
    return .{
        .workspace_root = workspace_root,
        .caps = caps,
        .nix_program = nix_program,
        .own_program = own_program,
        .root_dir = dev_shell_dir,
        .layout = try chock_nix.ephemeral.layoutFor(arena, session_dir),
        .sandbox_driver = sandbox_driver,
        .inputs = inputs,
    };
}

/// Where a program really is. A path that cannot be read answers with itself,
/// because a program that is not there is the missing nix case and not this
/// one.
fn realProgram(
    arena: std.mem.Allocator,
    io: std.Io,
    program: []const u8,
) std.mem.Allocator.Error![]const u8 {
    return std.Io.Dir.cwd().realPathFileAlloc(io, program, arena) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => program,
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

/// The local session's store daemon. Its socket is mounted only in this
/// sandbox and held by the supervisor for queries.
pub const StoreDaemon = struct {
    directory: []const u8 = "",
    socket_dir: ?std.Io.Dir = null,
    quiet: ?std.Io.File = null,
    socket: []const u8 = "",
    handle: palisade.Sandbox.Handle = .{},
    done: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,
    call: chock_net.Call = undefined,
    argv: [2][]const u8 = undefined,
    driver: chock_net.Driver = undefined,

    const inside_directory = "/run/chock-nix";
    const socket_name = "socket";

    pub fn start(self: *StoreDaemon, runner: *NixBuildToolRunner, io: std.Io) !void {
        const settings = runner.settings orelse return;
        const driver = chock_core.tools.driverNow();
        // A native supervisor can open its sandbox's filesystem socket.
        if (builtin.os.tag != .linux or driver != .native) return;

        try settings.layout.create(io);
        const arena = runner.arena;
        const cwd = std.Io.Dir.cwd();
        var nonce: [8]u8 = undefined;
        io.random(&nonce);
        const directory = try std.fmt.allocPrint(arena, "{s}/nix-query-{x}", .{ settings.layout.session, &nonce });
        try cwd.createDir(io, directory, .fromMode(0o700));
        self.directory = directory;
        errdefer self.deinit(io);

        const root = try std.fs.path.join(arena, &.{ directory, "root" });
        const socket_dir = try std.fs.path.join(arena, &.{ directory, "socket-dir" });
        try cwd.createDir(io, root, .default_dir);
        try cwd.createDir(io, socket_dir, .fromMode(0o700));
        self.socket_dir = try cwd.openDir(io, socket_dir, .{});
        // A session's absolute path can exceed sockaddr_un's path limit.
        self.socket = try std.fmt.allocPrint(arena, "/proc/self/fd/{d}/" ++ socket_name, .{self.socket_dir.?.handle});

        var base = runner.session_call;
        base.links = .{};
        base.reports = .{};
        base.config.root = root;
        base.config.cwd = "/";
        base.config.network = .none;
        base.config.mounts = &.{.{ .bind = .{ .source = socket_dir, .target = inside_directory, .read_only = false } }};
        base.config.rules = &.{.{ .path = inside_directory, .access = palisade.linux.landlock.AccessFs.read_write }};
        base.config.scratch = &.{};
        base.config.substitutions = &.{};
        base.config.owned_directories = &.{};
        base.config.channels = &.{};
        base.config.helpers = &.{};
        // The daemon shares the supervisor lifetime, including protocol sessions.
        self.quiet = try std.Io.Dir.openFileAbsolute(io, "/dev/null", .{ .mode = .read_write });
        base.config.stdin_fd = self.quiet.?.handle;
        base.config.stdout_fd = self.quiet.?.handle;
        base.config.stderr_fd = self.quiet.?.handle;
        base.config.env = &.{
            "HOME=/tmp",
            "NIX_REMOTE=local",
            "NIX_STATE_DIR=" ++ chock_nix.ephemeral.state_inside,
            "NIX_DAEMON_SOCKET_PATH=" ++ inside_directory ++ "/" ++ socket_name,
            "NIX_CONFIG=sandbox = true\nsandbox-fallback = false\nmax-jobs = 0\nbuilders =\nsubstituters =\n",
        };

        const roots = try chock_nix.store.pathsIn(arena, io, &.{settings.nix_program});
        const closure = try chock_nix.store.closureOf(arena, io, runner.host_env, chock_nix.store.default_prefix, roots, null);
        self.call = try chock_nix.ephemeral.mountsFor(
            arena,
            io,
            try withOwnPrograms(arena, io, try essentialsOn(arena, base, .eval), &.{settings.nix_program}),
            settings.layout,
            closure,
        );
        self.argv = .{ settings.nix_program, "daemon" };
        self.driver = driver;
        self.thread = try std.Thread.spawn(.{}, serve, .{self});

        const clock = std.Io.Clock.awake;
        const deadline = std.Io.Clock.Timestamp.now(io, clock).addDuration(.{ .raw = .fromSeconds(5), .clock = clock });
        while (!self.done.load(.acquire)) {
            if (self.socket_dir.?.statFile(io, socket_name, .{ .follow_symlinks = false })) |stat| {
                if (stat.kind == .unix_domain_socket) return;
            } else |_| {}
            if (std.Io.Clock.Timestamp.now(io, clock).compare(.gte, deadline)) return error.NixDaemonDidNotStart;
            try std.Io.sleep(io, .fromMilliseconds(20), clock);
        }
        return error.NixDaemonDidNotStart;
    }

    fn serve(self: *StoreDaemon) void {
        defer self.done.store(true, .release);
        _ = self.driver.spawn(std.heap.page_allocator, self.call, &self.argv, .{ .handle = &self.handle }) catch return;
    }

    pub fn deinit(self: *StoreDaemon, io: std.Io) void {
        const previous = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(previous);
        if (self.thread) |thread| {
            while (self.handle.pid() == null and !self.done.load(.acquire))
                std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            if (!self.done.load(.acquire)) self.handle.signal(9) catch {};
            thread.join();
            self.handle.close();
        }
        if (self.quiet) |file| file.close(io);
        if (self.socket_dir) |dir| dir.close(io);
        if (self.directory.len != 0) std.Io.Dir.cwd().deleteTree(io, self.directory) catch {};
        self.* = .{};
    }
};

pub const NixBuildToolRunner = struct {
    inner: chock_core.Loop.ToolRunner,
    settings: ?NixBuild,
    arena: std.mem.Allocator,
    host_env: *const std.process.Environ.Map,
    environ: std.process.Environ,
    mounts: *SessionMounts,
    /// The call every tool of this session runs under. Each phase is derived
    /// from it, so a phase can hold less than the session does and never more.
    session_call: chock_net.Call,
    internal_proxy: ?[]const u8 = null,
    store_daemon_socket: ?[]const u8 = null,
    build_network: ?chock_core.tools.NetSeam = null,
    asker: ?chock_core.arbiter.Asker = null,
    rule: ?NixFetchGate.Rule = null,
    /// The host's own nix, as the registration of the closure reaches it. A
    /// test gives its own here.
    host_runner: ?chock_nix.provision.Runner = null,
    /// What runs one phase. A test gives its own here, with the state it
    /// records into under `run_phase_ptr`.
    run_phase: RunPhase = spawnPhase,
    run_phase_ptr: ?*anyopaque = null,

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

    /// What one `nix_build` call answered. Public for `test/nix/ephemeral.zig`,
    /// which drives `build` with a real nix.
    pub const Answer = struct { text: []u8, refused: bool };

    pub fn build(
        self: *NixBuildToolRunner,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
    ) std.mem.Allocator.Error!Answer {
        var settings = self.settings orelse return .{
            .text = try gpa.dupe(u8, nix_build_is_off),
            .refused = true,
        };

        if (try platformRefusal(gpa, settings.sandbox_driver, builtin.os.tag)) |said| return .{
            .text = said,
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
        // The host worktree is mounted at the sandbox cwd, which is the
        // only name the offline evaluator can read.
        const visible_flake = try std.mem.concat(self.arena, u8, &.{
            self.session_call.config.cwd,
            flake_ref[settings.workspace_root.len..],
        });
        const expression = try chock_nix.build.expressionFor(self.arena, visible_flake, attr_path);

        settings.layout.create(io) catch return .{
            .text = try layoutRefusal(gpa, installable, settings.layout),
            .refused = true,
        };

        var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{ .environ = self.environ });
        defer threaded.deinit();
        const host_io = threaded.io();

        var host_diag: ?chock_nix.Diagnostic = null;
        defer if (host_diag) |*one| one.deinit(self.arena);
        var host = chock_nix.provision.Host{
            .nix_program = settings.nix_program,
            .env = self.host_env,
            .diag = &host_diag,
        };
        const host_nix = self.host_runner orelse host.runner();

        // The evaluation runs in a phase of its own and writes the derivation
        // into the session's store at the path it computed, so Chock's own
        // program has to be inside that phase to run.
        const own_exe = settings.own_program;

        // A fetch the build itself makes is asked about by the broker at the
        // connect, which names the host being dialed. Only the inputs of the
        // project's lock are gated here.
        var input_gate = NixFetchGate{
            .gpa = gpa,
            .io = host_io,
            .asker = self.asker,
            .installable = installable,
            .call = call,
            .kind = .flake_input,
            .rule = self.rule,
        };

        // Stage the host closure alongside the evaluator's records so the
        // worker can register the references together.
        var closure = try self.closureFor(host_io, settings, own_exe);
        self.transferRegistration(host_io, host_nix, settings.layout, closure) catch |err| {
            if (host_diag) |*fault| tty.print(.warn, "chock: {f}\n", .{fault});
            return .{ .text = try registrationRefusal(gpa, installable, err), .refused = true };
        };

        const drv_path = switch (try self.derivationOf(
            gpa,
            io,
            settings,
            .{ .call = call, .closure = closure, .own_exe = own_exe },
            expression,
            installable,
        )) {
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

                settings.inputs = now;
                if (self.settings) |*one| one.inputs = now;

                // The fetched inputs are closure paths of their own now, so
                // the session's database takes them before the second try.
                closure = try self.closureFor(host_io, settings, own_exe);
                self.transferRegistration(host_io, host_nix, settings.layout, closure) catch |err| {
                    if (host_diag) |*fault| tty.print(.warn, "chock: {f}\n", .{fault});
                    return .{
                        .text = try registrationRefusal(gpa, installable, err),
                        .refused = true,
                    };
                };

                break :blk switch (try self.derivationOf(
                    gpa,
                    io,
                    settings,
                    .{ .call = call, .closure = closure, .own_exe = own_exe },
                    expression,
                    installable,
                )) {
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

        const realized = try self.realizeInPhases(gpa, io, call, settings, installable, drv_path, &.{}, closure, true);
        const realization_path = switch (realized) {
            .receipt => |path| path,
            .refused => |text| return .{ .text = text, .refused = true },
        };
        const out_paths: []const []const u8 = self.adoptOutputs(
            io,
            host_io,
            settings,
            realization_path,
            .{},
        ) catch |err| outputs: {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            if (host_diag) |*fault| tty.print(.warn, "chock: {f}\n", .{fault});
            tty.print(
                .warn,
                "chock: what {s} produced could not be read out of this session's own store " ++
                    "({t}), so no tool call after this one can run it\n",
                .{ installable, err },
            );
            break :outputs &.{};
        };
        tty.print(.plain, "chock: {s} is built, {d} store paths\n", .{ installable, out_paths.len });

        return .{ .text = try builtText(gpa, installable, out_paths), .refused = false };
    }

    const PhaseRealization = union(enum) {
        receipt: []const u8,
        refused: []u8,
    };

    fn realizeInPhases(
        self: *NixBuildToolRunner,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        settings: NixBuild,
        installable: []const u8,
        drv_path: []const u8,
        output_names: []const []const u8,
        closure: []const []const u8,
        workspace_visible: bool,
    ) std.mem.Allocator.Error!PhaseRealization {
        // The eval phase writes the derivation and every source tree it
        // ingested, so the bound is read before a build phase runs as well as
        // after each one.
        if (try overStoreBound(gpa, io, settings, installable)) |text| {
            return .{ .refused = text };
        }

        tty.print(.plain, "chock: building {s} with nix, which can take some time\n", .{installable});

        const own_exe = settings.own_program;
        const argv = try std.mem.concat(self.arena, []const u8, &.{
            &.{ own_exe, "derive", "--realize", settings.nix_program, drv_path },
            output_names,
        });
        const realization_path = try std.fs.path.join(
            self.arena,
            &.{ settings.layout.root, chock_nix.build.realization_name },
        );
        std.Io.Dir.deleteFileAbsolute(io, realization_path) catch |err| switch (err) {
            error.FileNotFound => {},
            else => return .{ .refused = try layoutRefusal(gpa, installable, settings.layout) },
        };

        for ([_]chock_nix.ephemeral.Phase{ .bootstrap, .build }) |phase| {
            const base = try self.phaseBase(phase, call, workspace_visible);
            var phase_call = try chock_nix.ephemeral.mountsFor(
                self.arena,
                io,
                try withOwnPrograms(self.arena, io, base, &.{own_exe}),
                settings.layout,
                closure,
            );
            phase_call.config.env = try renderedEnv(self.arena, try chock_nix.ephemeral.environFor(
                self.arena,
                phase,
            ));

            const ran = self.run_phase(self, gpa, io, phase_call, argv, phase) catch |err| return .{
                .refused = try innerSandboxRefusal(gpa, installable, err),
            };
            defer gpa.free(ran.output);

            // Bootstrap takes what a substituter already holds. What it cannot
            // take is the ordinary case, because the build phase is what builds,
            // so a refusal here is noted and the phases go on.
            // Bootstrap takes what a substituter already holds. What it cannot
            // take is the ordinary case, because the build phase is what builds,
            // so a refusal there is noted and the phases go on. The store it
            // filled is still bounded below, however the phase ended.
            if (ran.status != 0) {
                if (phase == .bootstrap) {
                    tty.detail("chock: bootstrap took what it could of {s}\n", .{installable});
                } else {
                    tty.print(.warn, "chock: {s} was not built\n", .{installable});
                    return .{ .refused = try builderRefusal(gpa, installable, ran.output) };
                }
            }
            if (try overStoreBound(gpa, io, settings, installable)) |text| {
                return .{ .refused = text };
            }
        }

        return .{ .receipt = realization_path };
    }

    fn buildProvision(
        self: *NixBuildToolRunner,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        pending: ProvisionToolRunner.PendingProvision,
        provenance: chock_nix.provenance.Expectation,
    ) std.mem.Allocator.Error!Answer {
        const settings = self.settings orelse return .{
            .text = try gpa.dupe(u8, "This package requires a build, and the session has no isolated Nix worker."),
            .refused = true,
        };
        if (try platformRefusal(gpa, settings.sandbox_driver, builtin.os.tag)) |said|
            return .{ .text = said, .refused = true };
        if (!provenance.asksNothing() and self.store_daemon_socket == null) return .{
            .text = try gpa.dupe(u8, "The session has no daemon for checking the package's required provenance."),
            .refused = true,
        };

        const installable = pending.installable;
        settings.layout.create(io) catch return .{ .text = try layoutRefusal(gpa, installable, settings.layout), .refused = true };
        var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{ .environ = self.environ });
        defer threaded.deinit();
        const host_io = threaded.io();
        const recipe_paths = chock_nix.store.strictHostClosure(self.arena, host_io, self.host_env, &.{pending.recipe.derivation}) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            return .{ .text = try registrationRefusal(gpa, installable, err), .refused = true };
        };
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        var closure: std.ArrayList([]const u8) = .empty;
        for (try self.closureFor(host_io, settings, settings.own_program)) |path|
            try keepPath(self.arena, &seen, &closure, path);
        for (recipe_paths) |path| try keepPath(self.arena, &seen, &closure, path);

        var host = chock_nix.provision.Host{ .nix_program = settings.nix_program, .env = self.host_env };
        self.transferRegistration(host_io, self.host_runner orelse host.runner(), settings.layout, closure.items) catch |err|
            return .{ .text = try registrationRefusal(gpa, installable, err), .refused = true };

        const realized = try self.realizeInPhases(gpa, io, call, settings, installable, pending.recipe.derivation, pending.recipe.outputs, closure.items, false);
        const receipt = switch (realized) {
            .receipt => |path| path,
            .refused => |text| return .{ .text = text, .refused = true },
        };
        const out_paths = self.adoptOutputs(io, host_io, settings, receipt, provenance) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{
                .text = try std.fmt.allocPrint(gpa, "{s} was not added to the toolchain ({t}).", .{ installable, err }),
                .refused = true,
            },
        };
        return .{ .text = try builtText(gpa, installable, out_paths), .refused = false };
    }

    fn transferRegistration(
        self: *NixBuildToolRunner,
        io: std.Io,
        host_nix: chock_nix.provision.Runner,
        layout: chock_nix.ephemeral.Layout,
        paths: []const []const u8,
    ) !void {
        // Injected runners exercise the old registration stream in tests.
        if (builtin.is_test and self.host_runner != null)
            return chock_nix.ephemeral.transferRegistration(self.arena, io, host_nix, layout, paths);

        const registration = try chock_nix.store.hostRegistration(self.arena, io, self.host_env, paths);
        const host_path = try std.fs.path.join(self.arena, &.{ layout.root, std.fs.path.basename(chock_nix.registration.host_inside) });
        const eval_path = try std.fs.path.join(self.arena, &.{ layout.root, std.fs.path.basename(chock_nix.registration.eval_inside) });
        std.Io.Dir.deleteFileAbsolute(io, eval_path) catch |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        };
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = host_path, .data = registration });
    }

    /// Bind the realized output paths and their closure into later tool calls.
    fn adoptOutputs(
        self: *NixBuildToolRunner,
        io: std.Io,
        host_io: std.Io,
        settings: NixBuild,
        realization_path: []const u8,
        provenance: chock_nix.provenance.Expectation,
    ) ![]const []const u8 {
        const receipt = try std.Io.Dir.cwd().readFileAlloc(io, realization_path, self.arena, .limited(chock_nix.build.max_realization_bytes));
        const result = try std.json.parseFromSliceLeaky(chock_nix.store.Realization, self.arena, receipt, .{});
        try chock_nix.store.validatePaths(result.outputs);
        try chock_nix.store.validatePaths(result.requisites);

        if (!provenance.asksNothing()) {
            const socket = self.store_daemon_socket orelse return error.ProvenanceUnavailable;
            const verdict = try chock_nix.provenance.checkSocket(self.arena, host_io, socket, provenance, result.outputs);
            if (verdict != .allowed) return error.UntrustedBuildProvenance;
        }

        const native_requisites: ?[]const []const u8 = if (self.store_daemon_socket) |socket|
            chock_nix.store.daemonClosure(self.arena, host_io, socket, result.outputs) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => null,
            }
        else
            null;
        const outputs = result.outputs;
        const requisites = native_requisites orelse result.requisites;

        var mapped: std.ArrayList(chock_core.tools.ToolchainMount) = .empty;
        var host_held: std.ArrayList([]const u8) = .empty;
        for (requisites) |path| {
            const source = try std.fs.path.join(
                self.arena,
                &.{ settings.layout.store, std.fs.path.basename(path) },
            );
            if (std.Io.Dir.cwd().statFile(io, source, .{})) |stat| {
                // A file path needs a file target: the kernel refuses a
                // directory right on a file, and one such rule ends every call
                // of the session after it.
                try mapped.append(self.arena, .{
                    .source = source,
                    .target = path,
                    .kind = if (stat.kind == .directory) .directory else .file,
                });
                continue;
            } else |_| {}
            // One of the read only binds the phase was given, which the host
            // store really holds, so it travels as the session's own path.
            _ = std.Io.Dir.cwd().statFile(io, path, .{}) catch continue;
            try host_held.append(self.arena, path);
        }

        var bin_dirs: std.ArrayList([]const u8) = .empty;
        for (outputs) |one| {
            const at = try std.fs.path.join(
                self.arena,
                &.{ settings.layout.store, std.fs.path.basename(one), "bin" },
            );
            _ = std.Io.Dir.cwd().statFile(io, at, .{}) catch continue;
            try bin_dirs.append(self.arena, try std.fs.path.join(self.arena, &.{ one, "bin" }));
        }

        try self.mounts.adoptBuilt(mapped.items, host_held.items, bin_dirs.items);
        return outputs;
    }

    /// The call one phase runs under, taken from the session's own. Bootstrap
    /// keeps the route to the host and drops every mount, so no workspace, no
    /// bind and no secret of the session reaches it. Eval stays offline.
    /// Builds with an internal proxy can give Nix's fixed-output builders
    /// the brokered route. Regular Nix builders use their own network namespace.
    fn phaseBase(
        self: *NixBuildToolRunner,
        phase: chock_nix.ephemeral.Phase,
        call: chock_proto.event.ToolCall,
        workspace_visible: bool,
    ) std.mem.Allocator.Error!chock_net.Call {
        var base = self.session_call;
        base.links = .{};
        base.reports = .{};
        if (phase == .bootstrap or !workspace_visible) {
            base.config.mounts = &.{};
            base.config.rules = &.{};
            base.config.scratch = &.{};
            base.config.substitutions = &.{};
            base.config.owned_directories = &.{};
            base.config.cwd = "/";
            base.config.channels = &.{};
            base.config.helpers = &.{};
        }
        switch (phase) {
            .bootstrap => {
                base.config.network = .none;
                if (self.build_network) |net| {
                    if (net.nixBuildRouter(call.tool, call.call_id)) |router| {
                        base.config.network = .{ .isolated = chock_net.netns.params };
                        base.links.net_router = router;
                    }
                } else if (self.mounts.context.net) |net| {
                    base.config.network = .{ .isolated = chock_net.netns.params };
                    base.links.net_router = net.router(call.tool, call.call_id);
                }
            },
            .eval => base.config.network = .none,
            .build => {
                base.config.network = .none;
                if (self.build_network) |net| {
                    if (net.nixBuildRouter(call.tool, call.call_id)) |router| {
                        base.config.network = .{ .isolated = chock_net.netns.params };
                        base.links.net_router = router;
                    }
                }
                // The build phase is the one that runs a builder, and nix gives
                // every builder a sandbox of its own, which it makes by
                // unsharing and mounting. No other phase may make a namespace.
                base.config.seccomp_options.nested_sandbox = true;
                // Landlock refuses a mount from any process in its domain, so nix
                // could not make a builder a sandbox. The mount tree and the
                // filter confine this phase.
                base.config.landlock_enforced = false;
            },
        }
        if (phase == .eval) base.config.limits.mapped_memory_bytes = chock_nix.eval.mapped_memory_bytes;
        return essentialsOn(self.arena, base, phase);
    }

    /// Every host store path a phase may read: what the session has mounted,
    /// the inputs it fetched, Chock itself and the nix programs, closed over
    /// their references. A query the host refuses leaves the roots as they
    /// are, because fewer paths inside can only make a build fail and never
    /// make it read more.
    fn closureFor(
        self: *NixBuildToolRunner,
        io: std.Io,
        settings: NixBuild,
        own_exe: []const u8,
    ) std.mem.Allocator.Error![]const []const u8 {
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        var roots: std.ArrayList([]const u8) = .empty;

        if (chock_nix.store.pathsIn(self.arena, io, &.{settings.nix_program})) |held| {
            for (held) |one| try keepPath(self.arena, &seen, &roots, one);
        } else |_| {}
        // A nix installed Chock names its own store path, and a dynamically
        // linked one names its interpreter and its libraries the same way, so
        // the scan is what keeps those bound. A Chock nix did not install
        // names no store path and travels as a mount of its own file.
        if (chock_nix.store.pathsIn(self.arena, io, &.{own_exe})) |held| {
            for (held) |one| try keepPath(self.arena, &seen, &roots, one);
        } else |_| {}
        for (self.mounts.paths.items) |one| try keepPath(self.arena, &seen, &roots, one);
        for (settings.inputs.store_paths) |one| try keepPath(self.arena, &seen, &roots, one);
        if (roots.items.len == 0) return &.{};

        const found = chock_nix.store.closureOf(
            self.arena,
            io,
            self.host_env,
            chock_nix.store.default_prefix,
            roots.items,
            null,
        ) catch return roots.items;

        const held = try self.arena.alloc([]const u8, found.len);
        for (found, held) |from, *to| to.* = from;
        return held;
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

        var fetch_env = try chock_nix.inputs.fetchEnv(self.arena, self.host_env);
        if (self.internal_proxy) |url| try chock_nix.inputs.setProxy(&fetch_env, url);

        const answer = try chock_nix.inputs.fetchAll(
            self.arena,
            io,
            &fetch_env,
            gate,
            settings.workspace_root,
            lock_bytes,
        );

        return switch (answer) {
            .fetched => |paths| .{ .store_paths = paths, .wanted = wanted },
            .refused => |why| .{ .wanted = wanted, .missing = why },
        };
    }

    /// What the eval phase needs beyond the settings: the tool call it is part
    /// of, the host paths it may read, and Chock's own program.
    const EvalPhase = struct {
        call: chock_proto.event.ToolCall,
        closure: []const []const u8,
        own_exe: []const u8,
    };

    /// Evaluates the attribute in a phase of its own, whose `/nix` is the
    /// session's store. The evaluation reads each object it wrote back off the
    /// filesystem at the path it named, so this process cannot do it: the path
    /// it would name is the person's own store.
    pub fn derivationOf(
        self: *NixBuildToolRunner,
        gpa: std.mem.Allocator,
        io: std.Io,
        settings: NixBuild,
        phase: EvalPhase,
        expression: []const u8,
        installable: []const u8,
    ) std.mem.Allocator.Error!Derivation {
        const argv = try chock_nix.build.deriveArgv(self.arena, phase.own_exe, .{
            .workspace_root = self.session_call.config.cwd,
            .installable = installable,
            .expression = expression,
            .answer_path = chock_nix.build.answer_inside,
            .inputs = settings.inputs.store_paths,
            .max_object_bytes = settings.caps.max_object_bytes,
            .max_session_bytes = settings.caps.max_session_bytes,
        });

        // The child writes its answer here and the pipe carries only what nix
        // said. A run that answers nothing must not read the run before it, so
        // the file goes first.
        const answer_at = try std.fs.path.join(
            self.arena,
            &.{ settings.layout.root, chock_nix.build.answer_name },
        );
        std.Io.Dir.cwd().deleteFile(io, answer_at) catch {};

        var phase_call = try chock_nix.ephemeral.mountsFor(
            self.arena,
            io,
            try withOwnPrograms(
                self.arena,
                io,
                try self.phaseBase(.eval, phase.call, true),
                &.{phase.own_exe},
            ),
            settings.layout,
            phase.closure,
        );
        phase_call.config.env = try renderedEnv(self.arena, try chock_nix.ephemeral.environFor(
            self.arena,
            .eval,
        ));

        const ran = self.run_phase(self, gpa, io, phase_call, argv, .eval) catch |err| return .{
            .refused = try innerSandboxRefusal(gpa, installable, err),
        };
        defer gpa.free(ran.output);

        if (ran.status != 0) return .{
            .refused = try evaluatorRefusal(gpa, installable, ran.output),
        };

        const answer = std.Io.Dir.cwd().readFileAlloc(
            io,
            answer_at,
            self.arena,
            .limited(chock_core.tools.max_output_bytes),
        ) catch return .{ .refused = try evaluatorRefusal(gpa, installable, ran.output) };

        return switch (chock_nix.build.derivedFrom(answer)) {
            .derivation => |path| .{ .found = try self.arena.dupe(u8, path) },
            .inputs_missing => .inputs_missing,
            .refused => |text| .{ .refused = try gpa.dupe(u8, text) },
            .unreadable => .{ .refused = try evaluatorRefusal(gpa, installable, ran.output) },
        };
    }
};

/// What the session's own store holds against the bound the project set. The
/// read only binds are not in this directory, so this counts what a build of
/// this session wrote and nothing else.
fn overStoreBound(
    gpa: std.mem.Allocator,
    io: std.Io,
    settings: NixBuild,
    installable: []const u8,
) std.mem.Allocator.Error!?[]u8 {
    const bound = settings.caps.max_store_bytes;
    const size = chock_core.cache.measure(gpa, io, settings.layout.store, bound);
    if (size.bytes <= bound) return null;
    return try std.fmt.allocPrint(
        gpa,
        "{s} was not built: this session's own Nix store holds {d} bytes and its bound is " ++
            "{d} bytes. Tell the user, and do the work with what the toolchain already has.",
        .{ installable, size.bytes, bound },
    );
}

fn ownExePath(arena: std.mem.Allocator, io: std.Io) ![]const u8 {
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const read = try std.process.executablePath(io, &buffer);
    return arena.dupe(u8, buffer[0..read]);
}

/// One phase's exit status and what it wrote. The caller owns `output`.
pub const Ran = struct {
    status: u8,
    output: []u8,
};

pub const RunPhase = *const fn (
    self: *NixBuildToolRunner,
    gpa: std.mem.Allocator,
    io: std.Io,
    call: chock_net.Call,
    argv: []const []const u8,
    phase: chock_nix.ephemeral.Phase,
) anyerror!Ran;

/// Public for `test/nix/ephemeral.zig`, which wraps it to keep what a phase
/// wrote. The answer text holds the last line of it and no more.
pub fn spawnPhase(
    self: *NixBuildToolRunner,
    gpa: std.mem.Allocator,
    io: std.Io,
    call: chock_net.Call,
    argv: []const []const u8,
    phase: chock_nix.ephemeral.Phase,
) anyerror!Ran {
    tty.detail("chock: the {t} phase of this build is running\n", .{phase});
    const captured = try chock_core.tools.spawnCapturing(
        gpa,
        io,
        chock_core.tools.driverNow(),
        call,
        argv,
        chock_nix.provision.default_timeout_ns,
        chock_core.tools.max_output_bytes,
        self.mounts.context.idle,
        self.mounts.context.approval_wait_ns,
    );
    if (captured.timed_out) return .{ .status = 1, .output = captured.output };
    return .{
        .status = switch (captured.term) {
            .exited => |code| code,
            else => 1,
        },
        .output = captured.output,
    };
}

/// Binds a program the phase has to run that nix did not install. Palisade
/// pivots into the call's root, so only a bound path is there at all, and a
/// `zig-out/bin/chock` is under no store prefix and in no closure.
fn withOwnPrograms(
    arena: std.mem.Allocator,
    io: std.Io,
    base: chock_net.Call,
    programs: []const []const u8,
) std.mem.Allocator.Error!chock_net.Call {
    var mounts: std.ArrayList(palisade.linux.namespace.Mount) = .empty;
    try mounts.appendSlice(arena, base.config.mounts);
    var rules: std.ArrayList(palisade.Sandbox.Rule) = .empty;
    try rules.appendSlice(arena, base.config.rules);

    for (programs) |one| {
        if (std.mem.startsWith(u8, one, chock_nix.store.default_prefix ++ "/")) continue;
        // A path that is not there cannot be bound, and a bind that fails ends
        // the whole call.
        _ = std.Io.Dir.cwd().statFile(io, one, .{}) catch continue;
        try mounts.append(arena, .{
            .bind = .{ .source = one, .target = one, .read_only = true },
        });
        try rules.append(arena, .{
            .path = one,
            .access = palisade.linux.landlock.AccessFs.read_only_file,
        });
        if (builtin.os.tag == .linux) {
            _ = @import("nix_eval.zig").linuxRuntime(arena, io, one, &mounts, &rules) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => &.{},
            };
        }
    }

    var call = base;
    call.config.mounts = mounts.items;
    call.config.rules = rules.items;
    return call;
}

/// The devices nix puts in a builder's root. It reads the attributes of every
/// one of them before it starts, and gives up when one is not there.
const device_nodes = [_][]const u8{
    "/dev/null",
    "/dev/full",
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
};

/// What any program needs before it can run: the null device, a process table
/// and a temporary directory of its own. Every other tool call is given these
/// by `chock_core.tools.prepare`, and a phase does not go through it.
fn essentialsOn(
    arena: std.mem.Allocator,
    base: chock_net.Call,
    phase: chock_nix.ephemeral.Phase,
) std.mem.Allocator.Error!chock_net.Call {
    const procfs = palisade.Sandbox.expresses.procfs;

    var mounts: std.ArrayList(palisade.linux.namespace.Mount) = .empty;
    try mounts.appendSlice(arena, base.config.mounts);
    for (device_nodes) |node| {
        try mounts.append(arena, .{ .bind = .{
            .source = node,
            .target = node,
            .read_only = false,
        } });
    }
    // Nix writes `uid_map`, `gid_map` and `setgroups` for every builder, and a
    // read only procfs answers `EROFS`. Only the phase that runs a builder
    // needs to write it, and every phase has a process table of its own.
    if (procfs) try mounts.append(arena, .{ .proc = .{ .writable = phase == .build } });
    // Nix opens a terminal for every build it starts, and it opens the
    // multiplexer at `/dev/ptmx`. The instance is new, so the terminals here
    // are not the ones on the person's own screen.
    try mounts.append(arena, .{ .devpts = .{} });

    var rules: std.ArrayList(palisade.Sandbox.Rule) = .empty;
    try rules.appendSlice(arena, base.config.rules);
    for (device_nodes) |node| {
        try rules.append(arena, .{
            .path = node,
            .access = .{ .read_file = true, .write_file = true },
        });
    }
    // The phase that runs a builder writes the process table, so the rule has
    // to grant what the mount allows. A rule only adds access, and this one
    // adds it to `/proc` alone.
    if (procfs) try rules.append(arena, .{
        .path = "/proc",
        .access = if (phase == .build)
            palisade.linux.landlock.AccessFs.read_write
        else
            palisade.linux.landlock.AccessFs.read_only,
    });
    try rules.append(arena, .{
        .path = "/dev/pts",
        .access = palisade.linux.landlock.AccessFs.read_write,
    });
    try rules.append(arena, .{
        .path = "/dev/ptmx",
        .access = .{ .read_file = true, .write_file = true },
    });

    // The multiplexer has to be where a program looks for it. The link is made
    // after the root is pivoted into, so the terminal filesystem it names is
    // mounted by then.
    var substitutions: std.ArrayList(palisade.linux.namespace.Substitution) = .empty;
    try substitutions.appendSlice(arena, base.config.substitutions);
    try substitutions.append(arena, .{ .link = .{
        .target = "/dev/ptmx",
        .link_to = "/dev/pts/ptmx",
    } });

    var call = base;
    call.config.mounts = mounts.items;
    call.config.scratch = try scratchWithTemp(arena, base.config.scratch, &rules);
    call.config.rules = rules.items;
    call.config.substitutions = substitutions.items;
    return call;
}

/// A writable temporary directory, which nix opens before it builds anything.
/// A session that already has one keeps it, because two tmpfs mounts on one
/// target would hide the first.
fn scratchWithTemp(
    arena: std.mem.Allocator,
    held: []const palisade.linux.namespace.Scratch,
    rules: *std.ArrayList(palisade.Sandbox.Rule),
) std.mem.Allocator.Error![]const palisade.linux.namespace.Scratch {
    for (held) |one| if (std.mem.eql(u8, one.target, "/tmp")) return held;

    var scratch: std.ArrayList(palisade.linux.namespace.Scratch) = .empty;
    try scratch.appendSlice(arena, held);
    try scratch.append(arena, .{ .target = "/tmp" });
    try rules.append(arena, .{
        .path = "/tmp",
        .access = palisade.linux.landlock.AccessFs.read_write,
    });
    return scratch.items;
}

fn keepPath(
    arena: std.mem.Allocator,
    seen: *std.StringHashMapUnmanaged(void),
    roots: *std.ArrayList([]const u8),
    path: []const u8,
) std.mem.Allocator.Error!void {
    // The whole host store is what a session with no dev shell mounts, and
    // binding that inside is what this store exists to stop.
    if (std.mem.eql(u8, path, chock_nix.store.default_prefix)) return;
    const entry = try seen.getOrPut(arena, path);
    if (entry.found_existing) return;
    try roots.append(arena, path);
}

/// `NAME=value` for each variable, which is the shape a sandbox config takes.
fn renderedEnv(
    arena: std.mem.Allocator,
    vars: []const chock_nix.provision.Variable,
) std.mem.Allocator.Error![]const []const u8 {
    const entries = try arena.alloc([]const u8, vars.len);
    for (vars, entries) |one, *slot| {
        slot.* = try std.fmt.allocPrint(arena, "{s}={s}", .{ one.name, one.value });
    }
    return entries;
}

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
    out_paths: []const []const u8,
) std.mem.Allocator.Error![]u8 {
    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(gpa);

    if (out_paths.len == 0) {
        try text.print(
            gpa,
            "{s} was built, and what it produced could not be read back out of this session's " ++
                "own Nix store, so no tool call after this one can run it. Tell the user.",
            .{installable},
        );
        return text.toOwnedSlice(gpa);
    }

    try text.print(gpa, "{s} was built. It produced", .{installable});
    for (out_paths) |path| try text.print(gpa, " {s}", .{path});
    try text.appendSlice(gpa, ". Those paths are in this session's own Nix store, which every " ++
        "tool call after this one reads, so you can run what is in them and their bin " ++
        "directories are on the PATH. A background task or a subagent that was already " ++
        "running does not have them, and the store goes at the end of this session. To keep " ++
        "an output, tell the user to build it themselves.");
    return text.toOwnedSlice(gpa);
}

/// The store a build needs could not be made. The agent gets the directory,
/// because the cause is the state of this machine and not the request.
fn layoutRefusal(
    gpa: std.mem.Allocator,
    installable: []const u8,
    layout: chock_nix.ephemeral.Layout,
) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(
        gpa,
        "{s} was not built: this session's own Nix store could not be made under {s}, and a " ++
            "build writes nowhere else. Tell the user, and do the work with what the toolchain " ++
            "already has.",
        .{ installable, layout.root },
    );
}

fn registrationRefusal(
    gpa: std.mem.Allocator,
    installable: []const u8,
    err: anyerror,
) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(
        gpa,
        "{s} was not built: the paths this build reads could not be registered in this " ++
            "session's own Nix store ({s}), so nix inside would find none of them. Tell the " ++
            "user, and do the work with what the toolchain already has.",
        .{ installable, @errorName(err) },
    );
}

/// The sandbox a phase runs in could not be made. The agent gets the syscall
/// and the errno, because the cause is a setting of this machine and not
/// something the agent can write differently.
fn innerSandboxRefusal(
    gpa: std.mem.Allocator,
    installable: []const u8,
    err: anyerror,
) std.mem.Allocator.Error![]u8 {
    // The sandbox names the call, the errno and the path on its own stream.
    // The error name alone does not say which mount failed.
    if (chock_core.tools.sandboxSaid()) |said| return std.fmt.allocPrint(
        gpa,
        "{s} was not built: the sandbox a phase of it runs in could not be made. The clone of " ++
            "its namespaces answered {s}, and the sandbox said: {s}. Nothing was built, and " ++
            "nothing ran with less than the full sandbox. Tell the user, and do the work with " ++
            "what the toolchain already has.",
        .{ installable, @errorName(err), said },
    );
    return std.fmt.allocPrint(
        gpa,
        "{s} was not built: the sandbox a phase of it runs in could not be made. The clone of " ++
            "its namespaces answered {s}. Nothing was built, and nothing ran with less than the " ++
            "full sandbox. Tell the user, and do the work with what the toolchain already has.",
        .{ installable, @errorName(err) },
    );
}

/// What nix said about a build that failed. A builder writes its reason on its
/// own output and nix marks its own with `error:`, so those lines are the
/// answer. The last line is all there is when none of them says that.
fn builderSaid(gpa: std.mem.Allocator, output: []const u8) std.mem.Allocator.Error![]u8 {
    var kept: std.ArrayList(u8) = .empty;
    errdefer kept.deinit(gpa);

    var lines = std.mem.splitScalar(u8, output, '\n');
    while (lines.next()) |line| {
        if (std.mem.indexOf(u8, line, "error:") == null) continue;
        if (kept.items.len > 600) break;
        if (kept.items.len != 0) try kept.appendSlice(gpa, " / ");
        try kept.appendSlice(gpa, std.mem.trim(u8, line, " \t\r"));
    }
    if (kept.items.len != 0) return kept.toOwnedSlice(gpa);

    kept.deinit(gpa);
    return gpa.dupe(u8, chock_nix.provision.lastLine(output));
}

fn builderRefusal(
    gpa: std.mem.Allocator,
    installable: []const u8,
    output: []const u8,
) std.mem.Allocator.Error![]u8 {
    const said = try builderSaid(gpa, output);
    defer gpa.free(said);
    return std.fmt.allocPrint(
        gpa,
        "{s} was not built: nix failed. It said: {s}",
        .{ installable, said },
    );
}

/// The eval phase ran and said nothing Chock can read. The agent gets the last
/// line, because the cause is Chock itself and the agent has to tell the user.
fn evaluatorRefusal(
    gpa: std.mem.Allocator,
    installable: []const u8,
    output: []const u8,
) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(
        gpa,
        "{s} was not built: the evaluation of it ran in a sandbox of its own and answered " ++
            "nothing this can read. The last line it wrote is: {s}. Tell the user, and do the " ++
            "work with what the toolchain already has.",
        .{ installable, chock_nix.provision.lastLine(output) },
    );
}

/// Chock could not read its own path, so no phase could start Chock. This is
/// the state of the machine and never the request.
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

    // The skills travel the same field as a build's output, and the session
    // sets it once at its start, so this one stands for what is already there.
    const skill_mount = chock_core.tools.ToolchainMount{
        .source = "/state/skills/review",
        .target = "/chock/skills/review",
        .kind = .directory,
    };
    var context = chock_core.tools.Context{
        .store_paths = &.{"/nix/store/aaa-devshell"},
        .read_only_mounts = &.{skill_mount},
    };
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
        .session_call = idle_call,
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
    try std.testing.expectEqual(@as(usize, 1), recorder.last_read_only_mounts.len);

    // The output lives in the session's own store and is known by its
    // `/nix/store` name, so the two paths of the mount are not the same.
    try mounts.adoptBuilt(
        &.{
            .{
                .source = "/state/01ABC.work/nix/store/bbb-myproject",
                .target = "/nix/store/bbb-myproject",
                .kind = .directory,
            },
            .{
                .source = "/state/01ABC.work/nix/store/ccc-wrapper",
                .target = "/nix/store/ccc-wrapper",
                .kind = .file,
            },
        },
        &.{"/nix/store/ddd-glibc"},
        &.{"/nix/store/bbb-myproject/bin"},
    );

    const after = try runner.dispatch(gpa, std.testing.io, call, "");
    gpa.free(after.call_id);
    gpa.free(after.output);

    // What the session started with is still there, ahead of the output.
    try std.testing.expectEqual(@as(usize, 3), recorder.last_read_only_mounts.len);
    try std.testing.expectEqualStrings(
        "/chock/skills/review",
        recorder.last_read_only_mounts[0].target,
    );
    try std.testing.expectEqualStrings(
        "/state/01ABC.work/nix/store/bbb-myproject",
        recorder.last_read_only_mounts[1].source,
    );
    try std.testing.expectEqualStrings(
        "/nix/store/bbb-myproject",
        recorder.last_read_only_mounts[1].target,
    );
    try std.testing.expectEqual(
        chock_core.tools.ToolchainMount.Kind.directory,
        recorder.last_read_only_mounts[1].kind,
    );
    // A single file path takes a file target, which is what a Landlock rule
    // over it has to say.
    try std.testing.expectEqual(
        chock_core.tools.ToolchainMount.Kind.file,
        recorder.last_read_only_mounts[2].kind,
    );

    // A requisite the host store really holds travels as one of the session's
    // own paths, where source and target are the same.
    try std.testing.expectEqual(@as(usize, 2), recorder.last_store_paths.len);
    try std.testing.expectEqualStrings("/nix/store/ddd-glibc", recorder.last_store_paths[1]);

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

/// A session call with nothing in it, for a test whose runner never builds.
const idle_call = chock_net.Call{ .config = .{
    .root = "/",
    .cwd = "/",
    .env = &.{},
    .mounts = &.{},
    .rules = &.{},
} };

const secret_free_call = chock_proto.event.ToolCall{
    .call_id = "c1",
    .tool = "nix_build",
    .arguments = "{\"attribute\":[\"packages\",\"default\"]}",
};

/// Records each phase's call in place of running it, so the two phases can be
/// read without a sandbox.
const PhaseLog = struct {
    fail_inner_with: ?anyerror = null,
    status: u8 = 0,
    workspace: []const u8 = "",
    /// Where a real eval child would leave its answer, so the build reads it
    /// the same way here as it does for real.
    answer_at: []const u8 = "",
    answer: []const u8 = "derivation /nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-p.drv\n",
    dir: ?std.testing.TmpDir = null,
    recorded: [4]Seen = undefined,
    phases: []const Seen = &.{},

    const Seen = struct {
        phase: chock_nix.ephemeral.Phase,
        has_broker: bool,
        has_workspace: bool,
        argv: []const []const u8,
        env: []const []const u8,
    };

    fn cleanup(self: *PhaseLog) void {
        if (self.dir) |*one| one.cleanup();
    }

    fn run(
        runner: *NixBuildToolRunner,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_net.Call,
        argv: []const []const u8,
        phase: chock_nix.ephemeral.Phase,
    ) anyerror!Ran {
        const self: *PhaseLog = @ptrCast(@alignCast(runner.run_phase_ptr.?));

        var has_workspace = false;
        for (call.config.mounts) |one| switch (one) {
            .bind => |bind| {
                if (std.mem.eql(u8, bind.source, self.workspace)) has_workspace = true;
            },
            .overlay, .proc, .devpts, .deny => {},
        };

        const at = self.phases.len;
        self.recorded[at] = .{
            .phase = phase,
            .has_broker = call.links.net_router != null or call.links.net_broker != null,
            .has_workspace = has_workspace,
            .argv = argv,
            .env = call.config.env,
        };
        self.phases = self.recorded[0 .. at + 1];

        if (self.fail_inner_with) |err| return err;
        if (phase == .eval) {
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = self.answer_at, .data = self.answer });
        } else if (phase == .build and self.status == 0) {
            const receipt = try std.fs.path.join(gpa, &.{ std.fs.path.dirname(self.answer_at).?, chock_nix.build.realization_name });
            defer gpa.free(receipt);
            try std.Io.Dir.cwd().writeFile(io, .{
                .sub_path = receipt,
                .data = "{\"outputs\":[\"/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-built\"],\"requisites\":[\"/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-built\"]}",
            });
        }
        return .{
            .status = self.status,
            .output = try gpa.dupe(u8, switch (phase) {
                .eval => "",
                .bootstrap, .build => "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-built\n",
            }),
        };
    }
};

const FakeNet = struct {
    fn seam(self: *FakeNet) chock_core.tools.NetSeam {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.tools.NetSeam.VTable{
        .router = routerFn,
        .background_router = backgroundRouterFn,
        .nix_build_router = routerFn,
    };

    fn routerFn(ptr: *anyopaque, _: []const u8, _: []const u8) chock_net.NetRouter {
        return .{ .ptr = ptr, .vtable = &net_vtable };
    }

    fn backgroundRouterFn(ptr: *anyopaque, _: []const u8, _: []const u8) ?chock_net.NetRouter {
        return .{ .ptr = ptr, .vtable = &net_vtable };
    }

    const net_vtable = chock_net.NetRouter.VTable{ .resolve = resolveFn, .open = openFn };

    fn resolveFn(_: *anyopaque, _: []const u8, _: chock_net.NetRouter.Family) chock_net.NetRouter.Resolution {
        return .refused;
    }

    fn openFn(_: *anyopaque, _: chock_net.NetRouter.Address, _: u16) chock_net.NetBroker.Grant {
        return .refused;
    }
};

/// A flake with no input, so the evaluation reads nothing but this directory.
/// The system is not a real one: the derivation is evaluated and never built.
const probe_flake =
    \\{
    \\  outputs = { self }: {
    \\    packages.default = derivation {
    \\      name = "chock-phase-probe";
    \\      builder = "/bin/sh";
    \\      system = "chock-test-not-a-system";
    \\    };
    \\  };
    \\}
    \\
;

const probe_lock =
    \\{ "nodes": { "root": {} }, "root": "root", "version": 7 }
    \\
;

/// A runner whose phases go to `seen`, over a real session directory and a real
/// workspace, because the evaluation reads one and the store is made in the
/// other. Only the sandbox and the host's own nix are faked.
fn buildRunnerOverFake(
    arena: std.mem.Allocator,
    seen: *PhaseLog,
    nix: *AlwaysRuns,
) !NixBuildToolRunner {
    var dir = std.testing.tmpDir(.{});
    seen.dir = dir;

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const session = try arena.dupe(u8, buffer[0..try dir.dir.realPath(testing.io, &buffer)]);
    try dir.dir.createDirPath(testing.io, "work");
    const work = try std.fs.path.join(arena, &.{ session, "work" });
    seen.workspace = work;
    seen.answer_at = try std.fs.path.join(
        arena,
        &.{ session, "nix", chock_nix.build.answer_name },
    );

    var work_dir = try dir.dir.openDir(testing.io, "work", .{});
    defer work_dir.close(testing.io);
    try work_dir.writeFile(testing.io, .{ .sub_path = "flake.nix", .data = probe_flake });
    try work_dir.writeFile(testing.io, .{ .sub_path = "flake.lock", .data = probe_lock });

    const tool_env = try arena.create(std.process.Environ.Map);
    tool_env.* = .init(arena);

    const net = try arena.create(FakeNet);
    net.* = .{};
    const context = try arena.create(chock_core.tools.Context);
    context.* = .{ .store_paths = &.{}, .net = net.seam() };

    const mounts = try arena.create(SessionMounts);
    mounts.* = .{ .arena = arena, .context = context, .tool_env = tool_env };

    const recorder = try arena.create(RecordingToolRunner);
    recorder.* = .{ .context = context, .tool_env = tool_env };

    const mount = try arena.alloc(palisade.linux.namespace.Mount, 1);
    mount[0] = .{ .bind = .{ .source = work, .target = work, .read_only = false } };
    const rule = try arena.alloc(palisade.Sandbox.Rule, 1);
    rule[0] = .{ .path = work, .access = palisade.linux.landlock.AccessFs.read_write };

    return .{
        .inner = recorder.runner(),
        .settings = .{
            .workspace_root = work,
            .caps = .{
                .max_object_bytes = 1 << 20,
                .max_session_bytes = 1 << 20,
                .max_store_bytes = 1 << 30,
            },
            // No store path, so the closure is empty and no host nix is asked
            // for one.
            .nix_program = "/nowhere/bin/nix",
            .own_program = "/nowhere/bin/chock",
            .root_dir = null,
            .layout = try chock_nix.ephemeral.layoutFor(arena, session),
            // The guest driver, so what these tests measure is the phases and not
            // the refusal a macos host would answer with first.
            .sandbox_driver = .microvm,
            .inputs = .{},
        },
        .arena = arena,
        .host_env = tool_env,
        .environ = .empty,
        .mounts = mounts,
        .session_call = .{ .config = .{
            .root = "/",
            .cwd = work,
            .env = &.{},
            .mounts = mount,
            .rules = rule,
        } },
        .host_runner = nix.runner(),
        .run_phase = PhaseLog.run,
        .run_phase_ptr = seen,
    };
}

test "a configured Nix proxy gives the build phase a router without opening eval" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    var nix: AlwaysRuns = .{};
    var seen: PhaseLog = .{};
    defer seen.cleanup();
    var subject = try buildRunnerOverFake(arena_state.allocator(), &seen, &nix);
    subject.build_network = subject.mounts.context.net;

    const evaluated = try subject.phaseBase(.eval, secret_free_call, true);
    try std.testing.expect(evaluated.links.net_router == null);
    const building = try subject.phaseBase(.build, secret_free_call, true);
    try std.testing.expect(building.links.net_router != null);
    try std.testing.expect(building.config.network == .isolated);
    try std.testing.expect(building.config.seccomp_options.nested_sandbox);

    subject.session_call.config.cwd = "/project";
    const answer = try subject.build(std.testing.allocator, std.testing.io, secret_free_call);
    defer std.testing.allocator.free(answer.text);
    try std.testing.expect(!answer.refused);
    const argv = seen.phases[0].argv;
    const workspace = find: {
        for (argv, 0..) |arg, index| {
            if (std.mem.eql(u8, arg, "--workspace")) break :find index;
        }
        return error.TestUnexpectedResult;
    };
    try std.testing.expectEqualStrings("/project", argv[workspace + 1]);
    try std.testing.expect(std.mem.indexOf(u8, argv[argv.len - 1], "getFlake \"/project\"") != null);
}

test "both Nix workers retain their phase broker routes" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    var nix: AlwaysRuns = .{};
    var seen: PhaseLog = .{};
    defer seen.cleanup();
    var subject = try buildRunnerOverFake(arena_state.allocator(), &seen, &nix);
    subject.build_network = subject.mounts.context.net;

    const answer = try subject.build(gpa, std.testing.io, secret_free_call);
    defer gpa.free(answer.text);
    try std.testing.expect(!answer.refused);
    try std.testing.expect(!seen.phases[0].has_broker);
    for (seen.phases[1..]) |phase| {
        try std.testing.expect(phase.has_broker);
        try std.testing.expectEqualStrings("--realize", phase.argv[2]);
    }
}

/// Answers every nix the host would run with success, however many the
/// evaluation writes. What the writer sends is a test of its own in chock-nix.
const AlwaysRuns = struct {
    calls: usize = 0,
    queries: usize = 0,
    /// What a query of a store answers with, so a build has an output to take
    /// in. The path is not on this machine, so nothing of it is bound.
    answers: []const u8 = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-built\n",

    fn runner(self: *AlwaysRuns) chock_nix.provision.Runner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_nix.provision.Runner.VTable{ .run = runFn };

    fn runFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        _: std.Io,
        call: chock_nix.provision.Invocation,
    ) chock_nix.provision.Error!chock_nix.proc.Output {
        const self: *AlwaysRuns = @ptrCast(@alignCast(ptr));
        self.calls += 1;

        var queried = false;
        for (call.args) |one| if (std.mem.eql(u8, one, "--query")) {
            queried = true;
        };
        if (queried) self.queries += 1;

        return .{
            .term = .{ .exited = 0 },
            .stdout = try allocator.dupe(u8, if (queried) self.answers else ""),
            .stderr = try allocator.dupe(u8, ""),
        };
    }
};

test "a build evaluates first, then bootstrap, then build, and never reaches a host daemon" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    var nix: AlwaysRuns = .{};
    var seen: PhaseLog = .{};
    defer seen.cleanup();
    var subject = try buildRunnerOverFake(arena_state.allocator(), &seen, &nix);
    const answer = try subject.build(gpa, testing.io, secret_free_call);
    defer gpa.free(answer.text);

    try testing.expect(!answer.refused);
    try testing.expectEqual(@as(usize, 3), seen.phases.len);
    try testing.expectEqual(chock_nix.ephemeral.Phase.eval, seen.phases[0].phase);
    try testing.expectEqual(chock_nix.ephemeral.Phase.bootstrap, seen.phases[1].phase);
    try testing.expectEqual(chock_nix.ephemeral.Phase.build, seen.phases[2].phase);

    // The eval phase has the workspace, because the evaluation reads the
    // project, and no route at all. The bootstrap phase has the broker and no
    // workspace. The build phase has the workspace and no route at all.
    try testing.expect(!seen.phases[0].has_broker);
    try testing.expect(seen.phases[0].has_workspace);
    try testing.expect(seen.phases[1].has_broker);
    try testing.expect(!seen.phases[1].has_workspace);
    try testing.expect(!seen.phases[2].has_broker);
    try testing.expect(seen.phases[2].has_workspace);

    // The worker receipt carries the outputs independently of the build log.
    try testing.expectEqual(@as(usize, 0), nix.queries);
    try testing.expect(std.mem.indexOf(
        u8,
        answer.text,
        "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-built",
    ) != null);
}

test "a build that cannot make its inner sandbox is refused and never run flat" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    var nix: AlwaysRuns = .{};
    var seen: PhaseLog = .{ .fail_inner_with = error.OperationNotPermitted };
    defer seen.cleanup();
    var subject = try buildRunnerOverFake(arena_state.allocator(), &seen, &nix);
    const answer = try subject.build(gpa, testing.io, secret_free_call);
    defer gpa.free(answer.text);

    try testing.expect(answer.refused);
    try testing.expect(std.mem.indexOf(u8, answer.text, "OperationNotPermitted") != null);
    try testing.expect(std.mem.indexOf(u8, answer.text, "clone") != null);
    // The refusal is the whole answer. Nothing fell back.
    try testing.expectEqual(@as(usize, 1), seen.phases.len);
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, answer.text, "sandbox = false"));
}

test "every phase builds the derivation Chock evaluated, and never an installable" {
    // The two workers receive the exact derivation path chosen by eval.
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    var nix: AlwaysRuns = .{};
    var seen: PhaseLog = .{};
    defer seen.cleanup();
    var subject = try buildRunnerOverFake(arena_state.allocator(), &seen, &nix);
    const answer = try subject.build(gpa, testing.io, secret_free_call);
    defer gpa.free(answer.text);

    try testing.expect(!answer.refused);
    try testing.expectEqual(@as(usize, 3), seen.phases.len);
    for (seen.phases) |one| {
        // The eval phase is the one that carries the expression, and what it
        // answers is where the two phases below take their derivation from.
        if (one.phase == .eval) continue;
        const wanted = one.argv[one.argv.len - 1];
        try testing.expect(std.mem.endsWith(u8, wanted, ".drv"));
        try testing.expect(std.mem.startsWith(u8, wanted, chock_nix.store.default_prefix ++ "/"));
        for (one.argv) |argument| {
            try testing.expectEqual(@as(?usize, null), std.mem.indexOfScalar(u8, argument, '#'));
            try testing.expect(!std.mem.eql(u8, argument, subject.settings.?.workspace_root));
        }
    }
}

test "a store that grew past its bound refuses the call, and the phase after it never runs" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var nix: AlwaysRuns = .{};
    var seen: PhaseLog = .{};
    defer seen.cleanup();
    var subject = try buildRunnerOverFake(arena, &seen, &nix);
    subject.settings.?.caps.max_store_bytes = 1;

    // The eval phase of this runner is faked, so nothing of it reaches the
    // store. One file stands in for what it would have written.
    const layout = subject.settings.?.layout;
    try layout.create(testing.io);
    try std.Io.Dir.cwd().writeFile(testing.io, .{
        .sub_path = try std.fs.path.join(arena, &.{ layout.store, "aaa-written" }),
        .data = "over the bound",
    });

    const answer = try subject.build(gpa, testing.io, secret_free_call);
    defer gpa.free(answer.text);

    try testing.expect(answer.refused);
    try testing.expect(std.mem.indexOf(u8, answer.text, "its bound is 1 bytes") != null);
    // The eval phase writes the derivation, so the bound is read before
    // bootstrap runs and bootstrap never does.
    try testing.expectEqual(@as(usize, 1), seen.phases.len);
    try testing.expectEqual(chock_nix.ephemeral.Phase.eval, seen.phases[0].phase);
}

test "chock reads its own path, and what it reads is a program" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    const path = try ownExePath(arena_state.allocator(), testing.io);
    try testing.expect(std.fs.path.isAbsolute(path));
    const stat = try std.Io.Dir.cwd().statFile(testing.io, path, .{});
    try testing.expectEqual(std.Io.File.Kind.file, stat.kind);
}

test "no phase is given an environment that turns the inner sandbox off" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    var nix: AlwaysRuns = .{};
    var seen: PhaseLog = .{};
    defer seen.cleanup();
    var subject = try buildRunnerOverFake(arena_state.allocator(), &seen, &nix);
    const answer = try subject.build(gpa, testing.io, secret_free_call);
    defer gpa.free(answer.text);

    try testing.expectEqual(@as(usize, 3), seen.phases.len);
    for (seen.phases) |one| {
        var asks_for_it = false;
        for (one.env) |entry| {
            try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, entry, "sandbox = false"));
            if (std.mem.indexOf(u8, entry, "sandbox = true") != null) asks_for_it = true;
        }
        try testing.expect(asks_for_it);
    }
}

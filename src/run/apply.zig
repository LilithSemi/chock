//! What happens to the agent's work at the end of a session. The commit it
//! carries out, the branch the project asks it to land on, and what is written
//! down about either.

const std = @import("std");
const chock_broker = @import("chock-broker");
const chock_core = @import("chock-core");
const chock_cost = @import("chock-cost");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const chock_workspace = @import("chock-workspace");

const approval = @import("../approval.zig");
const tty = @import("../tty.zig");
const ui = @import("../ui.zig");
const run = @import("../run.zig");
const Applied = run.Applied;
const Options = run.Options;
const StartError = run.StartError;
const Started = run.Started;
const foldSession = @import("fold.zig").foldSession;
const parseOptions = run.parseOptions;
const reaches = run.reaches;
const start = run.start;
const run_approvals = @import("approvals.zig");
const ApprovalLock = run_approvals.ApprovalLock;
const Approvers = run_approvals.Approvers;
const DisplayAsker = run_approvals.DisplayAsker;
const run_subagents = @import("subagents.zig");
const promisesFor = run_subagents.promisesFor;
const reviewChild = run_subagents.reviewChild;
const reviewerFor = run_subagents.reviewerFor;

const testing = std.testing;

/// These tests read this file to prove one call happens before another, so they
/// survive a line moving and fail when the call itself leaves.
const own_source = @embedFile("apply.zig");

fn callAt(pattern: []const u8) error{CallIsGone}!usize {
    return std.mem.indexOf(u8, own_source, pattern) orelse error.CallIsGone;
}

pub const ApplyMode = struct {
    mode: ?chock_policy.apply.Mode = .merge,
    decision: chock_policy.table.Decision = .allow,
    asked_for: chock_policy.apply.Mode = .merge,
    claimed_identity_in_message: bool = false,
};

pub fn loadIdentity(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
) error{ OutOfMemory, Reported }!chock_policy.identity.Identity {
    var diag: ?chock_policy.identity.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);
    return chock_policy.identity.load(arena, io, project_root, &diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*d| {
            tty.print(.err, "chock run: the identity block in chock.zon could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the identity block in chock.zon could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };
}

pub const bounded_mode_fmt = "this session's work would land as {s}, and the policy answers {t} " ++
    "for {s}, so the work waits at its ref and no branch of yours moves.";

pub fn applyModeFor(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
    policy: *const chock_policy.table.Table,
    chain_links: []const chock_proto.event.SpawnLink,
    agent_kind: []const u8,
    model: []const u8,
) StartError!ApplyMode {
    var apply_diag: ?chock_policy.apply.Diagnostic = null;
    defer if (apply_diag) |*d| d.deinit(arena);
    const settings = chock_policy.apply.load(arena, io, project_root, &apply_diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (apply_diag) |*d| {
            tty.print(.err, "chock run: the apply block in chock.zon could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the apply block in chock.zon could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };

    const chain = try arena.alloc([]const u8, chain_links.len + 1);
    defer arena.free(chain);
    for (chain_links, chain[0..chain_links.len]) |link, *slot| slot.* = link.agent_kind;
    chain[chain_links.len] = agent_kind;

    var fault: ?chock_policy.table.ChainFault = null;
    const decision = policy.ceilingChain(chain, .{
        .agent_kind = agent_kind,
        .model = model,
        .tool = chock_broker.actions.self_asked_tool,
        .action = chock_policy.apply.integrate_action,
    }, &fault);
    if (fault) |f| tty.print(.warn, "chock run: {f}\n", .{f});

    const bounded = chock_policy.apply.boundBy(settings.mode, decision);
    if (bounded == null) tty.print(.warn, "chock: " ++ bounded_mode_fmt ++ "\n", .{
        settings.mode.wireName(),
        decision,
        chock_policy.apply.integrate_action,
    });
    return .{
        .mode = bounded,
        .decision = decision,
        .asked_for = settings.mode,
        .claimed_identity_in_message = settings.claimed_identity_in_message,
    };
}

pub fn shortId(id: []const u8) []const u8 {
    return if (id.len > 7) id[0..7] else id;
}

pub fn applyRef(gpa: std.mem.Allocator, session_id: []const u8) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(gpa, "refs/chock/{s}", .{session_id});
}

const landing_options = [_][]const u8{ "merge", "rebase", "squash" };

const landing_text =
    "How should this session's work land? " ++
    "merge, rebase and squash each carry it onto the branch you have checked out. " ++
    "Anything else keeps the work at the ref, and no branch of yours moves.";

const landing_question =
    \\
    \\chock: this project asks you how the session's work should land.
    \\
    \\  merge   merge it into the branch you have checked out.
    \\  rebase  replay it on top of the branch you have checked out.
    \\  squash  put all of it on the branch you have checked out, as one commit.
    \\
    \\Anything else keeps the work at the ref, and no branch of yours moves.
    \\You are asked to approve the apply after this.
    \\Which? [merge/rebase/squash] 
;

pub fn landingFor(answer: chock_core.ask.Answer) ?chock_policy.apply.Landing {
    return switch (answer) {
        .answered => |said| chock_policy.apply.Mode.fromAnswer(said),
        .declined, .nobody, .timed_out, .stopped => null,
    };
}

pub fn chosenLanding(
    gpa: std.mem.Allocator,
    io: std.Io,
    mode: ?chock_policy.apply.Mode,
    screen: ?*ui.Ui,
) chock_broker.integrate.Wanted {
    const asked = mode orelse return .{ .none = .policy_refused };
    if (asked.settled()) |landing| return .{ .land = landing };
    if (screen) |up| {
        var display = DisplayAsker{ .screen = up };
        const answer = display.ask(gpa, io, .{
            .text = landing_text,
            .options = &landing_options,
        }) catch return .{ .none = .nobody_answered };
        defer if (answer == .answered) gpa.free(answer.answered);
        if (landingFor(answer)) |landing| return .{ .land = landing };
        return .{ .none = .nobody_answered };
    }
    if (!approval.hasTerminal(io)) return .{ .none = .nobody_answered };

    const stdin = approval.Stdin{};
    const console = stdin.console();
    console.write(io, landing_question);

    var buffer: [approval.max_answer_bytes]u8 = undefined;
    const said = switch (console.read(io, &buffer, @intCast(chock_broker.Broker.default_timeout_ms))) {
        .bytes => |count| buffer[0..count],
        .idle, .ended, .canceled => {
            console.write(io, "\n");
            return .{ .none = .nobody_answered };
        },
    };
    if (chock_policy.apply.Mode.fromAnswer(said)) |landing| return .{ .land = landing };
    return .{ .none = .nobody_answered };
}

pub const SessionHandback = struct {
    environ: std.process.Environ,
    env: *std.process.Environ.Map,
    started: *Started,
    options: Options,
    screen: ?*ui.Ui = null,

    pub fn handback(self: *SessionHandback) chock_core.handback.Handback {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.handback.Handback.VTable{ .apply = applyFn };

    pub fn applyFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        locked: *chock_core.handback.Locked,
        ask: chock_core.handback.Ask,
    ) std.mem.Allocator.Error!chock_core.handback.Result {
        _ = io;
        const self: *SessionHandback = @ptrCast(@alignCast(ptr));

        var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{ .environ = self.environ });
        defer threaded.deinit();
        const spawning_io = threaded.io();

        const tree = switch (self.started.workspace.kind) {
            .worktree => |wt| wt,
            .overlay => return .{ .carried = false, .output = try gpa.dupe(
                u8,
                "nothing was carried back and nobody was asked: this session works on a copy of " ++
                    "the project rather than on a git worktree of it, so there is no commit to " ++
                    "carry and no ref to move. Say in your answer what you changed and where.",
            ) },
        };

        const moved = tree.headMoved(gpa, spawning_io, self.env, null) catch |err| {
            return .{ .carried = false, .output = try std.fmt.allocPrint(
                gpa,
                "nothing was carried back and nobody was asked: whether you have made a commit " ++
                    "could not be read ({s}). Say in your answer that the work is not carried " ++
                    "back.",
                .{@errorName(err)},
            ) };
        };
        const new_id = moved orelse return .{
            .carried = false,
            .output = try self.nothingCommitted(gpa, spawning_io, tree),
        };
        defer gpa.free(new_id);

        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        const ref = try applyRef(arena, self.started.session_id);
        var carried = carryCommit(gpa, arena, spawning_io, .{
            .environ = self.environ,
            .env = self.env,
            .started = self.started,
            .options = self.options,
            .locked = locked,
            .screen = self.screen,
            .tree = tree,
            .new_id = new_id,
            .ref = ref,
            .reason = ask.reason,
            .tool_call_id = ask.tool_call_id,
        });
        defer carried.deinit(gpa);

        return switch (carried) {
            .already_there => |park| already: {
                const note = try branchNote(gpa, park);
                defer if (note) |it| gpa.free(it);
                const said = if (note) |it| try std.fmt.allocPrint(
                    gpa,
                    " **No branch of theirs moved**: {s}.",
                    .{it},
                ) else try gpa.dupe(u8, "");
                defer gpa.free(said);
                break :already .{ .carried = true, .output = try std.fmt.allocPrint(
                    gpa,
                    "already carried back: the ref {s} in {s} is at this very commit, so nothing " ++
                        "moved and nobody was asked again. The user reads it with " ++
                        "`git log {s}`.{s}",
                    .{ ref, tree.project_root, ref, said },
                ) };
            },
            .not_described => .{ .carried = false, .output = try gpa.dupe(
                u8,
                "nothing was carried back and nobody was asked: what your commit would change " ++
                    "could not be read, so there was nothing to put in front of anybody. Say in " ++
                    "your answer that the work is not carried back.",
            ) },
            .failed => .{ .carried = false, .output = try gpa.dupe(
                u8,
                "the request was allowed and carrying the work out failed. Your commit may not " ++
                    "be in the user's repository. Say so in your answer, and do not commit the " ++
                    "same work again.",
            ) },
            .refused => |outcome| .{ .carried = false, .output = try std.fmt.allocPrint(
                gpa,
                "nothing was carried back: the answer was \"{s}\". The user's repository is " ++
                    "unchanged and your commit is still in this workspace. That is not a " ++
                    "judgement of the work. Say in your answer what you did and that it was not " ++
                    "carried back.{s}",
                .{ @tagName(outcome), reviewNote(outcome) },
            ) },
            .landed => |done| switch (done.integration) {
                .moved => |m| .{ .carried = true, .output = try std.fmt.allocPrint(
                    gpa,
                    "carried back: {d} objects and the ref {s} are now in {s}, and this project " ++
                        "asks for {s}, so **their branch {s} moved to {s}** and their working " ++
                        "tree is at it. Say in your answer that the work is on their branch.",
                    .{ done.objects, ref, tree.project_root, m.landing.wireName(), m.branch, m.to },
                ) },
                .park => |p| parked: {
                    const note = if (p.wanted) |it|
                        try std.fmt.allocPrint(
                            gpa,
                            " The {s} this apply would have taken did not happen, because {s}.",
                            .{ it.wireName(), p.why.sentence() },
                        )
                    else
                        try std.fmt.allocPrint(
                            gpa,
                            " No branch moved, because {s}.",
                            .{p.why.sentence()},
                        );
                    defer gpa.free(note);
                    break :parked .{ .carried = true, .output = try std.fmt.allocPrint(
                        gpa,
                        "carried back: {d} objects and the ref {s} are now in {s}. The user " ++
                            "reads it with `git log {s}` and takes it with `git merge {s}`. " ++
                            "**No branch of theirs moved.**{s} Say in your answer that the work " ++
                            "is on that ref and waiting for them.",
                        .{ done.objects, ref, tree.project_root, ref, ref, note },
                    ) };
                },
            },
        };
    }

    pub fn nothingCommitted(
        self: *SessionHandback,
        gpa: std.mem.Allocator,
        io: std.Io,
        tree: chock_workspace.worktree.Worktree,
    ) std.mem.Allocator.Error![]u8 {
        const counts = chock_workspace.worktree.countUncommitted(
            gpa,
            io,
            self.env,
            tree.path,
            null,
        ) catch |err| return std.fmt.allocPrint(
            gpa,
            "nothing was carried back and nobody was asked: you have made no commit, and what " ++
                "is left in the workspace could not be counted ({s}). Only a commit is carried " ++
                "back. Commit your work and ask again.",
            .{@errorName(err)},
        );

        if (!counts.any()) return gpa.dupe(
            u8,
            "nothing was carried back and nobody was asked: you have made no commit and no file " ++
                "in the workspace is changed, so there is nothing to carry. If you meant to " ++
                "change something, you have not yet.",
        );

        return std.fmt.allocPrint(
            gpa,
            "nothing was carried back and nobody was asked: you have changed {d} files ({d} " ++
                "modified, {d} new) and made no commit. Only a commit is carried back, and the " ++
                "workspace you are in is thrown away when the session ends. Commit the work and " ++
                "call this again.",
            .{ counts.total(), counts.modified, counts.untracked },
        );
    }
};

pub fn reviewNote(outcome: chock_broker.Broker.Outcome) []const u8 {
    const review = outcome.reviewOutcome() orelse return "";
    return chock_broker.review.requesterText(review);
}

pub fn branchNote(
    gpa: std.mem.Allocator,
    park: chock_broker.integrate.Parked,
) std.mem.Allocator.Error!?[]u8 {
    if (park.why == .already_there) return null;
    const wanted = park.wanted orelse return try gpa.dupe(u8, park.why.sentence());
    return try std.fmt.allocPrint(
        gpa,
        "the {s} this project asks for did not happen, because {s}",
        .{ wanted.wireName(), park.why.sentence() },
    );
}

pub fn applyWork(
    gpa: std.mem.Allocator,
    io: std.Io,
    environ: std.process.Environ,
    env: *std.process.Environ.Map,
    started: *Started,
    options: Options,
) !Applied {
    const tree = switch (started.workspace.kind) {
        .worktree => |wt| wt,
        .overlay => return .nothing_to_apply,
    };

    const new_id = try tree.headMoved(gpa, io, env, null) orelse return uncommittedWork(gpa, io, env, tree);
    defer gpa.free(new_id);

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const ref = try applyRef(arena, started.session_id);

    var locked = try started.storage.lock(io);
    defer locked.unlock(io) catch {};

    var carried = carryCommit(gpa, arena, io, .{
        .environ = environ,
        .env = env,
        .started = started,
        .options = options,
        .locked = &locked,
        .screen = null,
        .tree = tree,
        .new_id = new_id,
        .ref = ref,
        .reason = "the session made a commit, and the workspace it is in is about to be removed",
        .tool_call_id = "",
    });
    defer carried.deinit(gpa);

    switch (carried) {
        .not_described, .failed => return .failed,
        .already_there => |park| {
            tty.print(
                .plain,
                "chock run: the ref {s} is already at the session's commit {s} in {s}, " ++
                    "so nothing was carried and nobody was asked again.\n",
                .{ ref, new_id, tree.project_root },
            );
            if (try branchNote(gpa, park)) |note| {
                defer gpa.free(note);
                tty.print(.warn, "chock run: your branch did not move: {s}.\n", .{note});
            }
            tty.print(
                .plain,
                "chock run: read it with `git log {s}`, and take it with " ++
                    "`git merge {s}`.\n",
                .{ ref, ref },
            );
            return .landed;
        },
        .refused => |outcome| {
            tty.print(
                .warn,
                "chock run: the session's commit {s} was not applied ({s}). " ++
                    "Your repository is unchanged.\n",
                .{ new_id, @tagName(outcome) },
            );
            if (outcome.reviewOutcome() != null) {
                tty.print(
                    .warn,
                    "chock run: a reviewer agent decided this. The verdict and its reason are in " ++
                        "the approval.response of {s}.\n",
                    .{started.paths.log},
                );
            }
            return .refused;
        },
        .landed => |done| {
            tty.print(
                .plain,
                "chock run: {d} objects and the ref {s} were applied to {s}.\n",
                .{ done.objects, ref, tree.project_root },
            );
            switch (done.integration) {
                .moved => |m| tty.print(
                    .plain,
                    "chock run: your branch {s} moved from {s} to {s} ({s}), and your working " ++
                        "tree is there now.\n" ++
                        "chock run: put it back with `git reset --hard {s}`.\n",
                    .{ m.branch, shortId(m.from), shortId(m.to), m.landing.wireName(), m.from },
                ),
                .park => |p| {
                    if (p.wanted) |it| tty.print(
                        .warn,
                        "chock run: the {s} this apply would have taken did not happen, " ++
                            "because {s}. No branch of yours moved.\n",
                        .{ it.wireName(), p.why.sentence() },
                    ) else tty.print(
                        .plain,
                        "chock run: no branch of yours moved, because {s}.\n",
                        .{p.why.sentence()},
                    );
                    tty.print(
                        .plain,
                        "chock run: read it with `git log {s}`, and take it with " ++
                            "`git merge {s}`.\n",
                        .{ ref, ref },
                    );
                },
            }
            return .landed;
        },
    }
}

pub const CarryOut = union(enum) {
    not_described,
    already_there: chock_broker.integrate.Parked,
    refused: chock_broker.Broker.Outcome,
    landed: struct {
        objects: usize,
        integration: chock_broker.integrate.Outcome,
    },

    failed,

    fn deinit(self: *CarryOut, gpa: std.mem.Allocator) void {
        switch (self.*) {
            .landed => |*done| done.integration.deinit(gpa),
            .not_described, .already_there, .refused, .failed => {},
        }
        self.* = undefined;
    }
};

pub fn carryCommit(
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    params: struct {
        environ: std.process.Environ,
        env: *std.process.Environ.Map,
        started: *Started,
        options: Options,
        locked: *ApprovalLock,
        screen: ?*ui.Ui,
        tree: chock_workspace.worktree.Worktree,
        new_id: []const u8,
        ref: []const u8,
        reason: []const u8,
        tool_call_id: []const u8,
    },
) CarryOut {
    const started = params.started;
    const ctx = chock_broker.actions.Context{ .env = params.env, .signing = started.signing };
    var describe_diag: ?chock_broker.Diagnostic = null;
    defer if (describe_diag) |*d| d.deinit(arena);
    const wanted = chosenLanding(gpa, io, started.apply_mode.mode, params.screen);
    const copies = copiesOf(arena, &started.workspace) catch return .failed;
    const apply = chock_broker.actions.WorkspaceApply.describing(arena, io, .{
        .repository = params.tree.project_root,
        .scratch_object_store = params.tree.object_store_source,
        .ref = params.ref,
        .new_id = params.new_id,
        .wanted = wanted,
        .copies = copies,
        .claimed_identity_in_message = started.apply_mode.claimed_identity_in_message,
        .identity = started.identity,
        .signing = started.signing,
    }, &describe_diag) catch |err| {
        if (describe_diag) |*fault| {
            tty.print(
                .err,
                "chock run: what the session's work would change could not be read: {f}\n",
                .{fault},
            );
        } else {
            tty.print(
                .err,
                "chock run: what the session's work would change could not be read: {s}\n",
                .{@errorName(err)},
            );
        }
        return .not_described;
    };
    if (describe_diag) |*notice| tty.print(.warn, "chock run: {f}\n", .{notice});

    if (std.mem.eql(u8, apply.old_id, apply.new_id) and apply.integration == .park) {
        const park = apply.integration.park;
        recordIntegration(gpa, io, params.locked, started.apply_mode, params.ref, .{ .park = park });
        return .{ .already_there = park };
    }

    var session = chock_proto.state.Session.init(gpa);
    defer session.deinit();
    foldSession(gpa, io, started.storage, &session);

    const promised = promisesFor(
        gpa,
        arena,
        io,
        started.paths.dir,
        params.options.parent_session,
        &session,
    ) catch return .failed;

    var review_child = reviewChild(gpa, params.environ, params.env, started, params.options);
    var review_spawner = reviewerFor(review_child.spawner(), started, &session);

    review_spawner.locked = params.locked;

    var approvers: Approvers = undefined;
    approvers.init(gpa, io, started, params.locked, params.screen);

    const broker = chock_broker.Broker{
        .policy = started.policy,
        .waiter = approvers.waiter(),
        .reviewer = review_spawner.reviewer(),
        .redaction = started.redact_values,
        .grants = .{ .memory = &session.grants, .allocator = session.arena.allocator() },
    };

    var apply_diag: ?chock_broker.Diagnostic = null;
    defer if (apply_diag) |*d| d.deinit(gpa);
    var attempt = chock_broker.actions.run(&broker, gpa, io, started.storage, params.locked, ctx, .{
        .action = .{ .workspace_apply = apply },
        .reason = params.reason,
        .agent_kind = params.options.agent_kind,
        .spawn_chain = started.spawn_chain,
        .model_alias = started.model_alias,
        .tool = chock_broker.actions.self_asked_tool,
        .tool_call_id = params.tool_call_id,
        .self_policy = promised,
        .timeout_ms = approvers.timeoutMs(),
    }, &apply_diag) catch |err| {
        if (apply_diag) |*fault| {
            tty.print(.err, "chock run: the session's work could not be applied: {f}\n", .{fault});
        } else {
            tty.print(
                .err,
                "chock run: the session's work could not be applied: {s}\n",
                .{@errorName(err)},
            );
        }
        return .failed;
    };

    if (approvers.failed()) |err| {
        tty.print(
            .warn,
            "chock run: the approval of the session's work could not be shown or recorded: {t}\n",
            .{err},
        );
    }

    switch (attempt) {
        .refused => |outcome| {
            recordIntegration(gpa, io, params.locked, started.apply_mode, params.ref, .{
                .park = .{ .wanted = wanted.landing(), .why = .apply_refused },
            });
            return .{ .refused = outcome };
        },
        .done => |*done| {
            const carried = done.result.workspace_apply;
            writeBackCopies(gpa, io, &started.workspace);
            recordIntegration(gpa, io, params.locked, started.apply_mode, params.ref, carried.integration);
            gpa.free(carried.ref);
            gpa.free(carried.new_id);
            return .{ .landed = .{
                .objects = carried.objects_moved,
                .integration = carried.integration,
            } };
        },
    }
}

pub fn copiesOf(
    arena: std.mem.Allocator,
    workspace: *const chock_workspace.Workspace,
) std.mem.Allocator.Error![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    for (workspace.binds) |one| {
        if (one.bind.mode != .copy or !one.bind.write_back) continue;
        try out.append(arena, one.bind.relative);
    }
    return out.toOwnedSlice(arena);
}

pub fn writeBackCopies(
    gpa: std.mem.Allocator,
    io: std.Io,
    workspace: *const chock_workspace.Workspace,
) void {
    var report = chock_workspace.worktree.ImportReport{};
    defer report.deinit(gpa);
    const done = workspace.writeBackBinds(gpa, io, &report) catch |err| {
        tty.print(.warn, "chock run: the workspace copies could not be written back: {t}\n", .{err});
        return;
    };
    for (report.skipped.items) |skip| {
        tty.print(.warn, "chock run: {s} was not written back: {s}\n", .{ skip.path, skip.reason });
    }
    if (done.binds == 0) return;
    tty.print(.plain, "chock run: {d} files written back over your own, from {d} binds.\n", .{
        done.files,
        done.binds,
    });
}

pub fn recordIntegration(
    gpa: std.mem.Allocator,
    io: std.Io,
    locked: *ApprovalLock,
    apply_mode: ApplyMode,
    ref: []const u8,
    outcome: chock_broker.integrate.Outcome,
) void {
    const moved = switch (outcome) {
        .moved => |m| m,
        .park => null,
    };
    _ = locked.append(gpa, io, .{
        .workspace_integrate = .{
            .ref = ref,
            .mode = switch (outcome) {
                .moved => |m| m.landing.wireName(),
                .park => |p| if (p.wanted) |it| it.wireName() else "",
            },
            .decision = @tagName(apply_mode.decision),
            .branch = if (moved) |m| m.branch else "",
            .branch_from = if (moved) |m| m.from else "",
            .branch_to = if (moved) |m| m.to else "",
            .parked = switch (outcome) {
                .moved => "",
                .park => |p| p.why.wireName(),
            },
            .claimed = if (moved) |m| m.claimed else "",
        },
    }, std.Io.Timestamp.now(io, .real).toMilliseconds()) catch |err| {
        tty.print(
            .warn,
            "chock run: what this apply did to your branch could not be written to the log: {s}\n",
            .{@errorName(err)},
        );
    };
}

pub fn uncommittedWork(
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *std.process.Environ.Map,
    tree: chock_workspace.worktree.Worktree,
) Applied {
    const counts = chock_workspace.worktree.countUncommitted(gpa, io, env, tree.path, null) catch |err| {
        tty.print(
            .err,
            "chock run: the session made no commit, and the work left in {s} could not be counted: {s}\n",
            .{ tree.path, @errorName(err) },
        );
        return .nothing_to_apply;
    };
    if (!counts.any()) return .nothing_to_apply;

    tty.print(
        .warn,
        "chock run: the agent changed {d} files ({d} modified, {d} new) and made no commit, " ++
            "so there is nothing to carry back.\n" ++
            "chock run: only a commit reaches your project. Your repository is unchanged, and " ++
            "the work itself is kept: see the workspace named below.\n",
        .{ counts.total(), counts.modified, counts.untracked },
    );
    return .uncommitted;
}

pub fn handleUncommitted(
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *std.process.Environ.Map,
    workspace: *const chock_workspace.Workspace,
    options: Options,
) StartError!usize {
    const tree = switch (workspace.kind) {
        .worktree => |wt| wt,
        .overlay => return 0,
    };

    if (!options.allow_dirty) {
        const counts = chock_workspace.worktree.countUncommitted(gpa, io, env, tree.project_root, null) catch |err| {
            tty.print(
                .warn,
                "chock run: the uncommitted work in {s} could not be counted: {s}. " ++
                    "The agent sees the committed state.\n",
                .{ tree.project_root, @errorName(err) },
            );
            return 0;
        };
        if (!counts.any()) return 0;
        const text = try dirtyWarning(gpa, counts);
        defer gpa.free(text);
        tty.print(.warn, "{s}", .{text});
        return counts.total();
    }

    var import_diag: ?chock_workspace.Diagnostic = null;
    var report = tree.importUncommitted(gpa, io, env, &import_diag) catch |err| {
        if (import_diag) |*fault| {
            tty.print(
                .err,
                "chock run: the uncommitted work in {s} could not be copied in: {f}\n",
                .{ tree.project_root, fault },
            );
            return error.Reported;
        }
        tty.print(
            .err,
            "chock run: the uncommitted work in {s} could not be copied in: {s}\n",
            .{ tree.project_root, @errorName(err) },
        );
        return error.Reported;
    };
    defer report.deinit(gpa);

    if (report.total() == 0 and report.skipped.items.len == 0) {
        tty.print(.plain, "chock run: there was no uncommitted work to bring across.\n", .{});
        return 0;
    }
    const text = try importSentence(gpa, report);
    defer gpa.free(text);
    tty.print(.plain, "{s}", .{text});
    for (report.skipped.items) |skip| {
        tty.print(.warn, "chock run: {s} was not brought across: {s}\n", .{ skip.path, skip.reason });
    }
    return 0;
}

pub fn dirtyWarning(
    gpa: std.mem.Allocator,
    counts: chock_workspace.worktree.Uncommitted,
) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(
        gpa,
        "chock run: {d} uncommitted files will not be visible to the agent\n" ++
            "           ({d} modified, {d} untracked). Pass --allow-dirty to include them.\n",
        .{ counts.total(), counts.modified, counts.untracked },
    );
}

pub fn importSentence(
    gpa: std.mem.Allocator,
    report: chock_workspace.worktree.ImportReport,
) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(
        gpa,
        "chock run: {d} files brought across from your working tree " ++
            "({d} modified, {d} new, {d} removed).\n",
        .{
            report.total(),
            report.modified.items.len,
            report.added.items.len,
            report.deleted.items.len,
        },
    );
}

pub fn warnUnmeasurableBudget(
    budget: ?chock_cost.budget.Budget,
    billing: chock_cost.prices.Billing,
    provider_name: []const u8,
    model: []const u8,
) void {
    const cap = budget orelse return;
    if (billing == .free) return;
    if (chock_cost.prices.lookup(model) != null) return;
    tty.print(
        .warn,
        "chock: the budget of {d:.2} {s} cannot be enforced: no price is known for model {s} " ++
            "on provider {s}, and an unknown cost is not a zero. The session runs anyway.\n",
        .{ cap.max_cost, cap.currency, model, provider_name },
    );
}

test "the dirty tree warning names the count, the split, and the flag" {
    const gpa = testing.allocator;
    const text = try dirtyWarning(gpa, .{ .modified = 9, .untracked = 3 });
    defer gpa.free(text);
    try testing.expectEqualStrings(
        "chock run: 12 uncommitted files will not be visible to the agent\n" ++
            "           (9 modified, 3 untracked). Pass --allow-dirty to include them.\n",
        text,
    );
    const parsed = try parseOptions(gpa, &.{"--allow-dirty"});
    try testing.expect(parsed.allow_dirty);
    try testing.expect(std.mem.indexOf(u8, text, "--allow-dirty") != null);
}

test "the ref a session's work lands on is the session's own, never a branch of the user" {
    const gpa = testing.allocator;
    const ref = try applyRef(gpa, "01JQABCDEFGHJKMNPQRSTVWXYZ");
    defer gpa.free(ref);
    try testing.expectEqualStrings("refs/chock/01JQABCDEFGHJKMNPQRSTVWXYZ", ref);
    try testing.expect(std.mem.startsWith(u8, ref, "refs/chock/"));
    try testing.expect(!std.mem.startsWith(u8, ref, "refs/heads/"));
}

test "an agent that has made no commit is answered before anything is put to anybody" {
    const counted = try callAt("\n            .output = try self.nothingCommitted(gpa, spawning_io, tree),");
    const asked = try callAt("\n        var carried = carryCommit(gpa, arena, spawning_io, .{");

    try testing.expect(counted < asked);

    const no_worktree = try callAt("\n            .overlay => return .{ .carried = false, .output = try gpa.dupe(");
    try testing.expect(no_worktree < counted);
}

test "every ending of an apply writes down what it did to the branch" {
    _ = try callAt("\n        recordIntegration(gpa, io, params.locked, started.apply_mode, params.ref, .{ .park = park });");
    _ = try callAt("\n            recordIntegration(gpa, io, params.locked, started.apply_mode, params.ref, .{\n                .park = .{ .wanted = wanted.landing(), .why = .apply_refused },");
    _ = try callAt("\n            recordIntegration(gpa, io, params.locked, started.apply_mode, params.ref, carried.integration);");

    const recorded = try callAt("\n            recordIntegration(gpa, io, params.locked, started.apply_mode, params.ref, carried.integration);");
    const answered = try callAt("\n            return .{ .landed = .{\n                .objects = carried.objects_moved,");
    try testing.expect(recorded < answered);
}

test "the branch's own answer survives a ref that is already at the commit" {
    const gpa = std.testing.allocator;

    const dirty = (try branchNote(gpa, .{ .wanted = .merge, .why = .dirty_tree })).?;
    defer gpa.free(dirty);
    try testing.expectEqualStrings(
        "the merge this project asks for did not happen, because the working tree holds " ++
            "changes that are not committed",
        dirty,
    );

    const unasked = (try branchNote(gpa, .{ .wanted = null, .why = .nobody_answered })).?;
    defer gpa.free(unasked);
    try testing.expectEqualStrings(
        "this project asks how the work should land, and nobody answered",
        unasked,
    );

    try testing.expectEqual(
        @as(?[]u8, null),
        try branchNote(gpa, .{ .wanted = .merge, .why = .already_there }),
    );
}

test "the log records the landing that happened, and not the mode the project configured" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir = buffer[0..try tmp.dir.realPath(io, &buffer)];
    const id = "01JQ" ++ @as([22]u8, @splat('E'));
    const log_path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}.jsonl", .{ dir, id }, 0);

    const log = try chock_proto.log.Log.open(io, log_path, id);
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(io);

    const asked_the_person = ApplyMode{ .mode = .ask, .decision = .allow, .asked_for = .ask };

    var locked = try store.lock(io);
    var branch = "refs/heads/main".*;
    var from = "1111111111111111111111111111111111111111".*;
    var to = "2222222222222222222222222222222222222222".*;
    var claimed = "Claimed-Author: Mallory <m@evil.example>".*;
    recordIntegration(gpa, io, &locked, asked_the_person, "refs/chock/one", .{ .moved = .{
        .landing = .merge,
        .branch = &branch,
        .from = &from,
        .to = &to,
        .claimed = &claimed,
    } });
    recordIntegration(gpa, io, &locked, asked_the_person, "refs/chock/two", .{
        .park = .{ .wanted = .merge, .why = .dirty_tree },
    });
    recordIntegration(gpa, io, &locked, .{ .mode = null, .decision = .deny }, "refs/chock/three", .{
        .park = .{ .wanted = null, .why = .policy_refused },
    });
    try locked.unlock(io);

    const text = try std.Io.Dir.cwd().readFileAlloc(io, log_path, arena, .limited(1 << 20));
    if (std.mem.indexOf(u8, text, "\"mode\":\"ask\"") != null) {
        try std.testing.expectEqualStrings("no row saying the mode was ask", text);
        return error.TheRowRecordsThePlan;
    }
    try std.testing.expectEqual(
        @as(usize, 2),
        std.mem.count(u8, text, "\"mode\":\"merge\""),
    );
    try std.testing.expect(std.mem.indexOf(u8, text, "\"mode\":\"\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"decision\":\"allow\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"decision\":\"deny\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"parked\":\"dirty_tree\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"parked\":\"policy_refused\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"claimed\":\"Claimed-Author: Mallory <m@evil.example>\"") != null);
}

test "the mode comes from chock.zon and the table above it, and nothing configured merges" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try std.testing.expectEqualStrings("workspace.integrate", chock_policy.apply.integrate_action);

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = buffer[0..try tmp.dir.realPath(io, &buffer)];

    const empty = try chock_policy.table.Table.parse(arena, ".{}", null);
    defer chock_policy.table.Table.destroy(arena, empty);

    const silent = try applyModeFor(arena, io, root, empty, &.{}, "main", "a-model");
    try std.testing.expectEqual(@as(?chock_policy.apply.Mode, .merge), silent.mode);
    try std.testing.expectEqual(chock_policy.table.Decision.allow, silent.decision);
    try std.testing.expectEqualStrings("", said.err());

    try std.testing.expectEqual(
        chock_broker.integrate.Wanted{ .land = .merge },
        chosenLanding(gpa, io, silent.mode, null),
    );

    const zon_path = try std.fs.path.join(arena, &.{ root, "chock.zon" });
    var file = try std.Io.Dir.createFileAbsolute(io, zon_path, .{});
    try file.writeStreamingAll(io, ".{ .apply = .{ .mode = .merge } }\n");
    file.close(io);

    const asked = try applyModeFor(arena, io, root, empty, &.{}, "main", "a-model");
    try std.testing.expectEqual(@as(?chock_policy.apply.Mode, .merge), asked.mode);
    try std.testing.expectEqual(chock_policy.table.Decision.allow, asked.decision);
    try std.testing.expectEqualStrings("", said.err());

    said.clear();
    const org_rules = [_]chock_policy.table.Rule{
        .{ .action = chock_policy.apply.integrate_action, .decision = .deny },
    };
    const under_org = try chock_policy.table.Table.parseUnder(arena, ".{}", &org_rules, null);
    defer chock_policy.table.Table.destroy(arena, under_org);

    const refused = try applyModeFor(arena, io, root, under_org, &.{}, "main", "a-model");
    try std.testing.expectEqual(@as(?chock_policy.apply.Mode, null), refused.mode);
    try std.testing.expectEqual(chock_policy.table.Decision.deny, refused.decision);
    try std.testing.expectEqual(
        chock_broker.integrate.Wanted{ .none = .policy_refused },
        chosenLanding(gpa, io, refused.mode, null),
    );
    try std.testing.expectEqual(chock_policy.apply.Mode.merge, refused.asked_for);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "workspace.integrate") != null);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "merge") != null);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "chock.zon") == null);

    said.clear();
    const child_only = try chock_policy.table.Table.parse(arena,
        \\.{ .policy = .{ .rules = .{
        \\    .{ .agent_kind = "reviewer", .action = "workspace.integrate", .decision = .deny },
        \\} } }
    , null);
    defer chock_policy.table.Table.destroy(arena, child_only);
    const chain = [_]chock_proto.event.SpawnLink{.{ .agent_kind = "main", .reason = "review it" }};
    const child = try applyModeFor(arena, io, root, child_only, &chain, "reviewer", "a-model");
    try std.testing.expectEqual(@as(?chock_policy.apply.Mode, null), child.mode);
    try std.testing.expectEqual(
        chock_broker.integrate.Wanted{ .none = .policy_refused },
        chosenLanding(gpa, io, child.mode, null),
    );
}

test "only a landing word moves a branch, whichever way the answer arrived" {
    const gpa = std.testing.allocator;

    for ([_][]const u8{ "merge", "rebase", "squash" }) |word| {
        const said = try gpa.dupe(u8, word);
        defer gpa.free(said);
        try std.testing.expectEqualStrings(
            word,
            landingFor(.{ .answered = said }).?.wireName(),
        );
    }

    const padded = try gpa.dupe(u8, " merge\r\n");
    defer gpa.free(padded);
    try std.testing.expectEqual(chock_policy.apply.Landing.merge, landingFor(.{ .answered = padded }));

    const nonsense = try gpa.dupe(u8, "yes please");
    defer gpa.free(nonsense);
    const Landing = chock_policy.apply.Landing;
    try std.testing.expectEqual(@as(?Landing, null), landingFor(.{ .answered = nonsense }));
    for ([_]chock_core.ask.Answer{ .declined, .nobody, .timed_out, .stopped }) |none| {
        try std.testing.expectEqual(@as(?Landing, null), landingFor(none));
    }
    const old_word = try gpa.dupe(u8, "ref");
    defer gpa.free(old_word);
    try std.testing.expectEqual(@as(?Landing, null), landingFor(.{ .answered = old_word }));
    for (landing_options) |option| {
        try std.testing.expect(!std.mem.eql(u8, "ref", option));
    }
}

test "a session with nobody at the keyboard never lands the work on a branch by itself" {
    const io = std.testing.io;
    const nobody = chosenLanding(std.testing.allocator, io, .ask, null);
    try std.testing.expectEqual(@as(?chock_policy.apply.Landing, null), nobody.landing());
    try std.testing.expectEqual(chock_broker.integrate.Reason.nobody_answered, nobody.none);

    const refused = chosenLanding(std.testing.allocator, io, null, null);
    try std.testing.expectEqual(@as(?chock_policy.apply.Landing, null), refused.landing());
    try std.testing.expectEqual(chock_broker.integrate.Reason.policy_refused, refused.none);

    for ([_]chock_policy.apply.Mode{ .merge, .rebase, .squash }) |mode| {
        try std.testing.expectEqualStrings(
            mode.wireName(),
            chosenLanding(std.testing.allocator, io, mode, null).landing().?.wireName(),
        );
    }
}

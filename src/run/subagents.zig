//! The children a session starts. A subagent of its own, and the reviewer the
//! policy table names for the work a session hands back.

const std = @import("std");
const chock_broker = @import("chock-broker");
const chock_core = @import("chock-core");
const chock_cost = @import("chock-cost");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const subagent = chock_core.subagent;

const session_paths = @import("../session.zig");
const tty = @import("../tty.zig");
const run = @import("../run.zig");
const Options = run.Options;
const Started = run.Started;
const agentRole = run.agentRole;
const foldSessionById = @import("fold.zig").foldSessionById;
const mainForDaemon = run.mainForDaemon;
const parseOptions = run.parseOptions;
const refuseProviderAndModel = run.refuseProviderAndModel;
const start = run.start;
const ApprovalLock = @import("approvals.zig").ApprovalLock;

const testing = std.testing;

pub const SubagentSpawner = struct {
    gpa: std.mem.Allocator,
    environ: std.process.Environ,
    env: *std.process.Environ.Map,
    started: *const Started,
    agent_kind: []const u8,
    no_scratchpad: bool = false,

    pub fn spawner(self: *SubagentSpawner) chock_core.subagent.Spawner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.subagent.Spawner.VTable{ .prepare = prepareFn, .run = runFn };

    pub fn prepareFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: chock_core.subagent.Request,
    ) chock_core.subagent.Error!chock_core.subagent.Prepared {
        _ = request;
        const self: *SubagentSpawner = @ptrCast(@alignCast(ptr));

        const id = session_paths.newId(io);
        var paths = session_paths.pathsFor(allocator, self.env, self.started.project_root, &id) catch {
            tty.print(.err, "chock run: the session path for a subagent could not be built\n", .{});
            return error.ChildNotStarted;
        };
        defer paths.deinit();

        const child_session = try allocator.dupe(u8, &id);
        errdefer allocator.free(child_session);
        const log_path = try allocator.dupe(u8, paths.log);
        errdefer allocator.free(log_path);

        const scratchpad_path = if (self.no_scratchpad)
            try allocator.dupe(u8, "")
        else if (self.started.scratch_dir) |parent_dir|
            chock_core.subagent.childDir(allocator, parent_dir, child_session) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.BadChildId => return error.ChildNotStarted,
            }
        else
            try allocator.dupe(u8, "");

        return .{
            .child_session = child_session,
            .log_path = log_path,
            .scratchpad_path = scratchpad_path,
        };
    }

    pub fn runFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: chock_core.subagent.Request,
        prepared: chock_core.subagent.Prepared,
    ) chock_core.subagent.Error!chock_core.subagent.Report {
        _ = io;
        const self: *SubagentSpawner = @ptrCast(@alignCast(ptr));

        const chain = try chock_core.subagent.Command.chainBelow(
            allocator,
            self.started.spawn_chain,
            self.agent_kind,
            request.reason,
        );
        defer allocator.free(chain);

        const argv = try chock_core.subagent.commandLine(allocator, .{
            .exe_path = self.started.exe_path,
            .project_root = self.started.project_root,
            .parent_session = self.started.session_id,
            .parent_chain = chain,
            .provider = self.started.model_alias,
            .model = self.started.model,
        }, request, prepared);
        defer chock_core.subagent.freeCommandLine(allocator, argv);

        tty.print(.plain, "chock: subagent {s} ({s}) started\n", .{ prepared.child_session, request.agent_kind });
        self.runToTheEnd(argv);

        return readChildLog(allocator, prepared, request.shape);
    }

    pub fn runToTheEnd(self: *SubagentSpawner, argv: []const []const u8) void {
        if (argv.len < 2 or !std.mem.eql(u8, argv[1], "run")) {
            tty.print(.err, "chock: the subagent command is not a run\n", .{});
            return;
        }

        var arena_state = std.heap.ArenaAllocator.init(self.gpa);
        defer arena_state.deinit();
        const previous_human_out = tty.useScopedHumanOut(false);
        defer _ = tty.useScopedHumanOut(previous_human_out);

        const status = mainForDaemon(
            arena_state.allocator(),
            self.gpa,
            self.environ,
            argv[0],
            argv[2..],
        ) catch |err| {
            tty.print(.err, "chock: the subagent failed: {t}\n", .{err});
            return;
        };
        if (status != 0) {
            tty.print(.warn, "chock: the subagent exited {d}\n", .{status});
        }
    }

    pub fn readChildLog(
        allocator: std.mem.Allocator,
        prepared: chock_core.subagent.Prepared,
        shape: chock_core.subagent.Shape,
    ) chock_core.subagent.Error!chock_core.subagent.Report {
        var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{});
        defer threaded.deinit();
        const io = threaded.io();

        const path = try allocator.dupeSentinel(u8, prepared.log_path, 0);
        defer allocator.free(path);

        var log = chock_proto.log.Log.open(io, path, prepared.child_session) catch {
            return .{
                .outcome = .died,
                .result = try std.fmt.allocPrint(
                    allocator,
                    "the subagent's log at {s} could not be opened, so the subagent never started",
                    .{prepared.log_path},
                ),
            };
        };
        defer log.close(io);

        var backing = chock_proto.storage.JsonLines{ .log = log };
        return chock_core.subagent.readReport(allocator, io, backing.storage(), shape);
    }
};

const ReviewSpawner = struct {
    child: chock_core.subagent.Spawner,
    budget: ?chock_cost.budget.Budget,
    nothing_left: bool,
    refused_by_limits: ?chock_policy.subagents.Refusal,
    locked: ?*ApprovalLock = null,

    const SpawnNotRecorded = error{NoLog} || chock_proto.storage.StorageError;

    pub fn reviewer(self: *ReviewSpawner) chock_broker.review.Reviewer {
        return .{
            .ptr = self,
            .vtable = &vtable,
            .kind = chock_broker.review.default_kind,
        };
    }

    const vtable = chock_broker.review.Reviewer.VTable{ .review = reviewFn };

    fn reviewFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        case: chock_broker.review.Case,
    ) chock_broker.review.ReviewError!chock_broker.review.Report {
        const self: *ReviewSpawner = @ptrCast(@alignCast(ptr));

        if (self.refused_by_limits) |refusal| {
            tty.print(
                .warn,
                "chock: no reviewer was started for {s}: chock.zon's {s} does not allow one here\n",
                .{ case.action, refusal.limitName() },
            );
            return error.ReviewNotRun;
        }
        if (self.nothing_left) {
            tty.print(
                .warn,
                "chock: no reviewer was started for {s}: this session has spent the whole budget " ++
                    "in chock.zon, so there is nothing to pay a review with\n",
                .{case.action},
            );
            return error.ReviewNotRun;
        }

        const task = try chock_broker.review.taskFor(gpa, case);
        defer gpa.free(task);

        const request = chock_core.subagent.Request{
            .agent_kind = chock_broker.review.default_kind,
            .task = task,
            .shape = .{ .schema = &chock_broker.review.result_fields },
            .reason = case.action,
            .budget = self.budget,
        };

        const prepared = self.child.prepare(gpa, io, request) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ChildNotStarted => return error.ReviewNotRun,
        };
        defer chock_core.subagent.freePrepared(gpa, prepared);

        self.recordSpawn(gpa, io, request, prepared) catch {
            tty.print(
                .warn,
                "chock: no reviewer was started for {s}: the spawn could not be written to this " ++
                    "session's log, and a child nothing counts is a child that does not run\n",
                .{case.action},
            );
            return error.ReviewNotRun;
        };

        const report = self.child.run(gpa, io, request, prepared) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ChildNotStarted => return error.ReviewNotRun,
        };
        defer chock_core.subagent.freeReport(gpa, report);

        if (report.outcome != .finished) {
            tty.print(
                .warn,
                "chock: the reviewer for {s} ended {s}: {s}\n",
                .{ case.action, report.outcome.wireName(), report.result },
            );
            return error.ReviewNotRun;
        }

        return chock_broker.review.readAnswer(gpa, report.result);
    }

    fn recordSpawn(
        self: *ReviewSpawner,
        gpa: std.mem.Allocator,
        io: std.Io,
        request: chock_core.subagent.Request,
        prepared: chock_core.subagent.Prepared,
    ) SpawnNotRecorded!void {
        const handle = self.locked orelse return error.NoLog;
        _ = try handle.append(gpa, io, .{ .session_spawn = .{
            .child_session = prepared.child_session,
            .child_agent_kind = request.agent_kind,
            .reason = request.reason,
            .budget_max_cost = if (self.budget) |one| one.max_cost else 0,
            .budget_currency = if (self.budget) |one| one.currency else "",
        } }, std.Io.Timestamp.now(io, .real).toMilliseconds());
    }
};

pub fn reviewerFor(
    child: chock_core.subagent.Spawner,
    started: *const Started,
    session: anytype,
) ReviewSpawner {
    const bounds = reviewBounds(
        started.subagents,
        .{ .depth = started.spawn_chain.len + 1, .width = session.children.items.len },
        started.budget,
        session.spend,
        session.children.items,
    );

    return .{
        .child = child,
        .budget = bounds.budget,
        .nothing_left = bounds.nothing_left,
        .refused_by_limits = bounds.refused_by_limits,
    };
}

pub fn reviewChild(
    gpa: std.mem.Allocator,
    environ: std.process.Environ,
    env: *std.process.Environ.Map,
    started: *const Started,
    options: Options,
) SubagentSpawner {
    return .{
        .gpa = gpa,
        .environ = environ,
        .env = env,
        .started = started,
        .agent_kind = options.agent_kind,
        .no_scratchpad = true,
    };
}

const ReviewBounds = struct {
    budget: ?chock_cost.budget.Budget,
    nothing_left: bool,
    refused_by_limits: ?chock_policy.subagents.Refusal,
};

fn reviewBounds(
    limits: chock_policy.subagents.Limits,
    standing: chock_policy.subagents.Standing,
    cap: ?chock_cost.budget.Budget,
    spend: chock_proto.state.Spend,
    children: []const chock_proto.state.Child,
) ReviewBounds {
    const committed = chock_core.subagent.committedToChildren(children, cap);
    return .{
        .budget = chock_core.subagent.budgetSlice(cap, spend, committed, 1),
        .nothing_left = chock_core.subagent.nothingLeft(cap, spend, committed),
        .refused_by_limits = chock_policy.subagents.check(limits, standing),
    };
}

const max_ancestor_sessions: usize = chock_policy.subagents.max_settable;

pub fn promisesFor(
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    parent_session: []const u8,
    session: anytype,
) std.mem.Allocator.Error![]const chock_policy.ratchet.Restriction {
    var out: std.ArrayList(chock_policy.ratchet.Restriction) = .empty;
    try appendPromises(arena, &out, session.self_policy.restrictions.items);

    var next: []const u8 = parent_session;
    var walked: usize = 0;
    while (next.len != 0) {
        if (!session_paths.isValidId(next)) {
            tty.print(
                .warn,
                "chock run: {s} is not a session identifier, so the promises of the sessions " ++
                    "above this one were not read.\n",
                .{next},
            );
            break;
        }
        walked += 1;
        if (walked > max_ancestor_sessions) {
            tty.print(
                .warn,
                "chock run: the sessions above this one go more than {d} deep, so the ones " ++
                    "above that were not read.\n",
                .{max_ancestor_sessions},
            );
            break;
        }

        var ancestor = chock_proto.state.Session.init(gpa);
        defer ancestor.deinit();
        const whole = foldSessionById(gpa, io, dir, next, &ancestor);
        try appendPromises(arena, &out, ancestor.self_policy.restrictions.items);
        if (!whole) {
            tty.print(
                .warn,
                "chock run: the log of session {s} could not be read to its end, so a promise " ++
                    "it or the sessions above it made may not be applied here.\n",
                .{next},
            );
            break;
        }
        next = try arena.dupe(u8, ancestor.parent_session);
    }
    return out.toOwnedSlice(arena);
}

fn appendPromises(
    arena: std.mem.Allocator,
    out: *std.ArrayList(chock_policy.ratchet.Restriction),
    folded: []const chock_proto.event.SelfRestriction,
) std.mem.Allocator.Error!void {
    const read = try chock_core.self_policy.restrictionsFrom(arena, folded);
    defer arena.free(read);
    for (read) |one| {
        try out.append(arena, .{
            .action = try arena.dupe(u8, one.action),
            .ceiling = one.ceiling,
            .reason = try arena.dupe(u8, one.reason),
        });
    }
}

test "a promise a parent made binds its subagents, out of the parent's own log" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir = dir_buffer[0..try tmp.dir.realPath(io, &dir_buffer)];

    const grandparent = "01JQ" ++ @as([22]u8, @splat('A'));
    const parent = "01JQ" ++ @as([22]u8, @splat('B'));

    const Writer = struct {
        fn write(
            allocator: std.mem.Allocator,
            inner_io: std.Io,
            at: []const u8,
            id: []const u8,
            parent_id: []const u8,
            events: []const chock_proto.event.Event,
        ) !void {
            const path = try std.fmt.allocPrintSentinel(allocator, "{s}/{s}.jsonl", .{ at, id }, 0);
            defer allocator.free(path);
            const log = try chock_proto.log.Log.open(inner_io, path, id);
            var backing = chock_proto.storage.JsonLines{ .log = log };
            const store = backing.storage();
            defer store.close(inner_io);
            var locked = try store.lock(inner_io);
            _ = try locked.append(allocator, inner_io, .{ .session_start = .{
                .agent_kind = "main",
                .model_alias = "main",
                .parent_session = parent_id,
            } }, 1);
            for (events, 2..) |one, time| {
                _ = try locked.append(allocator, inner_io, one, @intCast(time));
            }
            try locked.unlock(inner_io);
        }
    };

    try Writer.write(gpa, io, dir, grandparent, "", &.{
        .{ .policy_self = .{ .restrictions = &.{.{
            .action = "workspace.apply",
            .ceiling = .deny,
            .reason = "the user asked for a read only review",
        }} } },
    });
    try Writer.write(gpa, io, dir, parent, grandparent, &.{
        .{ .policy_self = .{ .restrictions = &.{.{
            .action = "net.fetch",
            .ceiling = .ask,
            .reason = "no network without a person",
        }} } },
    });

    var child = chock_proto.state.Session.init(gpa);
    defer child.deinit();
    try child.apply(.{ .id = 1, .session = "01CHILD", .time_ms = 1, .event = .{ .policy_self = .{
        .restrictions = &.{.{
            .action = "git.push",
            .ceiling = .deny,
            .reason = "nothing leaves this machine",
        }},
    } } });

    const promised = try promisesFor(gpa, arena, io, dir, parent, &child);
    try std.testing.expectEqual(@as(usize, 3), promised.len);

    try std.testing.expectEqual(
        chock_policy.table.Decision.deny,
        chock_policy.ratchet.ceilingFor(promised, "workspace.apply"),
    );
    try std.testing.expectEqual(
        chock_policy.table.Decision.ask,
        chock_policy.ratchet.ceilingFor(promised, "net.fetch"),
    );
    try std.testing.expectEqual(
        chock_policy.table.Decision.deny,
        chock_policy.ratchet.ceilingFor(promised, "git.push"),
    );
    try std.testing.expectEqual(
        chock_policy.table.Decision.allow,
        chock_policy.ratchet.ceilingFor(promised, "nix.build"),
    );

    const alone = try promisesFor(gpa, arena, io, dir, "", &child);
    try std.testing.expectEqual(@as(usize, 1), alone.len);
    try std.testing.expectEqual(
        chock_policy.table.Decision.allow,
        chock_policy.ratchet.ceilingFor(alone, "workspace.apply"),
    );

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    const gone = "01JQ" ++ @as([22]u8, @splat('Z'));
    const missing = try promisesFor(gpa, arena, io, dir, gone, &child);
    try std.testing.expectEqual(@as(usize, 1), missing.len);
    try std.testing.expectEqual(
        chock_policy.table.Decision.deny,
        chock_policy.ratchet.ceilingFor(missing, "git.push"),
    );
    try std.testing.expect(std.mem.indexOf(u8, said.err(), gone) != null);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "may not be applied") != null);

    said.clear();
    const bad = try promisesFor(gpa, arena, io, dir, "../../etc", &child);
    try std.testing.expectEqual(@as(usize, 1), bad.len);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "not a session identifier") != null);
    try std.testing.expectEqualStrings("", said.out());
}

const tree_child_path = @import("tree_child_path").tree_child_path;

test "a promise a grandparent made binds a grandchild of a tree that really ran" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root_dir = dir_buffer[0..try tmp.dir.realPath(io, &dir_buffer)];
    try tmp.dir.createDir(io, "project", .default_dir);
    try tmp.dir.createDir(io, "sessions", .default_dir);

    const project = try std.fmt.allocPrint(arena, "{s}/project", .{root_dir});
    const dir = try std.fmt.allocPrint(arena, "{s}/sessions", .{root_dir});

    const root_session = "01JQ" ++ @as([22]u8, @splat('A'));
    try runTreeAgent(arena, io, project, dir, root_session,
        \\promise workspace.apply deny the user asked for a read only review
        \\spawn coder
        \\> promise net.fetch ask no network without a person
        \\> spawn worker
        \\> > promise git.push deny nothing leaves this machine
        \\> > say I read the parser
    );

    var top = chock_proto.state.Session.init(gpa);
    defer top.deinit();
    try std.testing.expect(foldSessionById(gpa, io, dir, root_session, &top));
    try std.testing.expectEqual(@as(usize, 1), top.children.items.len);

    var middle = chock_proto.state.Session.init(gpa);
    defer middle.deinit();
    const middle_id = try arena.dupe(u8, top.children.items[0].session);
    try std.testing.expect(foldSessionById(gpa, io, dir, middle_id, &middle));
    try std.testing.expectEqual(@as(usize, 1), middle.children.items.len);

    var bottom = chock_proto.state.Session.init(gpa);
    defer bottom.deinit();
    const bottom_id = try arena.dupe(u8, middle.children.items[0].session);
    try std.testing.expect(foldSessionById(gpa, io, dir, bottom_id, &bottom));
    try std.testing.expect(session_paths.isValidId(middle_id));
    try std.testing.expect(session_paths.isValidId(bottom_id));
    try std.testing.expectEqualStrings(middle_id, bottom.parent_session);

    const promised = try promisesFor(gpa, arena, io, dir, bottom.parent_session, &bottom);
    try std.testing.expectEqual(@as(usize, 3), promised.len);
    try std.testing.expectEqual(
        chock_policy.table.Decision.deny,
        chock_policy.ratchet.ceilingFor(promised, "workspace.apply"),
    );
    try std.testing.expectEqual(
        chock_policy.table.Decision.ask,
        chock_policy.ratchet.ceilingFor(promised, "net.fetch"),
    );
    try std.testing.expectEqual(
        chock_policy.table.Decision.deny,
        chock_policy.ratchet.ceilingFor(promised, "git.push"),
    );
    try std.testing.expectEqual(
        chock_policy.table.Decision.allow,
        chock_policy.ratchet.ceilingFor(promised, "nix.build"),
    );

    const at_the_middle = try promisesFor(gpa, arena, io, dir, middle.parent_session, &middle);
    try std.testing.expectEqual(@as(usize, 2), at_the_middle.len);
    try std.testing.expectEqual(
        chock_policy.table.Decision.allow,
        chock_policy.ratchet.ceilingFor(at_the_middle, "git.push"),
    );
    const alone = try promisesFor(gpa, arena, io, dir, "", &bottom);
    try std.testing.expectEqual(@as(usize, 1), alone.len);
    try std.testing.expectEqual(
        chock_policy.table.Decision.allow,
        chock_policy.ratchet.ceilingFor(alone, "workspace.apply"),
    );
}

fn runTreeAgent(
    arena: std.mem.Allocator,
    io: std.Io,
    project: []const u8,
    dir: []const u8,
    session: []const u8,
    task: []const u8,
) !void {
    const prepared = chock_core.subagent.Prepared{
        .child_session = try arena.dupe(u8, session),
        .log_path = try std.fmt.allocPrint(arena, "{s}/{s}.jsonl", .{ dir, session }),
        .scratchpad_path = try arena.dupe(u8, ""),
    };
    const argv = try chock_core.subagent.commandLine(arena, .{
        .exe_path = tree_child_path,
        .project_root = project,
        .parent_session = "",
    }, .{
        .agent_kind = "main",
        .task = task,
        .reason = chock_core.subagent.reasonFor(task),
    }, prepared);

    var env = try std.testing.environ.createMap(arena);
    defer env.deinit();
    try env.put("CHOCK_TEST_SESSION_DIR", dir);

    var child = try std.process.spawn(io, .{
        .argv = argv,
        .environ_map = &env,
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    _ = child.wait(io) catch {};
}

test "a review that this session cannot pay for or start is refused, never skipped" {
    const cap = chock_cost.budget.Budget{ .max_cost = 5.0, .currency = "USD" };
    const limits = chock_policy.subagents.Limits{ .max_depth = 3, .max_width = 2 };
    const fresh = chock_proto.state.Spend{ .amount = 1.0, .currency = "USD", .turns = 3 };
    const first = chock_policy.subagents.Standing{ .depth = 1, .width = 0 };

    {
        const bounds = reviewBounds(limits, first, cap, fresh, &.{});
        try std.testing.expectEqual(@as(?chock_policy.subagents.Refusal, null), bounds.refused_by_limits);
        try std.testing.expect(!bounds.nothing_left);
        try std.testing.expectEqual(@as(f64, 4.0), bounds.budget.?.max_cost);
        try std.testing.expectEqualStrings("USD", bounds.budget.?.currency);
    }

    {
        const gone = chock_proto.state.Spend{ .amount = 5.5, .currency = "USD", .turns = 9 };
        const bounds = reviewBounds(limits, first, cap, gone, &.{});
        try std.testing.expectEqual(@as(?chock_cost.budget.Budget, null), bounds.budget);
        try std.testing.expect(bounds.nothing_left);
    }

    {
        const promised = [_]chock_proto.state.Child{
            .{ .session = "01A", .agent_kind = "worker", .reason = "one", .budget_max_cost = 4.0, .budget_currency = "USD" },
        };
        const bounds = reviewBounds(limits, first, cap, fresh, &promised);
        try std.testing.expectEqual(@as(?chock_cost.budget.Budget, null), bounds.budget);
        try std.testing.expect(bounds.nothing_left);
    }

    {
        const deep = chock_policy.subagents.Standing{ .depth = 3, .width = 0 };
        const bounds = reviewBounds(limits, deep, cap, fresh, &.{});
        try std.testing.expectEqual(chock_policy.subagents.Refusal.depth, bounds.refused_by_limits.?);
    }

    {
        const none_allowed = chock_policy.subagents.Limits{ .max_depth = 6, .max_width = 0 };
        const bounds = reviewBounds(none_allowed, first, cap, fresh, &.{});
        try std.testing.expectEqual(chock_policy.subagents.Refusal.width, bounds.refused_by_limits.?);
    }

    {
        const bounds = reviewBounds(limits, first, null, fresh, &.{});
        try std.testing.expectEqual(@as(?chock_cost.budget.Budget, null), bounds.budget);
        try std.testing.expect(!bounds.nothing_left);
        try std.testing.expectEqual(@as(?chock_policy.subagents.Refusal, null), bounds.refused_by_limits);
    }
}

test "the reviewer this run wires in is the kind the policy table names, and it gets no scratchpad" {
    var child = reviewChild(std.testing.allocator, .empty, undefined, undefined, .{});
    var spawner = ReviewSpawner{
        .child = child.spawner(),
        .budget = null,
        .nothing_left = false,
        .refused_by_limits = null,
    };
    try std.testing.expectEqualStrings(
        chock_broker.review.default_kind,
        spawner.reviewer().kind,
    );
    try std.testing.expect(child.no_scratchpad);
}

const FakeReviewChild = struct {
    prepared: usize = 0,
    ran: usize = 0,
    outcome: chock_proto.event.AgentOutcome = .finished,
    answer: []const u8 = "{\"verdict\":\"approve\",\"why\":\"the diff is the fix the task asked for\"}",

    fn spawner(self: *FakeReviewChild) chock_core.subagent.Spawner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.subagent.Spawner.VTable{ .prepare = prepareFn, .run = runFn };

    fn prepareFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: chock_core.subagent.Request,
    ) chock_core.subagent.Error!chock_core.subagent.Prepared {
        _ = io;
        _ = request;
        const self: *FakeReviewChild = @ptrCast(@alignCast(ptr));
        self.prepared += 1;
        return .{
            .child_session = try allocator.dupe(u8, "01REVIEWCHILD"),
            .log_path = try allocator.dupe(u8, "/tmp/chock/01REVIEWCHILD/log.jsonl"),
            .scratchpad_path = try allocator.dupe(u8, ""),
        };
    }

    fn runFn(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: chock_core.subagent.Request,
        prepared: chock_core.subagent.Prepared,
    ) chock_core.subagent.Error!chock_core.subagent.Report {
        _ = io;
        _ = request;
        _ = prepared;
        const self: *FakeReviewChild = @ptrCast(@alignCast(ptr));
        self.ran += 1;
        return .{ .outcome = self.outcome, .result = try allocator.dupe(u8, self.answer) };
    }
};

const a_case = chock_broker.review.Case{
    .action = "workspace.apply",
    .summary = "move 3 objects and one ref",
    .detail = "a1b2c3 fix the parser\n",
    .reason = "the session made a commit",
    .chain = &.{ "main", "coder" },
    .decision = .agent_review,
};

test "a reviewer is a child in its parent's log, so the width bound can see it" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01PARENT");
    const storage = backing.storage();
    defer storage.close(io);

    var locked = try storage.lock(io);

    var child = FakeReviewChild{};
    var spawner = ReviewSpawner{
        .child = child.spawner(),
        .budget = .{ .max_cost = 4.0, .currency = "USD" },
        .nothing_left = false,
        .refused_by_limits = null,
        .locked = &locked,
    };

    const report = try spawner.reviewer().review(gpa, io, a_case);
    defer chock_broker.review.freeReport(gpa, report);
    try std.testing.expectEqual(@as(usize, 1), child.ran);
    try std.testing.expectEqual(chock_broker.review.Verdict.approved, report.verdict);

    try locked.unlock(io);

    var session = chock_proto.state.Session.init(gpa);
    defer session.deinit();
    var spawn_events: usize = 0;
    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        try session.apply(parsed.value);
        if (parsed.value.event == .session_spawn) spawn_events += 1;
    }

    try std.testing.expectEqual(@as(usize, 1), spawn_events);
    try std.testing.expectEqual(@as(usize, 1), session.children.items.len);
    try std.testing.expectEqualStrings(
        chock_broker.review.default_kind,
        session.children.items[0].agent_kind,
    );
    try std.testing.expectEqualStrings("01REVIEWCHILD", session.children.items[0].session);
    try std.testing.expectEqual(@as(f64, 4.0), session.children.items[0].budget_max_cost);

    const one_child = chock_policy.subagents.Limits{ .max_depth = 6, .max_width = 1 };
    const standing = chock_policy.subagents.Standing{
        .depth = 1,
        .width = session.children.items.len,
    };
    const after = reviewBounds(one_child, standing, null, session.spend, session.children.items);
    try std.testing.expectEqual(chock_policy.subagents.Refusal.width, after.refused_by_limits.?);

    const before = reviewBounds(one_child, .{ .depth = 1, .width = 0 }, null, session.spend, &.{});
    try std.testing.expectEqual(@as(?chock_policy.subagents.Refusal, null), before.refused_by_limits);
}

test "a reviewer nothing can record does not run, and that is a refusal" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var child = FakeReviewChild{};
    var spawner = ReviewSpawner{
        .child = child.spawner(),
        .budget = null,
        .nothing_left = false,
        .refused_by_limits = null,
        .locked = null,
    };

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    try std.testing.expectError(
        error.ReviewNotRun,
        spawner.reviewer().review(gpa, io, a_case),
    );
    try std.testing.expectEqual(@as(usize, 1), child.prepared);
    try std.testing.expectEqual(@as(usize, 0), child.ran);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), "no reviewer was started") != null);
    try std.testing.expect(std.mem.indexOf(u8, said.err(), a_case.action) != null);
    try std.testing.expectEqualStrings("", said.out());
}

test "a reviewer child reads its own command line and holds no tools because of what it reads" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const argv = try chock_core.subagent.commandLine(arena, .{
        .exe_path = "/nix/store/aaa-chock/bin/chock",
        .project_root = "/home/someone/project",
        .parent_session = "01PARENT",
        .parent_chain = &.{.{ .agent_kind = "main", .reason = "workspace.apply" }},
    }, .{
        .agent_kind = chock_broker.review.default_kind,
        .task = "a case to weigh",
        .shape = .{ .schema = &chock_broker.review.result_fields },
        .reason = "workspace.apply",
    }, .{
        .child_session = try arena.dupe(u8, "01REVIEWER"),
        .log_path = try arena.dupe(u8, "/tmp/chock/01REVIEWER/log.jsonl"),
        .scratchpad_path = try arena.dupe(u8, ""),
    });

    const options = try parseOptions(arena, argv[2..]);
    try std.testing.expectEqualStrings(chock_broker.review.default_kind, options.agent_kind);
    try std.testing.expectEqual(chock_core.tools.Role.arbitrator, agentRole(options));

    const support = chock_core.tools.Support{
        .adapter = .openai_compatible,
        .memory = true,
        .provisioning = true,
        .role = agentRole(options),
    };
    const definitions = try chock_core.tools.Registry.definitions(arena, support);
    try std.testing.expectEqual(@as(usize, 0), definitions.len);
    const prompt = try chock_core.prompt.build(arena, .{}, definitions, .{});
    try std.testing.expect(std.mem.indexOf(u8, prompt, "you have no tools") != null);

    const worker_argv = try chock_core.subagent.commandLine(arena, .{
        .exe_path = "/nix/store/aaa-chock/bin/chock",
        .project_root = "/home/someone/project",
        .parent_session = "01PARENT",
        .parent_chain = &.{.{ .agent_kind = "main", .reason = "do a piece of the work" }},
    }, .{
        .agent_kind = "worker",
        .task = "a piece of the work",
        .shape = .prose,
        .reason = "do a piece of the work",
    }, .{
        .child_session = try arena.dupe(u8, "01WORKER"),
        .log_path = try arena.dupe(u8, "/tmp/chock/01WORKER/log.jsonl"),
        .scratchpad_path = try arena.dupe(u8, "/tmp/chock/01PARENT/agents/01WORKER/scratch"),
    });
    const worker = try parseOptions(arena, worker_argv[2..]);
    try std.testing.expectEqual(chock_core.tools.Role.worker, agentRole(worker));
    const worker_definitions = try chock_core.tools.Registry.definitions(arena, .{
        .adapter = .openai_compatible,
        .role = agentRole(worker),
    });
    try std.testing.expect(worker_definitions.len > 0);
}

test "a subagent is refused a model its parent could not use" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const child_asks_for_more =
        \\.{
        \\    .policy = .{
        \\        .rules = .{
        \\            .{ .agent_kind = "main", .action = "provider.hub.big", .decision = .deny },
        \\            .{ .agent_kind = "worker", .action = "provider.hub.big", .decision = .allow },
        \\            .{ .action = "provider.hub.small", .decision = .allow },
        \\        },
        \\    },
        \\}
    ;
    const policy = try chock_policy.table.Table.parse(arena, child_asks_for_more, null);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const under_main: []const chock_proto.event.SpawnLink = &.{
        .{ .agent_kind = "main", .reason = "do a piece of the work" },
    };
    const as_worker = Options{ .agent_kind = "worker" };

    try testing.expectError(
        error.Reported,
        refuseProviderAndModel(arena, policy, under_main, as_worker, "hub", "big"),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "may not use the model big") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "spawn chain") != null);

    said.clear();
    try refuseProviderAndModel(arena, policy, under_main, as_worker, "hub", "small");
    try testing.expectEqualStrings("", said.err());

    const under_worker: []const chock_proto.event.SpawnLink = &.{
        .{ .agent_kind = "main", .reason = "" },
        .{ .agent_kind = "worker", .reason = "" },
    };
    try testing.expectError(
        error.Reported,
        refuseProviderAndModel(arena, policy, under_worker, .{ .agent_kind = "helper" }, "hub", "big"),
    );

    said.clear();
    try testing.expectError(
        error.Reported,
        refuseProviderAndModel(arena, policy, &.{}, .{}, "hub", "big"),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "spawn chain") == null);
}

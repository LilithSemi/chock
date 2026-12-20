//! Who answers an approval, and what a session remembers about an answer. The
//! arbiter folds the log, the network seam asks about a host, and a display
//! takes the question when there is one.

const std = @import("std");
const chock_broker = @import("chock-broker");
const chock_core = @import("chock-core");
const chock_net = @import("chock-net");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const chock_provider = @import("chock-provider");
const subagent = chock_core.subagent;

const approval = @import("../approval.zig");
const interrupt = @import("../interrupt.zig");
const tty = @import("../tty.zig");
const ui = @import("../ui.zig");
const run = @import("../run.zig");
const Display = run.Display;
const Options = run.Options;
const Started = run.Started;
const StyleState = @import("style.zig").StyleState;
const run_fold = @import("fold.zig");
const foldSession = run_fold.foldSession;
const foldSessionSince = run_fold.foldSessionSince;
const run_subagents = @import("subagents.zig");
const promisesFor = run_subagents.promisesFor;
const reaches = run.reaches;
const reviewChild = run_subagents.reviewChild;
const reviewerFor = run_subagents.reviewerFor;
const logNetworkSummary = @import("audit_events.zig").logNetworkSummary;
const McpState = @import("mcp.zig").McpState;
const NixBuildToolRunner = @import("nix_build.zig").NixBuildToolRunner;
const GitToolRunner = @import("git_credentials.zig").GitToolRunner;
const run_tool_secrets = @import("tool_secrets.zig");
const ToolSecrets = run_tool_secrets.ToolSecrets;
const ServerSecrets = run_tool_secrets.ServerSecrets;

const testing = std.testing;

pub fn asksHere(has_display: bool, at_terminal: bool) enum { display, terminal, nobody } {
    if (has_display) return .display;
    if (at_terminal) return .terminal;
    return .nobody;
}

pub const Approvers = struct {
    stdin: approval.Stdin,
    terminal: approval.Terminal,
    display: approval.Display,
    socket: chock_broker.socket.Waiter,
    pair: chock_broker.socket.Pair,
    at_terminal: bool,
    has_display: bool,
    has_socket: bool,
    attached: usize,

    pub fn init(
        self: *Approvers,
        gpa: std.mem.Allocator,
        io: std.Io,
        started: *Started,
        locked: *ApprovalLock,
        screen: ?*ui.Ui,
    ) void {
        self.at_terminal = approval.hasTerminal(io);
        self.stdin = .{};
        self.terminal = .{
            .gpa = gpa,
            .storage = started.storage,
            .locked = locked,
            .console = self.stdin.console(),
        };

        self.has_display = screen != null;
        if (screen) |one| {
            self.display = .{
                .gpa = gpa,
                .storage = started.storage,
                .locked = locked,
                .screen = one,
                .owner = std.Thread.getCurrentId(),
            };
        }

        self.has_socket = started.approvals != null;
        self.attached = 0;
        if (started.approvals) |endpoint| {
            endpoint.acceptPending(io);
            self.attached = endpoint.attached();
            self.socket = .{
                .gpa = gpa,
                .storage = started.storage,
                .locked = locked,
                .endpoint = endpoint,
                .stop = interrupt.requested,
            };
        }
    }

    pub fn waiter(self: *Approvers) chock_broker.Broker.Waiter {
        const here: ?chock_broker.Broker.Waiter = switch (asksHere(self.has_display, self.at_terminal)) {
            .display => self.display.waiter(),
            .terminal => self.terminal.waiter(),
            .nobody => null,
        };

        if (here) |one| {
            if (!self.has_socket) return one;
            self.pair = .{ .first = one, .second = self.socket.waiter() };
            return self.pair.waiter();
        }
        if (self.has_socket) return self.socket.waiter();
        return chock_broker.Broker.SystemWaiter.waiter();
    }

    pub fn timeoutMs(self: *const Approvers) i64 {
        return chock_broker.socket.timeoutMs(self.at_terminal or self.has_display, self.attached);
    }

    pub fn failed(self: *const Approvers) ?anyerror {
        if (self.has_display) {
            if (self.display.failed) |err| return err;
        }
        if (self.terminal.failed) |err| return err;
        if (self.has_socket) {
            if (self.socket.failed) |err| return err;
        }
        return null;
    }
};

pub const QuestionConsole = struct {
    stdin: approval.Stdin = .{},

    pub fn console(self: *QuestionConsole) chock_core.ask.Console {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.ask.Console.VTable{ .write = writeFn, .read = readFn };

    pub fn writeFn(ptr: *anyopaque, io: std.Io, bytes: []const u8) void {
        const self: *QuestionConsole = @ptrCast(@alignCast(ptr));
        self.stdin.console().write(io, bytes);
    }

    pub fn readFn(
        ptr: *anyopaque,
        io: std.Io,
        buffer: []u8,
        budget_ms: u64,
    ) chock_core.ask.Console.Read {
        const self: *QuestionConsole = @ptrCast(@alignCast(ptr));
        return switch (self.stdin.console().read(io, buffer, budget_ms)) {
            .idle => .idle,
            .bytes => |count| .{ .bytes = count },
            .ended => .ended,
            .canceled => .canceled,
        };
    }
};

pub const DisplayPump = struct {
    screen: *ui.Ui,
    io: std.Io,
    network: ?*ToolNetwork = null,

    pub fn coreIdle(self: *DisplayPump) chock_core.idle.Idle {
        return .{ .ptr = self, .vtable = &core_vtable };
    }

    pub fn providerIdle(self: *DisplayPump) chock_provider.Client.Idle {
        return .{ .ptr = self, .vtable = &provider_vtable };
    }

    const core_vtable = chock_core.idle.Idle.VTable{ .step = toolStepFn };
    const provider_vtable = chock_provider.Client.Idle.VTable{ .step = stepFn };

    pub fn stepFn(ptr: *anyopaque) void {
        const self: *DisplayPump = @ptrCast(@alignCast(ptr));
        self.screen.pumpStep();
    }

    /// A tool call is the one time another thread asks for an approval, so
    /// this step puts up what the network router logged before it paints.
    pub fn toolStepFn(ptr: *anyopaque) void {
        const self: *DisplayPump = @ptrCast(@alignCast(ptr));
        if (self.asking()) return;
        self.screen.pumpStep();
    }

    pub fn asking(self: *DisplayPump) bool {
        const net = self.network orelse return false;
        const display = net.display() orelse return false;
        _ = display.step(self.io, ui.Ui.look_ms);
        return display.shown != null;
    }
};

pub const DisplayAsker = struct {
    screen: *ui.Ui,
    stop: *const fn () bool = interrupt.requested,
    timeout_ms: i64 = chock_core.ask.default_timeout_ms,
    now: *const fn (io: std.Io) i64 = nowMs,
    agent_kind: []const u8 = "",

    pub fn asker(self: *DisplayAsker) chock_core.ask.Asker {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.ask.Asker.VTable{ .ask = askFn };

    pub fn askFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        question: chock_core.ask.Question,
    ) chock_core.ask.Error!chock_core.ask.Answer {
        const self: *DisplayAsker = @ptrCast(@alignCast(ptr));
        return self.ask(gpa, io, question);
    }

    pub fn ask(
        self: *DisplayAsker,
        gpa: std.mem.Allocator,
        io: std.Io,
        question: chock_core.ask.Question,
    ) chock_core.ask.Error!chock_core.ask.Answer {
        if (self.stop()) return .stopped;

        self.screen.showQuestion(.{
            .agent_kind = self.agent_kind,
            .text = question.text,
            .options = question.options,
            .left_ms = self.timeout_ms,
        });
        defer self.screen.clearQuestion();

        const deadline = self.now(io) + self.timeout_ms;
        while (true) {
            if (self.stop()) return .stopped;

            const left = deadline - self.now(io);
            if (left <= 0) return .timed_out;
            self.screen.questionLeft(left);

            const budget: u64 = @min(
                @as(u64, @intCast(left)),
                chock_core.ask.poll_interval_ms,
            );
            switch (self.screen.awaitText(budget)) {
                .waiting => continue,
                .canceled => return .stopped,
                .declined => return .declined,
                .answered => |said| {
                    const words = chock_core.ask.chosen(said, question.options) orelse said;
                    return .{ .answered = try gpa.dupe(u8, words) };
                },
            }
        }
    }

    pub fn nowMs(io: std.Io) i64 {
        return std.Io.Timestamp.now(io, .real).toMilliseconds();
    }
};

pub const ApprovalLock = @typeInfo(
    @typeInfo(@TypeOf(chock_proto.storage.Storage.lock)).@"fn".return_type.?,
).error_union.payload;

/// The actions whose policy deny a person has already been told how to allow.
/// A deny repeats on every refused call, and the advice is only worth reading once.
pub const Advised = struct {
    actions: std.StringHashMapUnmanaged(void) = .empty,

    pub fn deinit(self: *Advised, gpa: std.mem.Allocator) void {
        var keys = self.actions.keyIterator();
        while (keys.next()) |key| gpa.free(key.*);
        self.actions.deinit(gpa);
    }

    pub fn tell(self: *Advised, gpa: std.mem.Allocator, watching: chock_core.Loop.Observer, action: []const u8) void {
        if (self.actions.contains(action)) return;
        const key = gpa.dupe(u8, action) catch return;
        self.actions.putNoClobber(gpa, key, {}) catch {
            gpa.free(key);
            return;
        };
        const text = chock_core.arbiter.denialAdvice(gpa, action) catch return;
        defer gpa.free(text);
        watching.onNotice(text);
    }
};

pub const SessionArbiter = struct {
    gpa: std.mem.Allocator,
    environ: std.process.Environ,
    env: *std.process.Environ.Map,
    started: *Started,
    options: Options,
    screen: ?*ui.Ui = null,
    folded: ?chock_proto.state.PolicyFold = null,
    folded_at: u64 = 0,
    /// Where the advice for a person goes: the same notice line the screen or the
    /// printer shows for a rate limit wait.
    observer: ?chock_core.Loop.Observer = null,
    advised: Advised = .{},

    pub fn arbiter(self: *SessionArbiter) chock_core.arbiter.Arbiter {
        return .{ .ptr = self, .vtable = &vtable };
    }

    pub fn deinit(self: *SessionArbiter) void {
        if (self.folded) |*session| session.deinit();
        self.advised.deinit(self.gpa);
    }

    const vtable = chock_core.arbiter.Arbiter.VTable{ .decide = decideFn };

    pub fn decideFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        locked: *chock_core.arbiter.Locked,
        ask: chock_core.arbiter.Ask,
    ) chock_core.arbiter.Answer {
        const self: *SessionArbiter = @ptrCast(@alignCast(ptr));

        if (self.folded == null) self.folded = chock_proto.state.PolicyFold.init(self.gpa);
        const session = &self.folded.?;
        foldSessionSince(gpa, io, self.started.storage, session, &self.folded_at);

        var review_child = reviewChild(self.gpa, self.environ, self.env, self.started, self.options);
        var review_spawner = reviewerFor(review_child.spawner(), self.started, session);

        review_spawner.locked = locked;

        var approvers: Approvers = undefined;
        approvers.init(gpa, io, self.started, locked, self.screen);

        const broker = chock_broker.Broker{
            .policy = self.started.policy,
            .waiter = approvers.waiter(),
            .reviewer = review_spawner.reviewer(),
            .redaction = self.started.redact_values,
            .grants = .{ .memory = &session.grants, .allocator = session.arena.allocator() },
        };

        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const promised = promisesFor(
            gpa,
            arena,
            io,
            self.started.paths.dir,
            self.options.parent_session,
            session,
        ) catch &.{};

        var broker_diag: ?chock_broker.Diagnostic = null;
        defer if (broker_diag) |*d| d.deinit(session.arena.allocator());
        const outcome = broker.request(session.arena.allocator(), io, self.started.storage, locked, .{
            .action = ask.action,
            .summary = ask.summary,
            .detail = ask.detail,
            .reason = ask.reason,
            .agent_kind = self.options.agent_kind,
            .model_alias = self.started.model_alias,
            .tool = ask.tool,
            .tool_call_id = ask.tool_call_id,
            .source = ask.source,
            .spawn_chain = self.started.spawn_chain,
            .self_policy = promised,
            .timeout_ms = approvers.timeoutMs(),
        }, &broker_diag) catch |err| {
            if (broker_diag) |*fault| {
                tty.print(
                    .warn,
                    "chock: the request for {s} could not be decided: {f}\n",
                    .{ ask.action, fault },
                );
                return .{ .permitted = false, .outcome = "the question could not be put to anybody" };
            }
            tty.print(
                .warn,
                "chock: the request for {s} could not be decided: {t}\n",
                .{ ask.action, err },
            );
            return .{ .permitted = false, .outcome = "the question could not be put to anybody" };
        };

        if (approvers.failed()) |err| {
            tty.print(
                .warn,
                "chock: the approval of {s} could not be shown or recorded: {t}\n",
                .{ ask.action, err },
            );
        }

        if (outcome == .denied_by_policy) {
            if (self.observer) |watching| self.advised.tell(self.gpa, watching, ask.action);
        }

        return .{
            .permitted = outcome.permits(),
            .outcome = @tagName(outcome),
            .review_text = if (outcome.reviewOutcome()) |review|
                chock_broker.review.requesterText(review)
            else
                "",
        };
    }
};

pub const ToolNetwork = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    started: *Started,
    screen: ?*ui.Ui,

    network: chock_broker.network.Network,
    transport: chock_broker.network.System = .{},
    background_nets: [chock_core.tasks.max_tasks]BackgroundNet = @splat(.{}),
    background_used: usize = 0,
    approval_wait_ns: std.atomic.Value(u64) = .init(0),

    session: chock_proto.state.PolicyFold,
    folded_at: u64 = 0,
    approvers: Approvers = undefined,
    broker: chock_broker.Broker = undefined,
    /// Set once the loop has handed over a log lock, which it keeps for the
    /// whole of a tool call.
    lock_given: bool = false,

    pub fn seam(self: *ToolNetwork) chock_core.tools.NetSeam {
        return .{ .ptr = self, .vtable = &seam_vtable };
    }

    const seam_vtable = chock_core.tools.NetSeam.VTable{
        .router = routerFn,
        .background_router = backgroundRouterFn,
        .nix_build_router = nixBuildRouterFn,
    };

    const BackgroundNet = struct {
        network: chock_broker.network.Network = undefined,
        id: [64]u8 = undefined,
        id_len: usize = 0,
    };

    pub fn backgroundRouterFn(ptr: *anyopaque, tool: []const u8, call_id: []const u8) ?chock_net.NetRouter {
        const self: *ToolNetwork = @ptrCast(@alignCast(ptr));
        if (!self.started.policy.wantsBackgroundRouter()) return null;
        if (self.background_used == self.background_nets.len) return null;

        self.network.self_policy = refreshToolPromises(self.gpa, self.io, self.started.storage, &self.session, &self.folded_at);

        const slot = &self.background_nets[self.background_used];
        self.background_used += 1;

        slot.id_len = @min(call_id.len, slot.id.len);
        @memcpy(slot.id[0..slot.id_len], call_id[0..slot.id_len]);

        slot.network = self.network;
        if (slot.network.nix_build) slot.network.handed_out = .{};
        slot.network.nix_build = false;
        slot.network.asker = null;
        slot.network.tool = tool;
        slot.network.tool_call_id = slot.id[0..slot.id_len];
        slot.network.granted = 0;
        slot.network.refused = 0;
        slot.network.diagnostic = null;
        return slot.network.netRouter();
    }

    pub fn routerFn(ptr: *anyopaque, tool: []const u8, call_id: []const u8) chock_net.NetRouter {
        const self: *ToolNetwork = @ptrCast(@alignCast(ptr));
        if (self.network.nix_build) self.network.handed_out = .{};
        self.network.nix_build = false;
        self.network.tool = tool;
        self.network.tool_call_id = call_id;
        self.approval_wait_ns.store(0, .monotonic);
        self.network.self_policy = refreshToolPromises(self.gpa, self.io, self.started.storage, &self.session, &self.folded_at);
        return self.network.netRouter();
    }

    fn nixBuildRouterFn(ptr: *anyopaque, tool: []const u8, call_id: []const u8) chock_net.NetRouter {
        const self: *ToolNetwork = @ptrCast(@alignCast(ptr));
        const router = routerFn(ptr, tool, call_id);
        self.network.handed_out = .{};
        self.network.nix_build = true;
        return router;
    }

    pub fn giveFn(self: *ToolNetwork, locked: *chock_core.arbiter.Locked) void {
        self.network.self_policy = refreshToolPromises(self.gpa, self.io, self.started.storage, &self.session, &self.folded_at);
        self.approvers.init(self.gpa, self.io, self.started, locked, self.screen);
        self.broker = .{
            .policy = self.started.policy,
            .waiter = self.approvers.waiter(),
            .redaction = self.started.redact_values,
            .grants = .{ .memory = &self.session.grants, .allocator = self.session.arena.allocator() },
        };
        self.network.asker = .{
            .broker = &self.broker,
            .storage = self.started.storage,
            .locked = locked,
            .approval_wait_ns = &self.approval_wait_ns,
        };
        self.lock_given = true;
    }

    /// The display, once a tool call has the log lock. A connection is
    /// approved on the network router's own thread, which may not paint, so
    /// the question goes up through the pump on the thread that owns it.
    pub fn display(self: *ToolNetwork) ?*approval.Display {
        if (!self.lock_given) return null;
        if (!self.approvers.has_display) return null;
        return &self.approvers.display;
    }

    pub fn deinit(self: *ToolNetwork) void {
        if (self.network.refused != 0) {
            tty.print(
                .warn,
                "chock: a tool call's own network was refused {d} of {d} connections it asked for.\n",
                .{ self.network.refused, self.network.refused + self.network.granted },
            );
            if (self.network.diagnostic) |*one| tty.print(.warn, "chock: the first was {f}\n", .{one});
        } else if (self.network.granted != 0) {
            tty.print(
                .dim,
                "chock: a tool call's own network reached {d} connection{s}.\n",
                .{ self.network.granted, if (self.network.granted == 1) "" else "s" },
            );
        }
        self.logSummary();
        if (self.network.diagnostic) |*one| one.deinit(self.gpa);
        self.session.deinit();
    }

    pub fn logSummary(self: *ToolNetwork) void {
        var diag_text: ?[]u8 = null;
        defer if (diag_text) |t| self.gpa.free(t);
        if (self.network.diagnostic) |*one| {
            diag_text = std.fmt.allocPrint(self.gpa, "{f}", .{one}) catch null;
        }
        logNetworkSummary(
            self.gpa,
            self.io,
            self.started.storage,
            self.network.granted,
            self.network.refused,
            diag_text orelse "",
        );
    }
};

pub const GiveLockedToAll = struct {
    network: *ToolNetwork,
    mcp: *McpState,
    style: *StyleState,
    io: std.Io,
    plugins: *chock_core.plugin.Session,
    git: *GitToolRunner,
    nix: *NixBuildToolRunner,
    secrets: *ToolSecrets,
    server_secrets: *ServerSecrets,

    pub fn giveLocked(self: *GiveLockedToAll) chock_core.Loop.GiveLocked {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.Loop.GiveLocked.VTable{ .give = giveFn };

    pub fn giveFn(ptr: *anyopaque, locked: *chock_core.arbiter.Locked) void {
        const self: *GiveLockedToAll = @ptrCast(@alignCast(ptr));
        ToolNetwork.giveFn(self.network, locked);
        giveLockedToAskers(self.mcp, self.plugins, self.git, self.nix, self.secrets, locked);
        self.mcp.giveLocked(locked);
        self.server_secrets.giveLocked(locked);
        self.style.giveLocked(locked, self.io);
    }
};

pub fn giveLockedToAskers(
    mcp_state: *McpState,
    plugin_session: *chock_core.plugin.Session,
    git_runner: *GitToolRunner,
    nix_runner: *NixBuildToolRunner,
    secret_runner: *ToolSecrets,
    locked: *chock_core.arbiter.Locked,
) void {
    mcp_state.session.giveLocked(locked);
    plugin_session.giveLocked(locked);
    git_runner.giveLocked(locked);
    nix_runner.giveLocked(locked);
    secret_runner.giveLocked(locked);
}

fn refreshToolPromises(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    session: *chock_proto.state.PolicyFold,
    at: *u64,
) []const chock_policy.ratchet.Restriction {
    foldSessionSince(gpa, io, storage, session, at);
    return chock_core.self_policy.restrictionsFrom(
        session.arena.allocator(),
        session.self_policy.restrictions.items,
    ) catch &.{};
}

test "a mid session restrict_self reaches refreshToolPromises on the very next call, and a fold-once cache does not see it" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01TOOLPROMISE");
    const storage = backing.storage();
    defer storage.close(io);

    const action = "net.connect";

    var stale = chock_proto.state.Session.init(gpa);
    defer stale.deinit();
    foldSession(gpa, io, storage, &stale);
    const stale_promised = chock_core.self_policy.restrictionsFrom(
        stale.arena.allocator(),
        stale.self_policy.restrictions.items,
    ) catch &.{};
    try std.testing.expectEqual(@as(usize, 0), stale_promised.len);

    var live = chock_proto.state.PolicyFold.init(gpa);
    defer live.deinit();
    var live_at: u64 = 0;
    const first = refreshToolPromises(gpa, io, storage, &live, &live_at);
    try std.testing.expectEqual(@as(usize, 0), first.len);

    var locked = try storage.lock(io);
    _ = try locked.append(gpa, io, .{ .policy_self = .{
        .restrictions = &.{.{ .action = action, .ceiling = .deny, .reason = "narrowed mid session" }},
        .authorised = false,
    } }, 0);
    try locked.unlock(io);

    try std.testing.expectEqual(@as(usize, 0), stale.self_policy.restrictions.items.len);

    const second = refreshToolPromises(gpa, io, storage, &live, &live_at);
    try std.testing.expectEqual(@as(usize, 1), second.len);
    try std.testing.expectEqualStrings(action, second[0].action);
    try std.testing.expectEqual(chock_policy.table.Decision.deny, second[0].ceiling);
}

const GateWaiter = struct {
    gpa: std.mem.Allocator,
    store: chock_proto.storage.Storage,
    locked: *chock_core.arbiter.Locked,
    now_ms: i64 = 1_700_000_000_000,
    waits: usize = 0,
    answered: bool = false,

    fn waiter(self: *GateWaiter) chock_broker.Broker.Waiter {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_broker.Broker.Waiter.VTable{ .nowMs = nowMsFn, .wait = waitFn };

    fn nowMsFn(ptr: *anyopaque, io: std.Io) i64 {
        _ = io;
        const self: *GateWaiter = @ptrCast(@alignCast(ptr));
        return self.now_ms;
    }

    fn waitFn(ptr: *anyopaque, io: std.Io, budget_ms: u64) chock_broker.Broker.Waiter.Wake {
        const self: *GateWaiter = @ptrCast(@alignCast(ptr));
        self.waits += 1;
        if (!self.answered) {
            self.answered = true;
            if (chock_broker.Broker.openRequest(self.gpa, io, self.store) catch null) |id| {
                if (gateRequestAction(self.gpa, io, self.store, id) catch null) |owned| {
                    defer self.gpa.free(owned);
                    _ = self.locked.append(self.gpa, io, .{ .approval_response = .{
                        .request_id = id,
                        .decision = .approved_by_user_for_session,
                        .responder = "tester",
                        .action = owned,
                    } }, self.now_ms) catch {};
                }
            }
        }
        self.now_ms += @intCast(budget_ms);
        return .slept;
    }
};

fn gateRequestAction(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    id: u64,
) !?[]u8 {
    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.id != id) continue;
        if (parsed.value.event != .approval_request) continue;
        return try gpa.dupe(u8, parsed.value.event.approval_request.action);
    }
    return null;
}

fn gateCountApprovalRequests(gpa: std.mem.Allocator, io: std.Io, storage: chock_proto.storage.Storage) !usize {
    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    var count: usize = 0;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event == .approval_request) count += 1;
    }
    return count;
}

fn gateGrantServedResponses(
    gpa: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
) ![]chock_proto.event.ApprovalResponse {
    var replay = try storage.replay(gpa, io, 0);
    defer replay.deinit();
    var found: std.ArrayList(chock_proto.event.ApprovalResponse) = .empty;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        if (parsed.value.event != .approval_response) continue;
        const response = parsed.value.event.approval_response;
        if (response.request_id != 0) continue;
        try found.append(gpa, .{
            .request_id = response.request_id,
            .decision = response.decision,
            .responder = try gpa.dupe(u8, response.responder),
            .action = try gpa.dupe(u8, response.action),
            .tool_call_id = try gpa.dupe(u8, response.tool_call_id),
        });
    }
    return found.toOwnedSlice(gpa);
}

fn freeGrantServedResponses(gpa: std.mem.Allocator, responses: []chock_proto.event.ApprovalResponse) void {
    for (responses) |one| {
        gpa.free(one.responder);
        gpa.free(one.action);
        gpa.free(one.tool_call_id);
    }
    gpa.free(responses);
}

test "the loop's own tool gate remembers a for-session grant across separate questions" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    const ask_the_push = try chock_policy.table.Table.parse(gpa,
        \\.{ .policy = .{ .rules = .{
        \\    .{ .action = "git.push", .decision = .ask },
        \\} } }
    , null);
    defer chock_policy.table.Table.destroy(gpa, ask_the_push);

    var backing = try chock_proto.storage.Memory.init(gpa, "01GATE");
    const storage = backing.storage();
    defer storage.close(io);

    const ask = chock_broker.Broker.Request{
        .action = "git.push",
        .summary = "push the branch to origin",
        .detail = "a1b2c3 fix the parser\n",
        .reason = "the task asked for the change to be published",
        .agent_kind = "main",
        .model_alias = "main",
        .tool = "git",
        .tool_call_id = "call1",
    };

    try std.testing.expectEqual(@as(usize, 0), try gateCountApprovalRequests(gpa, io, storage));

    {
        var session = chock_proto.state.Session.init(gpa);
        defer session.deinit();
        foldSession(gpa, io, storage, &session);

        var locked = try storage.lock(io);
        defer locked.unlock(io) catch {};

        var waiter = GateWaiter{ .gpa = gpa, .store = storage, .locked = &locked };
        const broker = chock_broker.Broker{
            .policy = ask_the_push,
            .waiter = waiter.waiter(),
            .grants = .{ .memory = &session.grants, .allocator = session.arena.allocator() },
        };

        const outcome = try broker.request(session.arena.allocator(), io, storage, &locked, ask, null);
        try std.testing.expectEqual(chock_broker.Broker.Outcome.approved_by_user, outcome);
        try std.testing.expectEqual(@as(usize, 1), waiter.waits);
    }
    try std.testing.expectEqual(@as(usize, 1), try gateCountApprovalRequests(gpa, io, storage));
    {
        const served = try gateGrantServedResponses(gpa, io, storage);
        defer freeGrantServedResponses(gpa, served);
        try std.testing.expectEqual(@as(usize, 0), served.len);
    }

    {
        var session = chock_proto.state.Session.init(gpa);
        defer session.deinit();
        foldSession(gpa, io, storage, &session);

        var locked = try storage.lock(io);
        defer locked.unlock(io) catch {};

        var waiter = GateWaiter{ .gpa = gpa, .store = storage, .locked = &locked };
        const broker = chock_broker.Broker{
            .policy = ask_the_push,
            .waiter = waiter.waiter(),
            .grants = .{ .memory = &session.grants, .allocator = session.arena.allocator() },
        };

        const outcome = try broker.request(session.arena.allocator(), io, storage, &locked, ask, null);
        try std.testing.expectEqual(chock_broker.Broker.Outcome.approved_by_user, outcome);
        try std.testing.expectEqual(@as(usize, 0), waiter.waits);
    }
    try std.testing.expectEqual(@as(usize, 1), try gateCountApprovalRequests(gpa, io, storage));
    {
        const served = try gateGrantServedResponses(gpa, io, storage);
        defer freeGrantServedResponses(gpa, served);
        try std.testing.expectEqual(@as(usize, 1), served.len);
        try std.testing.expectEqual(
            chock_proto.event.ApprovalDecision.approved_by_user_for_session,
            served[0].decision,
        );
        try std.testing.expectEqualStrings("git.push", served[0].action);
        try std.testing.expectEqualStrings("call1", served[0].tool_call_id);
        try std.testing.expectEqualStrings("", served[0].responder);
    }
}

test "a PolicyFold, resumed the piecemeal way SessionArbiter and ToolNetwork keep one, agrees with a full Session fold on everything either caller reads" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01POLICYFOLD");
    const storage = backing.storage();
    defer storage.close(io);

    const grant_action = "net.connect:build-host";

    var resumed = chock_proto.state.PolicyFold.init(gpa);
    defer resumed.deinit();
    var at: u64 = 0;

    var round: usize = 0;
    while (round < 3) : (round += 1) {
        var locked = try storage.lock(io);
        _ = try locked.append(gpa, io, .{ .message = .{
            .role = .user,
            .content = &.{.{ .text = "round text" }},
        } }, 0);
        if (round == 0) {
            const request_id = try locked.append(gpa, io, .{ .approval_request = .{
                .action = grant_action,
                .summary = "reach the build host",
                .detail = "",
                .reason = "",
                .agent_kind = "main",
                .spawn_chain = &.{},
                .timeout_at_ms = 0,
                .tool_call_id = "call1",
            } }, 0);
            _ = try locked.append(gpa, io, .{ .approval_response = .{
                .request_id = request_id,
                .decision = .approved_by_user_for_session,
                .responder = "person",
                .action = grant_action,
                .tool_call_id = "call1",
            } }, 0);
        }
        if (round == 1) {
            _ = try locked.append(gpa, io, .{ .session_spawn = .{
                .child_session = "01CHILD",
                .child_agent_kind = "subagent",
                .reason = "look something up",
                .budget_max_cost = 1.5,
                .budget_currency = "USD",
            } }, 0);
            _ = try locked.append(gpa, io, .{ .usage = .{
                .input_tokens = 500,
                .output_tokens = 100,
                .cost = .{ .known = .{ .value = 0.02, .currency = "USD" } },
            } }, 0);
        }
        if (round == 2) {
            _ = try locked.append(gpa, io, .{ .policy_self = .{
                .restrictions = &.{.{ .action = grant_action, .ceiling = .deny, .reason = "narrowed mid session" }},
                .authorised = false,
            } }, 0);
        }
        try locked.unlock(io);

        foldSessionSince(gpa, io, storage, &resumed, &at);
    }

    var whole = chock_proto.state.Session.init(gpa);
    defer whole.deinit();
    foldSession(gpa, io, storage, &whole);

    try std.testing.expectEqual(
        whole.self_policy.restrictions.items.len,
        resumed.self_policy.restrictions.items.len,
    );
    try std.testing.expectEqualStrings(
        whole.self_policy.restrictions.items[0].action,
        resumed.self_policy.restrictions.items[0].action,
    );
    try std.testing.expectEqual(whole.children.items.len, resumed.children.items.len);
    try std.testing.expectEqualStrings(whole.children.items[0].session, resumed.children.items[0].session);
    try std.testing.expectEqual(whole.spend.turns, resumed.spend.turns);
    try std.testing.expectEqual(whole.spend.input_tokens, resumed.spend.input_tokens);
    try std.testing.expect(whole.grants.get(grant_action, true) == null);
    try std.testing.expect(resumed.grants.get(grant_action, true) == null);

    try std.testing.expectEqual(@as(usize, 3), whole.context.items.len);
}

test "a mid session restrict_self invalidates a remembered grant on the very next question, and a cache that never refolds does not see it" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var backing = try chock_proto.storage.Memory.init(gpa, "01NARROW");
    const storage = backing.storage();
    defer storage.close(io);

    const action = "git.push";
    var scope_buffer: [chock_proto.state.SessionGrants.scope_buffer_bytes]u8 = undefined;
    const scope = chock_proto.state.SessionGrants.resolveScope(&scope_buffer, "", "push the branch to origin", "");

    var locked = try storage.lock(io);
    const request_id = try locked.append(gpa, io, .{ .approval_request = .{
        .action = action,
        .summary = "push the branch to origin",
        .detail = "",
        .reason = "",
        .agent_kind = "main",
        .spawn_chain = &.{},
        .timeout_at_ms = 0,
        .tool_call_id = "call1",
    } }, 0);
    _ = try locked.append(gpa, io, .{ .approval_response = .{
        .request_id = request_id,
        .decision = .approved_by_user_for_session,
        .responder = "person",
        .action = action,
        .tool_call_id = "call1",
    } }, 0);
    try locked.unlock(io);

    var stale = chock_proto.state.Session.init(gpa);
    defer stale.deinit();
    var stale_at: u64 = 0;
    foldSessionSince(gpa, io, storage, &stale, &stale_at);
    try std.testing.expect(stale.grants.getScoped(action, scope, true) != null);

    var live = chock_proto.state.Session.init(gpa);
    defer live.deinit();
    var live_at: u64 = 0;
    foldSessionSince(gpa, io, storage, &live, &live_at);
    try std.testing.expect(live.grants.getScoped(action, scope, true) != null);

    var locked2 = try storage.lock(io);
    _ = try locked2.append(gpa, io, .{ .policy_self = .{
        .restrictions = &.{.{ .action = action, .ceiling = .deny, .reason = "narrowed mid session" }},
        .authorised = false,
    } }, 0);
    try locked2.unlock(io);

    try std.testing.expect(stale.grants.getScoped(action, scope, true) != null);

    foldSessionSince(gpa, io, storage, &live, &live_at);
    try std.testing.expect(live.grants.getScoped(action, scope, true) == null);
}

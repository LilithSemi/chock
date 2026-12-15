//! The credential a git tool call needs, and the shim that asks for it. A
//! password is prompted live and never stored. A key is proxied through the
//! ssh agent and never copied.

const std = @import("std");
const chock_broker = @import("chock-broker");
const chock_core = @import("chock-core");
const chock_proto = @import("chock-proto");
const chock_workspace = @import("chock-workspace");
const palisade = @import("palisade");

const approval = @import("../approval.zig");
const tty = @import("../tty.zig");
const ui = @import("../ui.zig");

const run = @import("../run.zig");
const testing = std.testing;
const reaches = run.reaches;
const run_testing = @import("testing.zig");
const CountingToolRunner = run_testing.CountingToolRunner;
const CountingArbiter = run_testing.CountingArbiter;
const PermittingLog = run_testing.PermittingLog;
const driveGitRunner = run_testing.driveGitRunner;

const max_secret_bytes: usize = 512;

const secret_prompt_timeout_ms: i64 = 180_000;

const secret_look_ms: u64 = 100;

const SecretAsker = struct {
    io: std.Io,
    screen: ?*ui.Ui = null,
    at_terminal: bool = false,

    fn canAsk(self: SecretAsker) bool {
        return self.screen != null or self.at_terminal;
    }

    const nobody_text = "this session cannot prompt anybody for a password: a credential is typed " ++
        "at the terminal running chock, or into the display's own question region, and this " ++
        "session has neither. It is never asked for over the approval socket, because chock " ++
        "does no authentication on that socket. Push from a session you are sitting at, or use " ++
        "an ssh remote, whose key never leaves your machine.";

    fn ask(self: SecretAsker, question: []const u8, into: []u8) ?[]const u8 {
        if (self.screen) |screen| return askDisplay(screen, self.io, question, into);
        if (!self.at_terminal) return null;
        return tty.readSecret(self.io, question, into) catch null;
    }

    fn askDisplay(screen: *ui.Ui, io: std.Io, question: []const u8, into: []u8) ?[]const u8 {
        screen.showQuestion(.{ .text = question, .echo = .masked });
        defer screen.clearQuestion();

        const started_ms = std.Io.Timestamp.now(io, .real).toMilliseconds();
        const deadline_ms = started_ms + secret_prompt_timeout_ms;
        while (true) {
            const now_ms = std.Io.Timestamp.now(io, .real).toMilliseconds();
            if (now_ms >= deadline_ms) return null;
            screen.questionLeft(deadline_ms - now_ms);
            switch (screen.awaitText(secret_look_ms)) {
                .waiting => continue,
                .canceled, .declined => return null,
                .answered => |said| {
                    if (said.len == 0 or said.len > into.len) return null;
                    @memcpy(into[0..said.len], said);
                    return into[0..said.len];
                },
            }
        }
    }
};

fn pathIsUnder(path: []const u8, dir: []const u8) bool {
    if (dir.len == 0 or std.mem.eql(u8, dir, "/")) return false;
    if (!std.mem.startsWith(u8, path, dir)) return false;
    return path.len == dir.len or path[dir.len] == '/' or dir[dir.len - 1] == '/';
}

const SshResolution = union(enum) {
    /// A shell-quoted absolute path, ready for `GIT_SSH_COMMAND`.
    command: []u8,
    refused: []u8,
};

/// Finds `program` in the absolute entries of `path_list` and answers its
/// absolute path. A program inside a directory the agent can write is refused,
/// and so is a missing one, because a relative name would be found through the
/// call's own search path.
fn resolveSshProgram(
    gpa: std.mem.Allocator,
    io: std.Io,
    program: []const u8,
    path_list: []const u8,
    writable: []const []const u8,
) std.mem.Allocator.Error!SshResolution {
    var entries = std.mem.splitScalar(u8, path_list, ':');
    while (entries.next()) |entry| {
        if (entry.len == 0 or entry[0] != '/') continue;

        const candidate = try std.fs.path.join(gpa, &.{ entry, program });
        defer gpa.free(candidate);
        std.Io.Dir.cwd().access(io, candidate, .{ .execute = true }) catch continue;

        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const real = palisade.Sandbox.resolvedPath(io, candidate, &buffer);

        for (writable) |dir| {
            var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
            const real_dir = palisade.Sandbox.resolvedPath(io, dir, &dir_buffer);
            if (pathIsUnder(candidate, dir) or pathIsUnder(candidate, real_dir) or
                pathIsUnder(real, dir) or pathIsUnder(real, real_dir))
            {
                return .{ .refused = try std.fmt.allocPrint(
                    gpa,
                    "the git command was not run: the first {s} on the tool PATH is {s}, which is " ++
                        "inside a directory the agent can write. An armed credential is never " ++
                        "given to a program the agent could have put there.",
                    .{ program, candidate },
                ) };
            }
        }

        if (std.mem.indexOfScalar(u8, real, '\'') != null) break;
        return .{ .command = try std.fmt.allocPrint(gpa, "'{s}'", .{real}) };
    }
    return .{ .refused = try std.fmt.allocPrint(
        gpa,
        "the git command was not run: no absolute directory on the tool PATH holds a usable {s}, " ++
            "and an armed credential is never given to a program found by a relative name.",
        .{program},
    ) };
}

pub const GitCredentials = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    /// The `PATH` of the tool environment, which picks the ssh program.
    tool_path: []const u8 = "",
    ssh_program: []const u8 = "ssh",
    /// Directories the agent can write. An ssh program inside one is refused.
    writable: []const []const u8 = &.{},
    helper: []const u8,
    secrets: SecretAsker,
    asker: chock_broker.askpass.Asker,
    host_agent: []const u8,
    live: ?*chock_core.redact.Secret = null,

    armed_call: ?[]const u8 = null,
    socket_path: []u8 = &.{},
    agent_path: []u8 = &.{},
    env: []const []const u8 = &.{},
    endpoint: ?chock_broker.askpass.Endpoint = null,
    proxy: ?chock_broker.agentproxy.Proxy = null,

    host: [chock_broker.askpass.max_host_bytes]u8 = undefined,
    host_len: usize = 0,
    secret: [max_secret_bytes]u8 = undefined,
    secret_len: usize = 0,
    grant: [1]chock_broker.askpass.Grant = undefined,

    const Outcome = union(enum) {
        ready,
        refused: []u8,
    };

    pub fn seam(self: *GitCredentials) chock_core.credentials.Seam {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_core.credentials.Seam.VTable{ .grant = grantFn, .step = stepFn };

    pub fn grantFn(ptr: *anyopaque, tool: []const u8, call_id: []const u8) ?chock_core.credentials.Grant {
        const self: *GitCredentials = @ptrCast(@alignCast(ptr));
        const armed = self.armed_call orelse return null;
        if (!std.mem.eql(u8, armed, call_id)) return null;
        if (!std.mem.eql(u8, tool, "run_command")) return null;

        return .{
            .host_dir = self.dir,
            .helper_source = if (self.endpoint != null and self.helper.len != 0) self.helper else null,
            .helper_name = chock_broker.askpass.link_name,
            .env = self.env,
        };
    }

    pub fn stepFn(ptr: *anyopaque) void {
        const self: *GitCredentials = @ptrCast(@alignCast(ptr));
        if (self.endpoint) |*one| _ = one.step(self.gpa, self.io, null, self.asker, step_budget_ms) catch {};
        if (self.proxy) |*one| one.step(self.io, step_budget_ms);
    }

    const step_budget_ms = 20;

    pub fn arm(
        self: *GitCredentials,
        gpa: std.mem.Allocator,
        io: std.Io,
        project_root: []const u8,
        call_id: []const u8,
        subcommand: []const u8,
        rest: []const []const u8,
    ) std.mem.Allocator.Error!Outcome {
        std.debug.assert(self.armed_call == null);

        const resolved = self.remoteUrl(gpa, io, project_root, subcommand, rest) catch null;
        defer if (resolved) |url| gpa.free(url);

        const url = resolved orelse return .{ .refused = try gpa.dupe(u8, unreadable_remote_text) };

        switch (chock_broker.git_remote.credentialFor(url)) {
            .none => return .ready,
            .unreadable => return .{ .refused = try gpa.dupe(u8, unreadable_remote_text) },
            .password => return self.armPassword(gpa, io, call_id, subcommand, url),
            .agent => return self.armAgent(gpa, io, call_id, url),
        }
    }

    pub fn remoteUrl(
        self: *GitCredentials,
        gpa: std.mem.Allocator,
        io: std.Io,
        project_root: []const u8,
        subcommand: []const u8,
        rest: []const []const u8,
    ) !?[]u8 {
        _ = self;
        const named = chock_broker.git_remote.targetIn(subcommand, rest) orelse return null;
        if (chock_broker.git_remote.namesAUrl(named)) return try gpa.dupe(u8, named);

        const path = try projectConfigPath(gpa, project_root);
        defer gpa.free(path);

        const text = std.Io.Dir.readFileAlloc(
            .cwd(),
            io,
            path,
            gpa,
            .limited(chock_broker.git_remote.max_config_bytes),
        ) catch return null;
        defer gpa.free(text);

        const url = chock_broker.git_remote.remoteUrlInFor(
            text,
            named,
            chock_broker.git_remote.purposeFor(subcommand),
        ) orelse return null;
        return try gpa.dupe(u8, url);
    }

    pub fn armPassword(
        self: *GitCredentials,
        gpa: std.mem.Allocator,
        io: std.Io,
        call_id: []const u8,
        subcommand: []const u8,
        url: []const u8,
    ) std.mem.Allocator.Error!Outcome {
        const host = chock_broker.git_remote.hostIn(url) orelse
            return .{ .refused = try gpa.dupe(u8, unreadable_remote_text) };
        if (!isPlainHost(host)) return .{ .refused = try gpa.dupe(u8, unreadable_remote_text) };

        if (self.asker.mayPrompt(host)) |refusal| {
            return .{ .refused = try std.fmt.allocPrint(
                gpa,
                "git {s} was not run: {s}",
                .{ subcommand, refusal.text() },
            ) };
        }

        if (!self.secrets.canAsk()) {
            return .{ .refused = try gpa.dupe(u8, SecretAsker.nobody_text) };
        }
        if (self.helper.len == 0) {
            return .{ .refused = try gpa.dupe(u8, no_helper_text) };
        }

        const question = try std.fmt.allocPrint(
            gpa,
            "password for {s} (git {s}, nothing is stored): ",
            .{ host, subcommand },
        );
        defer gpa.free(question);

        const typed = self.secrets.ask(question, &self.secret) orelse {
            return .{ .refused = try gpa.dupe(u8, nothing_typed_text) };
        };
        self.secret_len = typed.len;
        errdefer self.wipe();

        if (self.live) |slot| slot.value = self.secret[0..self.secret_len];

        @memcpy(self.host[0..host.len], host);
        self.host_len = host.len;
        self.grant[0] = .{
            .host = self.host[0..self.host_len],
            .secret = self.secret[0..self.secret_len],
        };
        self.asker.grants = .{ .entries = &self.grant };

        self.socket_path = try std.fmt.allocPrint(
            gpa,
            "{s}/{s}",
            .{ self.dir, chock_broker.askpass.socket_name },
        );
        errdefer {
            gpa.free(self.socket_path);
            self.socket_path = &.{};
        }

        self.endpoint = chock_broker.askpass.Endpoint.open(io, self.socket_path, null) catch {
            return .{ .refused = try gpa.dupe(u8, no_socket_text) };
        };
        errdefer if (self.endpoint) |*one| {
            one.close(io);
            self.endpoint = null;
        };

        const inside = chock_core.credentials.sandboxDirFor(self.dir);
        const helper_inside = try chock_core.credentials.helperPathFor(
            gpa,
            self.helper,
            chock_broker.askpass.link_name,
        );
        defer gpa.free(helper_inside);

        var entries: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (entries.items) |entry| gpa.free(entry);
            entries.deinit(gpa);
        }
        try entries.append(gpa, try std.fmt.allocPrint(gpa, "GIT_ASKPASS={s}", .{helper_inside}));
        try entries.append(gpa, try std.fmt.allocPrint(
            gpa,
            "{s}={s}/{s}",
            .{ chock_broker.askpass.env_socket, inside, chock_broker.askpass.socket_name },
        ));
        try entries.append(gpa, try gpa.dupe(u8, "LC_ALL=C"));
        try entries.append(gpa, try gpa.dupe(u8, "GIT_TERMINAL_PROMPT=0"));
        if (chock_broker.git_remote.userIn(url)) |carried| {
            // The workspace fills the first slots, and the count covers them too.
            const filled = (chock_workspace.maintenance_env.len - 1) / 2;
            const config = try chock_broker.git_remote.usernameConfigFor(gpa, carried, filled);
            defer config.deinit(gpa);
            try entries.append(gpa, try std.fmt.allocPrint(
                gpa,
                "{s}={s}",
                .{ chock_broker.git_remote.config_count_var, config.count },
            ));
            try entries.append(gpa, try std.fmt.allocPrint(
                gpa,
                "{s}={s}",
                .{ config.key_var, config.key },
            ));
            try entries.append(gpa, try std.fmt.allocPrint(
                gpa,
                "{s}={s}",
                .{ config.value_var, config.value },
            ));
        }
        self.env = try entries.toOwnedSlice(gpa);

        self.armed_call = try gpa.dupe(u8, call_id);
        return .ready;
    }

    pub fn armAgent(
        self: *GitCredentials,
        gpa: std.mem.Allocator,
        io: std.Io,
        call_id: []const u8,
        url: []const u8,
    ) std.mem.Allocator.Error!Outcome {
        _ = url;
        if (self.host_agent.len == 0) {
            return .{ .refused = try gpa.dupe(u8, no_agent_text) };
        }

        const ssh = switch (try resolveSshProgram(gpa, io, self.ssh_program, self.tool_path, self.writable)) {
            .command => |text| text,
            .refused => |text| return .{ .refused = text },
        };
        defer gpa.free(ssh);

        self.agent_path = try std.fmt.allocPrint(
            gpa,
            "{s}/{s}",
            .{ self.dir, chock_broker.agentproxy.socket_name },
        );
        errdefer {
            gpa.free(self.agent_path);
            self.agent_path = &.{};
        }

        self.proxy = chock_broker.agentproxy.Proxy.open(
            io,
            self.agent_path,
            self.host_agent,
            null,
        ) catch {
            return .{ .refused = try gpa.dupe(u8, no_socket_text) };
        };
        errdefer if (self.proxy) |*one| {
            one.close(io);
            self.proxy = null;
        };

        const inside = chock_core.credentials.sandboxDirFor(self.dir);
        var entries: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (entries.items) |entry| gpa.free(entry);
            entries.deinit(gpa);
        }
        try entries.append(gpa, try std.fmt.allocPrint(
            gpa,
            "{s}={s}/{s}",
            .{ chock_broker.agentproxy.env_socket, inside, chock_broker.agentproxy.socket_name },
        ));
        try entries.append(gpa, try gpa.dupe(u8, "GIT_TERMINAL_PROMPT=0"));
        // This variable beats `core.sshCommand` from every config file, and it
        // holds an absolute path, so neither a repository the agent wrote nor a
        // program it put on the search path can choose what speaks to the agent socket.
        try entries.append(gpa, try std.fmt.allocPrint(gpa, "GIT_SSH_COMMAND={s}", .{ssh}));
        self.env = try entries.toOwnedSlice(gpa);

        self.armed_call = try gpa.dupe(u8, call_id);
        return .ready;
    }

    pub fn disarm(self: *GitCredentials, gpa: std.mem.Allocator, io: std.Io) void {
        if (self.endpoint) |*one| one.close(io);
        self.endpoint = null;
        if (self.proxy) |*one| one.close(io);
        self.proxy = null;

        if (self.socket_path.len != 0) gpa.free(self.socket_path);
        self.socket_path = &.{};
        if (self.agent_path.len != 0) gpa.free(self.agent_path);
        self.agent_path = &.{};
        if (self.env.len != 0) chock_core.credentials.freeEnvironment(gpa, self.env);
        self.env = &.{};
        if (self.armed_call) |one| gpa.free(one);
        self.armed_call = null;

        self.wipe();
    }

    pub fn wipe(self: *GitCredentials) void {
        if (self.live) |slot| slot.value = "";
        chock_broker.askpass.wipe(self.secret[0..self.secret_len]);
        self.secret_len = 0;
        self.host_len = 0;
        self.grant = undefined;
        self.asker.grants = .{};
    }

    pub fn record(self: *GitCredentials, gpa: std.mem.Allocator, io: std.Io, locked: ?*chock_core.arbiter.Locked) void {
        const endpoint = if (self.endpoint) |*one| one else return;
        const handle = locked orelse return;

        var index: usize = 0;
        while (endpoint.keptPrompt(index)) |prompt| : (index += 1) {
            var id_buffer: [32]u8 = undefined;
            const correlation = std.fmt.bufPrint(&id_buffer, "askpass-{d}", .{index + 1}) catch "askpass";
            _ = chock_broker.askpass.appendPrompt(
                gpa,
                io,
                handle,
                correlation,
                prompt,
                std.Io.Timestamp.now(io, .real).toMilliseconds(),
            ) catch return;
        }
    }
};

fn projectConfigPath(gpa: std.mem.Allocator, project_root: []const u8) ![]u8 {
    return std.fmt.allocPrint(gpa, "{s}/.git/config", .{project_root});
}

fn isPlainHost(host: []const u8) bool {
    if (host.len == 0 or host.len > chock_broker.askpass.max_host_bytes) return false;
    for (host) |byte| {
        const ok = std.ascii.isAlphanumeric(byte) or byte == '.' or byte == '-';
        if (!ok) return false;
    }
    return true;
}

const unreadable_remote_text = "the git command was not run: chock could not read which remote it " ++
    "goes to, and it will not guess. A credential is armed from the remote's scheme, so a " ++
    "remote it cannot read is one it cannot arm the right thing for. Name the remote's URL on " ++
    "the command line and run it again.";

const no_agent_text = "the git command was not run: this remote authenticates with an ssh key, and " ++
    "there is no ssh agent for chock to proxy. chock never copies a key into the sandbox, so an " ++
    "agent is the only way a key can sign for it. Start one and add the key, as in ssh-add, and " ++
    "run chock again. An https remote is prompted for instead and needs no agent.";

const no_socket_text = "the git command was not run: chock could not open the socket the credential " ++
    "travels on. Nothing was sent anywhere. This is a fault on this machine and not a refusal.";

const no_helper_text = "the git command was not run: chock could not resolve its own path, so it " ++
    "could not put the password helper inside the sandbox. This is a fault on this machine and " ++
    "not a refusal.";

const credentials_not_wired_text = "the git command was not run: this session has no way to hold a " ++
    "credential, so nothing could authenticate. This is a fault in how the session was started " ++
    "and not a refusal. Report it, and work with what is already in the workspace.";

const chosen_repository_text = "the git command was not run: it reaches a host and it names its own " ++
    "repository, destination or remote program with -C, --git-dir, --work-tree, --namespace, " ++
    "--repo, --receive-pack, --upload-pack, --exec or clone -u, so no approval could name where " ++
    "the credential goes. Run it from the project directory without those options.";

const nothing_typed_text = "the git command was not run: chock asked for the password and nobody " ++
    "typed one, so the push was declined. Nothing was sent anywhere. Ask the user whether they " ++
    "want this push to happen at all before trying it again.";

pub const GitToolRunner = struct {
    inner: chock_core.Loop.ToolRunner,
    asker: ?chock_core.arbiter.Asker = null,
    credentials: ?*GitCredentials = null,
    project_root: []const u8 = "",

    pub fn runner(self: *GitToolRunner) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &vtable };
    }

    pub fn giveLocked(self: *GitToolRunner, locked: *chock_core.arbiter.Locked) void {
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
        const self: *GitToolRunner = @ptrCast(@alignCast(ptr));
        defer self.finishRemoteGit(gpa, io);

        if (try self.gitAnswer(gpa, io, call)) |output| {
            return .{
                .call_id = try gpa.dupe(u8, call.call_id),
                .output = output,
                .is_error = true,
                .truncated = false,
            };
        }
        return self.inner.dispatch(gpa, io, call, action);
    }

    pub fn finishRemoteGit(self: *GitToolRunner, gpa: std.mem.Allocator, io: std.Io) void {
        const creds = self.credentials orelse return;
        if (creds.armed_call == null) return;
        creds.record(gpa, io, if (self.asker) |one| one.locked else null);
        creds.disarm(gpa, io);
    }

    pub fn gitAnswer(
        self: *GitToolRunner,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
    ) std.mem.Allocator.Error!?[]u8 {
        if (!std.mem.eql(u8, call.tool, "run_command")) return null;

        const Args = struct { argv: []const []const u8 };
        const parsed = std.json.parseFromSlice(Args, gpa, call.arguments, .{
            .ignore_unknown_fields = true,
        }) catch return null;
        defer parsed.deinit();

        const argv = parsed.value.argv;
        if (argv.len == 0) return null;
        if (!std.mem.eql(u8, argv[0], "git")) return null;

        const ask = switch (chock_broker.git_shim.classify(argv)) {
            .run_the_real_git => return null,
            .ask => |a| a,
        };

        const action = try ask.actionName(gpa);
        defer gpa.free(action);
        const summary = try chock_broker.git_shim.summaryOf(gpa, ask);
        defer gpa.free(summary);
        const detail = try chock_broker.git_shim.detailOf(gpa, ask, argv);
        defer gpa.free(detail);

        const answer = chock_core.arbiter.Asker.decide(self.asker, gpa, io, .{
            .action = action,
            .summary = summary,
            .detail = detail,
            .reason = "",
            .tool = call.tool,
            .tool_call_id = call.call_id,
            .source = chock_broker.git_shim.request_source,
        });

        if (!answer.permitted) return try chock_core.arbiter.refusalText(gpa, action, answer);

        if (ask.network_option_refused) return try gpa.dupe(u8, chosen_repository_text);

        if (chock_broker.git_shim.needsNetwork(ask.subcommand)) {
            return try self.armRemoteGit(gpa, io, call, ask.subcommand, ask.rest);
        }
        return null;
    }

    pub fn armRemoteGit(
        self: *GitToolRunner,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        subcommand: []const u8,
        rest: []const []const u8,
    ) std.mem.Allocator.Error!?[]u8 {
        const creds = self.credentials orelse return try gpa.dupe(u8, credentials_not_wired_text);
        return switch (try creds.arm(gpa, io, self.project_root, call.call_id, subcommand, rest)) {
            .ready => null,
            .refused => |text| text,
        };
    }
};

test "a subcommand the shim classifies reaches a person, and is refused when nobody can answer" {
    const gpa = testing.allocator;
    const io = testing.io;

    for ([_][]const u8{
        "{\"argv\":[\"git\",\"push\",\"origin\",\"main\"]}",
        "{\"argv\":[\"git\",\"frobnicate\"]}",
        "{\"argv\":[\"git\",\"-c\",\"core.pager=sh -c id\",\"log\"]}",
    }) |arguments| {
        var inner = CountingToolRunner{};
        var shim = GitToolRunner{ .inner = inner.runner() };

        const result = try shim.runner().dispatch(gpa, io, .{
            .call_id = "call1",
            .tool = "run_command",
            .arguments = arguments,
        }, "");
        defer gpa.free(result.call_id);
        defer gpa.free(result.output);

        try testing.expectEqual(@as(usize, 0), inner.calls);
        try testing.expect(result.is_error);
        try testing.expect(std.mem.indexOf(
            u8,
            result.output,
            chock_core.arbiter.not_asked.outcome,
        ) != null);
    }
}

test "an armed ssh call fixes GIT_SSH_COMMAND to an absolute path outside the agent's directories" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buffer);
    const dir = dir_buffer[0..dir_len];

    // `sh` stands in for the ssh program: any executable found on a PATH entry.
    var credentials = GitCredentials{
        .gpa = gpa,
        .io = io,
        .dir = dir,
        .helper = "",
        .secrets = .{ .io = io },
        .asker = undefined,
        .host_agent = "/chock-no-such-agent",
        .tool_path = "relative/bin:/bin:/usr/bin",
        .ssh_program = "sh",
    };
    defer credentials.disarm(gpa, io);

    const outcome = try credentials.armAgent(gpa, io, "call-1", "ssh://git@example.invalid/x.git");
    try testing.expect(outcome == .ready);

    var found = false;
    for (credentials.env) |entry| {
        if (!std.mem.startsWith(u8, entry, "GIT_SSH_COMMAND=")) continue;
        found = true;
        const value = entry["GIT_SSH_COMMAND=".len..];
        try testing.expect(value.len > 3 and value[0] == '\'' and value[1] == '/');
    }
    try testing.expect(found);
}

test "an armed ssh call is refused when the program is in a directory the agent writes, or is not found" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buffer);
    const dir = dir_buffer[0..dir_len];

    var inside = GitCredentials{
        .gpa = gpa,
        .io = io,
        .dir = dir,
        .helper = "",
        .secrets = .{ .io = io },
        .asker = undefined,
        .host_agent = "/chock-no-such-agent",
        .tool_path = "/bin:/usr/bin",
        .ssh_program = "sh",
        .writable = &.{ "/bin", "/usr/bin" },
    };
    defer inside.disarm(gpa, io);
    const refused = try inside.armAgent(gpa, io, "call-1", "ssh://git@example.invalid/x.git");
    defer if (refused == .refused) gpa.free(refused.refused);
    try testing.expect(refused == .refused);
    try testing.expect(inside.armed_call == null);
    try testing.expect(std.mem.indexOf(u8, refused.refused, "inside a directory the agent can write") != null);

    var missing = GitCredentials{
        .gpa = gpa,
        .io = io,
        .dir = dir,
        .helper = "",
        .secrets = .{ .io = io },
        .asker = undefined,
        .host_agent = "/chock-no-such-agent",
        .tool_path = "relative/bin",
        .ssh_program = "sh",
    };
    defer missing.disarm(gpa, io);
    const none = try missing.armAgent(gpa, io, "call-2", "ssh://git@example.invalid/x.git");
    defer if (none == .refused) gpa.free(none.refused);
    try testing.expect(none == .refused);
    try testing.expect(std.mem.indexOf(u8, none.refused, "relative name") != null);
}

test "each approved networked git command reaches git when its remote needs no credential" {
    const gpa = testing.allocator;
    const io = testing.io;

    for ([_][]const u8{
        "{\"argv\":[\"git\",\"push\",\"file:///tmp/repo.git\",\"main\"]}",
        "{\"argv\":[\"git\",\"fetch\",\"file:///tmp/repo.git\"]}",
        "{\"argv\":[\"git\",\"pull\",\"file:///tmp/repo.git\",\"main\"]}",
        "{\"argv\":[\"git\",\"clone\",\"file:///tmp/repo.git\"]}",
        "{\"argv\":[\"git\",\"ls-remote\",\"file:///tmp/repo.git\"]}",
    }) |arguments| {
        var log = try PermittingLog.init(gpa);
        defer log.deinit(io);
        try log.arm(io);

        var arbitrator = CountingArbiter{ .permitted = true };
        var inner = CountingToolRunner{};
        var credentials = GitCredentials{
            .gpa = gpa,
            .io = io,
            .dir = "",
            .helper = "",
            .secrets = .{ .io = io },
            .asker = undefined,
            .host_agent = "",
        };
        var shim = GitToolRunner{
            .inner = inner.runner(),
            .asker = arbitrator.asker(&log.locked),
            .credentials = &credentials,
        };
        const result = try shim.runner().dispatch(gpa, io, .{
            .call_id = "call1",
            .tool = "run_command",
            .arguments = arguments,
        }, "");
        defer gpa.free(result.call_id);
        defer gpa.free(result.output);

        try testing.expectEqual(@as(usize, 1), arbitrator.asks);
        try testing.expectEqual(@as(usize, 1), inner.calls);
        try testing.expect(!result.is_error);
    }
}

test "a read only subcommand reaches the real git and asks nobody at all" {
    const gpa = testing.allocator;
    const io = testing.io;

    for ([_][]const u8{
        "{\"argv\":[\"git\",\"status\",\"--short\"]}",
        "{\"argv\":[\"git\",\"log\",\"--oneline\"]}",
        "{\"argv\":[\"git\",\"diff\"]}",
        "{\"argv\":[\"git\",\"--version\"]}",
        "{\"argv\":[\"zig\",\"build\",\"test\"]}",
        "{\"argv\":[]}",
        "not json at all",
    }) |arguments| {
        var arbitrator = CountingArbiter{ .permitted = false };
        var inner = CountingToolRunner{};
        const result = try driveGitRunner(gpa, io, &arbitrator, &inner, arguments);
        defer gpa.free(result.call_id);
        defer gpa.free(result.output);

        try testing.expectEqual(@as(usize, 0), arbitrator.asks);
        try testing.expectEqual(@as(usize, 1), inner.calls);
        try testing.expect(!result.is_error);
    }

    var arbitrator = CountingArbiter{ .permitted = false };
    var inner = CountingToolRunner{};
    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);
    var shim = GitToolRunner{ .inner = inner.runner(), .asker = arbitrator.asker(&log.locked) };
    const result = try shim.runner().dispatch(gpa, io, .{
        .call_id = "call1",
        .tool = "write_file",
        .arguments = "{\"path\":\"x\",\"content\":\"{\\\"argv\\\":[\\\"git\\\",\\\"fetch\\\"]}\"}",
    }, "");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);
    try testing.expectEqual(@as(usize, 0), arbitrator.asks);
    try testing.expectEqual(@as(usize, 1), inner.calls);
}

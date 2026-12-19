//! The secret slots a tool call and an MCP server each get. The two are kept
//! apart, so a tool call cannot wipe a server's slot.

const std = @import("std");
const chock_auth = @import("chock-auth");
const oauth = @import("oauth-core");
const oauth_mcp = @import("oauth-mcp");
const chock_broker = @import("chock-broker");
const chock_core = @import("chock-core");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");

const trust = @import("../trust.zig");
const tty = @import("../tty.zig");

const run = @import("../run.zig");
const warnIfTooShort = @import("redaction.zig").warnIfTooShort;
const testing = std.testing;
const reaches = run.reaches;
const TablePolicy = run.TablePolicy;
const run_testing = @import("testing.zig");
const KeptSecret = run_testing.KeptSecret;
const PermittingLog = run_testing.PermittingLog;
const CountingToolRunner = run_testing.CountingToolRunner;
const CountingArbiter = run_testing.CountingArbiter;
const GrantReadingRunner = run_testing.GrantReadingRunner;
const startRemote = @import("mcp.zig").startRemote;
const McpState = @import("mcp.zig").McpState;

pub const ToolSecrets = struct {
    inner: chock_core.Loop.ToolRunner,
    gpa: std.mem.Allocator,
    io: std.Io,
    store: chock_auth.store.Store,
    block: chock_policy.secrets.Block,
    asker: ?chock_core.arbiter.Asker = null,
    slots: []chock_core.redact.Secret = &.{},

    armed_call: ?[]u8 = null,
    armed_action: []u8 = &.{},
    env: []const []const u8 = &.{},
    files: []chock_core.tool_secrets.File = &.{},
    used: []chock_core.tool_secrets.Used = &.{},
    filled: usize = 0,
    /// The redactor's own copies. They stay until the session ends, so a later
    /// result that holds a value is still redacted. The child gets another copy.
    kept: std.ArrayList([]u8) = .empty,

    pub fn runner(self: *ToolSecrets) chock_core.Loop.ToolRunner {
        return .{ .ptr = self, .vtable = &runner_vtable };
    }

    pub fn seam(self: *ToolSecrets) chock_core.tool_secrets.Seam {
        return .{ .ptr = self, .vtable = &seam_vtable };
    }

    pub fn giveLocked(self: *ToolSecrets, locked: *chock_core.arbiter.Locked) void {
        if (self.asker) |*one| one.locked = locked;
    }

    const runner_vtable = chock_core.Loop.ToolRunner.VTable{ .dispatch = dispatchFn };

    const seam_vtable = chock_core.tool_secrets.Seam.VTable{
        .grant = grantFn,
        .release = releaseFn,
    };

    pub fn dispatchFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) chock_core.Loop.DispatchError!chock_proto.event.ToolResult {
        const self: *ToolSecrets = @ptrCast(@alignCast(ptr));

        if (try self.arm(gpa, io, call, action)) |refusal| {
            return .{
                .call_id = try gpa.dupe(u8, call.call_id),
                .output = refusal,
                .is_error = true,
                .truncated = false,
            };
        }
        defer self.finish(gpa, io);

        return self.inner.dispatch(gpa, io, call, action);
    }

    pub fn finish(self: *ToolSecrets, gpa: std.mem.Allocator, io: std.Io) void {
        self.record(gpa, io);
        self.disarm();
    }

    pub fn arm(
        self: *ToolSecrets,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
    ) std.mem.Allocator.Error!?[]u8 {
        std.debug.assert(self.armed_call == null);
        if (self.block.entries.len == 0 or action.len == 0) return null;
        if (!std.mem.eql(u8, call.tool, "run_command")) return null;

        const parsed = std.json.parseFromSlice(
            struct { background: ?bool = null },
            gpa,
            call.arguments,
            .{ .ignore_unknown_fields = true },
        ) catch return null;
        defer parsed.deinit();
        if (parsed.value.background orelse false) return null;

        var wanted: std.ArrayList(chock_policy.secrets.Entry) = .empty;
        defer wanted.deinit(gpa);
        for (self.block.entries) |one| {
            if (!chock_policy.table.patternMatches(one.to, action)) continue;
            var already = false;
            for (wanted.items) |seen| {
                if (std.mem.eql(u8, seen.name, one.name)) already = true;
            }
            if (!already) try wanted.append(gpa, one);
        }
        if (wanted.items.len == 0) return null;

        if (wanted.items.len > self.slots.len) {
            return try std.fmt.allocPrint(
                gpa,
                "{s} was not run: the secrets block grants it {d} secrets and this session keeps " ++
                    "{d} slots for keeping one out of the log. A secret with no slot would reach " ++
                    "the log and the model, so the call is refused. Grant it fewer.\n",
                .{ action, wanted.items.len, self.slots.len },
            );
        }

        var held: Held = .{};
        var refusal: ?[]u8 = null;
        errdefer self.undo(&held);

        for (wanted.items) |one| {
            refusal = try self.give(gpa, io, call, action, one, &held);
            if (refusal != null) break;
        }

        if (refusal) |text| {
            self.undo(&held);
            return text;
        }

        const owned_env = try held.env.toOwnedSlice(self.gpa);
        errdefer {
            for (owned_env) |one| wipeAndFree(self.gpa, one);
            self.gpa.free(owned_env);
        }
        const owned_files = try held.files.toOwnedSlice(self.gpa);
        errdefer {
            for (owned_files) |one| wipeAndFree(self.gpa, one.value);
            self.gpa.free(owned_files);
        }
        const owned_used = try held.used.toOwnedSlice(self.gpa);
        errdefer self.gpa.free(owned_used);
        const owned_action = try self.gpa.dupe(u8, action);
        errdefer self.gpa.free(owned_action);

        self.armed_call = try self.gpa.dupe(u8, call.call_id);
        self.env = owned_env;
        self.files = owned_files;
        self.used = owned_used;
        self.armed_action = owned_action;
        return null;
    }

    const Held = struct {
        env: std.ArrayList([]const u8) = .empty,
        files: std.ArrayList(chock_core.tool_secrets.File) = .empty,
        used: std.ArrayList(chock_core.tool_secrets.Used) = .empty,
    };

    pub fn give(
        self: *ToolSecrets,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        action: []const u8,
        entry: chock_policy.secrets.Entry,
        held: *Held,
    ) std.mem.Allocator.Error!?[]u8 {
        // A header reaches a server this host talks to over the network, and
        // a tool call has none. Nothing is read and nothing is asked.
        if (entry.bind == .header) {
            tty.print(
                .warn,
                "chock: the secrets block binds {s} as a header, which reaches a remote MCP " ++
                    "server and not a program, so {s} was not given it. Bind it as env for a " ++
                    "tool call.\n",
                .{ entry.name, action },
            );
            return null;
        }

        switch (try self.permitted(gpa, io, call, entry)) {
            .permitted => {},
            .refused => |text| return text,
        }

        const value = switch (self.read(gpa, io, entry)) {
            .held => |one| one,
            .absent => return try std.fmt.allocPrint(
                gpa,
                "{s} was not run: the secrets block grants it the secret \"{s}\" and the " ++
                    "credential store holds nothing under that name, so there was nothing to " ++
                    "give it. Put it there and run this again:\n  chock login --tool-secret {s}\n",
                .{ action, entry.name, entry.name },
            ),
            .old_key => return try std.fmt.allocPrint(
                gpa,
                "{s} was not run: the secret \"{s}\" is stored under an old key that this build " ++
                    "does not read. Run this once to store it under the new key and remove the " ++
                    "old entry:\n  chock login --tool-secret {s} --replace\n",
                .{ action, entry.name, entry.name },
            ),
            .failed => return try std.fmt.allocPrint(
                gpa,
                "{s} was not run: the secret \"{s}\" could not be read out of the credential " ++
                    "store. This is a fault on this machine and not a refusal, and it was said " ++
                    "in full on the terminal running chock.\n",
                .{ action, entry.name },
            ),
        };
        const variable = entry.variable();

        if (!(try self.keep(value))) {
            wipeAndFree(self.gpa, value);
            return try std.fmt.allocPrint(
                gpa,
                "{s} was not run: this session keeps {d} slots for keeping a secret out of the " ++
                    "log and they all hold a value. A secret with no slot would reach the log " ++
                    "and the model, so the call is refused.\n",
                .{ action, self.slots.len },
            );
        }
        warnIfTooShort("secret", entry.name, value);

        try held.used.append(self.gpa, .{
            .name = entry.name,
            .bind = @tagName(entry.bind),
            .variable = variable,
        });

        switch (entry.bind) {
            .env => {
                defer wipeAndFree(self.gpa, value);
                const named = try std.fmt.allocPrint(self.gpa, "{s}={s}", .{ variable, value });
                errdefer wipeAndFree(self.gpa, named);
                try held.env.append(self.gpa, named);
            },
            .file => {
                errdefer wipeAndFree(self.gpa, value);
                try held.files.append(self.gpa, .{ .variable = variable, .value = value });
            },
            // Refused above, before the value was read.
            .header => unreachable,
        }

        return null;
    }

    /// Puts a copy of the value in a redaction slot unless one holds it. False
    /// means every slot holds another value.
    pub fn keep(self: *ToolSecrets, value: []const u8) std.mem.Allocator.Error!bool {
        for (self.kept.items) |one| {
            if (std.mem.eql(u8, one, value)) return true;
        }
        if (self.filled == self.slots.len) return false;

        const copy = try self.gpa.dupe(u8, value);
        errdefer wipeAndFree(self.gpa, copy);
        try self.kept.append(self.gpa, copy);
        self.slots[self.filled].value = copy;
        self.filled += 1;
        return true;
    }

    /// Ends the session's hold on every value. Wipes the redactor's copies.
    pub fn deinit(self: *ToolSecrets) void {
        self.disarm();
        self.clearSlots();
        for (self.kept.items) |one| wipeAndFree(self.gpa, one);
        self.kept.deinit(self.gpa);
        self.kept = .empty;
    }

    pub fn undo(self: *ToolSecrets, held: *Held) void {
        for (held.env.items) |entry| wipeAndFree(self.gpa, entry);
        held.env.deinit(self.gpa);
        for (held.files.items) |one| wipeAndFree(self.gpa, one.value);
        held.files.deinit(self.gpa);
        held.used.deinit(self.gpa);
        held.* = .{};
    }

    const Outcome = union(enum) { permitted, refused: []u8 };

    pub fn permitted(
        self: *ToolSecrets,
        gpa: std.mem.Allocator,
        io: std.Io,
        call: chock_proto.event.ToolCall,
        entry: chock_policy.secrets.Entry,
    ) std.mem.Allocator.Error!Outcome {
        const ask_action = try chock_policy.secrets.actionFor(gpa, entry.name);
        defer gpa.free(ask_action);

        const summary = try std.fmt.allocPrint(
            gpa,
            "give the secret {s} to {s}",
            .{ entry.name, call.tool },
        );
        defer gpa.free(summary);

        const detail = try std.fmt.allocPrint(
            gpa,
            "The secrets block of this project grants the secret \"{s}\" to {s}. It arrives as " ++
                "{t}, under the name {s}, for this one call. The model is never shown the value, " ++
                "and what the program prints is redacted before it reaches the log.\n",
            .{ entry.name, entry.to, entry.bind, entry.variable() },
        );
        defer gpa.free(detail);

        const answer = chock_core.arbiter.Asker.decide(self.asker, gpa, io, .{
            .action = ask_action,
            .summary = summary,
            .detail = detail,
            .reason = "",
            .tool = call.tool,
            .tool_call_id = call.call_id,
            .source = request_source,
        });
        if (answer.permitted) return .permitted;

        return .{ .refused = try chock_core.arbiter.refusalText(gpa, ask_action, answer) };
    }

    const request_source = "a secret this project granted";

    const Read = union(enum) { held: []u8, absent, old_key, failed };

    pub fn read(
        self: *ToolSecrets,
        gpa: std.mem.Allocator,
        io: std.Io,
        entry: chock_policy.secrets.Entry,
    ) Read {
        var diag: ?chock_auth.store.Diagnostic = null;
        defer if (diag) |*d| d.deinit(gpa);

        const held = self.store.getToolSecret(self.gpa, io, entry.name, &diag) catch |err| {
            if (diag) |*d| {
                tty.print(.err, "chock run: the secret \"{s}\" could not be read: {f}\n", .{ entry.name, d });
            } else {
                tty.print(.err, "chock run: the secret \"{s}\" could not be read: {t}\n", .{ entry.name, err });
            }
            return .failed;
        };
        if (held) |one| return .{ .held = one };
        if (self.store.holdsOldToolSecret(self.gpa, io, entry.name)) return .old_key;
        return .absent;
    }

    pub fn grantFn(
        ptr: *anyopaque,
        tool: []const u8,
        action: []const u8,
        call_id: []const u8,
    ) ?chock_core.tool_secrets.Grant {
        const self: *ToolSecrets = @ptrCast(@alignCast(ptr));
        const armed = self.armed_call orelse return null;
        if (!std.mem.eql(u8, armed, call_id)) return null;
        if (!std.mem.eql(u8, tool, "run_command")) return null;
        if (!std.mem.eql(u8, action, self.armed_action)) return null;

        return .{ .env = self.env, .files = self.files, .used = self.used };
    }

    pub fn releaseFn(ptr: *anyopaque, call_id: []const u8) void {
        const self: *ToolSecrets = @ptrCast(@alignCast(ptr));
        const armed = self.armed_call orelse return;
        if (!std.mem.eql(u8, armed, call_id)) return;
        self.forget();
    }

    pub fn forget(self: *ToolSecrets) void {
        for (self.env) |entry| wipeAndFree(self.gpa, entry);
        if (self.env.len != 0) self.gpa.free(self.env);
        self.env = &.{};
        for (self.files) |one| wipeAndFree(self.gpa, one.value);
        if (self.files.len != 0) self.gpa.free(self.files);
        self.files = &.{};
    }

    pub fn record(self: *ToolSecrets, gpa: std.mem.Allocator, io: std.Io) void {
        if (self.armed_call == null) return;
        const handle = (if (self.asker) |one| one.locked else null) orelse return;
        const time_ms = std.Io.Timestamp.now(io, .real).toMilliseconds();

        for (self.used) |one| {
            _ = handle.append(gpa, io, .{ .secret_used = .{
                .name = one.name,
                .action = self.armed_action,
                .bind = one.bind,
                .variable = one.variable,
            } }, time_ms) catch return;
        }
    }

    pub fn disarm(self: *ToolSecrets) void {
        self.forget();
        if (self.used.len != 0) {
            self.gpa.free(self.used);
            self.used = &.{};
        }
        if (self.armed_action.len != 0) self.gpa.free(self.armed_action);
        self.armed_action = &.{};
        if (self.armed_call) |one| self.gpa.free(one);
        self.armed_call = null;
    }

    pub fn clearSlots(self: *ToolSecrets) void {
        for (self.slots[0..self.filled]) |*slot| slot.value = "";
        self.filled = 0;
    }
};

fn wipeAndFree(gpa: std.mem.Allocator, value: []const u8) void {
    std.crypto.secureZero(u8, @constCast(value));
    gpa.free(value);
}

pub const ServerSecrets = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    store: chock_auth.store.Store,
    block: chock_policy.secrets.Block,
    /// Trust for an MCP token renewal. A private authority is named by the
    /// environment, which this struct cannot read, so the caller resolves it.
    ca: trust.Sources = .{},
    slots: []chock_core.redact.Secret = &.{},

    filled: usize = 0,
    kept: [chock_policy.secrets.max_entries]Record = undefined,
    records: usize = 0,

    const Record = struct {
        name: []const u8,
        action: []const u8,
        variable: []const u8,
    };

    pub fn forServer(
        self: *ServerSecrets,
        keep: std.mem.Allocator,
        policy: *TablePolicy,
        server: []const u8,
        base: []const []const u8,
    ) std.mem.Allocator.Error![]const []const u8 {
        if (self.block.entries.len == 0) return base;

        var buffer: [chock_core.mcp.max_action_bytes]u8 = undefined;
        const namespace = chock_core.mcp.namespaceInto(&buffer, server) orelse return base;

        var given: std.ArrayList([]const u8) = .empty;
        defer given.deinit(self.gpa);

        for (self.block.entries) |one| {
            if (!reaches(one.to, namespace)) continue;
            if (self.records == self.kept.len or self.filled == self.slots.len) {
                tty.print(
                    .warn,
                    "chock: the MCP server {s} is granted more secrets than this session keeps " ++
                        "slots for, so {s} was not given to it.\n",
                    .{ server, one.name },
                );
                continue;
            }
            if (one.bind == .file) {
                tty.print(
                    .warn,
                    "chock: the secrets block binds {s} as a file and this version writes none, " ++
                        "so the MCP server {s} was not given it. Bind it as env.\n",
                    .{ one.name, server },
                );
                continue;
            }
            if (one.bind == .header) {
                tty.print(
                    .warn,
                    "chock: the secrets block binds {s} as a header, which a server this host " ++
                        "runs itself does not read, so the MCP server {s} was not given it. " ++
                        "Bind it as env, or give that server a url.\n",
                    .{ one.name, server },
                );
                continue;
            }
            if (try self.permitted(keep, policy, server, one)) |named| {
                try given.append(self.gpa, named);
            }
        }

        if (given.items.len == 0) return base;
        return chock_core.credentials.environment(keep, base, given.items);
    }

    /// False is a refusal already said on the terminal, never a silent one.
    pub fn allowed(
        self: *ServerSecrets,
        policy: *TablePolicy,
        server: []const u8,
        entry: chock_policy.secrets.Entry,
    ) std.mem.Allocator.Error!bool {
        const action = try chock_policy.secrets.actionFor(self.gpa, entry.name);
        defer self.gpa.free(action);

        const decision = policy.answer(server, action);
        if (decision == .allow) return true;

        tty.print(
            .warn,
            "chock: the MCP server {s} was not given the secret {s}, because {s} reads as " ++
                "{t} and a server starts with nobody to ask. Write a rule that allows it.\n",
            .{ server, entry.name, action, decision },
        );
        return false;
    }

    /// The caller wipes and frees what comes back.
    pub fn read(
        self: *ServerSecrets,
        server: []const u8,
        entry: chock_policy.secrets.Entry,
    ) ?[]u8 {
        var diag: ?chock_auth.store.Diagnostic = null;
        defer if (diag) |*d| d.deinit(self.gpa);

        return self.store.getToolSecret(self.gpa, self.io, entry.name, &diag) catch |err| {
            if (diag) |*d| {
                tty.print(.err, "chock: the secret {s} could not be read: {f}\n", .{ entry.name, d });
            } else {
                tty.print(.err, "chock: the secret {s} could not be read: {t}\n", .{ entry.name, err });
            }
            return null;
        } orelse {
            if (self.store.holdsOldToolSecret(self.gpa, self.io, entry.name)) {
                tty.print(
                    .warn,
                    "chock: the secret {s} is stored under an old key, so the MCP server {s} was " ++
                        "not given it. Store it again with chock login --tool-secret {s} --replace, " ++
                        "or chock login --mcp {s}=<https-url> --replace for an MCP login.\n",
                    .{ entry.name, server, entry.name, entry.name },
                );
                return null;
            }
            tty.print(
                .warn,
                "chock: the credential store holds nothing under {s}, so the MCP server {s} was " ++
                    "not given it. Put it there with: chock login --tool-secret {s}\n",
                .{ entry.name, server, entry.name },
            );
            return null;
        };
    }

    /// The header a remote server's requests carry, or null when no entry
    /// names it and nothing is sent.
    pub fn headerForServer(
        self: *ServerSecrets,
        keep: std.mem.Allocator,
        policy: *TablePolicy,
        server: []const u8,
        resource: []const u8,
    ) std.mem.Allocator.Error!?chock_broker.mcp_remote.Header {
        if (self.block.entries.len == 0) return null;

        var buffer: [chock_core.mcp.max_action_bytes]u8 = undefined;
        const namespace = chock_core.mcp.namespaceInto(&buffer, server) orelse return null;

        for (self.block.entries) |one| {
            if (!reaches(one.to, namespace)) continue;
            if (one.bind != .header) {
                tty.print(
                    .warn,
                    "chock: the secrets block binds {s} as {t}, and a remote MCP server takes a " ++
                        "header, so the server {s} was not given it. Bind it as header.\n",
                    .{ one.name, one.bind, server },
                );
                continue;
            }
            if (self.records == self.kept.len or self.filled == self.slots.len) {
                tty.print(
                    .warn,
                    "chock: the MCP server {s} is granted more secrets than this session keeps " ++
                        "slots for, so {s} was not given to it.\n",
                    .{ server, one.name },
                );
                continue;
            }
            if (!try self.allowed(policy, server, one)) continue;

            const stored = self.read(server, one) orelse continue;
            const value = try self.mcpAccessToken(server, resource, one.name, stored) orelse {
                wipeAndFree(self.gpa, stored);
                continue;
            };
            defer if (value.ptr != stored.ptr) wipeAndFree(self.gpa, value);
            defer wipeAndFree(self.gpa, stored);

            if (!chock_policy.secrets.headerValueIsSendable(value)) {
                tty.print(
                    .warn,
                    "chock: the secret {s} holds bytes a header cannot carry, such as a line " ++
                        "break, so the MCP server {s} was not given it and reaches that server " ++
                        "with no credential.\n",
                    .{ one.name, server },
                );
                continue;
            }

            const name = one.header();
            const carried = if (one.carriesBearer())
                try std.fmt.allocPrint(keep, chock_policy.secrets.bearer_prefix ++ "{s}", .{value})
            else
                try keep.dupe(u8, value);

            // The slot holds the secret itself and not the scheme before it,
            // so the value is masked wherever it shows up.
            self.slots[self.filled].value = if (one.carriesBearer())
                carried[chock_policy.secrets.bearer_prefix.len..]
            else
                carried;
            warnIfTooShort("secret", one.name, self.slots[self.filled].value);
            self.filled += 1;

            self.kept[self.records] = .{
                .name = one.name,
                .action = one.to,
                .variable = name,
            };
            self.records += 1;
            return .{ .name = name, .value = carried };
        }
        return null;
    }

    pub fn mcpAccessToken(
        self: *ServerSecrets,
        server: []const u8,
        resource: []const u8,
        name: []const u8,
        stored: []u8,
    ) std.mem.Allocator.Error!?[]u8 {
        if (std.mem.indexOf(u8, stored, "\"kind\":\"mcp_oauth\"") == null) return stored;
        var parsed = chock_auth.mcp_oauth.Credential.parse(self.gpa, stored) catch |err| {
            tty.print(.warn, "chock: the OAuth credential {s} for MCP server {s} is not valid ({t}), so it was not sent.\n", .{ name, server, err });
            return null;
        };
        defer parsed.deinit();
        var credential = parsed.value;
        if (!std.mem.eql(u8, credential.resource, resource)) {
            tty.print(.warn, "chock: the OAuth credential {s} is bound to {s}, not MCP server {s} at {s}, so it was not sent.\n", .{ name, credential.resource, server, resource });
            return null;
        }
        if (!std.ascii.eqlIgnoreCase(credential.token_type, "Bearer")) {
            tty.print(.warn, "chock: the OAuth credential {s} has token type {s}, not Bearer, so it was not sent.\n", .{ name, credential.token_type });
            return null;
        }

        const now = @divTrunc(std.Io.Timestamp.now(self.io, .real).toMilliseconds(), 1000);
        if (credential.expires_at > now + 300) return try self.gpa.dupe(u8, credential.access_token);

        if (credential.refresh_token.len == 0) {
            tty.print(.warn, "chock: the OAuth credential {s} for MCP server {s} has expired and holds no refresh token; run `chock login --mcp {s}={s} --replace`.\n", .{ name, server, name, resource });
            return null;
        }
        // A refresh token is spent once. The lock is held from the read to the
        // write, and the credential is read again inside it because another
        // session may have renewed while this one waited.
        chock_auth.store.ensureDir(self.io, self.store.data_dir, null) catch |err| {
            tty.print(.warn, "chock: the MCP renewal lock could not be prepared ({t}), so the server {s} was not given its login.\n", .{ err, server });
            return null;
        };
        var renewal = switch (chock_auth.lock.take(self.io, self.store.data_dir, "mcp-refresh.lock", .{
            .wait_ns = 30 * std.time.ns_per_s,
        })) {
            .held => |held| held,
            .busy => {
                tty.print(.warn, "chock: another session is renewing an MCP login, so the server {s} was not given its login.\n", .{server});
                return null;
            },
            .unusable => |err| {
                tty.print(.warn, "chock: the MCP renewal lock could not be used ({t}), so the server {s} was not given its login.\n", .{ err, server });
                return null;
            },
        };
        defer renewal.release(self.io);

        const latest = (self.store.getToolSecret(self.gpa, self.io, name, null) catch return null) orelse return null;
        defer wipeAndFree(self.gpa, latest);
        var current = chock_auth.mcp_oauth.Credential.parse(self.gpa, latest) catch return null;
        defer current.deinit();
        credential = current.value;
        if (!std.mem.eql(u8, credential.resource, resource)) return null;
        if (credential.expires_at > now + 300) return try self.gpa.dupe(u8, credential.access_token);
        if (credential.refresh_token.len == 0) return null;

        var zurl_transport: oauth.ZurlTransport = .init(self.io);
        zurl_transport.ca = self.ca;
        var refreshed = oauth.refresh(self.gpa, .{
            .transport = zurl_transport.transport(),
            .endpoints = .{ .token = credential.token_endpoint },
            .client = .{ .id = credential.client_id },
            .extra = &.{oauth_mcp.resourceParam(credential.resource)},
        }, credential.refresh_token) catch |err| {
            tty.print(.warn, "chock: refreshing OAuth for MCP server {s} failed ({t}); run `chock login --mcp {s}={s} --replace`.\n", .{ server, err, name, resource });
            return null;
        };
        defer refreshed.deinit();
        const token = refreshed.value();
        credential = credential.renewed(.{
            .access_token = token.access_token,
            .token_type = token.token_type,
            .expires_at = now + (token.expires_in orelse 3600),
            .refresh_token = token.refresh_token,
            .scope = token.scope,
        });
        const serialized = try credential.serialize(self.gpa);
        defer {
            std.crypto.secureZero(u8, serialized);
            self.gpa.free(serialized);
        }
        var diag: ?chock_auth.store.Diagnostic = null;
        defer if (diag) |*d| d.deinit(self.gpa);
        self.store.putToolSecret(self.gpa, self.io, name, serialized, &diag) catch |err| {
            if (diag) |*d| {
                tty.print(.warn, "chock: the refreshed MCP OAuth credential could not be stored: {f}\n", .{d});
            } else {
                tty.print(.warn, "chock: the refreshed MCP OAuth credential could not be stored: {t}\n", .{err});
            }
            return null;
        };
        return try self.gpa.dupe(u8, token.access_token);
    }

    pub fn permitted(
        self: *ServerSecrets,
        keep: std.mem.Allocator,
        policy: *TablePolicy,
        server: []const u8,
        entry: chock_policy.secrets.Entry,
    ) std.mem.Allocator.Error!?[]const u8 {
        if (!try self.allowed(policy, server, entry)) return null;

        const value = self.read(server, entry) orelse return null;
        defer wipeAndFree(self.gpa, value);

        const variable = entry.variable();
        const named = try std.fmt.allocPrint(keep, "{s}={s}", .{ variable, value });

        self.slots[self.filled].value = named[variable.len + 1 ..];
        warnIfTooShort("secret", entry.name, self.slots[self.filled].value);
        self.filled += 1;

        self.kept[self.records] = .{
            .name = entry.name,
            .action = entry.to,
            .variable = variable,
        };
        self.records += 1;
        return named;
    }

    pub fn giveLocked(self: *ServerSecrets, locked: *chock_core.arbiter.Locked) void {
        if (self.records == 0) return;
        const time_ms = std.Io.Timestamp.now(self.io, .real).toMilliseconds();
        for (self.kept[0..self.records]) |one| {
            _ = locked.append(self.gpa, self.io, .{ .secret_used = .{
                .name = one.name,
                .action = one.action,
                .bind = "env",
                .variable = one.variable,
            } }, time_ms) catch return;
        }
        self.records = 0;
    }
};

test "a granted secret reaches the call, and the log says it was used without the value" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"exec.path.gh\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const value = "gho_not_a_real_token_0123456789";
    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = value }} };

    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var subject = ToolSecrets{
        .inner = undefined,
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    var reader = GrantReadingRunner{ .seam = subject.seam(), .slots = &slots };
    subject.inner = reader.runner();

    const result = try subject.runner().dispatch(gpa, io, secret_call, "exec.path.gh");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expect(!result.is_error);
    try testing.expectEqual(@as(usize, 1), reader.granted);
    try testing.expectEqualStrings("GITHUB_TOKEN=" ++ value, reader.envAt(0));
    try testing.expectEqual(@as(usize, 1), reader.saw_used);
    try testing.expect(reader.slot_held);

    try testing.expectEqual(@as(usize, 1), reader.released);
    try testing.expectEqualStrings(value, slots[0].value);

    const written = log.backing.bytes.items;
    try testing.expect(std.mem.indexOf(u8, written, "secret.used") != null);
    try testing.expect(std.mem.indexOf(u8, written, "GITHUB_TOKEN") != null);
    try testing.expect(std.mem.indexOf(u8, written, "exec.path.gh") != null);
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, written, value));
}

test "a tool secret too short for the redactor is still given out, and the session says so" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"exec.path.gh\" } } }",
        null,
    );
    defer block.deinit(gpa);

    // Under min_secret_bytes, so the redactor passes it through untouched.
    const value = "xq7";
    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = value }} };

    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var subject = ToolSecrets{
        .inner = undefined,
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    var reader = GrantReadingRunner{ .seam = subject.seam(), .slots = &slots };
    subject.inner = reader.runner();

    const result = try subject.runner().dispatch(gpa, io, secret_call, "exec.path.gh");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expect(!result.is_error);
    try testing.expectEqualStrings(value, slots[0].value);

    const warned = said.err();
    try testing.expect(std.mem.indexOf(u8, warned, "GITHUB_TOKEN") != null);
    try testing.expect(std.mem.indexOf(u8, warned, "not kept out") != null);
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, warned, value));
}

test "a project secret named like a provider login does not reach the call" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buffer);

    const provider_key = "sk-provider-key-0123456789";
    var kept = KeptSecret{};
    const store: chock_auth.store.Store = .{ .data_dir = dir_buffer[0..dir_len], .secrets = kept.secrets() };
    try store.put(gpa, io, .{ .name = "aiand", .kind = .aiand, .token = provider_key, .stored_ms = 1 }, null);

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"aiand\", .to = \"exec.path.gh\" } } }",
        null,
    );
    defer block.deinit(gpa);

    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var subject = ToolSecrets{
        .inner = undefined,
        .gpa = gpa,
        .io = io,
        .store = store,
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    var reader = GrantReadingRunner{ .seam = subject.seam(), .slots = &slots };
    subject.inner = reader.runner();

    const result = try subject.runner().dispatch(gpa, io, secret_call, "exec.path.gh");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expectEqual(@as(usize, 0), reader.granted);
    try testing.expectEqual(@as(usize, 0), reader.saw_env_count);
}

test "a later tool result that holds a granted secret is still redacted" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"exec.path.gh\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const value = "gho_not_a_real_token_0123456789";
    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = value }} };
    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var subject = ToolSecrets{
        .inner = undefined,
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    var reader = GrantReadingRunner{ .seam = subject.seam(), .slots = &slots };
    subject.inner = reader.runner();

    const result = try subject.runner().dispatch(gpa, io, secret_call, "exec.path.gh");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);
    try testing.expectEqual(@as(usize, 1), reader.granted);

    // A later call prints a file the first call wrote the value into.
    const later = "cat saved.env\nGITHUB_TOKEN=" ++ value ++ "\n";
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const cleaned = try chock_core.redact.text(arena.allocator(), .{ .secrets = &slots }, later);
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, cleaned, value));
}

test "secrets given to separate calls are all still redacted after the last call" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"exec.path.gh\" }, " ++
            ".{ .name = \"NPM_TOKEN\", .to = \"exec.path.npm\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const first = "gho_not_a_real_token_0123456789";
    const second = "npm_not_a_real_token_0123456789";
    var held = FakeSecretStore{ .held = &.{
        .{ .name = "GITHUB_TOKEN", .value = first },
        .{ .name = "NPM_TOKEN", .value = second },
    } };
    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var subject = ToolSecrets{
        .inner = undefined,
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    var reader = GrantReadingRunner{ .seam = subject.seam(), .slots = &slots };
    subject.inner = reader.runner();

    const one = try subject.runner().dispatch(gpa, io, secret_call, "exec.path.gh");
    defer gpa.free(one.call_id);
    defer gpa.free(one.output);
    const two = try subject.runner().dispatch(gpa, io, .{
        .call_id = "call-2",
        .tool = "run_command",
        .arguments = "{\"argv\":[\"npm\",\"whoami\"]}",
    }, "exec.path.npm");
    defer gpa.free(two.call_id);
    defer gpa.free(two.output);

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const cleaned = try chock_core.redact.text(
        arena.allocator(),
        .{ .secrets = &slots },
        "a=" ++ first ++ " b=" ++ second,
    );
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, cleaned, first));
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, cleaned, second));
}

test "an action the block does not name is given nothing, and the store is not read" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"exec.path.gh\" } } }",
        null,
    );
    defer block.deinit(gpa);

    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = "gho_not_real_0123456789" }} };
    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var subject = ToolSecrets{
        .inner = undefined,
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    var reader = GrantReadingRunner{ .seam = subject.seam(), .slots = &slots };
    subject.inner = reader.runner();

    const result = try subject.runner().dispatch(gpa, io, .{
        .call_id = "call-2",
        .tool = "run_command",
        .arguments = "{\"argv\":[\"curl\",\"https://example.com\"]}",
    }, "exec.path.curl");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expect(!result.is_error);
    try testing.expectEqual(@as(usize, 1), reader.calls);
    try testing.expectEqual(@as(usize, 0), reader.granted);
    try testing.expectEqual(@as(usize, 0), held.reads);
    try testing.expect(std.mem.indexOf(u8, log.backing.bytes.items, "secret.used") == null);
}

test "a secret the store does not hold refuses the call and says how to put it there" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"exec.path.gh\" } } }",
        null,
    );
    defer block.deinit(gpa);

    var empty = FakeSecretStore{};
    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var inner = CountingToolRunner{};
    var subject = ToolSecrets{
        .inner = inner.runner(),
        .gpa = gpa,
        .io = io,
        .store = empty.store(),
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    const result = try subject.runner().dispatch(gpa, io, secret_call, "exec.path.gh");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expect(result.is_error);
    try testing.expect(std.mem.indexOf(u8, result.output, "chock login --tool-secret GITHUB_TOKEN") != null);
    try testing.expectEqual(@as(usize, 0), inner.calls);
    try testing.expectEqual(@as(?[]u8, null), subject.armed_call);
    for (slots) |slot| try testing.expectEqualStrings("", slot.value);
}

test "a refused ask refuses the call, and no slot is left holding a value" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"exec.path.gh\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const value = "gho_not_a_real_token_0123456789";
    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = value }} };
    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var refusing = CountingArbiter{ .permitted = false };
    var inner = CountingToolRunner{};
    var subject = ToolSecrets{
        .inner = inner.runner(),
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = refusing.asker(&log.locked),
        .slots = &slots,
    };
    defer subject.deinit();

    const result = try subject.runner().dispatch(gpa, io, secret_call, "exec.path.gh");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expect(result.is_error);
    try testing.expectEqual(@as(usize, 1), refusing.asks);
    try testing.expectEqualStrings("secret.use.GITHUB_TOKEN", refusing.action.read());
    try testing.expectEqual(@as(usize, 0), held.reads);
    try testing.expectEqual(@as(usize, 0), inner.calls);
    for (slots) |slot| try testing.expectEqualStrings("", slot.value);
}

test "more secrets than there are slots is refused rather than served unprotected" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(gpa,
        \\.{ .secrets = .{
        \\    .{ .name = "ONE", .to = "exec.path.gh" },
        \\    .{ .name = "TWO", .to = "exec.path.gh" },
        \\} }
    , null);
    defer block.deinit(gpa);

    var held = FakeSecretStore{ .held = &.{
        .{ .name = "ONE", .value = "not-a-real-one-0123456789" },
        .{ .name = "TWO", .value = "not-a-real-two-0123456789" },
    } };
    var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var inner = CountingToolRunner{};
    var subject = ToolSecrets{
        .inner = inner.runner(),
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    const result = try subject.runner().dispatch(gpa, io, secret_call, "exec.path.gh");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expect(result.is_error);
    try testing.expect(std.mem.indexOf(u8, result.output, "Grant it fewer") != null);
    try testing.expectEqual(@as(usize, 0), held.reads);
    try testing.expectEqual(@as(usize, 0), inner.calls);
}

test "a secret bound as a file arrives as a file, and the variable names its path" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GCP_KEY\", .to = \"exec.path.gcloud\", .bind = \"file\", " ++
            ".as = \"GOOGLE_APPLICATION_CREDENTIALS\" } } }",
        null,
    );
    defer block.deinit(gpa);

    var held = FakeSecretStore{ .held = &.{.{ .name = "GCP_KEY", .value = "not-a-real-key-0123456789" }} };
    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var subject = ToolSecrets{
        .inner = undefined,
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    var reader = GrantReadingRunner{ .seam = subject.seam(), .slots = &slots };
    subject.inner = reader.runner();

    const result = try subject.runner().dispatch(gpa, io, .{
        .call_id = "call-3",
        .tool = "run_command",
        .arguments = "{\"argv\":[\"gcloud\",\"auth\",\"list\"]}",
    }, "exec.path.gcloud");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expect(!result.is_error);
    try testing.expectEqual(@as(usize, 1), reader.granted);

    try testing.expectEqual(@as(usize, 0), reader.saw_env_count);
    try testing.expectEqual(@as(usize, 1), reader.saw_files);
    try testing.expectEqualStrings("GOOGLE_APPLICATION_CREDENTIALS", reader.fileVariable(0));
    try testing.expectEqualStrings("not-a-real-key-0123456789", reader.fileValue(0));

    try testing.expect(reader.slot_held);
    try testing.expectEqualStrings("not-a-real-key-0123456789", slots[0].value);

    const written = log.backing.bytes.items;
    try testing.expect(std.mem.indexOf(u8, written, "\"bind\":\"file\"") != null);
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, written, "not-a-real-key-0123456789"));
}

test "a grant reaches the one call it was armed for and nothing else" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"exec.path.gh\" } } }",
        null,
    );
    defer block.deinit(gpa);

    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = "gho_not_real_0123456789" }} };
    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var subject = ToolSecrets{
        .inner = undefined,
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    var inner = CountingToolRunner{};
    subject.inner = inner.runner();

    try testing.expectEqual(@as(?[]u8, null), subject.armed_call);
    try testing.expectEqual(
        @as(?chock_core.tool_secrets.Grant, null),
        subject.seam().grant("run_command", "exec.path.gh", "call-1"),
    );

    try testing.expectEqual(@as(?[]u8, null), try subject.arm(gpa, io, secret_call, "exec.path.gh"));
    try testing.expect(subject.seam().grant("run_command", "exec.path.gh", "call-1") != null);

    try testing.expectEqual(
        @as(?chock_core.tool_secrets.Grant, null),
        subject.seam().grant("run_command", "exec.path.gh", "call-9"),
    );
    try testing.expectEqual(
        @as(?chock_core.tool_secrets.Grant, null),
        subject.seam().grant("read_file", "exec.path.gh", "call-1"),
    );
    try testing.expectEqual(
        @as(?chock_core.tool_secrets.Grant, null),
        subject.seam().grant("run_command", "exec.path.curl", "call-1"),
    );

    subject.seam().release("call-1");
    try testing.expectEqualStrings("gho_not_real_0123456789", slots[0].value);
    try testing.expectEqual(@as(usize, 1), subject.used.len);
    subject.record(gpa, io);
    try testing.expect(std.mem.indexOf(u8, log.backing.bytes.items, "secret.used") != null);
}

test "a tool that is not a command arms nothing, whatever the block says" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"mcp.github.*\" } } }",
        null,
    );
    defer block.deinit(gpa);

    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = "gho_not_real_0123456789" }} };
    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var inner = CountingToolRunner{};
    var subject = ToolSecrets{
        .inner = inner.runner(),
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = log.asker(),
        .slots = &slots,
    };
    defer subject.deinit();

    const result = try subject.runner().dispatch(gpa, io, .{
        .call_id = "call-4",
        .tool = "create_issue",
        .arguments = "{}",
    }, "mcp.github.tool.create_issue");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expect(!result.is_error);
    try testing.expectEqual(@as(usize, 1), inner.calls);
    try testing.expectEqual(@as(usize, 0), held.reads);
}

test "a background command is not armed, so nobody is asked about a secret it cannot hold" {
    const gpa = testing.allocator;
    const io = testing.io;

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"exec.path.gh\" } } }",
        null,
    );
    defer block.deinit(gpa);

    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = "gho_not_real_0123456789" }} };
    var slots = @as([2]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);

    var asked = CountingArbiter{ .permitted = true };
    var inner = CountingToolRunner{};
    var subject = ToolSecrets{
        .inner = inner.runner(),
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .asker = asked.asker(&log.locked),
        .slots = &slots,
    };
    defer subject.deinit();

    const result = try subject.runner().dispatch(gpa, io, .{
        .call_id = "call-5",
        .tool = "run_command",
        .arguments = "{\"argv\":[\"gh\",\"run\",\"watch\"],\"background\":true}",
    }, "exec.path.gh");
    defer gpa.free(result.call_id);
    defer gpa.free(result.output);

    try testing.expect(!result.is_error);
    try testing.expectEqual(@as(usize, 0), asked.asks);
    try testing.expectEqual(@as(usize, 0), held.reads);
    try testing.expectEqual(@as(?[]u8, null), subject.armed_call);
}

test "an MCP server is given what a rule allows, and the log says so once the loop holds it" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"mcp.github.*\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const table = try serverSecretsPolicyFor(gpa,
        \\.{ .policy = .{
        \\    .agents = .{ .{ .kind = "main" } },
        \\    .rules = .{ .{ .action = "secret.use.GITHUB_TOKEN", .decision = .allow } },
        \\} }
    );
    defer chock_policy.table.Table.destroy(gpa, table);

    const value = "gho_not_a_real_token_0123456789";
    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = value }} };
    var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const keep = arena_state.allocator();

    const chain = [_][]const u8{"main"};
    var policy = TablePolicy{
        .policy = table,
        .chain = &chain,
        .agent_kind = "main",
        .model = "a-model",
    };

    var subject = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .slots = &slots,
    };

    const base = [_][]const u8{"PATH=/usr/bin"};
    const env = try subject.forServer(keep, &policy, "github", &base);

    var found = false;
    for (env) |one| {
        if (std.mem.eql(u8, one, "GITHUB_TOKEN=" ++ value)) found = true;
    }
    try testing.expect(found);
    try testing.expectEqual(@as(usize, 2), env.len);

    try testing.expectEqualStrings(value, slots[0].value);

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);
    try testing.expect(std.mem.indexOf(u8, log.backing.bytes.items, "secret.used") == null);

    subject.giveLocked(&log.locked);
    const written = log.backing.bytes.items;
    try testing.expect(std.mem.indexOf(u8, written, "secret.used") != null);
    try testing.expect(std.mem.indexOf(u8, written, "mcp.github.*") != null);
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, written, value));

    const after = written.len;
    subject.giveLocked(&log.locked);
    try testing.expectEqual(after, log.backing.bytes.items.len);

    try testing.expectEqualStrings("", said.err());
}

test "a server is not given a secret an ask would have to reach nobody for" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"mcp.github.*\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const table = try serverSecretsPolicyFor(gpa,
        \\.{ .policy = .{
        \\    .agents = .{ .{ .kind = "main" } },
        \\    .rules = .{ .{ .action = "secret.use.GITHUB_TOKEN", .decision = .ask } },
        \\} }
    );
    defer chock_policy.table.Table.destroy(gpa, table);

    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = "gho_not_real_0123456789" }} };
    var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    const chain = [_][]const u8{"main"};
    var policy = TablePolicy{
        .policy = table,
        .chain = &chain,
        .agent_kind = "main",
        .model = "a-model",
    };
    var subject = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .slots = &slots,
    };

    const base = [_][]const u8{"PATH=/usr/bin"};
    const env = try subject.forServer(arena_state.allocator(), &policy, "github", &base);

    try testing.expectEqual(@as(usize, 1), env.len);
    try testing.expectEqual(@as(usize, 0), held.reads);
    try testing.expectEqualStrings("", slots[0].value);
    try testing.expect(std.mem.indexOf(u8, said.err(), "secret.use.GITHUB_TOKEN") != null);
}

test "one server's secret does not reach another server" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"GITHUB_TOKEN\", .to = \"mcp.github.*\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const table = try serverSecretsPolicyFor(gpa,
        \\.{ .policy = .{
        \\    .agents = .{ .{ .kind = "main" } },
        \\    .rules = .{ .{ .action = "secret.use.GITHUB_TOKEN", .decision = .allow } },
        \\} }
    );
    defer chock_policy.table.Table.destroy(gpa, table);

    var held = FakeSecretStore{ .held = &.{.{ .name = "GITHUB_TOKEN", .value = "gho_not_real_0123456789" }} };
    var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    const chain = [_][]const u8{"main"};
    var policy = TablePolicy{
        .policy = table,
        .chain = &chain,
        .agent_kind = "main",
        .model = "a-model",
    };
    var subject = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .slots = &slots,
    };

    const base = [_][]const u8{"PATH=/usr/bin"};
    const other = try subject.forServer(arena_state.allocator(), &policy, "time", &base);
    try testing.expectEqual(@as(usize, 1), other.len);
    try testing.expectEqual(@as(usize, 0), held.reads);

    const mine = try subject.forServer(arena_state.allocator(), &policy, "github", &base);
    try testing.expectEqual(@as(usize, 2), mine.len);

    try testing.expectEqualStrings("", said.err());
}

test "a destination the policy does not allow reaches nothing, and the line names the rule" {
    const gpa = testing.allocator;
    const io = testing.io;

    for ([_]struct { decision: []const u8, says: []const u8 }{
        .{ .decision = ".deny", .says = "deny" },
        .{ .decision = ".ask", .says = "ask" },
    }) |one| {
        var said: tty.Capture = undefined;
        said.start(io, gpa);
        defer said.stop(io);

        const source = try std.fmt.allocPrintSentinel(gpa,
            \\.{{ .policy = .{{
            \\    .agents = .{{ .{{ .kind = "main" }} }},
            \\    .rules = .{{ .{{ .action = "mcp.probe.host.*", .decision = {s} }} }},
            \\}} }}
        , .{one.decision}, 0);
        defer gpa.free(source);

        const table = try serverSecretsPolicyFor(gpa, source);
        defer chock_policy.table.Table.destroy(gpa, table);

        const chain = [_][]const u8{"main"};
        var policy = TablePolicy{
            .policy = table,
            .chain = &chain,
            .agent_kind = "main",
            .model = "a-model",
        };

        var block = chock_policy.secrets.Block{};
        var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));
        var held = FakeSecretStore{ .held = &.{} };
        var secrets = ServerSecrets{
            .gpa = gpa,
            .io = io,
            .store = held.store(),
            .block = block,
            .slots = &slots,
        };
        defer block.deinit(gpa);

        var state = remoteStateFor(gpa);
        defer state.deinit(io);

        try startRemote(gpa, io, &state, &secrets, &policy, .{
            .name = "probe",
            .url = "https://mcp.example.com/mcp",
        });

        // No server, so the model is never offered a tool from it.
        try testing.expectEqual(@as(usize, 0), state.count);
        const text = said.err();
        try testing.expect(std.mem.indexOf(u8, text, "mcp.probe.host.com.example.mcp") != null);
        try testing.expect(std.mem.indexOf(u8, text, one.says) != null);

        // The refusal is in the log, with the destination it was about.
        var log = try PermittingLog.init(gpa);
        defer log.deinit(io);
        try log.arm(io);
        state.giveLocked(&log.locked);
        const written = log.backing.bytes.items;
        try testing.expect(std.mem.indexOf(u8, written, "mcp.request") != null);
        try testing.expect(std.mem.indexOf(u8, written, "refused_by_policy") != null);
        try testing.expect(std.mem.indexOf(u8, written, "mcp.example.com") != null);
    }
}

test "an allowed destination starts a server whose transport is the remote one" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    const table = try serverSecretsPolicyFor(gpa,
        \\.{ .policy = .{
        \\    .agents = .{ .{ .kind = "main" } },
        \\    .rules = .{ .{ .action = "mcp.probe.host.*", .decision = .allow } },
        \\} }
    );
    defer chock_policy.table.Table.destroy(gpa, table);

    const chain = [_][]const u8{"main"};
    var policy = TablePolicy{
        .policy = table,
        .chain = &chain,
        .agent_kind = "main",
        .model = "a-model",
    };

    var block = chock_policy.secrets.Block{};
    defer block.deinit(gpa);
    var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));
    var held = FakeSecretStore{ .held = &.{} };
    var secrets = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .slots = &slots,
    };

    var state = remoteStateFor(gpa);
    defer state.deinit(io);

    try startRemote(gpa, io, &state, &secrets, &policy, .{
        .name = "probe",
        .url = "https://mcp.example.com/mcp",
    });

    try testing.expectEqual(@as(usize, 1), state.count);
    try testing.expectEqual(McpState.Kind.remote, state.kinds[0]);
    try testing.expectEqualStrings("probe", state.records[0].name);
    try testing.expectEqualStrings("mcp.example.com", state.remotes[0].host);
    try testing.expectEqual(@as(u16, 443), state.remotes[0].port);
    // No entry names a credential, so none is sent.
    try testing.expect(state.remotes[0].header == null);
}

test "a credential bound as a header reaches the request, and the slot holds the value alone" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"PROBE_TOKEN\", .to = \"mcp.probe.*\", " ++
            ".bind = \"header\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const table = try serverSecretsPolicyFor(gpa,
        \\.{ .policy = .{
        \\    .agents = .{ .{ .kind = "main" } },
        \\    .rules = .{
        \\        .{ .action = "mcp.probe.host.*", .decision = .allow },
        \\        .{ .action = "secret.use.PROBE_TOKEN", .decision = .allow },
        \\    },
        \\} }
    );
    defer chock_policy.table.Table.destroy(gpa, table);

    const value = "sk_not_a_real_token_0123456789";
    var held = FakeSecretStore{ .held = &.{.{ .name = "PROBE_TOKEN", .value = value }} };
    var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    const chain = [_][]const u8{"main"};
    var policy = TablePolicy{
        .policy = table,
        .chain = &chain,
        .agent_kind = "main",
        .model = "a-model",
    };
    var secrets = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .slots = &slots,
    };

    var state = remoteStateFor(gpa);
    defer state.deinit(io);

    try startRemote(gpa, io, &state, &secrets, &policy, .{
        .name = "probe",
        .url = "https://mcp.example.com/mcp",
    });

    const header = state.remotes[0].header orelse return error.TestExpectedHeader;
    try testing.expectEqualStrings("Authorization", header.name);
    try testing.expectEqualStrings("Bearer " ++ value, header.value);
    // The scheme is not the secret, so the slot holds the value by itself.
    try testing.expectEqualStrings(value, slots[0].value);

    var log = try PermittingLog.init(gpa);
    defer log.deinit(io);
    try log.arm(io);
    secrets.giveLocked(&log.locked);
    const written = log.backing.bytes.items;
    try testing.expect(std.mem.indexOf(u8, written, "secret.used") != null);
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, written, value));
}

test "a header a project named carries the value with no scheme before it" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"PROBE_TOKEN\", .to = \"mcp.probe.*\", " ++
            ".bind = \"header\", .as = \"X-Api-Key\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const table = try serverSecretsPolicyFor(gpa,
        \\.{ .policy = .{
        \\    .agents = .{ .{ .kind = "main" } },
        \\    .rules = .{
        \\        .{ .action = "mcp.probe.host.*", .decision = .allow },
        \\        .{ .action = "secret.use.PROBE_TOKEN", .decision = .allow },
        \\    },
        \\} }
    );
    defer chock_policy.table.Table.destroy(gpa, table);

    const value = "key_0123456789";
    var held = FakeSecretStore{ .held = &.{.{ .name = "PROBE_TOKEN", .value = value }} };
    var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    const chain = [_][]const u8{"main"};
    var policy = TablePolicy{
        .policy = table,
        .chain = &chain,
        .agent_kind = "main",
        .model = "a-model",
    };
    var secrets = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .slots = &slots,
    };

    var state = remoteStateFor(gpa);
    defer state.deinit(io);

    try startRemote(gpa, io, &state, &secrets, &policy, .{
        .name = "probe",
        .url = "https://mcp.example.com/mcp",
    });

    const header = state.remotes[0].header orelse return error.TestExpectedHeader;
    try testing.expectEqualStrings("X-Api-Key", header.name);
    try testing.expectEqualStrings(value, header.value);
}

test "a credential that would write a header of its own is not sent, and the server still starts" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"PROBE_TOKEN\", .to = \"mcp.probe.*\", " ++
            ".bind = \"header\" } } }",
        null,
    );
    defer block.deinit(gpa);

    const table = try serverSecretsPolicyFor(gpa,
        \\.{ .policy = .{
        \\    .agents = .{ .{ .kind = "main" } },
        \\    .rules = .{
        \\        .{ .action = "mcp.probe.host.*", .decision = .allow },
        \\        .{ .action = "secret.use.PROBE_TOKEN", .decision = .allow },
        \\    },
        \\} }
    );
    defer chock_policy.table.Table.destroy(gpa, table);

    var held = FakeSecretStore{
        .held = &.{.{ .name = "PROBE_TOKEN", .value = "good\r\nX-Other: bad" }},
    };
    var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));

    const chain = [_][]const u8{"main"};
    var policy = TablePolicy{
        .policy = table,
        .chain = &chain,
        .agent_kind = "main",
        .model = "a-model",
    };
    var secrets = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .slots = &slots,
    };

    var state = remoteStateFor(gpa);
    defer state.deinit(io);

    try startRemote(gpa, io, &state, &secrets, &policy, .{
        .name = "probe",
        .url = "https://mcp.example.com/mcp",
    });

    try testing.expectEqual(@as(usize, 1), state.count);
    try testing.expect(state.remotes[0].header == null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "line break") != null);
}

test "a destination this reader cannot use says so, and starts nothing" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    const table = try serverSecretsPolicyFor(gpa,
        \\.{ .policy = .{
        \\    .agents = .{ .{ .kind = "main" } },
        \\    .rules = .{ .{ .action = "mcp.*", .decision = .allow } },
        \\} }
    );
    defer chock_policy.table.Table.destroy(gpa, table);

    const chain = [_][]const u8{"main"};
    var policy = TablePolicy{
        .policy = table,
        .chain = &chain,
        .agent_kind = "main",
        .model = "a-model",
    };

    var block = chock_policy.secrets.Block{};
    defer block.deinit(gpa);
    var slots = @as([1]chock_core.redact.Secret, @splat(.{ .value = "", .source = .credential }));
    var held = FakeSecretStore{ .held = &.{} };
    var secrets = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = held.store(),
        .block = block,
        .slots = &slots,
    };

    var state = remoteStateFor(gpa);
    defer state.deinit(io);

    try startRemote(gpa, io, &state, &secrets, &policy, .{
        .name = "probe",
        .url = "http://mcp.example.com/mcp",
    });

    try testing.expectEqual(@as(usize, 0), state.count);
    try testing.expectEqual(@as(usize, 0), state.remotes_used);
    try testing.expect(std.mem.indexOf(u8, said.err(), "https") != null);
}

test "two renewals of one MCP login send one request" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir = path_buffer[0..try tmp.dir.realPath(io, &path_buffer)];

    const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = try address.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const endpoint = try std.fmt.allocPrint(gpa, "https://127.0.0.1:{d}/token", .{listener.socket.address.getPort()});
    defer gpa.free(endpoint);

    const expired: chock_auth.mcp_oauth.Credential = .{
        .resource = "https://mcp.example/mcp",
        .issuer = "https://auth.example",
        .client_id = "client",
        .token_endpoint = endpoint,
        .access_token = "old-access",
        .refresh_token = "refresh-1",
        .token_type = "Bearer",
        .expires_at = 0,
    };
    const bytes = try expired.serialize(gpa);
    defer gpa.free(bytes);

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"DOCS_TOKEN\", .to = \"mcp.docs.*\" } } }",
        null,
    );
    defer block.deinit(gpa);
    var held = FakeSecretStore{ .held = &.{.{ .name = "DOCS_TOKEN", .value = bytes }} };
    var subject = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = .{ .data_dir = dir, .secrets = held.store().secrets },
        .block = block,
    };

    const first_stored = try gpa.dupe(u8, bytes);
    defer gpa.free(first_stored);
    const second_stored = try gpa.dupe(u8, bytes);
    defer gpa.free(second_stored);
    var done: std.atomic.Value(usize) = .init(0);
    var first: RenewalCall = .{ .subject = &subject, .stored = first_stored, .done = &done };
    var second: RenewalCall = .{ .subject = &subject, .stored = second_stored, .done = &done };
    const first_thread = try std.Thread.spawn(.{}, RenewalCall.run, .{&first});
    const second_thread = try std.Thread.spawn(.{}, RenewalCall.run, .{&second});

    // A held connection keeps a renewal inside its request, so a second
    // renewal that is not serialized shows up as a second connection.
    var open: [4]std.Io.net.Stream = undefined;
    var opened: usize = 0;
    var fds = [_]std.posix.pollfd{.{ .fd = listener.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
    var polls: usize = 0;
    while (polls < 15) : (polls += 1) {
        if (try std.posix.poll(&fds, 100) == 0 or opened == open.len) continue;
        open[opened] = try listener.accept(io);
        opened += 1;
    }
    const seen = opened;

    // Close each held connection so the renewals end, then keep closing the
    // ones that arrive late, so the suite cannot wait on a renewal for good.
    var drained: usize = 0;
    while (drained < opened) : (drained += 1) open[drained].close(io);
    var waits: usize = 0;
    while (done.load(.acquire) < 2 and waits < 100) : (waits += 1) {
        if (try std.posix.poll(&fds, 100) == 0) continue;
        const late = try listener.accept(io);
        late.close(io);
    }
    try testing.expectEqual(@as(usize, 2), done.load(.acquire));
    first_thread.join();
    second_thread.join();

    try testing.expectEqual(@as(usize, 1), seen);
}

test "a renewal that finds a fresh login in the store sends no request" {
    const gpa = testing.allocator;
    const io = testing.io;

    var said: tty.Capture = undefined;
    said.start(io, gpa);
    defer said.stop(io);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const dir = path_buffer[0..try tmp.dir.realPath(io, &path_buffer)];

    const now = @divTrunc(std.Io.Timestamp.now(io, .real).toMilliseconds(), 1000);
    const expired: chock_auth.mcp_oauth.Credential = .{
        .resource = "https://mcp.example/mcp",
        .issuer = "https://auth.example",
        .client_id = "client",
        .token_endpoint = "https://127.0.0.1:1/token",
        .access_token = "old-access",
        .refresh_token = "refresh-1",
        .token_type = "Bearer",
        .expires_at = 0,
    };
    const fresh = expired.renewed(.{
        .access_token = "new-access",
        .token_type = "Bearer",
        .expires_at = now + 3600,
        .refresh_token = "refresh-2",
        .scope = null,
    });
    const old_bytes = try expired.serialize(gpa);
    defer gpa.free(old_bytes);
    const new_bytes = try fresh.serialize(gpa);
    defer gpa.free(new_bytes);

    var block = try chock_policy.secrets.parse(
        gpa,
        ".{ .secrets = .{ .{ .name = \"DOCS_TOKEN\", .to = \"mcp.docs.*\" } } }",
        null,
    );
    defer block.deinit(gpa);
    var held = FakeSecretStore{ .held = &.{.{ .name = "DOCS_TOKEN", .value = new_bytes }} };
    var subject = ServerSecrets{
        .gpa = gpa,
        .io = io,
        .store = .{ .data_dir = dir, .secrets = held.store().secrets },
        .block = block,
    };

    const stored = try gpa.dupe(u8, old_bytes);
    defer gpa.free(stored);
    const got = (try subject.mcpAccessToken("docs", "https://mcp.example/mcp", "DOCS_TOKEN", stored)) orelse
        return error.TestUnexpectedResult;
    defer gpa.free(got);
    try testing.expectEqualStrings("new-access", got);
}

const FakeSecretStore = struct {
    const Pair = struct { name: []const u8, value: []const u8 };

    held: []const Pair = &.{},
    fail: bool = false,
    reads: usize = 0,

    fn store(self: *FakeSecretStore) chock_auth.store.Store {
        return .{ .data_dir = "/nowhere", .secrets = .{ .ptr = self, .vtable = &vtable } };
    }

    const vtable = chock_auth.store.Secrets.VTable{ .get = getFn, .put = putFn };

    fn getFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        name: []const u8,
        diag: ?*?chock_auth.store.Diagnostic,
    ) chock_auth.store.Error!?[]u8 {
        _ = io;
        _ = diag;
        const self: *FakeSecretStore = @ptrCast(@alignCast(ptr));
        self.reads += 1;
        if (self.fail) return error.StoreUnreadable;
        const prefix = chock_auth.store.Store.tool_secret_prefix;
        const bare = if (std.mem.startsWith(u8, name, prefix)) name[prefix.len..] else name;
        for (self.held) |one| {
            if (std.mem.eql(u8, one.name, bare)) return try gpa.dupe(u8, one.value);
        }
        return null;
    }

    fn putFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        name: []const u8,
        value: []const u8,
        diag: ?*?chock_auth.store.Diagnostic,
    ) chock_auth.store.Error!void {
        _ = ptr;
        _ = gpa;
        _ = io;
        _ = name;
        _ = value;
        _ = diag;
        return error.StoreUnreadable;
    }
};
fn serverSecretsPolicyFor(
    gpa: std.mem.Allocator,
    source: [:0]const u8,
) !*const chock_policy.table.Table {
    return chock_policy.table.Table.parse(gpa, source, null);
}
fn remoteStateFor(gpa: std.mem.Allocator) McpState {
    return McpState.init(gpa);
}
const secret_call = chock_proto.event.ToolCall{
    .call_id = "call-1",
    .tool = "run_command",
    .arguments = "{\"argv\":[\"gh\",\"issue\",\"list\"]}",
};
const RenewalCall = struct {
    subject: *ServerSecrets,
    stored: []u8,
    done: *std.atomic.Value(usize),

    fn run(self: *RenewalCall) void {
        const got = self.subject.mcpAccessToken("docs", "https://mcp.example/mcp", "DOCS_TOKEN", self.stored) catch null;
        if (got) |bytes| testing.allocator.free(bytes);
        _ = self.done.fetchAdd(1, .release);
    }
};

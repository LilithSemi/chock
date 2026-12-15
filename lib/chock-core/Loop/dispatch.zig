//! Where a tool call is decided and run. The call is gated first, the hooks
//! fire around it, and only then does a runner see it.

const std = @import("std");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const chock_provider = @import("chock-provider");

const tools = @import("../tools.zig");
const skills_mod = @import("../skills.zig");
const nix_action = @import("../nix.zig");
const notices = @import("../notices.zig");
const hooks_mod = @import("../hooks.zig");
const arbiter_mod = @import("../arbiter.zig");
const event = chock_proto.event;
const message = chock_provider.message;

const Loop = @import("../Loop.zig");
const Deps = Loop.Deps;
const Error = Loop.Error;
const Failing = Loop.Failing;
const appendAndApply = Loop.appendAndApply;
const noteRead = Loop.noteRead;
const run = Loop.run;
const loop_hook_runs = @import("hook_runs.zig");
const Fired = loop_hook_runs.Fired;
const actionNameFor = loop_hook_runs.actionNameFor;
const fireHooks = loop_hook_runs.fireHooks;
const withHookNotes = loop_hook_runs.withHookNotes;
const loop_plan = @import("plan.zig");
const plan_tool_name = loop_plan.plan_tool_name;
const runPlanUpdate = loop_plan.runPlanUpdate;
const loop_policy_actions = @import("policy_actions.zig");
const request_tool_name = loop_policy_actions.request_tool_name;
const restrict_tool_name = loop_policy_actions.restrict_tool_name;
const runRequestAction = loop_policy_actions.runRequestAction;
const runRestrictSelf = loop_policy_actions.runRestrictSelf;
const loop_spawn = @import("spawn.zig");
const runSpawn = loop_spawn.runSpawn;
const spawn_tool_name = loop_spawn.spawn_tool_name;
const loop_web = @import("web.zig");
const fetch_tool_name = loop_web.fetch_tool_name;
const runFetch = loop_web.runFetch;
const runSearch = loop_web.runSearch;
const search_tool_name = loop_web.search_tool_name;
const loop_work_actions = @import("work_actions.zig");
const ask_tool_name = loop_work_actions.ask_tool_name;
const cancel_tool_name = loop_work_actions.cancel_tool_name;
const commit_tool_name = loop_work_actions.commit_tool_name;
const runAskUser = loop_work_actions.runAskUser;
const runCancelWork = loop_work_actions.runCancelWork;
const runGitCommit = loop_work_actions.runGitCommit;
const runSetTitle = loop_work_actions.runSetTitle;
const title_tool_name = loop_work_actions.title_tool_name;

const testing = std.testing;

pub fn gateToolCall(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    deps: Deps,
    call: event.ToolCall,
    action_buffer: []u8,
    action_out: *[]const u8,
) Error!?event.ToolResult {
    const tool = std.meta.stringToEnum(tools.Tool, call.tool) orelse return null;

    switch (tool) {
        .spawn_agent,
        .update_plan,
        .restrict_self,
        .fetch_url,
        .ask_user,
        .set_title,
        .request_action,
        => return null,
        else => {},
    }

    var argv0_owned: ?[]u8 = null;
    defer if (argv0_owned) |owned| allocator.free(owned);
    if (tool == .run_command) argv0_owned = try tools.firstArgvIn(allocator, call.arguments);

    if (tool == .nix_build) {
        var flake_buffer: [gate_action_bytes]u8 = undefined;
        const actions = try nix_action.buildActionsFor(
            allocator,
            action_buffer,
            &flake_buffer,
            call.arguments,
        ) orelse
            return try gateRefusal(allocator, call, try allocator.dupe(u8, nix_action.unnamed_detail));

        const on_attribute = try decideAction(allocator, io, locked, deps, call, actions.attribute);
        if (!on_attribute.permitted) return try gateRefusal(
            allocator,
            call,
            try refusalFor(allocator, call, actions.attribute, on_attribute),
        );

        const flake_action = actions.flake orelse return null;
        const on_flake = try decideAction(allocator, io, locked, deps, call, flake_action);
        if (on_flake.permitted) return null;
        return try gateRefusal(
            allocator,
            call,
            try refusalFor(allocator, call, flake_action, on_flake),
        );
    }

    if (tool == .read_skill) {
        const named = try skills_mod.namedIn(allocator, deps.skills, call.arguments);
        const one = switch (named) {
            .skill => |it| it,
            .unparsed, .unknown => return try gateRefusal(
                allocator,
                call,
                try skills_mod.detailFor(allocator, named, deps.skills),
            ),
        };
        const action = writeInto(action_buffer, one.layer.actionName()) orelse
            return try gateRefusal(allocator, call, try allocator.dupe(u8, gate_unnamed_detail));
        action_out.* = action;

        const answer = try decideAction(allocator, io, locked, deps, call, action);
        if (answer.permitted) return null;
        return try gateRefusal(
            allocator,
            call,
            try refusalFor(allocator, call, action, answer),
        );
    }

    if (tool == .serve_port) {
        const port = tools.servedPortIn(allocator, call.arguments) orelse return try gateRefusal(
            allocator,
            call,
            try allocator.dupe(u8, tools.serve_port_unnamed_detail),
        );
        const action = chock_policy.table.serveActionInto(action_buffer, port) orelse
            return try gateRefusal(allocator, call, try allocator.dupe(u8, gate_unnamed_detail));
        action_out.* = action;

        const answer = try decideAction(allocator, io, locked, deps, call, action);
        if (answer.permitted) return null;
        return try gateRefusal(
            allocator,
            call,
            try refusalFor(allocator, call, action, answer),
        );
    }

    const action = tool.actionInto(
        action_buffer,
        argv0_owned,
        deps.project_root,
        deps.store_closure,
    ) orelse
        return try gateRefusal(allocator, call, try allocator.dupe(u8, gate_unnamed_detail));
    action_out.* = action;

    const answer = try decideAction(allocator, io, locked, deps, call, action);
    if (answer.permitted) return null;

    return try gateRefusal(allocator, call, try refusalFor(allocator, call, action, answer));
}

/// A policy deny names the action, because the tool name alone does not say
/// what was refused. Any other answer keeps the tool name.
pub fn refusalFor(
    allocator: std.mem.Allocator,
    call: event.ToolCall,
    action: []const u8,
    answer: arbiter_mod.Answer,
) std.mem.Allocator.Error![]u8 {
    const subject = if (std.mem.eql(u8, answer.outcome, arbiter_mod.denied_by_policy)) action else call.tool;
    return arbiter_mod.refusalText(allocator, subject, answer);
}

pub fn decideAction(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    deps: Deps,
    call: event.ToolCall,
    action: []const u8,
) std.mem.Allocator.Error!arbiter_mod.Answer {
    const arbiter = deps.arbiter orelse return arbiter_mod.not_asked;
    const summary = try std.fmt.allocPrint(allocator, "run the tool \"{s}\"", .{call.tool});
    defer allocator.free(summary);
    return arbiter.decide(allocator, io, locked, .{
        .action = action,
        .summary = summary,
        .detail = action,
        .reason = "",
        .tool = call.tool,
        .tool_call_id = call.call_id,
    });
}

pub fn writeInto(buffer: []u8, text: []const u8) ?[]const u8 {
    if (text.len > buffer.len) return null;
    @memcpy(buffer[0..text.len], text);
    return buffer[0..text.len];
}

pub const gate_action_bytes = @max(
    @max(tools.Tool.max_action_bytes, nix_action.max_action_bytes),
    chock_policy.table.max_serve_action_bytes,
);

pub const gate_unnamed_detail = "nothing ran: this call could not be named for a policy check, " ++
    "so it was not run. Try something else.";

pub fn gateRefusal(
    allocator: std.mem.Allocator,
    call: event.ToolCall,
    detail: []u8,
) std.mem.Allocator.Error!event.ToolResult {
    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = detail,
        .is_error = true,
        .truncated = false,
    };
}

pub fn runTool(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
    telling: *notices.State,
    failing: *Failing,
    tool_use: event.ToolUse,
) Error!void {
    const call = event.ToolCall{
        .call_id = tool_use.call_id,
        .tool = tool_use.tool,
        .arguments = tool_use.arguments,
    };
    _ = try appendAndApply(allocator, io, locked, session, deps, .{ .tool_call = call });

    var gated_action_buffer: [gate_action_bytes]u8 = undefined;
    var gated_action: []const u8 = "";

    var before_action_buffer: [gate_action_bytes]u8 = undefined;
    var before = try fireHooks(allocator, io, locked, session, deps, .{
        .trigger = .tool_before,
        .tool = call.tool,
        .about = call.call_id,
        .action = if (hooks_mod.anyFor(deps.hooks, .tool_before))
            try actionNameFor(allocator, deps, call, &before_action_buffer)
        else
            "",
    });
    defer before.deinit(allocator);

    const unseen_edit = try unseenEditRefusal(allocator, io, deps.storage, call);
    defer if (unseen_edit) |text| allocator.free(text);

    // Nothing ran in the three branches that refuse, which is what a
    // `tool.after` hook has to be able to tell: it is about a call that
    // happened.
    var never_ran = false;
    const dispatched = if (before.refused_by.len != 0) refused: {
        never_ran = true;
        break :refused try gateRefusal(
            allocator,
            call,
            try hooks_mod.refusalText(allocator, before.refused_by, .tool_before),
        );
    } else if (unseen_edit) |text| unseen: {
        never_ran = true;
        break :unseen try gateRefusal(allocator, call, try allocator.dupe(u8, text));
    } else if (!deps.role.holdsTools()) held: {
        never_ran = true;
        break :held event.ToolResult{
            .call_id = try allocator.dupe(u8, call.call_id),
            .output = try allocator.dupe(u8, tools.arbitrator_holds_no_tool),
            .is_error = true,
            .truncated = false,
        };
    } else if (try gateToolCall(allocator, io, locked, deps, call, &gated_action_buffer, &gated_action)) |refusal| gated: {
        never_ran = true;
        break :gated refusal;
    } else if (isInternalTool(call.tool))
        try runInternalTool(allocator, io, locked, session, deps, call, gated_action)
    else if (deps.tool_runner.dispatch(allocator, io, call, gated_action)) |ran| good: {
        failing.clear(allocator);
        break :good ran;
    } else |err| blk: {
        const said = tools.driverNow().whyLast() orelse tools.sandboxSaid();
        _ = try failing.observe(allocator, said orelse @errorName(err));
        break :blk event.ToolResult{
            .call_id = try allocator.dupe(u8, call.call_id),
            .output = if (said) |one|
                try std.fmt.allocPrint(
                    allocator,
                    "tool dispatch failed: {s}: {s}",
                    .{ @errorName(err), one },
                )
            else
                try std.fmt.allocPrint(allocator, "tool dispatch failed: {s}", .{@errorName(err)}),
            .is_error = true,
            .truncated = false,
        };
    };
    defer allocator.free(dispatched.call_id);
    defer allocator.free(dispatched.output);
    defer if (dispatched.note.len != 0) allocator.free(dispatched.note);
    defer if (dispatched.image) |image| {
        allocator.free(image.media_type);
        allocator.free(image.content_hash);
        allocator.free(image.data);
    };

    const note = try tools.outputForModel(allocator, dispatched.output);
    defer if (note) |owned| allocator.free(owned);
    var result = dispatched;
    if (note) |owned| result.output = owned;

    // A call that never ran leaves nothing for a tool.after hook to be about,
    // whether a hook refused it, the policy refused it, or this agent holds no
    // tools at all.
    var after = if (!never_ran)
        try fireHooks(allocator, io, locked, session, deps, .{
            .trigger = .tool_after,
            .tool = call.tool,
            .about = call.call_id,
            .action = gated_action,
        })
    else
        Fired{};
    defer after.deinit(allocator);

    const with_hooks = try withHookNotes(allocator, result.output, before.note, after.note);
    defer if (with_hooks) |owned| allocator.free(owned);
    if (with_hooks) |owned| result.output = owned;

    _ = try appendAndApply(allocator, io, locked, session, deps, .{ .tool_result = result });

    try noteRead(allocator, telling, result, call);

    var feedback: [2]event.ContentPart = undefined;
    var parts: usize = 1;
    feedback[0] = .{ .tool_result = .{
        .call_id = result.call_id,
        .output = result.output,
        .is_error = result.is_error,
    } };

    if (result.image) |image| {
        feedback[parts] = .{ .image = .{
            .call_id = result.call_id,
            .media_type = image.media_type,
            .data = image.data,
        } };
        parts += 1;
    }

    _ = try appendAndApply(allocator, io, locked, session, deps, .{ .message = .{
        .role = .tool,
        .content = feedback[0..parts],
    } });
}

pub fn unseenEditRefusal(
    allocator: std.mem.Allocator,
    io: std.Io,
    storage: chock_proto.storage.Storage,
    call: event.ToolCall,
) Error!?[]u8 {
    if (!std.mem.eql(u8, call.tool, @tagName(tools.Tool.edit_file))) return null;
    const edit = (try tools.seenEditIn(allocator, call.arguments)) orelse return null;
    defer edit.deinit(allocator);
    if (edit.old_string.len == 0) return null;

    var matching_calls: std.ArrayList([]u8) = .empty;
    defer {
        for (matching_calls.items) |id| allocator.free(id);
        matching_calls.deinit(allocator);
    }

    var replay = try storage.replay(allocator, io, 0);
    defer replay.deinit();
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        switch (parsed.value.event) {
            .tool_call => |prior| {
                if (!std.mem.eql(u8, prior.tool, @tagName(tools.Tool.read_file))) continue;
                const path = (try tools.readPathIn(allocator, prior.arguments)) orelse continue;
                defer allocator.free(path);
                if (!try sameToolPath(allocator, path, edit.path)) continue;
                try matching_calls.append(allocator, try allocator.dupe(u8, prior.call_id));
            },
            .tool_result => |result| {
                if (result.is_error) continue;
                var matches = false;
                for (matching_calls.items) |id| {
                    if (std.mem.eql(u8, id, result.call_id)) {
                        matches = true;
                        break;
                    }
                }
                if (!matches) continue;
                if (edit.file_hash) |wanted| {
                    const shown_hash = tools.fileHashIn(result.output) orelse continue;
                    if (!std.mem.eql(u8, wanted, shown_hash)) continue;
                }
                const shown = tools.fileBytesInReadResult(result.output) orelse continue;
                if (std.mem.indexOf(u8, shown, edit.old_string) != null) return null;
            },
            else => {},
        }
    }

    const unseen = try std.fmt.allocPrint(
        allocator,
        "nothing was edited: edit_file may replace only text a successful read_file call showed " ++
            "for {s}. Read the file, then copy old_string exactly from that result and pass its " ++
            "file_hash.",
        .{edit.path},
    );
    return unseen;
}

pub fn sameToolPath(allocator: std.mem.Allocator, a: []const u8, b: []const u8) std.mem.Allocator.Error!bool {
    const normalized_a = try std.fs.path.resolve(allocator, &.{ "/", a });
    defer allocator.free(normalized_a);
    const normalized_b = try std.fs.path.resolve(allocator, &.{ "/", b });
    defer allocator.free(normalized_b);
    return std.mem.eql(u8, normalized_a, normalized_b);
}

pub fn isInternalTool(name: []const u8) bool {
    return std.mem.eql(u8, name, spawn_tool_name) or
        std.mem.eql(u8, name, cancel_tool_name) or
        std.mem.eql(u8, name, plan_tool_name) or
        std.mem.eql(u8, name, restrict_tool_name) or
        std.mem.eql(u8, name, fetch_tool_name) or
        std.mem.eql(u8, name, search_tool_name) or
        std.mem.eql(u8, name, ask_tool_name) or
        std.mem.eql(u8, name, title_tool_name) or
        std.mem.eql(u8, name, request_tool_name) or
        std.mem.eql(u8, name, commit_tool_name);
}

pub fn runInternalTool(
    allocator: std.mem.Allocator,
    io: std.Io,
    locked: anytype,
    session: *chock_proto.state.Session,
    deps: Deps,
    call: event.ToolCall,
    action: []const u8,
) Error!event.ToolResult {
    if (deps.internal_tool_tape) |tape| {
        if (try tape.start(allocator, call, action)) |captured| {
            errdefer freeInternalResult(allocator, captured.result);
            var effects_arena = std.heap.ArenaAllocator.init(allocator);
            defer effects_arena.deinit();
            for (captured.effects_json) |json| {
                const effect = try std.json.parseFromSliceLeaky(
                    event.Event,
                    effects_arena.allocator(),
                    json,
                    .{ .ignore_unknown_fields = true },
                );
                _ = try appendAndApply(allocator, io, locked, session, deps, effect);
            }
            return captured.result;
        }
    }

    const result = if (std.mem.eql(u8, call.tool, spawn_tool_name))
        try runSpawn(allocator, io, locked, session, deps, call)
    else if (std.mem.eql(u8, call.tool, cancel_tool_name))
        try runCancelWork(allocator, io, deps, call)
    else if (std.mem.eql(u8, call.tool, plan_tool_name))
        try runPlanUpdate(allocator, io, locked, session, deps, call)
    else if (std.mem.eql(u8, call.tool, restrict_tool_name))
        try runRestrictSelf(allocator, io, locked, session, deps, call)
    else if (std.mem.eql(u8, call.tool, fetch_tool_name))
        try runFetch(allocator, io, locked, session, deps, call)
    else if (std.mem.eql(u8, call.tool, search_tool_name))
        try runSearch(allocator, io, session, deps, call)
    else if (std.mem.eql(u8, call.tool, ask_tool_name))
        try runAskUser(allocator, io, deps, call)
    else if (std.mem.eql(u8, call.tool, title_tool_name))
        try runSetTitle(allocator, io, locked, session, deps, call)
    else if (std.mem.eql(u8, call.tool, request_tool_name))
        try runRequestAction(allocator, io, locked, deps, call)
    else if (std.mem.eql(u8, call.tool, commit_tool_name))
        try runGitCommit(allocator, io, deps, call)
    else
        unreachable;
    errdefer freeInternalResult(allocator, result);
    if (deps.internal_tool_tape) |tape| try tape.finish(allocator, result);
    return result;
}

pub fn freeInternalResult(allocator: std.mem.Allocator, result: event.ToolResult) void {
    allocator.free(result.call_id);
    allocator.free(result.output);
    if (result.note.len != 0) allocator.free(result.note);
    if (result.image) |image| {
        allocator.free(image.media_type);
        allocator.free(image.content_hash);
        allocator.free(image.data);
    }
}

test "edit_file is limited to exact text a prior read_file result showed" {
    const allocator = testing.allocator;
    const io = testing.io;
    var backing = try chock_proto.storage.Memory.init(allocator, "01SEEN");
    const store = backing.storage();
    defer store.close(io);
    var locked = try store.lock(io);
    _ = try locked.append(allocator, io, .{ .tool_call = .{
        .call_id = "read1",
        .tool = "read_file",
        .arguments = "{\"path\":\"src/main.zig\"}",
    } }, 1);
    _ = try locked.append(allocator, io, .{ .tool_result = .{
        .call_id = "read1",
        .output = "[chock: 19 bytes, file_hash 0123456789abcdef]\nconst answer = 42;\n\nignored hook note",
        .is_error = false,
        .truncated = false,
    } }, 2);
    try locked.unlock(io);

    const allowed = event.ToolCall{
        .call_id = "edit1",
        .tool = "edit_file",
        .arguments = "{\"path\":\"src/main.zig\",\"old_string\":\"answer = 42\",\"new_string\":\"answer = 43\",\"file_hash\":\"0123456789abcdef\"}",
    };
    try testing.expectEqual(@as(?[]u8, null), try unseenEditRefusal(allocator, io, store, allowed));

    const unseen = event.ToolCall{
        .call_id = "edit2",
        .tool = "edit_file",
        .arguments = "{\"path\":\"src/main.zig\",\"old_string\":\"ignored hook note\",\"new_string\":\"anything\"}",
    };
    const refusal = (try unseenEditRefusal(allocator, io, store, unseen)).?;
    defer allocator.free(refusal);
    try testing.expect(std.mem.indexOf(u8, refusal, "successful read_file") != null);
}

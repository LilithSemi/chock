//! What the agent reads and writes that is not a plain file: the project's
//! guidance and skills, the agent's own memory, and the style gate every write
//! goes through.

const std = @import("std");
const palisade = @import("palisade");
const chock_net = @import("chock-net");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");

const ast = @import("../ast.zig");
const guidance = @import("../guidance.zig");
const memory = @import("../memory.zig");
const skills = @import("../skills.zig");
const style_mod = @import("../style.zig");

const tools = @import("../tools.zig");
const Bound = tools.Bound;
const Context = tools.Context;
const Error = tools.Error;
const Tool = tools.Tool;
const ToolCall = tools.ToolCall;
const ToolResult = tools.ToolResult;
const WriteMemoryArgs = tools.WriteMemoryArgs;
const ast_command = tools.ast_command;
const badNameResult = tools.badNameResult;
const buildToolResult = tools.buildToolResult;
const isSuccess = tools.isSuccess;
const leftUntil = tools.leftUntil;
const max_output_bytes = tools.max_output_bytes;
const notFoundResult = tools.notFoundResult;
const parseFailure = tools.parseFailure;
const toolErrorResult = tools.toolErrorResult;
const tool_in_path = tools.tool_in_path;
const writeFile = @import("files.zig").writeFile;
const tools_sandbox_run = @import("sandbox_run.zig");
const Staged = tools_sandbox_run.Staged;
const earlier = tools_sandbox_run.earlier;
const fixedProgram = tools_sandbox_run.fixedProgram;
const stageContent = tools_sandbox_run.stageContent;

const testing = std.testing;

pub const memory_kinds_text = blk: {
    var text: []const u8 = "";
    for (@typeInfo(memory.Kind).@"enum".field_names, @typeInfo(memory.Kind).@"enum".field_values) |field_name, _| {
        if (text.len != 0) text = text ++ ", ";
        text = text ++ field_name;
    }
    break :blk text;
};

pub const ReadGuidanceArgs = struct {
    name: []const u8,

    pub const docs = .{
        .name = "The name of the guidance to read, from the list in the system prompt.",
    };
};

pub const ReadMemoryArgs = struct {
    name: []const u8,

    pub const docs = .{
        .name = "The name of the note to read, from the list in the system prompt.",
    };
};

/// Where a rule's outcome is recorded. The session owns the log, so the gate
/// hands it a row and never writes one itself.
pub const StyleNote = struct {
    ptr: *anyopaque,
    record: *const fn (ptr: *anyopaque, checked: chock_proto.event.StyleCheck) void,

    pub fn write(self: StyleNote, checked: chock_proto.event.StyleCheck) void {
        self.record(self.ptr, checked);
    }
};

/// What the gate needs to answer a write. The session holds one, because the
/// block is read once and a parser can keep a warm module.
pub const StyleGate = struct {
    block: chock_policy.style.Block,
    parser: ast.Parser,
    /// Set when a language had no grammar on this host, so the session can
    /// name it once.
    missing: bool = false,
    /// False when `style.parse` is not allowed, which leaves every write alone.
    permitted: bool = true,
    /// Where a rule reads its query from.
    project_root: []const u8 = "",
    note: ?StyleNote = null,
};

/// What the gate says about a write, and whether the write still happens.
pub const Said = struct {
    text: []u8,
    refuses: bool,
};

/// Which writes a rule can refuse. A note the agent keeps for itself is not
/// the project's source, so `write_memory` reaches no rule.
pub fn gateFor(tool_name: []const u8, context: Context) ?*StyleGate {
    const gate = context.style orelse return null;
    if (!gate.permitted) return null;
    const tool = std.meta.stringToEnum(Tool, tool_name) orelse return null;
    return switch (tool) {
        .write_file, .edit_file => gate,
        else => null,
    };
}

/// Run every rule over the content the write would leave behind. A rule that
/// refuses answers at once, because a model fixes one thing a turn, and a rule
/// that only reports is collected and the write goes on.
///
/// A rule that gets no answer refuses. A write Chock could not check is a
/// write it cannot say anything about.
pub fn styleSaid(
    allocator: std.mem.Allocator,
    io: std.Io,
    gate: *StyleGate,
    tool_name: []const u8,
    path: []const u8,
    content: []const u8,
    timeout_ns: u64,
) Error!?Said {
    if (gate.block.rules.len == 0) return null;
    const language = gate.block.languageFor(path) orelse return null;

    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{
        .raw = .fromNanoseconds(@intCast(timeout_ns)),
        .clock = .awake,
    });
    const file_lines = style_mod.linesIn(content);

    var reported: std.ArrayList(u8) = .empty;
    defer reported.deinit(allocator);

    for (gate.block.rules) |rule| {
        const query_text = queryText(arena, io, gate.project_root, rule.query) catch |err| {
            if (gate.note) |note| note.write(.{
                .rule = rule.name,
                .path = path,
                .language = language,
                .outcome = "no_query",
            });
            return .{ .refuses = true, .text = try std.fmt.allocPrint(
                allocator,
                "{s} was not written: the style rule {s} reads its query from {s}, and that " ++
                    "file could not be read ({s}). A write Chock cannot check is a write it " ++
                    "will not make. Tell the user.",
                .{ tool_name, rule.name, rule.query, @errorName(err) },
            ) };
        };

        const matches = gate.parser.run(arena, io, .{
            .language = language,
            .source = content,
            .query_text = query_text,
            .deadline = deadline,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            // No grammar for this language is a rule that did not run, and a
            // write Chock never checked is not a write it caught breaking a
            // rule. The row says so and the session says it once.
            error.LanguageNotKnown => {
                gate.missing = true;
                if (gate.note) |note| note.write(.{
                    .rule = rule.name,
                    .path = path,
                    .language = language,
                    .outcome = "no_parser",
                });
                continue;
            },
            else => {
                if (gate.note) |note| note.write(.{
                    .rule = rule.name,
                    .path = path,
                    .language = language,
                    .outcome = "no_answer",
                });
                return .{ .refuses = true, .text = try std.fmt.allocPrint(
                    allocator,
                    "{s} was not written: the style rule {s} did not finish its check ({s}). " ++
                        "A write Chock cannot check is a write it will not make. Tell the user.",
                    .{ tool_name, rule.name, @errorName(err) },
                ) };
            },
        };

        const verdict = try style_mod.verdictFor(arena, rule, matches, file_lines);
        if (gate.note) |note| note.write(.{
            .rule = rule.name,
            .path = path,
            .language = language,
            .count = @intCast(matches.len),
            .line = verdict.first_line,
            .outcome = if (verdict.permitted)
                "permitted"
            else if (verdict.lands)
                "reported"
            else
                "refused",
        });
        if (verdict.permitted) continue;

        const said = try style_mod.saidAbout(arena, tool_name, rule, verdict);
        if (!verdict.lands) return .{ .refuses = true, .text = try allocator.dupe(u8, said) };
        try reported.appendSlice(allocator, said);
        try reported.append(allocator, '\n');
    }

    if (reported.items.len == 0) return null;
    return .{ .refuses = false, .text = try reported.toOwnedSlice(allocator) };
}

pub fn queryText(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
    query: []const u8,
) ![]const u8 {
    const at = if (project_root.len == 0)
        query
    else
        try std.fs.path.join(arena, &.{ project_root, query });
    return std.Io.Dir.cwd().readFileAlloc(io, at, arena, .limited(ast.max_query_bytes));
}

/// Where a staged file is bound for the parser program, under the one prefix
/// Chock owns inside the sandbox.
pub const style_in_dir = chock_net.runtime_prefix ++ "/style-in";

/// The source, the query and an empty configuration.
pub const max_style_staged: usize = 3;

/// The command parser's two needs, answered with the machinery every other
/// tool program runs through: a file staged on the host and bound read only,
/// and a program run confined.
pub const StyleSpawn = struct {
    gpa: std.mem.Allocator,
    env: *const std.process.Environ.Map,
    config: chock_net.Call,
    /// Bound read only, so the grammar a rule names is the only one the
    /// command can load.
    parsers_dir: []const u8 = "",
    held: [max_style_staged]Held = undefined,
    count: usize = 0,

    const Held = struct {
        staged: Staged,
        inside: []u8,
    };

    pub fn spawn(self: *StyleSpawn) ast_command.Spawn {
        return .{ .ptr = self, .vtable = &vtable };
    }

    pub fn deinit(self: *StyleSpawn, io: std.Io) void {
        self.release(io);
        self.* = undefined;
    }

    const vtable = ast_command.Spawn.VTable{ .stage = stageFn, .run = runFn };

    pub fn release(self: *StyleSpawn, io: std.Io) void {
        for (self.held[0..self.count]) |*one| {
            one.staged.deinit(self.gpa, io);
            self.gpa.free(one.inside);
        }
        self.count = 0;
    }

    pub fn stageFn(
        ptr: *anyopaque,
        arena: std.mem.Allocator,
        io: std.Io,
        bytes: []const u8,
    ) ast_command.Error![]const u8 {
        _ = arena;
        const self: *StyleSpawn = @ptrCast(@alignCast(ptr));
        if (self.count == max_style_staged) return error.Staging;

        var staged = stageContent(self.gpa, io, self.env, bytes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.StagingFailed => return error.Staging,
        };
        errdefer staged.deinit(self.gpa, io);

        const inside = if (palisade.Sandbox.expresses.moved_paths)
            try std.fmt.allocPrint(self.gpa, style_in_dir ++ "/{d}", .{self.count})
        else
            try self.gpa.dupe(u8, staged.host_path);

        self.held[self.count] = .{ .staged = staged, .inside = inside };
        self.count += 1;
        return inside;
    }

    pub fn runFn(
        ptr: *anyopaque,
        arena: std.mem.Allocator,
        io: std.Io,
        argv: []const []const u8,
        deadline: std.Io.Clock.Timestamp,
    ) ast_command.Error!ast_command.Output {
        const self: *StyleSpawn = @ptrCast(@alignCast(ptr));
        // The staged files are this one run's, so they go when it ends.
        defer self.release(io);

        var mounts: std.ArrayList(palisade.linux.namespace.Mount) = .empty;
        var rules: std.ArrayList(palisade.Sandbox.Rule) = .empty;
        for (self.held[0..self.count]) |one| {
            try mounts.append(arena, .{ .bind = .{
                .source = one.staged.host_path,
                .target = one.inside,
                .read_only = true,
            } });
            try rules.append(arena, .{
                .path = one.inside,
                .access = palisade.linux.landlock.AccessFs.read_only_file,
            });
        }
        if (self.parsers_dir.len != 0) {
            try mounts.append(arena, .{ .bind = .{
                .source = self.parsers_dir,
                .target = self.parsers_dir,
                .read_only = true,
            } });
            try rules.append(arena, .{
                .path = self.parsers_dir,
                .access = palisade.linux.landlock.AccessFs.read_only,
            });
        }

        const captured = (fixedProgram(self.gpa, io, self.env, self.config, .{
            .argv = argv,
            .extra_mounts = mounts.items,
            .extra_rules = rules.items,
            .keep_bytes = ast_command.max_output_bytes,
            .timeout_ns = leftUntil(io, deadline),
        }) catch return error.ParserFailed) orelse return error.ParserFailed;
        defer self.gpa.free(captured.output);

        return .{
            .text = try arena.dupe(u8, captured.output),
            .ok = isSuccess(captured, null),
            .timed_out = captured.timed_out,
        };
    }
};

pub const Put = struct {
    path: []const u8,
    content: []const u8,
    timeout_ns: u64,
    extra_mounts: []const palisade.linux.namespace.Mount = &.{},
    extra_rules: []const palisade.Sandbox.Rule = &.{},
};

pub fn putContent(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    workspace_config: chock_net.Call,
    call: ToolCall,
    context: Context,
    put: Put,
    owned_note: []u8,
) Error!ToolResult {
    const path = put.path;
    const content = put.content;
    const timeout_ns = put.timeout_ns;
    defer allocator.free(owned_note);

    // Before anything is staged, so a refusal has nothing to undo.
    var reported_text: ?[]u8 = null;
    defer if (reported_text) |text| allocator.free(text);
    if (gateFor(call.tool, context)) |gate| {
        if (try styleSaid(allocator, io, gate, call.tool, path, content, timeout_ns)) |said| {
            if (said.refuses) return toolErrorResult(allocator, call, said.text);
            reported_text = said.text;
        }
    }

    var staged = stageContent(allocator, io, env, content) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.StagingFailed => return toolErrorResult(allocator, call, try allocator.dupe(
            u8,
            "the content could not be staged for the sandbox, so nothing was written",
        )),
    };
    defer staged.deinit(allocator, io);

    if (std.fs.path.dirname(path)) |parent| {
        if (parent.len != 0) {
            const mkdir_argv = [_][]const u8{ "mkdir", "-p", "--", parent };
            const made = (try fixedProgram(allocator, io, env, workspace_config, .{
                .argv = &mkdir_argv,
                .extra_mounts = put.extra_mounts,
                .extra_rules = put.extra_rules,
                .timeout_ns = timeout_ns,
            })) orelse return notFoundResult(allocator, call, "mkdir");
            if (!isSuccess(made, null)) return buildToolResult(allocator, call, made);
            allocator.free(made.output);
        }
    }

    const in_path = if (palisade.Sandbox.expresses.moved_paths) tool_in_path else staged.host_path;

    var copy_mounts: std.ArrayList(palisade.linux.namespace.Mount) = .empty;
    defer copy_mounts.deinit(allocator);
    try copy_mounts.appendSlice(allocator, put.extra_mounts);
    try copy_mounts.append(allocator, .{ .bind = .{
        .source = staged.host_path,
        .target = in_path,
        .read_only = true,
    } });

    var copy_rules: std.ArrayList(palisade.Sandbox.Rule) = .empty;
    defer copy_rules.deinit(allocator);
    try copy_rules.appendSlice(allocator, put.extra_rules);
    try copy_rules.append(allocator, .{ .path = in_path, .access = .{ .read_file = true } });

    const copy_argv = [_][]const u8{ "cp", "--", in_path, path };
    const copied = (try fixedProgram(allocator, io, env, workspace_config, .{
        .argv = &copy_argv,
        .extra_mounts = copy_mounts.items,
        .extra_rules = copy_rules.items,
        .timeout_ns = timeout_ns,
    })) orelse return notFoundResult(allocator, call, "cp");

    if (!isSuccess(copied, null)) return buildToolResult(allocator, call, copied);
    allocator.free(copied.output);
    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = if (reported_text) |said|
            try std.fmt.allocPrint(allocator, "{s}{s}", .{ owned_note, said })
        else
            try allocator.dupe(u8, owned_note),
        .is_error = false,
        .truncated = false,
    };
}

pub fn memoryDirIn(host_dir: []const u8) []const u8 {
    return if (palisade.Sandbox.expresses.moved_paths) memory.sandbox_dir else host_dir;
}

pub fn memoryPathIn(
    allocator: std.mem.Allocator,
    host_dir: []const u8,
    name: []const u8,
) std.mem.Allocator.Error![]u8 {
    return std.fmt.allocPrint(
        allocator,
        "{s}/{s}" ++ memory.extension,
        .{ memoryDirIn(host_dir), name },
    );
}

pub fn noMemoryResult(allocator: std.mem.Allocator, call: ToolCall) Error!ToolResult {
    return toolErrorResult(allocator, call, try allocator.dupe(
        u8,
        "this session has no knowledgebase, so there is nothing to read and nowhere to write",
    ));
}

pub fn readGuidance(allocator: std.mem.Allocator, call: ToolCall, context: Context) Error!ToolResult {
    const parsed = std.json.parseFromSlice(ReadGuidanceArgs, allocator, call.arguments, .{
        .ignore_unknown_fields = true,
    }) catch return parseFailure(allocator, call, .read_guidance);
    defer parsed.deinit();

    const piece = guidance.find(parsed.value.name) orelse guidance.findIn(context.guidance, parsed.value.name) orelse return toolErrorResult(
        allocator,
        call,
        try missingGuidance(allocator, parsed.value.name, context.guidance),
    );

    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = try allocator.dupe(u8, piece.body),
        .is_error = false,
        .truncated = false,
    };
}

pub fn missingGuidance(allocator: std.mem.Allocator, name: []const u8, project: []const guidance.Piece) std.mem.Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.print(allocator, "there is no guidance named \"{s}\". There is: {s}", .{ name, guidance.names_text });
    for (project) |piece| try out.print(allocator, ", {s}", .{piece.name});
    return out.toOwnedSlice(allocator);
}

pub fn readSkill(allocator: std.mem.Allocator, call: ToolCall, context: Context) Error!ToolResult {
    const named = try skills.namedIn(allocator, context.skills, call.arguments);
    const one = switch (named) {
        .skill => |it| it,
        .unparsed, .unknown => return toolErrorResult(
            allocator,
            call,
            try skills.detailFor(allocator, named, context.skills),
        ),
    };

    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = try skills.answerFor(allocator, one),
        .is_error = false,
        .truncated = false,
    };
}

pub fn readMemory(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    workspace_config: chock_net.Call,
    call: ToolCall,
    context: Context,
) Error!ToolResult {
    const parsed = std.json.parseFromSlice(ReadMemoryArgs, allocator, call.arguments, .{
        .ignore_unknown_fields = true,
    }) catch return parseFailure(allocator, call, .read_memory);
    defer parsed.deinit();

    const host_dir = context.memory_dir orelse return noMemoryResult(allocator, call);
    const name = parsed.value.name;
    memory.checkName(name) catch return badNameResult(allocator, call, name);

    const in_sandbox = try memoryPathIn(allocator, host_dir, name);
    defer allocator.free(in_sandbox);

    const memory_dir = memoryDirIn(host_dir);
    const argv = [_][]const u8{ "cat", "--", in_sandbox };
    const captured = (try fixedProgram(allocator, io, env, workspace_config, .{
        .argv = &argv,
        .extra_mounts = &.{.{ .bind = .{
            .source = host_dir,
            .target = memory_dir,
            .read_only = true,
        } }},
        .extra_rules = &.{.{ .path = memory_dir, .access = palisade.linux.landlock.AccessFs.read_only }},
        .timeout_ns = context.timeout_ns,
    })) orelse return notFoundResult(allocator, call, "cat");

    if (!isSuccess(captured, null)) {
        allocator.free(captured.output);
        return toolErrorResult(allocator, call, try std.fmt.allocPrint(
            allocator,
            "there is no note named \"{s}\". The system prompt lists the ones there are.",
            .{name},
        ));
    }

    defer allocator.free(captured.output);
    const top = memory.parse(captured.output) catch {
        return .{
            .call_id = try allocator.dupe(u8, call.call_id),
            .output = try allocator.dupe(u8, captured.output),
            .is_error = false,
            .truncated = captured.truncated,
        };
    };

    const newest = memory.newestVersion(captured.output);
    const output = if (top.version > 1)
        try std.fmt.allocPrint(
            allocator,
            "{s}\n[this note was written {d} times. The version above is the newest. Every " ++
                "earlier one is kept and the user can read it, and writing this name again " ++
                "adds a version and removes none.]\n",
            .{ newest, top.version },
        )
    else
        try allocator.dupe(u8, newest);

    const newest_was_cut = newest.len == captured.output.len;

    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = output,
        .is_error = false,
        .truncated = captured.truncated and newest_was_cut,
    };
}

pub fn writeMemory(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    workspace_config: chock_net.Call,
    call: ToolCall,
    context: Context,
) Error!ToolResult {
    const parsed = std.json.parseFromSlice(WriteMemoryArgs, allocator, call.arguments, .{
        .ignore_unknown_fields = true,
    }) catch return parseFailure(allocator, call, .write_memory);
    defer parsed.deinit();

    const args = parsed.value;
    const host_dir = context.memory_dir orelse return noMemoryResult(allocator, call);
    memory.checkName(args.name) catch return badNameResult(allocator, call, args.name);

    if (args.body.len == 0) {
        return toolErrorResult(allocator, call, try allocator.dupe(
            u8,
            "a note with an empty body says nothing a later session can use, so nothing was written",
        ));
    }
    if (args.body.len > memory.max_body_bytes) {
        return toolErrorResult(allocator, call, try std.fmt.allocPrint(
            allocator,
            "this note's body is {d} bytes, and a note holds at most {d}. One fact per note.",
            .{ args.body.len, memory.max_body_bytes },
        ));
    }
    const kind = memory.Kind.parse(args.kind) orelse return toolErrorResult(
        allocator,
        call,
        try std.fmt.allocPrint(
            allocator,
            "\"{s}\" is not a note kind. The kinds are: " ++ memory_kinds_text,
            .{args.kind},
        ),
    );

    const host_file = try std.fmt.allocPrint(
        allocator,
        "{s}/{s}" ++ memory.extension,
        .{ host_dir, args.name },
    );
    defer allocator.free(host_file);
    const existing: []const u8 = std.Io.Dir.cwd().readFileAlloc(
        io,
        host_file,
        allocator,
        .limited(memory.max_entry_bytes),
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.FileNotFound => "",
        else => return toolErrorResult(allocator, call, try std.fmt.allocPrint(
            allocator,
            "the note {s} is already there and could not be read ({s}), and a write that could " ++
                "not read it would remove what it holds. Nothing was written. Write this fact " ++
                "under a new name, and tell the user about {s}.",
            .{ args.name, @errorName(err), args.name },
        )),
    };
    defer if (existing.len != 0) allocator.free(existing);

    if (existing.len == 0 and memory.count(io, host_dir) >= memory.max_entries) {
        return toolErrorResult(allocator, call, try std.fmt.allocPrint(
            allocator,
            "this project already has {d} notes, which is the limit. Correct a note by writing " ++
                "its name again, or ask the user to prune.",
            .{memory.max_entries},
        ));
    }

    const held = memory.versionsIn(existing);
    if (held >= memory.max_versions) {
        return toolErrorResult(allocator, call, try std.fmt.allocPrint(
            allocator,
            "the note {s} already holds {d} versions, which is the limit, and no version of a " ++
                "note is ever removed to make room. Write this fact under a new name, and tell " ++
                "the user that {s} is full.",
            .{ args.name, memory.max_versions, args.name },
        ));
    }

    var written_at_buffer: [memory.timestamp_bytes]u8 = undefined;
    const text = try memory.addVersion(allocator, existing, .{
        .name = args.name,
        .description = args.description,
        .kind = kind,
        .written_at = memory.now(io, &written_at_buffer),
        .session = context.session_id,
        .body = args.body,
    });
    defer allocator.free(text);

    const in_sandbox = try memoryPathIn(allocator, host_dir, args.name);
    defer allocator.free(in_sandbox);

    const memory_dir = memoryDirIn(host_dir);
    return putContent(
        allocator,
        io,
        env,
        workspace_config,
        call,
        context,
        .{
            .path = in_sandbox,
            .content = text,
            .timeout_ns = context.timeout_ns,
            .extra_mounts = &.{.{ .bind = .{
                .source = host_dir,
                .target = memory_dir,
                .read_only = false,
            } }},
            .extra_rules = &.{.{
                .path = memory_dir,
                .access = palisade.linux.landlock.AccessFs.read_write,
            }},
        },
        if (held == 0)
            try std.fmt.allocPrint(
                allocator,
                "wrote the note {s} ({t}), {d} bytes\n",
                .{ args.name, kind, args.body.len },
            )
        else
            try std.fmt.allocPrint(
                allocator,
                "wrote version {d} of the note {s} ({t}), {d} bytes. A read gives this version. " ++
                    "The {d} before it are kept and nothing was removed.\n",
                .{ held + 1, args.name, kind, args.body.len, held },
            ),
    );
}

pub const FakeParser = struct {
    answer: ast.Error!ast.Matches,
    asked: usize = 0,
    language: []const u8 = "",

    pub fn answerFor(
        ptr: *anyopaque,
        arena: std.mem.Allocator,
        io: std.Io,
        query: ast.Query,
    ) ast.Error!ast.Matches {
        _ = arena;
        _ = io;
        const self: *FakeParser = @ptrCast(@alignCast(ptr));
        self.asked += 1;
        self.language = query.language;
        return self.answer;
    }

    pub fn parser(self: *FakeParser) ast.Parser {
        return .{ .ptr = self, .vtable = &.{ .run = answerFor } };
    }
};

pub const StyleRows = struct {
    gpa: std.mem.Allocator,
    rows: std.ArrayList(chock_proto.event.StyleCheck) = .empty,

    pub fn deinit(self: *StyleRows) void {
        self.rows.deinit(self.gpa);
    }

    pub fn record(ptr: *anyopaque, checked: chock_proto.event.StyleCheck) void {
        const self: *StyleRows = @ptrCast(@alignCast(ptr));
        self.rows.append(self.gpa, checked) catch {};
    }

    pub fn note(self: *StyleRows) StyleNote {
        return .{ .ptr = self, .record = record };
    }
};

pub const StyleFixture = struct {
    tmp: std.testing.TmpDir,
    root: []u8,

    pub fn init(gpa: std.mem.Allocator) !StyleFixture {
        var tmp = std.testing.tmpDir(.{});
        try tmp.dir.writeFile(std.testing.io, .{
            .sub_path = "comments.scm",
            .data = "(comment) @c\n",
        });
        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const length = try tmp.dir.realPath(std.testing.io, &buffer);
        return .{ .tmp = tmp, .root = try gpa.dupe(u8, buffer[0..length]) };
    }

    pub fn deinit(self: *StyleFixture, gpa: std.mem.Allocator) void {
        gpa.free(self.root);
        self.tmp.cleanup();
    }
};

pub fn zigBlock(rules: []const chock_policy.style.Rule) chock_policy.style.Block {
    return .{
        .grammars = &.{.{ .language = "zig", .extensions = &.{".zig"} }},
        .rules = rules,
    };
}

test "a rule the content breaks refuses the write before anything is staged" {
    const allocator = std.testing.allocator;
    var fixture = try StyleFixture.init(allocator);
    defer fixture.deinit(allocator);

    var rows = StyleRows{ .gpa = allocator };
    defer rows.deinit();

    const eleven = [_]ast.Match{.{
        .capture = "c",
        .start_line = 0,
        .start_column = 0,
        .end_line = 10,
        .end_column = 1,
    }};
    var fake = FakeParser{ .answer = &eleven };

    var gate = StyleGate{
        .block = zigBlock(&.{.{
            .name = "comment-block",
            .query = "comments.scm",
            .bound = .{ .max_lines = 10 },
        }}),
        .parser = fake.parser(),
        .project_root = fixture.root,
        .note = rows.note(),
    };

    const said = (try styleSaid(
        allocator,
        std.testing.io,
        &gate,
        "write_file",
        "src/main.zig",
        "one\ntwo\n",
        std.time.ns_per_s,
    )).?;
    defer allocator.free(said.text);

    try std.testing.expect(said.refuses);
    try std.testing.expect(std.mem.indexOf(u8, said.text, "comment-block") != null);
    try std.testing.expect(std.mem.indexOf(u8, said.text, "11 lines") != null);
    try std.testing.expect(std.mem.indexOf(u8, said.text, "first at line 1") != null);
    // The query reached the parser under the language the extension names.
    try std.testing.expectEqualStrings("zig", fake.language);
    try std.testing.expectEqual(@as(usize, 1), rows.rows.items.len);
    try std.testing.expectEqualStrings("refused", rows.rows.items[0].outcome);
}

test "a reported rule lets the write land and still names the rule" {
    const allocator = std.testing.allocator;
    var fixture = try StyleFixture.init(allocator);
    defer fixture.deinit(allocator);

    var rows = StyleRows{ .gpa = allocator };
    defer rows.deinit();

    const eleven = [_]ast.Match{.{
        .capture = "c",
        .start_line = 4,
        .start_column = 0,
        .end_line = 14,
        .end_column = 1,
    }};
    var fake = FakeParser{ .answer = &eleven };

    var gate = StyleGate{
        .block = zigBlock(&.{.{
            .name = "comment-block",
            .query = "comments.scm",
            .bound = .{ .max_lines = 10 },
            .decision = .report,
        }}),
        .parser = fake.parser(),
        .project_root = fixture.root,
        .note = rows.note(),
    };

    const said = (try styleSaid(
        allocator,
        std.testing.io,
        &gate,
        "write_file",
        "src/main.zig",
        "one\ntwo\n",
        std.time.ns_per_s,
    )).?;
    defer allocator.free(said.text);

    try std.testing.expect(!said.refuses);
    try std.testing.expect(std.mem.indexOf(u8, said.text, "broke the style rule comment-block") != null);
    try std.testing.expect(std.mem.indexOf(u8, said.text, "first at line 5") != null);
    try std.testing.expectEqualStrings("reported", rows.rows.items[0].outcome);
}

test "a parser that will not answer refuses the write rather than passing it" {
    const allocator = std.testing.allocator;
    var fixture = try StyleFixture.init(allocator);
    defer fixture.deinit(allocator);

    var rows = StyleRows{ .gpa = allocator };
    defer rows.deinit();

    var fake = FakeParser{ .answer = error.Late };
    var gate = StyleGate{
        .block = zigBlock(&.{.{
            .name = "comment-block",
            .query = "comments.scm",
            .bound = .{ .max_lines = 10 },
        }}),
        .parser = fake.parser(),
        .project_root = fixture.root,
        .note = rows.note(),
    };

    const said = (try styleSaid(
        allocator,
        std.testing.io,
        &gate,
        "write_file",
        "src/main.zig",
        "one\n",
        std.time.ns_per_s,
    )).?;
    defer allocator.free(said.text);

    try std.testing.expect(said.refuses);
    try std.testing.expect(std.mem.indexOf(u8, said.text, "did not finish") != null);
    try std.testing.expect(std.mem.indexOf(u8, said.text, "Late") != null);
    try std.testing.expectEqualStrings("no_answer", rows.rows.items[0].outcome);
}

test "a rule whose query cannot be read refuses the write too" {
    const allocator = std.testing.allocator;
    var fixture = try StyleFixture.init(allocator);
    defer fixture.deinit(allocator);

    var fake = FakeParser{ .answer = &.{} };
    var gate = StyleGate{
        .block = zigBlock(&.{.{
            .name = "comment-block",
            .query = "nowhere.scm",
            .bound = .{ .max_lines = 10 },
        }}),
        .parser = fake.parser(),
        .project_root = fixture.root,
    };

    const said = (try styleSaid(
        allocator,
        std.testing.io,
        &gate,
        "write_file",
        "src/main.zig",
        "one\n",
        std.time.ns_per_s,
    )).?;
    defer allocator.free(said.text);

    try std.testing.expect(said.refuses);
    try std.testing.expect(std.mem.indexOf(u8, said.text, "nowhere.scm") != null);
    try std.testing.expectEqual(@as(usize, 0), fake.asked);
}

test "a file no grammar covers is written with no rule counted" {
    const allocator = std.testing.allocator;
    var fixture = try StyleFixture.init(allocator);
    defer fixture.deinit(allocator);

    var rows = StyleRows{ .gpa = allocator };
    defer rows.deinit();

    var fake = FakeParser{ .answer = &.{} };
    var gate = StyleGate{
        .block = zigBlock(&.{.{
            .name = "comment-block",
            .query = "comments.scm",
            .bound = .{ .max_lines = 10 },
        }}),
        .parser = fake.parser(),
        .project_root = fixture.root,
        .note = rows.note(),
    };

    try std.testing.expect(null == try styleSaid(
        allocator,
        std.testing.io,
        &gate,
        "write_file",
        "notes.md",
        "one\n",
        std.time.ns_per_s,
    ));
    try std.testing.expectEqual(@as(usize, 0), fake.asked);
    try std.testing.expectEqual(@as(usize, 0), rows.rows.items.len);
}

test "write_memory is not a project file, so no rule applies to it" {
    var fake = FakeParser{ .answer = &.{} };
    var gate = StyleGate{
        .block = zigBlock(&.{.{
            .name = "comment-block",
            .query = "comments.scm",
            .bound = .{ .max_lines = 10 },
        }}),
        .parser = fake.parser(),
    };

    // The three callers of putContent, and only the two that write the
    // project's own files reach a rule.
    try std.testing.expect(gateFor("write_file", .{ .style = &gate }) != null);
    try std.testing.expect(gateFor("edit_file", .{ .style = &gate }) != null);
    try std.testing.expectEqual(@as(?*StyleGate, null), gateFor("write_memory", .{ .style = &gate }));

    // A session with no block, and a session whose policy refuses the action.
    try std.testing.expectEqual(@as(?*StyleGate, null), gateFor("write_file", .{}));
    gate.permitted = false;
    try std.testing.expectEqual(@as(?*StyleGate, null), gateFor("write_file", .{ .style = &gate }));
}

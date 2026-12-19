//! The tools that read and write the workspace. A path that leaves the project
//! is refused by name, and every read carries the hash a later edit checks.

const std = @import("std");
const palisade = @import("palisade");
const chock_net = @import("chock-net");

const tools = @import("../tools.zig");
const Context = tools.Context;
const EditFileArgs = tools.EditFileArgs;
const Error = tools.Error;
const GlobArgs = tools.GlobArgs;
const GrepArgs = tools.GrepArgs;
const ListDirectoryArgs = tools.ListDirectoryArgs;
const ReadFileArgs = tools.ReadFileArgs;
const ReadImageArgs = tools.ReadImageArgs;
const ServePortArgs = tools.ServePortArgs;
const Tool = tools.Tool;
const ToolCall = tools.ToolCall;
const ToolResult = tools.ToolResult;
const WriteFileArgs = tools.WriteFileArgs;
const boundedResult = tools.boundedResult;
const buildToolResult = tools.buildToolResult;
const carried_image_types_text = tools.carried_image_types_text;
const contentHash = tools.contentHash;
const content_hash_length = tools.content_hash_length;
const dupeCaptured = tools.dupeCaptured;
const firstArgvIn = tools.firstArgvIn;
const glob_find_arguments = tools.glob_find_arguments;
const glob_step_budget = tools.glob_step_budget;
const isSuccess = tools.isSuccess;
const lessThanPath = tools.lessThanPath;
const matchGlob = tools.matchGlob;
const max_directory_entries = tools.max_directory_entries;
const max_file_bytes = tools.max_file_bytes;
const max_glob_matches = tools.max_glob_matches;
const max_grep_matches = tools.max_grep_matches;
const max_image_bytes = tools.max_image_bytes;
const max_image_bytes_text = tools.max_image_bytes_text;
const notFoundResult = tools.notFoundResult;
const outputForModel = tools.outputForModel;
const parseFailure = tools.parseFailure;
const readPathIn = tools.readPathIn;
const read_header_format = tools.read_header_format;
const read_header_hash_marker = tools.read_header_hash_marker;
const relativeTo = tools.relativeTo;
const sniffImage = tools.sniffImage;
const toolErrorResult = tools.toolErrorResult;
const fixedProgram = @import("sandbox_run.zig").fixedProgram;
const putContent = @import("content.zig").putContent;

const testing = std.testing;

pub fn readFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    workspace_config: chock_net.Call,
    call: ToolCall,
    timeout_ns: u64,
) Error!ToolResult {
    const parsed = std.json.parseFromSlice(ReadFileArgs, allocator, call.arguments, .{
        .ignore_unknown_fields = true,
    }) catch return parseFailure(allocator, call, .read_file);
    defer parsed.deinit();

    if (deniedMountFor(workspace_config.config, parsed.value.path)) |denied| {
        return deniedPathResult(allocator, call, denied);
    }

    const argv = [_][]const u8{ "cat", "--", parsed.value.path };
    const captured = (try fixedProgram(allocator, io, env, workspace_config, .{
        .argv = &argv,
        .timeout_ns = timeout_ns,
    })) orelse return notFoundResult(allocator, call, "cat");

    if (!isSuccess(captured, null)) return buildToolResult(allocator, call, captured);
    defer allocator.free(captured.output);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    if (captured.truncated) {
        const header = try std.fmt.allocPrint(
            allocator,
            "[chock: the first {d} bytes of a larger file, and no hash, so edit_file cannot be " ++
                "anchored to it]\n",
            .{captured.output.len},
        );
        defer allocator.free(header);
        try out.appendSlice(allocator, header);
    } else {
        const hash = contentHash(captured.output);
        const header = try std.fmt.allocPrint(
            allocator,
            read_header_format,
            .{ captured.output.len, hash },
        );
        defer allocator.free(header);
        try out.appendSlice(allocator, header);
    }

    const note = try outputForModel(allocator, captured.output);
    defer if (note) |owned| allocator.free(owned);
    try out.appendSlice(allocator, note orelse captured.output);

    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = try out.toOwnedSlice(allocator),
        .is_error = false,
        .truncated = captured.truncated,
    };
}

pub fn readImage(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    workspace_config: chock_net.Call,
    call: ToolCall,
    timeout_ns: u64,
) Error!ToolResult {
    const parsed = std.json.parseFromSlice(ReadImageArgs, allocator, call.arguments, .{
        .ignore_unknown_fields = true,
    }) catch return parseFailure(allocator, call, .read_image);
    defer parsed.deinit();

    const path = parsed.value.path;
    if (leavesProject(path, workspace_config.config.cwd)) {
        return toolErrorResult(allocator, call, try std.fmt.allocPrint(
            allocator,
            "read_image reads a file inside the project, and \"{s}\" is outside it. Give a " ++
                "path inside the project.",
            .{path},
        ));
    }
    if (deniedMountFor(workspace_config.config, path)) |denied| {
        return deniedPathResult(allocator, call, denied);
    }

    const argv = [_][]const u8{ "cat", "--", path };
    const captured = (try fixedProgram(allocator, io, env, workspace_config, .{
        .argv = &argv,
        .keep_bytes = max_image_bytes,
        .timeout_ns = timeout_ns,
    })) orelse return notFoundResult(allocator, call, "cat");

    if (!isSuccess(captured, null)) return buildToolResult(allocator, call, captured);
    defer allocator.free(captured.output);

    if (captured.truncated) {
        return toolErrorResult(allocator, call, try std.fmt.allocPrint(
            allocator,
            "{s} is larger than " ++ max_image_bytes_text ++ " bytes, which is the most " ++
                "read_image carries. Nothing was sent. Make a smaller copy of it, or crop " ++
                "the part you need, and read that.",
            .{path},
        ));
    }

    const kind = switch (sniffImage(captured.output)) {
        .carried => |kind| kind,
        .other_image => |media_type| return toolErrorResult(allocator, call, try std.fmt.allocPrint(
            allocator,
            "{s} is {s}, and read_image carries only " ++ carried_image_types_text ++ ". " ++
                "Convert it to one of those and read the converted file.",
            .{ path, media_type },
        )),
        .not_an_image => return toolErrorResult(allocator, call, try std.fmt.allocPrint(
            allocator,
            "{s} is not an image. The content of the file is what decides this, never the " ++
                "name of it, so a file named like a picture that does not hold one is " ++
                "refused here. Use read_file if it holds text.",
            .{path},
        )),
    };

    const encoder = std.base64.standard.Encoder;
    const data = try allocator.alloc(u8, encoder.calcSize(captured.output.len));
    errdefer allocator.free(data);
    _ = encoder.encode(data, captured.output);

    const hash = contentHash(captured.output);
    const media_type = kind.mediaType();

    const text = try std.fmt.allocPrint(
        allocator,
        "[chock: {s}, {d} bytes, image_hash {s}] {s}\n" ++
            "The picture is beside this result, as an image. Look at it there rather than " ++
            "reading the file again.",
        .{ media_type, captured.output.len, hash, path },
    );
    errdefer allocator.free(text);

    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = text,
        .is_error = false,
        .truncated = false,
        .image = .{
            .media_type = try allocator.dupe(u8, media_type),
            .byte_count = captured.output.len,
            .content_hash = try allocator.dupe(u8, &hash),
            .data = data,
        },
    };
}

pub fn fileHashIn(output: []const u8) ?[]const u8 {
    const line_end = std.mem.indexOfScalar(u8, output, '\n') orelse return null;
    const line = output[0..line_end];
    const marker_at = std.mem.indexOf(u8, line, read_header_hash_marker) orelse return null;
    const from = marker_at + read_header_hash_marker.len;
    const to = std.mem.indexOfScalarPos(u8, line, from, ']') orelse return null;
    if (to - from != content_hash_length) return null;
    return line[from..to];
}

/// The exact file bytes carried by a successful read_file result. Hook notes
/// may follow the result, so the byte count in the header is the boundary.
pub fn fileBytesInReadResult(output: []const u8) ?[]const u8 {
    const line_end = std.mem.indexOfScalar(u8, output, '\n') orelse return null;
    const header = output[0..line_end];
    const prefix = if (std.mem.startsWith(u8, header, "[chock: the first "))
        "[chock: the first "
    else if (std.mem.startsWith(u8, header, "[chock: "))
        "[chock: "
    else
        return null;
    const from = prefix.len;
    const end = std.mem.indexOfScalarPos(u8, header, from, ' ') orelse return null;
    const count = std.fmt.parseInt(usize, header[from..end], 10) catch return null;
    const body = output[line_end + 1 ..];
    if (body.len < count) return null;
    return body[0..count];
}

pub const SeenEdit = struct {
    path: []u8,
    old_string: []u8,
    file_hash: ?[]u8,

    pub fn deinit(self: SeenEdit, allocator: std.mem.Allocator) void {
        allocator.free(self.path);
        allocator.free(self.old_string);
        if (self.file_hash) |hash| allocator.free(hash);
    }
};

pub fn seenEditIn(allocator: std.mem.Allocator, arguments: []const u8) std.mem.Allocator.Error!?SeenEdit {
    const parsed = std.json.parseFromSlice(EditFileArgs, allocator, arguments, .{
        .ignore_unknown_fields = true,
    }) catch return null;
    defer parsed.deinit();
    var out = SeenEdit{
        .path = try allocator.dupe(u8, parsed.value.path),
        .old_string = undefined,
        .file_hash = null,
    };
    errdefer allocator.free(out.path);
    out.old_string = try allocator.dupe(u8, parsed.value.old_string);
    errdefer allocator.free(out.old_string);
    if (parsed.value.file_hash) |hash| out.file_hash = try allocator.dupe(u8, hash);
    return out;
}

pub fn writtenPathIn(
    allocator: std.mem.Allocator,
    tool_name: []const u8,
    arguments: []const u8,
) std.mem.Allocator.Error!?[]u8 {
    const tool = std.meta.stringToEnum(Tool, tool_name) orelse return null;
    if (!tool.writesAProjectFile()) return null;
    return readPathIn(allocator, arguments);
}

/// The port a `serve_port` call names, or null when it names none this session
/// could publish. A port is a number here and not text, so nothing of the
/// agent's reaches an action name but digits.
pub fn servedPortIn(allocator: std.mem.Allocator, arguments: []const u8) ?u16 {
    const parsed = std.json.parseFromSlice(ServePortArgs, allocator, arguments, .{
        .ignore_unknown_fields = true,
    }) catch return null;
    defer parsed.deinit();
    if (parsed.value.port < 1 or parsed.value.port > 65535) return null;
    return @intCast(parsed.value.port);
}

pub fn listDirectory(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    workspace_config: chock_net.Call,
    call: ToolCall,
    timeout_ns: u64,
) Error!ToolResult {
    const parsed = std.json.parseFromSlice(ListDirectoryArgs, allocator, call.arguments, .{
        .ignore_unknown_fields = true,
    }) catch return parseFailure(allocator, call, .list_directory);
    defer parsed.deinit();

    const path = parsed.value.path orelse ".";
    const argv = [_][]const u8{ "ls", "-A", "-1", "-p", "--", path };
    const captured = (try fixedProgram(allocator, io, env, workspace_config, .{
        .argv = &argv,
        .timeout_ns = timeout_ns,
    })) orelse return notFoundResult(allocator, call, "ls");

    return boundedResult(allocator, call, captured, .{
        .max_lines = max_directory_entries,
        .noun = "entries",
    });
}

pub fn deniedMountFor(config: palisade.Sandbox.Config, path: []const u8) ?[]const u8 {
    for (config.mounts) |mount| {
        const target = switch (mount) {
            .deny => |d| d.target,
            .bind, .overlay, .proc, .devpts => continue,
        };
        if (std.mem.eql(u8, path, target)) return target;
        if (!std.fs.path.isAbsolute(path) and std.fs.path.isAbsolute(config.cwd)) {
            if (target.len <= config.cwd.len + 1) continue;
            if (!std.mem.startsWith(u8, target, config.cwd)) continue;
            if (target[config.cwd.len] != '/') continue;
            if (std.mem.eql(u8, path, target[config.cwd.len + 1 ..])) return target;
        }
    }
    return null;
}

pub fn deniedPathResult(
    allocator: std.mem.Allocator,
    call: ToolCall,
    path: []const u8,
) Error!ToolResult {
    return toolErrorResult(allocator, call, try std.fmt.allocPrint(
        allocator,
        "nothing was read or written: {s} is named in the deny_read block of this project's " ++
            "chock.zon, so its bytes are not in this session at all and no tool can reach " ++
            "them. This is the project's own decision and you cannot change it from here. " ++
            "Carry on without that file, and say what you needed from it if the task cannot " ++
            "be finished without it.",
        .{path},
    ));
}

pub fn leavesProject(path: []const u8, project_root: []const u8) bool {
    var rest = path;
    if (std.fs.path.isAbsolute(path)) {
        if (!std.fs.path.isAbsolute(project_root)) return true;
        if (!std.mem.startsWith(u8, path, project_root)) return true;
        rest = path[project_root.len..];
        if (rest.len != 0 and rest[0] != '/' and project_root[project_root.len - 1] != '/') return true;
    }

    var depth: usize = 0;
    var parts = std.mem.tokenizeScalar(u8, rest, '/');
    while (parts.next()) |part| {
        if (std.mem.eql(u8, part, ".")) continue;
        if (std.mem.eql(u8, part, "..")) {
            if (depth == 0) return true;
            depth -= 1;
            continue;
        }
        depth += 1;
    }
    return false;
}

pub fn outsideProjectResult(
    allocator: std.mem.Allocator,
    call: ToolCall,
    comptime tool: Tool,
    path: []const u8,
) Error!ToolResult {
    return toolErrorResult(allocator, call, try std.fmt.allocPrint(
        allocator,
        @tagName(tool) ++ " searches the project, and \"{s}\" is outside it. Give a path inside " ++
            "the project, or leave path out to search from the project root.",
        .{path},
    ));
}

pub fn grepFiles(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    workspace_config: chock_net.Call,
    call: ToolCall,
    timeout_ns: u64,
) Error!ToolResult {
    const parsed = std.json.parseFromSlice(GrepArgs, allocator, call.arguments, .{
        .ignore_unknown_fields = true,
    }) catch return parseFailure(allocator, call, .grep);
    defer parsed.deinit();

    const path = parsed.value.path orelse ".";
    if (leavesProject(path, workspace_config.config.cwd)) {
        return outsideProjectResult(allocator, call, .grep, path);
    }
    const argv = [_][]const u8{
        "grep",
        "-r",
        "-n",
        "-I",
        "-E",
        "--exclude-dir=.git",
        "--exclude=.git",
        "-e",
        parsed.value.pattern,
        "--",
        path,
    };
    const captured = (try fixedProgram(allocator, io, env, workspace_config, .{
        .argv = &argv,
        .timeout_ns = timeout_ns,
    })) orelse return notFoundResult(allocator, call, "grep");

    return boundedResult(allocator, call, captured, .{
        .max_lines = max_grep_matches,
        .noun = "matching lines",
        .empty_text = "no match",
        .also_ok_exit_code = 1,
    });
}

pub fn globFiles(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    workspace_config: chock_net.Call,
    call: ToolCall,
    timeout_ns: u64,
) Error!ToolResult {
    const parsed = std.json.parseFromSlice(GlobArgs, allocator, call.arguments, .{
        .ignore_unknown_fields = true,
    }) catch return parseFailure(allocator, call, .glob);
    defer parsed.deinit();

    const path = parsed.value.path orelse ".";
    if (leavesProject(path, workspace_config.config.cwd)) {
        return outsideProjectResult(allocator, call, .glob, path);
    }
    if (path.len != 0 and path[0] == '-') {
        return toolErrorResult(allocator, call, try allocator.dupe(
            u8,
            "glob's path must not begin with \"-\": find cannot tell such a path from an option",
        ));
    }

    var argv: [2 + glob_find_arguments.len][]const u8 = undefined;
    argv[0] = "find";
    argv[1] = path;
    @memcpy(argv[2..], &glob_find_arguments);
    const captured = (try fixedProgram(allocator, io, env, workspace_config, .{
        .argv = &argv,
        .keep_bytes = max_file_bytes,
        .timeout_ns = timeout_ns,
    })) orelse return notFoundResult(allocator, call, "find");
    defer allocator.free(captured.output);

    if (!isSuccess(captured, null)) return buildToolResult(allocator, call, try dupeCaptured(allocator, captured));

    var matches: std.ArrayList([]const u8) = .empty;
    defer matches.deinit(allocator);

    var lines = std.mem.splitScalar(u8, captured.output, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (!matchGlob(parsed.value.pattern, relativeTo(line, path))) continue;
        try matches.append(allocator, line);
    }

    std.mem.sort([]const u8, matches.items, {}, lessThanPath);

    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(allocator);
    const shown = @min(matches.items.len, max_glob_matches);
    for (matches.items[0..shown]) |match| {
        try text.appendSlice(allocator, match);
        try text.append(allocator, '\n');
    }
    if (matches.items.len == 0) try text.appendSlice(allocator, "no match\n");
    if (matches.items.len > shown) {
        const note = try std.fmt.allocPrint(
            allocator,
            "[chock: {d} more paths matched and are not shown]\n",
            .{matches.items.len - shown},
        );
        defer allocator.free(note);
        try text.appendSlice(allocator, note);
    }
    if (captured.truncated) {
        try text.appendSlice(
            allocator,
            "[chock: the file listing was cut off, so this answer may be short]\n",
        );
    }

    return .{
        .call_id = try allocator.dupe(u8, call.call_id),
        .output = try text.toOwnedSlice(allocator),
        .is_error = false,
        .truncated = captured.truncated or matches.items.len > shown,
    };
}

pub fn writeFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    workspace_config: chock_net.Call,
    call: ToolCall,
    timeout_ns: u64,
    context: Context,
) Error!ToolResult {
    const parsed = std.json.parseFromSlice(WriteFileArgs, allocator, call.arguments, .{
        .ignore_unknown_fields = true,
    }) catch return parseFailure(allocator, call, .write_file);
    defer parsed.deinit();

    if (deniedMountFor(workspace_config.config, parsed.value.path)) |denied| {
        return deniedPathResult(allocator, call, denied);
    }

    if (parsed.value.content.len > max_file_bytes) {
        return toolErrorResult(allocator, call, try std.fmt.allocPrint(
            allocator,
            "write_file's content is {d} bytes, and the limit is {d}",
            .{ parsed.value.content.len, max_file_bytes },
        ));
    }

    return putContent(
        allocator,
        io,
        env,
        workspace_config,
        call,
        context,
        .{
            .path = parsed.value.path,
            .content = parsed.value.content,
            .timeout_ns = timeout_ns,
        },
        try std.fmt.allocPrint(
            allocator,
            "wrote {s}, {d} bytes, file_hash {s}\n",
            .{ parsed.value.path, parsed.value.content.len, contentHash(parsed.value.content) },
        ),
    );
}

pub fn editFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    workspace_config: chock_net.Call,
    call: ToolCall,
    timeout_ns: u64,
    context: Context,
) Error!ToolResult {
    const parsed = std.json.parseFromSlice(EditFileArgs, allocator, call.arguments, .{
        .ignore_unknown_fields = true,
    }) catch return parseFailure(allocator, call, .edit_file);
    defer parsed.deinit();

    if (deniedMountFor(workspace_config.config, parsed.value.path)) |denied| {
        return deniedPathResult(allocator, call, denied);
    }

    const args = parsed.value;
    if (args.old_string.len == 0) {
        return toolErrorResult(allocator, call, try allocator.dupe(
            u8,
            "edit_file's old_string is empty, which names every position in the file. " ++
                "Use write_file to replace a whole file.",
        ));
    }
    if (std.mem.eql(u8, args.old_string, args.new_string)) {
        return toolErrorResult(allocator, call, try allocator.dupe(
            u8,
            "edit_file's old_string and new_string are the same, so this call would change nothing",
        ));
    }

    const read_argv = [_][]const u8{ "cat", "--", args.path };
    const captured = (try fixedProgram(allocator, io, env, workspace_config, .{
        .argv = &read_argv,
        .keep_bytes = max_file_bytes,
        .timeout_ns = timeout_ns,
    })) orelse return notFoundResult(allocator, call, "cat");
    defer allocator.free(captured.output);

    if (!isSuccess(captured, null)) return buildToolResult(allocator, call, try dupeCaptured(allocator, captured));

    if (captured.truncated) {
        return toolErrorResult(allocator, call, try std.fmt.allocPrint(
            allocator,
            "{s} is larger than {d} bytes, so edit_file will not rewrite it",
            .{ args.path, max_file_bytes },
        ));
    }
    if (!std.unicode.utf8ValidateSlice(captured.output)) {
        return toolErrorResult(allocator, call, try std.fmt.allocPrint(
            allocator,
            "{s} is not a text file, so edit_file will not rewrite it",
            .{args.path},
        ));
    }

    const now = contentHash(captured.output);
    if (args.file_hash) |given| {
        if (!std.mem.eql(u8, given, &now)) {
            return toolErrorResult(allocator, call, try std.fmt.allocPrint(
                allocator,
                "{s} has changed since you read it: its file_hash is now {s}, and this call " ++
                    "gives {s}. Nothing was written. Read the file again and edit the version " ++
                    "you get back.",
                .{ args.path, now, given },
            ));
        }
    }

    const count = std.mem.count(u8, captured.output, args.old_string);
    if (count == 0) {
        return toolErrorResult(allocator, call, try std.fmt.allocPrint(
            allocator,
            "old_string does not appear in {s}, so nothing was written",
            .{args.path},
        ));
    }
    if (count > 1) {
        return toolErrorResult(allocator, call, try std.fmt.allocPrint(
            allocator,
            "old_string appears {d} times in {s}, so which one to replace is not decided and " ++
                "nothing was written. Give more of the surrounding text.",
            .{ count, args.path },
        ));
    }

    const index = std.mem.indexOf(u8, captured.output, args.old_string).?;
    const after_len = captured.output.len - args.old_string.len + args.new_string.len;
    if (after_len > max_file_bytes) {
        return toolErrorResult(allocator, call, try std.fmt.allocPrint(
            allocator,
            "the edited {s} would be {d} bytes, and the limit is {d}",
            .{ args.path, after_len, max_file_bytes },
        ));
    }

    const edited = try allocator.alloc(u8, after_len);
    defer allocator.free(edited);
    @memcpy(edited[0..index], captured.output[0..index]);
    @memcpy(edited[index..][0..args.new_string.len], args.new_string);
    @memcpy(
        edited[index + args.new_string.len ..],
        captured.output[index + args.old_string.len ..],
    );

    return putContent(
        allocator,
        io,
        env,
        workspace_config,
        call,
        context,
        .{
            .path = args.path,
            .content = edited,
            .timeout_ns = timeout_ns,
        },
        try std.fmt.allocPrint(
            allocator,
            "edited {s}, one replacement, {d} bytes before and {d} bytes after, file_hash {s}\n",
            .{ args.path, captured.output.len, after_len, contentHash(edited) },
        ),
    );
}

pub fn matchGlobBudgeted(pattern: []const u8, path: []const u8, budget: *usize) bool {
    if (budget.* == 0) return false;
    budget.* -= 1;

    if (pattern.len == 0) return path.len == 0;

    if (pattern[0] == '*') {
        if (pattern.len >= 2 and pattern[1] == '*') {
            const rest = pattern[2..];
            if (rest.len != 0 and rest[0] == '/') {
                if (matchGlobBudgeted(rest[1..], path, budget)) return true;
            }
            var index: usize = 0;
            while (index <= path.len) : (index += 1) {
                if (matchGlobBudgeted(rest, path[index..], budget)) return true;
            }
            return false;
        }
        const rest = pattern[1..];
        var index: usize = 0;
        while (index <= path.len) : (index += 1) {
            if (matchGlobBudgeted(rest, path[index..], budget)) return true;
            if (index < path.len and path[index] == '/') break;
        }
        return false;
    }

    if (path.len == 0) return false;
    if (pattern[0] == '?') {
        if (path[0] == '/') return false;
        return matchGlobBudgeted(pattern[1..], path[1..], budget);
    }
    if (pattern[0] != path[0]) return false;
    return matchGlobBudgeted(pattern[1..], path[1..], budget);
}

test "a search path that leaves the project is refused, and one inside it is not" {
    const root = "/home/someone/project";

    for ([_][]const u8{
        "/",
        "/nix/store",
        "/etc",
        "..",
        "../..",
        "src/../..",
        "/home/someone",
        "/home/someone/project-notes",
        "/home/someone/project/../other",
    }) |path| {
        try std.testing.expect(leavesProject(path, root));
    }

    for ([_][]const u8{
        ".",
        "",
        "src",
        "src/chock-core",
        "./src/",
        "src/../lib",
        "/home/someone/project",
        "/home/someone/project/src",
    }) |path| {
        try std.testing.expect(!leavesProject(path, root));
    }

    try std.testing.expect(leavesProject("/nix/store", ""));
    try std.testing.expect(leavesProject("/nix/store", "relative/root"));
}

test "an absolute path inside the project and its relative spelling build the same name" {
    const project_root = "/home/ross/myproject";
    const pairs = [_][2][]const u8{
        .{ ".", "/home/ross/myproject" },
        .{ "./build.sh", "/home/ross/myproject/build.sh" },
        .{ "./bin/tools/build.sh", "/home/ross/myproject/bin/tools/build.sh" },
        .{ "./build.sh", "/home/ross/myproject/./build.sh" },
        .{ "./bin/build.sh", "/home/ross/myproject//bin//build.sh" },
    };

    for (pairs) |pair| {
        const rel = pair[0];
        const abs = pair[1];

        try std.testing.expect(!leavesProject(rel, project_root));
        try std.testing.expect(!leavesProject(abs, project_root));

        var rel_buffer: [Tool.max_action_bytes]u8 = undefined;
        var abs_buffer: [Tool.max_action_bytes]u8 = undefined;
        const rel_name = Tool.run_command.actionInto(&rel_buffer, rel, project_root, &.{}).?;
        const abs_name = Tool.run_command.actionInto(&abs_buffer, abs, project_root, &.{}).?;
        try std.testing.expectEqualStrings(rel_name, abs_name);
    }
}

test "an absolute path outside the project keeps the name it already had" {
    const project_root = "/home/ross/myproject";
    try std.testing.expect(leavesProject("/etc/passwd", project_root));

    var outside_buffer: [Tool.max_action_bytes]u8 = undefined;
    var inside_buffer: [Tool.max_action_bytes]u8 = undefined;
    const outside_name = Tool.run_command.actionInto(&outside_buffer, "/etc/passwd", project_root, &.{}).?;
    const inside_name = Tool.run_command.actionInto(&inside_buffer, "etc/passwd", project_root, &.{}).?;
    try std.testing.expectEqualStrings(outside_name, inside_name);
}

test "every tool that writes a project file names the file it wrote" {
    const gpa = std.testing.allocator;

    for ([_][]const u8{ "write_file", "edit_file" }) |name| {
        const path = (try writtenPathIn(gpa, name, "{\"path\":\"src/main.zig\",\"content\":\"x\"}")).?;
        defer gpa.free(path);
        try std.testing.expectEqualStrings("src/main.zig", path);
    }

    for ([_][]const u8{ "read_file", "grep", "glob", "list_directory", "write_memory" }) |name| {
        try std.testing.expect(try writtenPathIn(gpa, name, "{\"path\":\"src/main.zig\"}") == null);
    }
    try std.testing.expect(try writtenPathIn(gpa, "run_command", "{\"argv\":[\"zig\",\"build\"]}") == null);

    try std.testing.expect(try writtenPathIn(gpa, "no_such_tool", "{\"path\":\"a.zig\"}") == null);
    try std.testing.expect(try writtenPathIn(gpa, "write_file", "not json at all") == null);
    try std.testing.expect(try writtenPathIn(gpa, "write_file", "{\"path\":\"\"}") == null);

    inline for (@typeInfo(Tool).@"enum".field_names, @typeInfo(Tool).@"enum".field_values) |_, field_value| {
        const tool: Tool = @fromBackingInt(@intCast(field_value));
        if (comptime tool.writesAProjectFile()) {
            try std.testing.expect(@hasField(Tool.Args(tool), "path"));
            try std.testing.expectEqual(
                []const u8,
                @FieldType(Tool.Args(tool), "path"),
            );
        }
    }
}

test "a pattern built to make the matcher backtrack forever gives up instead" {
    const pathological = "*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
    const path = @as([120]u8, @splat('a'));
    try std.testing.expect(!matchGlob(pathological, &path));

    var budget: usize = glob_step_budget;
    try std.testing.expect(matchGlobBudgeted("**/*.zig", "lib/chock-core/tools.zig", &budget));
    try std.testing.expect(glob_step_budget - budget < 1000);
}

test "the hash a read_file header writes is the hash fileHashIn reads back" {
    const allocator = std.testing.allocator;
    const content = "const limit = 4;\n";
    const hash = contentHash(content);

    const header = try std.fmt.allocPrint(allocator, read_header_format, .{ content.len, hash });
    defer allocator.free(header);
    const output = try std.mem.concat(allocator, u8, &.{ header, content });
    defer allocator.free(output);

    try std.testing.expectEqualStrings(&hash, fileHashIn(output).?);
}

test "a read with no hash gives no hash, and neither does anything that is not a read" {
    const allocator = std.testing.allocator;

    const truncated = "[chock: the first 64 bytes of a larger file, and no hash, so edit_file cannot be " ++
        "anchored to it]\nsome bytes\n";
    try std.testing.expect(fileHashIn(truncated) == null);

    try std.testing.expect(fileHashIn("cat: nope: No such file or directory\n") == null);
    try std.testing.expect(fileHashIn("") == null);
    try std.testing.expect(fileHashIn("[chock: 7 bytes, file_hash 0123456789abcdef]") == null);
    try std.testing.expect(fileHashIn("[chock: 7 bytes, file_hash abc]\nx\n") == null);

    const path = (try readPathIn(allocator, "{\"path\":\"src/main.zig\"}")).?;
    defer allocator.free(path);
    try std.testing.expectEqualStrings("src/main.zig", path);
    try std.testing.expect(try readPathIn(allocator, "{\"command\":\"ls\"}") == null);
    try std.testing.expect(try readPathIn(allocator, "not json at all") == null);
    try std.testing.expect(try readPathIn(allocator, "{\"path\":\"\"}") == null);

    const argv0 = (try firstArgvIn(allocator, "{\"argv\":[\"jq\",\"-r\",\".\"]}")).?;
    defer allocator.free(argv0);
    try std.testing.expectEqualStrings("jq", argv0);
    try std.testing.expect(try firstArgvIn(allocator, "{\"argv\":[]}") == null);
    try std.testing.expect(try firstArgvIn(allocator, "not json at all") == null);
    try std.testing.expect(try firstArgvIn(allocator, "{\"path\":\"a\"}") == null);
}

test "a denied path is recognised by the name the model uses, absolute or relative" {
    const mounts = [_]palisade.linux.namespace.Mount{
        .{ .bind = .{ .source = "/work/checkout", .target = "/home/me/project", .read_only = false } },
        .{ .deny = .{ .target = "/home/me/project/secret.env" } },
    };
    const config = palisade.Sandbox.Config{
        .root = "/root",
        .mounts = &mounts,
        .rules = &.{},
        .cwd = "/home/me/project",
        .env = &.{},
    };

    try std.testing.expectEqualStrings(
        "/home/me/project/secret.env",
        deniedMountFor(config, "secret.env").?,
    );
    try std.testing.expectEqualStrings(
        "/home/me/project/secret.env",
        deniedMountFor(config, "/home/me/project/secret.env").?,
    );

    try std.testing.expectEqual(@as(?[]const u8, null), deniedMountFor(config, "secret"));
    try std.testing.expectEqual(@as(?[]const u8, null), deniedMountFor(config, "secret.env.example"));
    try std.testing.expectEqual(@as(?[]const u8, null), deniedMountFor(config, "tracked.txt"));
    try std.testing.expectEqual(@as(?[]const u8, null), deniedMountFor(config, "/home/me/project"));

    const plain = palisade.Sandbox.Config{
        .root = "/root",
        .mounts = mounts[0..1],
        .rules = &.{},
        .cwd = "/home/me/project",
        .env = &.{},
    };
    try std.testing.expectEqual(@as(?[]const u8, null), deniedMountFor(plain, "secret.env"));
}

test "the refusal for a denied path names the file, the block, and says not to retry" {
    const allocator = std.testing.allocator;
    const call = ToolCall{
        .call_id = "call-1",
        .tool = "read_file",
        .arguments = "{\"path\":\"secret.env\"}",
    };
    const result = try deniedPathResult(allocator, call, "/home/me/project/secret.env");
    defer allocator.free(result.call_id);
    defer allocator.free(result.output);

    try std.testing.expect(result.is_error);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "/home/me/project/secret.env") != null);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "deny_read") != null);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "chock.zon") != null);
    try std.testing.expect(std.mem.indexOf(u8, result.output, "cannot change it") != null);
}

test "the port a serve_port call names is read as a number, and a port outside the range is none" {
    const allocator = std.testing.allocator;

    try std.testing.expectEqual(@as(?u16, 3000), servedPortIn(allocator, "{\"port\":3000}"));
    try std.testing.expectEqual(@as(?u16, 65535), servedPortIn(allocator, "{\"port\":65535}"));
    try std.testing.expectEqual(@as(?u16, 1), servedPortIn(allocator, "{\"port\":1}"));

    try std.testing.expectEqual(@as(?u16, null), servedPortIn(allocator, "{\"port\":0}"));
    try std.testing.expectEqual(@as(?u16, null), servedPortIn(allocator, "{\"port\":65536}"));
    try std.testing.expectEqual(@as(?u16, null), servedPortIn(allocator, "{\"port\":-1}"));
    // A model that quotes the number still names a port, which is the reader
    // this build has rather than a choice made here.
    try std.testing.expectEqual(@as(?u16, 3000), servedPortIn(allocator, "{\"port\":\"3000\"}"));
    try std.testing.expectEqual(@as(?u16, null), servedPortIn(allocator, "{\"port\":\"three\"}"));
    try std.testing.expectEqual(@as(?u16, null), servedPortIn(allocator, "{}"));
    try std.testing.expectEqual(@as(?u16, null), servedPortIn(allocator, "not json"));
}

//! The arguments each tool takes, as the model sends them. A field the schema
//! requires and the call leaves out is named back by `requiredFieldNames`.

const std = @import("std");
const tools = @import("../tools.zig");
const ceiling_names_text = chock_policy.ratchet.ceiling_names_text;
const chock_proto = @import("chock-proto");
const chock_policy = @import("chock-policy");
const memory_kinds_text = tools_content.memory_kinds_text;
const propertiesOf = tools.propertiesOf;
const requestable_actions_text = tools.requestable_actions_text;
const tools_content = @import("content.zig");

pub const ReadGuidanceArgs = tools_content.ReadGuidanceArgs;

pub const ReadMemoryArgs = tools_content.ReadMemoryArgs;

pub fn requiredFieldNames(comptime T: type) []const u8 {
    var text: []const u8 = "";
    for (propertiesOf(T)) |property| {
        if (!property.required) continue;
        if (text.len != 0) text = text ++ ", ";
        text = text ++ "\"" ++ property.name ++ "\"";
    }
    return text;
}

pub const RunCommandArgs = struct {
    argv: []const []const u8,
    background: ?bool = null,
    timeout_ms: ?i64 = null,

    pub const docs = .{
        .argv = "The program name, resolved on PATH, followed by its arguments.",
        .background = "True to start the command in the background and come straight back with " ++
            "a task name. Use it for anything that takes longer than a couple of minutes, such " ++
            "as a full build or a test suite: a foreground command is stopped when it reaches " ++
            "the time limit. The output goes to a file you can read and cannot write, and you " ++
            "are told when the command finishes.",
        .timeout_ms = "Give up on the command after this many milliseconds. It can only ask " ++
            "for less time than the session's own limit, never more, and a foreground command " ++
            "takes the shorter of the two.",
    };
};

pub const CancelWorkArgs = struct {
    id: []const u8,

    pub const docs = .{
        .id = "The task name or child session identifier returned when the background work started.",
    };
};

/// The limit a foreground command runs under: the session's, or a shorter one
/// the call asked for. A call can only narrow it, so a number past the
/// session's own limit changes nothing.
pub fn timeoutFor(asked_ms: ?i64, session_ns: u64) u64 {
    const asked = asked_ms orelse return session_ns;
    if (asked <= 0) return session_ns;
    const wanted: u64 = @as(u64, @intCast(asked)) * std.time.ns_per_ms;
    return @min(wanted, session_ns);
}

pub const ReadFileArgs = struct {
    path: []const u8,

    pub const docs = .{
        .path = "The path to read, relative to the project root.",
    };
};

pub const ReadImageArgs = struct {
    path: []const u8,

    pub const docs = .{
        .path = "The path of the image to look at, relative to the project root.",
    };
};

pub const ListDirectoryArgs = struct {
    path: ?[]const u8 = null,

    pub const docs = .{
        .path = "The directory to list, relative to the project root. The project root itself when left out.",
    };
};

pub const GlobArgs = struct {
    pattern: []const u8,
    path: ?[]const u8 = null,

    pub const docs = .{
        .pattern = "The path pattern to match, for example \"**/*.zig\", read relative to \"path\".",
        .path = "The directory to search under, relative to the project root, and inside the project. The project root itself when left out.",
    };
};

pub const GrepArgs = struct {
    pattern: []const u8,
    path: ?[]const u8 = null,

    pub const docs = .{
        .pattern = "The POSIX extended regular expression to search for.",
        .path = "The file or directory to search, relative to the project root, and inside the project. The project root itself when left out.",
    };
};

pub const WriteFileArgs = struct {
    path: []const u8,
    content: []const u8,

    pub const docs = .{
        .path = "The path to write, relative to the project root.",
        .content = "The whole content of the file, which replaces whatever was there.",
    };
};

pub const EditFileArgs = struct {
    path: []const u8,
    old_string: []const u8,
    new_string: []const u8,
    file_hash: ?[]const u8 = null,

    pub const docs = .{
        .path = "The path to edit, relative to the project root.",
        .old_string = "The exact text to replace. It must appear exactly once in the file.",
        .new_string = "The text to put in its place. Empty to delete old_string.",
        .file_hash = "The file_hash from the read_file result you are editing against. " ++
            "Give it whenever you have one: an edit is refused, and nothing is written, " ++
            "if the file changed after you read it.",
    };
};

pub const SpawnAgentArgs = struct {
    agent_kind: []const u8,
    task: []const u8,
    result_fields: ?[]const []const u8 = null,
    background: ?bool = null,

    pub const docs = .{
        .agent_kind = "The kind of agent to start, which selects the policy it runs under. " ++
            "The kinds are declared in chock.zon.",
        .task = "Everything the subagent must know to do the work. It reads nothing else: " ++
            "not this conversation, not the files you have read, only this.",
        .result_fields = "Leave this out to get the subagent's answer as prose, which is what " ++
            "you want when you are going to read it yourself. Name the fields you will act on, " ++
            "for example [\"verdict\",\"notes_path\"], to get one JSON object holding them " ++
            "instead, which is what you want when your next step depends on the answer. An " ++
            "answer that does not hold every field you named comes back refused.",
        .background = "Leave this out to wait for the subagent, which is what you want when " ++
            "you have nothing to do until it answers: the answer comes back in this call. " ++
            "True to carry on working while it runs, which is what you want when you have " ++
            "your own work to do meanwhile: this call comes straight back and you are told " ++
            "the answer at the start of a later turn.",
    };
};

pub const WriteMemoryArgs = struct {
    name: []const u8,
    description: []const u8,
    kind: []const u8,
    body: []const u8,

    pub const docs = .{
        .name = "A short, stable name: lower case letters, digits, \"-\" and \"_\". Writing a " ++
            "name that already exists replaces that note.",
        .description = "One line saying what this note holds. This is the only part a later " ++
            "session reads without asking, so make it say what the fact is.",
        .kind = "One of: " ++ memory_kinds_text ++ ".",
        .body = "The fact itself, and why it matters. One fact per note: a note holding five " ++
            "things cannot be corrected when one of them changes.",
    };
};

pub const PlanStepArgs = struct {
    id: []const u8,
    subject: []const u8,
    status: []const u8,
    blocked_by: ?[]const u8 = null,

    pub const docs = .{
        .id = "A short name for this step that you reuse every time you report it, for " ++
            "example \"s1\". Naming a step you already gave changes that step. Naming a new " ++
            "one adds it to the end of the list.",
        .subject = "What the step is, in the imperative and in a few words: \"read the fold\", " ++
            "not \"reading the fold\". Leave it empty when you are only changing a status, and " ++
            "the words you gave before are kept.",
        .status = "One of: " ++ plan_status_names_text ++ ". Use \"abandoned\" for a step you " ++
            "decided not to do, which is the only way a step comes off the list.",
        .blocked_by = "What this step is waiting on, in your own words. Leave it out when " ++
            "nothing holds it up.",
    };
};

pub const UpdatePlanArgs = struct {
    steps: []const PlanStepArgs,

    pub const docs = .{
        .steps = "The steps to add or to change. Send every step the first time, and only " ++
            "the ones that changed after that. A step you leave out is left exactly as it " ++
            "was, and is never removed.",
    };
};

pub const ServePortArgs = struct {
    port: i64,

    pub const docs = .{
        .port = "The port a server of yours is listening on inside the sandbox, such as 3000. " ++
            "The same number is what a person reaches on their own machine. A port under 1024 " ++
            "cannot be published.",
    };
};

pub const ProvideToolArgs = struct {
    program: []const u8,

    pub const docs = .{
        .program = "The package name, alone. Not a path, not a URL, and not a flake reference: " ++
            "\"ripgrep\", or \"python3Packages.requests\" for a package inside a set. Where the " ++
            "name is looked up is set by the project and you cannot change it.",
    };
};

pub const GitCommitArgs = struct {
    message: []const u8,
    paths: ?[]const []const u8 = null,

    pub const docs = .{
        .message = "Why this change was made, in the imperative, such as \"fix the leak in " ++
            "the reader\". The first line stands alone as the subject. A blank line and then " ++
            "a body may follow it.",
        .paths = "The paths to commit, one per entry, relative to the project root. A path " ++
            "that names a directory takes everything beneath it, and a path you have deleted " ++
            "records the deletion. Leave it out to commit every change in the workspace, " ++
            "which is what you usually want.",
    };
};

pub const NixEvalArgs = struct {
    expression: []const u8,

    pub const docs = .{
        .expression = "The Nix expression, alone, the way you would type it into a repl. It is " ++
            "evaluated in pure mode, so an impure builtin answers nothing and a path outside " ++
            "the workspace is refused.",
    };
};

pub const NixBuildArgs = struct {
    attribute: []const []const u8,
    flake: ?[]const u8 = null,

    pub const docs = .{
        .attribute = "The attribute path, one name per entry, such as [\"packages\", " ++
            "\"x86_64-linux\", \"default\"]. A name holds letters, digits, \"-\", " ++
            "\"_\" and \"+\" and starts with a letter or a digit.",
        .flake = "The flake to build from, such as \"github:NixOS/nixpkgs\". Leave it out " ++
            "to build from the project you are working in, which is what you almost always " ++
            "want.",
    };
};

pub const RestrictSelfArgs = struct {
    action: []const u8,
    ceiling: []const u8,
    reason: []const u8,

    pub const docs = .{
        .action = "One action, such as \"git.push\" or \"net.fetch\", or a class of them written " ++
            "with a trailing \".*\", such as \"git.*\", which covers every action below \"git\". " ++
            "There is no way to name every action at once: promise the one you mean.",
        .ceiling = "The most you may still do for that action. One of: " ++ ceiling_names_text ++
            ", from the least to the most. \"deny\" promises it will not happen at all, \"ask\" " ++
            "promises it will not happen without a person, and \"agent_review\" promises another " ++
            "agent reads it first.",
        .reason = "Why this task does not need it, in one line. This is the only account of what " ++
            "you thought the task needed, and a person reads it beside the promise itself.",
    };
};

pub const FetchUrlArgs = struct {
    url: []const u8,

    pub const docs = .{
        .url = "The whole URL, scheme first, such as \"https://ziglang.org/documentation/\". " ++
            "Only http and https are read. A URL that carries a name and a password before the " ++
            "host is refused, because Chock never sends a credential to a site.",
    };
};

pub const AskUserArgs = struct {
    question: []const u8,
    options: ?[]const []const u8 = null,

    pub const docs = .{
        .question = "What you want to know, in one or two sentences, written for a person who " ++
            "is not reading your transcript. Say why it matters, so they can answer well. Do not " ++
            "ask for permission to do something: this cannot grant any, and a yes here allows " ++
            "nothing.",
        .options = "A few answers you would accept, if there are a few real ones. The user can " ++
            "pick one by its number or write something else, so this is a shortcut and never a " ++
            "closed list. Leave it out for an open question.",
    };
};

pub const SetTitleArgs = struct {
    title: []const u8,

    pub const docs = .{
        .title = "What this session is about, in a few words on one line, written for a person " ++
            "reading a list of sessions and not for you. A line break is refused, and so is a " ++
            "title longer than the bound the answer names.",
    };
};

pub const RequestActionArgs = struct {
    action: []const u8,
    reason: []const u8,

    pub const docs = .{
        .action = "The brokered act to ask about: " ++ requestable_actions_text ++ ".",
        .reason = "Why this act is needed, in one or two sentences, written for the person or " ++
            "policy that answers it.",
    };
};

pub const requestable_actions = [_][]const u8{
    "git.commit",
    "git.push",
    "git.branch.delete",
    "net.fetch",
    "nix.build",
    "file.write",
    "workspace.apply",
    "model.select",
};

pub const plan_status_names_text = blk: {
    var text: []const u8 = "";
    for (@typeInfo(chock_proto.event.PlanStatus).@"union".field_names, @typeInfo(chock_proto.event.PlanStatus).@"union".field_types) |field_name, _| {
        if (std.mem.eql(u8, field_name, "unknown")) continue;
        if (text.len != 0) text = text ++ ", ";
        text = text ++ "\"" ++ field_name ++ "\"";
    }
    break :blk text;
};

pub fn planStatusFor(text: []const u8) ?chock_proto.event.PlanStatus {
    inline for (@typeInfo(chock_proto.event.PlanStatus).@"union".field_names, @typeInfo(chock_proto.event.PlanStatus).@"union".field_types) |field_name, _| {
        if (comptime std.mem.eql(u8, field_name, "unknown")) continue;
        if (std.mem.eql(u8, field_name, text)) {
            return @unionInit(chock_proto.event.PlanStatus, field_name, {});
        }
    }
    return null;
}

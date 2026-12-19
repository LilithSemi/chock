//! What makes a policy table valid. A child rule can never be wider than its
//! parent, a pattern has a shape, and the work a check costs is bounded.

const std = @import("std");
const table_mod = @import("../table.zig");
const Agent = table_mod.Agent;
const Decision = table_mod.Decision;
const Diagnostic = table_mod.Diagnostic;
const GivenRuleError = table_mod.GivenRuleError;
const ParseError = table_mod.ParseError;
const Policy = table_mod.Policy;
const Rule = table_mod.Rule;
const Table = table_mod.Table;
const absoluteDirPath = table_mod.absoluteDirPath;
const classPrefix = table_mod.classPrefix;
const defaults = @import("../defaults.zig");
const evaluateRules = table_mod.evaluateRules;
const file_name = table_mod.file_name;
const findAgent = table_mod.findAgent;
const fresh_marker = table_mod.fresh_marker;
const hashSource = table_mod.hashSource;
const holdsName = table_mod.holdsName;
const max_agents = table_mod.max_agents;
const max_check_work = table_mod.max_check_work;
const max_file_bytes = table_mod.max_file_bytes;
const max_rules = table_mod.max_rules;
const note = table_mod.note;
const patternIsWellFormed = table_mod.patternIsWellFormed;
const shortest_billed_name = table_mod.shortest_billed_name;
const testKey = table_mod.testKey;
const validateName = table_mod.validateName;
const wantsDiagnostic = table_mod.wantsDiagnostic;
const wideName = table_mod.wideName;

const testing = std.testing;

pub fn refuseMutableTable(comptime namespace: type, comptime prefix: []const u8) void {
    for (@typeInfo(namespace).@"struct".decl_names) |decl| {
        const info = switch (@typeInfo(@TypeOf(@field(namespace, decl)))) {
            .@"fn" => |function| function,
            else => continue,
        };
        for (info.param_types) |param| {
            const kind = param orelse continue;
            const pointer = switch (@typeInfo(kind)) {
                .pointer => |pointer| pointer,
                else => continue,
            };
            if (pointer.child != Table or pointer.attrs.@"const") continue;
            @compileError(prefix ++ decl ++
                " takes a mutable *Table, and no function may do that");
        }
    }
}

/// The action is borrowed from `text`. Only the action and the decision: a
/// rule that narrows by the tool, model or agent kind belongs in a file.
pub fn parseGivenRule(text: []const u8) GivenRuleError!Rule {
    const split = std.mem.lastIndexOfScalar(u8, text, '=') orelse return error.NoEquals;
    const action = text[0..split];
    const decision = text[split + 1 ..];

    if (action.len == 0) return error.ActionEmpty;
    if (!patternIsWellFormed(action)) return error.ActionMalformed;

    inline for (@typeInfo(Decision).@"enum".field_names, @typeInfo(Decision).@"enum".field_values) |field_name, _| {
        if (std.mem.eql(u8, decision, field_name)) {
            return .{ .action = action, .decision = @field(Decision, field_name) };
        }
    }
    return error.DecisionUnknown;
}

pub fn findPolicyNode(zoir: std.zig.Zoir, diag: ?*?Diagnostic) ParseError!?std.zig.Zoir.Node.Index {
    const root: std.zig.Zoir.Node.Index = .root;
    switch (root.get(&zoir)) {
        .struct_literal => |fields| {
            for (fields.names, 0..) |name, index| {
                if (std.mem.eql(u8, name.get(&zoir), "policy")) {
                    return fields.vals.at(@intCast(index));
                }
            }
            return null;
        },
        .empty_literal => return null,
        else => {
            _ = note(diag, .not_a_struct_literal);
            return error.InvalidPolicy;
        },
    }
}

pub fn validate(gpa: std.mem.Allocator, policy: Policy, diag: ?*?Diagnostic) ParseError!void {
    if (policy.rules.len > max_rules) {
        _ = note(diag, .{ .too_many_rules = policy.rules.len });
        return error.TooManyRules;
    }
    if (policy.agents.len > max_agents) {
        _ = note(diag, .{ .too_many_agents = policy.agents.len });
        return error.TooManyAgents;
    }

    for (policy.rules) |rule| {
        inline for (.{ "agent_kind", "model", "tool", "action" }) |field| {
            try validatePattern(field, @field(rule, field), diag);
        }
    }

    for (policy.agents, 0..) |agent, index| {
        try validateName("kind", agent.kind, diag);
        for (policy.agents[index + 1 ..]) |other| {
            if (!std.mem.eql(u8, agent.kind, other.kind)) continue;
            if (wantsDiagnostic(diag)) {
                _ = note(diag, .{ .duplicate_agent_kind = try gpa.dupe(u8, agent.kind) });
            }
            return error.DuplicateAgent;
        }

        const parent = agent.parent orelse continue;
        try validateName("parent", parent, diag);
        if (findAgent(policy.agents, parent) == null) {
            if (wantsDiagnostic(diag)) {
                const kind_copy = try gpa.dupe(u8, agent.kind);
                errdefer gpa.free(kind_copy);
                const parent_copy = try gpa.dupe(u8, parent);
                _ = note(diag, .{ .unknown_parent = .{ .kind = kind_copy, .parent = parent_copy } });
            }
            return error.UnknownParent;
        }
    }

    try checkNoCycle(gpa, policy.agents, diag);
    try checkChildrenAreWeaker(gpa, policy, diag);
}

pub fn validatePattern(field: []const u8, pattern: ?[]const u8, diag: ?*?Diagnostic) ParseError!void {
    const text = pattern orelse return;
    if (std.mem.eql(u8, text, "*")) {
        _ = note(diag, .{ .pattern_matches_everything = field });
        return error.InvalidPattern;
    }
    if (!patternIsWellFormed(text)) {
        _ = note(diag, .{ .pattern_malformed = field });
        return error.InvalidPattern;
    }
}

pub fn checkNoCycle(gpa: std.mem.Allocator, agents: []const Agent, diag: ?*?Diagnostic) ParseError!void {
    for (agents) |start| {
        var current = start;
        var steps: usize = 0;
        while (current.parent) |parent| {
            steps += 1;
            if (steps > agents.len) {
                if (wantsDiagnostic(diag)) {
                    _ = note(diag, .{ .agent_cycle = try gpa.dupe(u8, start.kind) });
                }
                return error.AgentCycle;
            }
            current = findAgent(agents, parent) orelse return error.UnknownParent;
        }
    }
}

/// `checkWorkFitsBudget` counts the walk before it starts.
pub fn checkChildrenAreWeaker(gpa: std.mem.Allocator, policy: Policy, diag: ?*?Diagnostic) ParseError!void {
    if (policy.agents.len == 0) return;

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const models = try representatives(arena, policy.rules, "model");
    const tools = try representatives(arena, policy.rules, "tool");
    const actions = try representatives(arena, policy.rules, "action");

    var links: usize = 0;
    for (policy.agents) |agent| {
        if (agent.parent != null) links += 1;
    }
    if (links == 0) return;
    try checkWorkFitsBudget(.{
        .models = models.len,
        .tools = tools.len,
        .actions = actions.len,
        .links = links,
        .rules = policy.rules.len,
        .longest_name = @max(longestPattern(policy.rules), longestPattern(defaults.rules)),
    }, diag);

    for (policy.agents) |agent| {
        const parent_kind = agent.parent orelse continue;
        for (models) |model| for (tools) |tool| for (actions) |action| {
            const child_answer = evaluateRules(policy.rules, .{
                .agent_kind = agent.kind,
                .model = model,
                .tool = tool,
                .action = action,
            });
            const parent_answer = evaluateRules(policy.rules, .{
                .agent_kind = parent_kind,
                .model = model,
                .tool = tool,
                .action = action,
            });
            if (child_answer.rank() <= parent_answer.rank()) continue;

            if (wantsDiagnostic(diag)) {
                var owned: Diagnostic = .{ .child_stronger_than_parent = .{
                    .kind = "",
                    .child_answer = child_answer,
                    .parent_kind = "",
                    .parent_answer = parent_answer,
                    .model = "",
                    .tool = "",
                    .action = "",
                } };
                errdefer owned.deinit(gpa);
                const names = &owned.child_stronger_than_parent;
                names.kind = try gpa.dupe(u8, agent.kind);
                names.parent_kind = try gpa.dupe(u8, parent_kind);
                names.model = try gpa.dupe(u8, model);
                names.tool = try gpa.dupe(u8, tool);
                names.action = try gpa.dupe(u8, action);
                _ = note(diag, owned);
            }
            return error.ChildStrongerThanParent;
        };
    }
}

pub const Walk = struct {
    models: u64,
    tools: u64,
    actions: u64,
    links: u64,
    /// The file's own count, never the sum with `defaults.rules.len`.
    rules: u64,
    longest_name: u64,
};

/// Saturates: the product of six numbers a file controls overflows a register.
pub fn checkWorkFitsBudget(walk: Walk, diag: ?*?Diagnostic) ParseError!void {
    const name_cost = @max(walk.longest_name, shortest_billed_name);
    const keys = walk.models *| walk.tools *| walk.actions *| walk.links;
    const rules_per_key = walk.rules +| @as(u64, defaults.rules.len);
    const reads = keys *| rules_per_key *| 2;
    const work = reads *| name_cost;
    if (work <= max_check_work) return;

    _ = note(diag, .{ .policy_too_complex = .{
        .reads = reads,
        .longest_name = walk.longest_name,
        .work = work,
        .rules = walk.rules,
        .models = walk.models,
        .tools = walk.tools,
        .actions = walk.actions,
        .links = walk.links,
    } });
    return error.PolicyTooComplex;
}

pub fn longestPattern(rules: []const Rule) usize {
    var longest: usize = 0;
    for (rules) |rule| {
        inline for (.{ "agent_kind", "model", "tool", "action" }) |field| {
            if (@field(rule, field)) |pattern| longest = @max(longest, pattern.len);
        }
    }
    return longest;
}

/// The shipped defaults must be sampled too, or a walk over the file's own
/// classes alone would miss what `evaluateRules` falls back to.
pub fn representatives(
    arena: std.mem.Allocator,
    rules: []const Rule,
    comptime field: []const u8,
) std.mem.Allocator.Error![]const []const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    try list.ensureTotalCapacity(arena, rules.len + defaults.rules.len + 1);
    list.appendAssumeCapacity(fresh_marker);

    try appendRepresentatives(arena, &list, rules, field);
    try appendRepresentatives(arena, &list, defaults.rules, field);
    return list.items;
}

pub fn appendRepresentatives(
    arena: std.mem.Allocator,
    list: *std.ArrayList([]const u8),
    rules: []const Rule,
    comptime field: []const u8,
) std.mem.Allocator.Error!void {
    for (rules) |rule| {
        const pattern = @field(rule, field) orelse continue;
        const name = if (classPrefix(pattern)) |prefix|
            try std.fmt.allocPrint(arena, "{s}.{s}", .{ prefix, fresh_marker })
        else
            pattern;
        if (holdsName(list.items, name)) continue;
        list.appendAssumeCapacity(name);
    }
}

pub const NameForMessage = struct {
    field: []const u8,
    name: []const u8,

    pub fn format(self: NameForMessage, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        if (std.mem.eql(u8, self.name, fresh_marker)) {
            return writer.print("any {s}", .{self.field});
        }
        try writer.print("the {s} ", .{self.field});
        for (self.name) |byte| try writer.writeByte(if (byte == 0) '*' else byte);
    }
};

pub fn repeatedSource(
    gpa: std.mem.Allocator,
    head: []const u8,
    item: []const u8,
    count: usize,
    tail: []const u8,
) ![:0]u8 {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    try out.appendSlice(gpa, head);
    for (0..count) |index| {
        var digits: [24]u8 = undefined;
        const number = try std.fmt.bufPrint(&digits, "{d}", .{index});
        for (item) |byte| {
            if (byte == '#') {
                try out.appendSlice(gpa, number);
            } else {
                try out.append(gpa, byte);
            }
        }
    }
    try out.appendSlice(gpa, tail);
    return out.toOwnedSliceSentinel(gpa, 0);
}

pub fn wideSource(gpa: std.mem.Allocator, rules: usize, name_bytes: usize) ![:0]u8 {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    try out.appendSlice(gpa, ".{ .policy = .{ .agents = .{ .{ .kind = \"p\" }, " ++
        ".{ .kind = \"c\", .parent = \"p\" } }, .rules = .{");
    for (0..rules) |index| {
        var digits: [24]u8 = undefined;
        const number = try std.fmt.bufPrint(&digits, "{d}", .{index});
        try out.appendSlice(gpa, " .{");
        inline for (.{ "model", "tool", "action" }) |field| {
            try out.appendSlice(gpa, " ." ++ field ++ " = \"");
            try out.appendNTimes(gpa, 'x', name_bytes - number.len);
            try out.appendSlice(gpa, number);
            try out.appendSlice(gpa, "\",");
        }
        try out.appendSlice(gpa, " .decision = .deny },");
    }
    try out.appendSlice(gpa, " } } }");
    return out.toOwnedSliceSentinel(gpa, 0);
}

pub fn mutableTableFunctionNames() []const []const u8 {
    comptime {
        var names: []const []const u8 = &.{};
        for (.{ Table, @This() }) |namespace| {
            for (@typeInfo(namespace).@"struct".decl_names) |decl| {
                const info = switch (@typeInfo(@TypeOf(@field(namespace, decl)))) {
                    .@"fn" => |function| function,
                    else => continue,
                };
                for (info.param_types) |param| {
                    const kind = param orelse continue;
                    const pointer = switch (@typeInfo(kind)) {
                        .pointer => |pointer| pointer,
                        else => continue,
                    };
                    if (pointer.child != Table or pointer.attrs.@"const") continue;
                    names = names ++ [_][]const u8{decl};
                }
            }
        }
        return names;
    }
}

test "the table cannot be changed after a session starts" {
    const gpa = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const project_root = try absoluteDirPath(&path_buffer, tmp.dir);

    const at_start = ".{ .policy = .{ .rules = .{ .{ .action = \"git.push\", .decision = .allow } } } }";
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = file_name, .data = at_start });

    const table = try Table.load(gpa, std.testing.io, project_root, null);
    defer Table.destroy(gpa, table);
    try std.testing.expectEqual(Decision.allow, table.evaluateKindAlone(testKey("main", "git.push")));

    const after_edit = ".{ .policy = .{ .rules = .{ .{ .action = \"git.push\", .decision = .deny } } } }";
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = file_name, .data = after_edit });

    try std.testing.expectEqual(Decision.allow, table.evaluateKindAlone(testKey("main", "git.push")));

    const next_session = try Table.load(gpa, std.testing.io, project_root, null);
    defer Table.destroy(gpa, next_session);
    try std.testing.expectEqual(Decision.deny, next_session.evaluateKindAlone(testKey("main", "git.push")));

    try std.testing.expectEqualSlices(u8, &hashSource(at_start), &table.sourceHash());
    try std.testing.expect(!std.mem.eql(u8, &hashSource(after_edit), &table.sourceHash()));

    try std.testing.expect(@typeInfo(@FieldType(Table, "policy")).pointer.attrs.@"const");
    inline for (.{ Table.parse, Table.load }) |constructor| {
        const returns = @typeInfo(@typeInfo(@TypeOf(constructor)).@"fn".return_type.?)
            .error_union.payload;
        try std.testing.expect(@typeInfo(returns).pointer.attrs.@"const");
        try std.testing.expectEqual(Table, @typeInfo(returns).pointer.child);
    }
    const mutable = comptime mutableTableFunctionNames();
    try std.testing.expectEqual(@as(usize, 0), mutable.len);
}

test "a policy of few rules and long names is refused" {
    const gpa = std.testing.allocator;

    const long = try wideSource(gpa, 72, 4600);
    defer gpa.free(long);
    try std.testing.expect(long.len > 900 * 1024);
    try std.testing.expect(long.len < max_file_bytes);
    try std.testing.expectError(error.PolicyTooComplex, Table.parse(gpa, long, null));

    const long_names = try wideSource(gpa, 27, 4600);
    defer gpa.free(long_names);
    try std.testing.expectError(error.PolicyTooComplex, Table.parse(gpa, long_names, null));

    const short_names = try wideSource(gpa, 27, 4);
    defer gpa.free(short_names);
    const table = try Table.parse(gpa, short_names, null);
    defer Table.destroy(gpa, table);

    var buffer: [4]u8 = undefined;
    const name = try wideName(&buffer, 11, 4);
    try std.testing.expectEqual(Decision.deny, table.evaluateKindAlone(.{
        .agent_kind = "c",
        .model = name,
        .tool = name,
        .action = name,
    }));
    try std.testing.expectEqual(Decision.ask, table.evaluateKindAlone(.{
        .agent_kind = "c",
        .model = name,
        .tool = name,
        .action = "no rule names this",
    }));
}

test "a policy with more rules or more agents than the reader accepts is refused" {
    const gpa = std.testing.allocator;

    const too_many_rules = try repeatedSource(
        gpa,
        ".{ .policy = .{ .rules = .{",
        " .{ .action = \"a#\", .decision = .deny },",
        max_rules + 1,
        " } } }",
    );
    defer gpa.free(too_many_rules);
    try std.testing.expectError(error.TooManyRules, Table.parse(gpa, too_many_rules, null));

    const at_the_rule_cap = try repeatedSource(
        gpa,
        ".{ .policy = .{ .rules = .{",
        " .{ .action = \"a#\", .decision = .deny },",
        max_rules,
        " } } }",
    );
    defer gpa.free(at_the_rule_cap);
    const table = try Table.parse(gpa, at_the_rule_cap, null);
    defer Table.destroy(gpa, table);
    try std.testing.expectEqual(Decision.deny, table.evaluateKindAlone(testKey("main", "a0")));

    const too_many_agents = try repeatedSource(
        gpa,
        ".{ .policy = .{ .agents = .{",
        " .{ .kind = \"k#\" },",
        max_agents + 1,
        " } } }",
    );
    defer gpa.free(too_many_agents);
    try std.testing.expectError(error.TooManyAgents, Table.parse(gpa, too_many_agents, null));
}

test "a policy that would make the read time check walk too far is refused" {
    const gpa = std.testing.allocator;

    const wide = try repeatedSource(
        gpa,
        ".{ .policy = .{ .agents = .{ .{ .kind = \"p\" }, .{ .kind = \"c\", .parent = \"p\" } }, .rules = .{",
        " .{ .model = \"m#\", .tool = \"t#\", .action = \"a#\", .decision = .deny },",
        max_rules,
        " } } }",
    );
    defer gpa.free(wide);
    try std.testing.expect(wide.len < 64 * 1024);
    try std.testing.expectError(error.PolicyTooComplex, Table.parse(gpa, wide, null));

    const narrow = try repeatedSource(
        gpa,
        ".{ .policy = .{ .agents = .{ .{ .kind = \"p\" }, .{ .kind = \"c\", .parent = \"p\" } }, .rules = .{",
        " .{ .action = \"a#\", .decision = .deny },",
        max_rules,
        " } } }",
    );
    defer gpa.free(narrow);
    const table = try Table.parse(gpa, narrow, null);
    defer Table.destroy(gpa, table);
    try std.testing.expectEqual(Decision.deny, table.evaluateKindAlone(testKey("c", "a7")));
}

test "the read time check counts the shipped defaults, and refuses what the file's own rules alone would not" {
    const gpa = std.testing.allocator;

    const source = try wideSource(gpa, 73, 64);
    defer gpa.free(source);

    var diag: ?Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);
    try std.testing.expectError(error.PolicyTooComplex, Table.parse(gpa, source, &diag));

    const walk = diag.?.policy_too_complex;
    try std.testing.expectEqual(@as(u64, 73), walk.rules);
    try std.testing.expectEqual(@as(u64, 64), walk.longest_name);

    const keys: u64 = 74 * 74 * (74 + @as(u64, defaults.rules.len));
    const rules_per_key: u64 = walk.rules + @as(u64, defaults.rules.len);
    try std.testing.expectEqual(keys * rules_per_key * 2, walk.reads);
    try std.testing.expectEqual(keys * rules_per_key * 2 * 64, walk.work);
}

test "the corrected budget still reads a table under it and still refuses one clearly over it" {
    const gpa = std.testing.allocator;

    var admitted: usize = 0;
    var count: usize = 1;
    while (count < max_rules) : (count += 1) {
        const source = try wideSource(gpa, count, 64);
        defer gpa.free(source);
        const table = Table.parse(gpa, source, null) catch |err| switch (err) {
            error.PolicyTooComplex => break,
            else => return err,
        };
        Table.destroy(gpa, table);
        admitted = count;
    }

    try std.testing.expect(admitted != 0);
    try std.testing.expect(count < max_rules);
    try std.testing.expectEqual(admitted + 1, count);

    try std.testing.expect(admitted >= 24);

    const clearly_over = try wideSource(gpa, max_rules, 64);
    defer gpa.free(clearly_over);
    try std.testing.expectError(error.PolicyTooComplex, Table.parse(gpa, clearly_over, null));
}

test "a given rule is read as <action>=<decision>, and every other shape is refused" {
    const rule = try parseGivenRule("net.fetch.*=allow");
    try std.testing.expectEqualStrings("net.fetch.*", rule.action.?);
    try std.testing.expectEqual(Decision.allow, rule.decision);
    try std.testing.expectEqual(@as(?[]const u8, null), rule.tool);

    try std.testing.expectEqual(Decision.agent_then_human, (try parseGivenRule("git.push=agent_then_human")).decision);

    try std.testing.expectError(error.NoEquals, parseGivenRule("git.push"));
    try std.testing.expectError(error.ActionEmpty, parseGivenRule("=allow"));
    try std.testing.expectError(error.DecisionUnknown, parseGivenRule("git.push=maybe"));
    try std.testing.expectError(error.ActionMalformed, parseGivenRule("net.*.fetch=allow"));
    try std.testing.expectError(error.ActionMalformed, parseGivenRule("*=allow"));
}

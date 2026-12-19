//! The signed bundle an organisation installs. A project can narrow what the
//! bundle allows and can never widen it.

const std = @import("std");
const chock_cost = @import("chock-cost");
const chock_policy = @import("chock-policy");
const chock_core = @import("chock-core");
const subagent = chock_core.subagent;

const tty = @import("../tty.zig");
const run = @import("../run.zig");
const Options = run.Options;
const StartError = run.StartError;
const start = run.start;

const testing = std.testing;

pub fn loadOrgBundle(
    arena: std.mem.Allocator,
    io: std.Io,
    data_dir: []const u8,
    options: Options,
) StartError!?*const chock_policy.org.Bundle {
    const named = options.org_bundle;

    if (named != null and options.parent_chain.len != 0) {
        tty.print(
            .err,
            "chock run: --org-bundle names a file for this session alone, and a subagent takes " ++
                "its org policy from the installation, the same file its parent read. Install " ++
                "the bundle instead of naming it.\n",
            .{},
        );
        return error.Reported;
    }

    const path = named orelse
        try std.fs.path.join(arena, &.{ data_dir, chock_policy.org.file_name });

    var diag: ?chock_policy.org.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);
    const bundle = chock_policy.org.load(arena, io, path, &diag) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NoBundleFile => {
            if (named) |asked| {
                tty.print(.err, "chock run: there is no org policy bundle at {s}.\n", .{asked});
                return error.Reported;
            }
            return null;
        },
        else => {
            if (diag) |*d| {
                tty.print(.err, "chock run: {f}\n", .{d});
            } else {
                tty.print(.err, "chock run: the org policy bundle at {s} could not be read: {t}\n", .{ path, err });
            }
            return error.Reported;
        },
    };

    const now_ms = std.Io.Timestamp.now(io, .real).toMilliseconds();

    if (named) |asked| try refuseUninstallableBundle(bundle, now_ms, asked);
    reportOrgBundle(bundle, now_ms);
    return bundle;
}

fn refuseUninstallableBundle(
    bundle: *const chock_policy.org.Bundle,
    now_ms: i64,
    path: []const u8,
) StartError!void {
    const why = chock_policy.org.refusalForInstall(bundle, now_ms) orelse return;
    tty.print(.err, "chock run: {s}\n", .{why});
    tty.print(.err, "  the bundle is {s}\n", .{path});
    return error.Reported;
}

pub fn reportOrgBundle(bundle: *const chock_policy.org.Bundle, now_ms: i64) void {
    if (bundle.subject.len != 0) {
        tty.print(.plain, "chock: org policy for {s}", .{bundle.subject});
        if (bundle.issuer.len != 0) tty.print(.plain, ", issued by {s}", .{bundle.issuer});
        tty.print(.plain, ", {d} rule{s}\n", .{
            bundle.rules.len,
            if (bundle.rules.len == 1) "" else "s",
        });
    }

    if (orgBudgetCeiling(bundle)) |ceiling| {
        tty.print(.plain, "chock: org policy budget ceiling {d} {s}\n", .{
            ceiling.max_cost,
            ceiling.currency,
        });
    }

    const stale_ms = bundle.expiredForMs(now_ms) orelse return;
    const days = daysIn(stale_ms);
    tty.print(
        .warn,
        "chock: this org policy bundle expired {d} day{s} ago. It still binds this session, " ++
            "because dropping it could only widen what the session may do. Ask whoever issued " ++
            "it for a current one.\n",
        .{ days, if (days == 1) "" else "s" },
    );
}

fn daysIn(span_ms: i64) i64 {
    return @divFloor(span_ms, std.time.ms_per_day);
}

pub fn orgBudgetCeiling(
    org_bundle: ?*const chock_policy.org.Bundle,
) ?chock_cost.budget.Budget {
    const bundle = org_bundle orelse return null;
    const ceiling = bundle.budget orelse return null;
    return .{
        .max_cost = ceiling.max_cost,
        .currency = if (ceiling.currency.len != 0)
            ceiling.currency
        else
            chock_cost.budget.default_currency,
    };
}

pub fn subagentsUnderOrg(
    from_file: chock_policy.subagents.Limits,
    org_bundle: ?*const chock_policy.org.Bundle,
) chock_policy.subagents.Limits {
    const bundle = org_bundle orelse return from_file;
    return chock_policy.subagents.underCeiling(from_file, bundle.subagents);
}

pub fn budgetUnderOrg(
    gpa: std.mem.Allocator,
    from_file: ?chock_cost.budget.Budget,
    options: Options,
    org_bundle: ?*const chock_policy.org.Bundle,
) StartError!?chock_cost.budget.Budget {
    const asked: ?chock_cost.budget.Budget = asked: {
        const slice = options.max_cost orelse break :asked from_file;
        const currency = if (options.currency.len != 0)
            options.currency
        else if (from_file) |file| file.currency else chock_cost.budget.default_currency;

        const file_cap = from_file orelse break :asked .{
            .max_cost = slice,
            .currency = currency,
        };
        if (!std.mem.eql(u8, file_cap.currency, currency)) {
            break :asked .{ .max_cost = slice, .currency = currency };
        }
        break :asked .{
            .max_cost = @min(file_cap.max_cost, slice),
            .currency = currency,
        };
    };

    var diag: ?chock_cost.budget.Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);
    return chock_cost.budget.underCeiling(
        asked,
        orgBudgetCeiling(org_bundle),
        &diag,
    ) catch {
        if (diag) |*d| {
            tty.print(.err, "chock run: {f}\n", .{d});
        } else {
            tty.print(
                .err,
                "chock run: the budget is above the ceiling this installation's org policy " ++
                    "bundle sets.\n",
                .{},
            );
        }
        return error.Reported;
    };
}

test "a budget ceiling is said out loud, whether or not the bundle names a subject" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const anonymous = try chock_policy.org.parse(arena, ".{ .budget = .{ .max_cost = 5.0 } }", null);
    reportOrgBundle(anonymous, 0);
    try testing.expect(std.mem.indexOf(u8, said.err(), "budget ceiling 5 USD") != null);

    said.clear();
    const no_ceiling = try chock_policy.org.parse(arena, ".{ .rules = .{} }", null);
    reportOrgBundle(no_ceiling, 0);
    try testing.expect(std.mem.indexOf(u8, said.err(), "budget ceiling") == null);
}

test "an org budget ceiling binds this session, and a project above it is refused out loud" {
    const gpa = testing.allocator;

    const capped: chock_policy.org.Bundle = .{ .budget = .{ .max_cost = 5.0, .currency = "USD" } };

    const modest = chock_cost.budget.Budget{ .max_cost = 2.5, .currency = "USD" };
    const kept = (try budgetUnderOrg(gpa, modest, .{}, &capped)).?;
    try testing.expectEqual(@as(f64, 2.5), kept.max_cost);
    try testing.expectEqualStrings("USD", kept.currency);

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const greedy = chock_cost.budget.Budget{ .max_cost = 50.0, .currency = "USD" };
    try testing.expectError(error.Reported, budgetUnderOrg(gpa, greedy, .{}, &capped));
    try testing.expect(std.mem.indexOf(u8, said.err(), "50 USD") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "5 USD") != null);
    try testing.expectEqualStrings("", said.out());
}

test "an org bundle with no ceiling leaves a project alone, and one with a ceiling caps a project that wrote none" {
    const gpa = testing.allocator;

    const rules_only: chock_policy.org.Bundle = .{};
    const own = chock_cost.budget.Budget{ .max_cost = 50.0, .currency = "USD" };
    const untouched = (try budgetUnderOrg(gpa, own, .{}, &rules_only)).?;
    try testing.expectEqual(@as(f64, 50.0), untouched.max_cost);

    const no_bundle = (try budgetUnderOrg(gpa, own, .{}, null)).?;
    try testing.expectEqual(@as(f64, 50.0), no_bundle.max_cost);

    const capped: chock_policy.org.Bundle = .{ .budget = .{ .max_cost = 5.0, .currency = "USD" } };
    const from_org = (try budgetUnderOrg(gpa, null, .{}, &capped)).?;
    try testing.expectEqual(@as(f64, 5.0), from_org.max_cost);
    try testing.expectEqualStrings("USD", from_org.currency);

    try testing.expectEqual(
        @as(?chock_cost.budget.Budget, null),
        try budgetUnderOrg(gpa, null, .{}, &rules_only),
    );
}

test "the org ceiling is folded after the parent slice, so no source of a budget goes around it" {
    const gpa = testing.allocator;
    const capped: chock_policy.org.Bundle = .{ .budget = .{ .max_cost = 5.0, .currency = "USD" } };

    const sliced = (try budgetUnderOrg(gpa, .{ .max_cost = 5.0, .currency = "USD" }, .{
        .max_cost = 1.25,
    }, &capped)).?;
    try testing.expectEqual(@as(f64, 1.25), sliced.max_cost);

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    try testing.expectError(error.Reported, budgetUnderOrg(gpa, null, .{
        .max_cost = 900.0,
        .currency = "JPY",
    }, &capped));
    try testing.expect(std.mem.indexOf(u8, said.err(), "JPY") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "USD") != null);
}

test "a ceiling that names no currency is USD, the same default a project gets" {
    const plain: chock_policy.org.Bundle = .{ .budget = .{ .max_cost = 5.0 } };
    const ceiling = orgBudgetCeiling(&plain).?;
    try testing.expectEqual(@as(f64, 5.0), ceiling.max_cost);
    try testing.expectEqualStrings(chock_cost.budget.default_currency, ceiling.currency);

    const yen: chock_policy.org.Bundle = .{ .budget = .{ .max_cost = 900.0, .currency = "JPY" } };
    try testing.expectEqualStrings("JPY", orgBudgetCeiling(&yen).?.currency);

    try testing.expectEqual(@as(?chock_cost.budget.Budget, null), orgBudgetCeiling(null));
    const rules_only: chock_policy.org.Bundle = .{};
    try testing.expectEqual(@as(?chock_cost.budget.Budget, null), orgBudgetCeiling(&rules_only));
}

test "a budget slice narrows what chock.zon allows and can never widen it" {
    const gpa = testing.allocator;
    const file_cap = chock_cost.budget.Budget{ .max_cost = 5.0, .currency = "USD" };

    try testing.expectEqual(@as(f64, 5.0), (try budgetUnderOrg(gpa, file_cap, .{}, null)).?.max_cost);

    try testing.expectEqual(
        @as(f64, 1.25),
        (try budgetUnderOrg(gpa, file_cap, .{ .max_cost = 1.25 }, null)).?.max_cost,
    );

    try testing.expectEqual(
        @as(f64, 5.0),
        (try budgetUnderOrg(gpa, file_cap, .{ .max_cost = 500.0 }, null)).?.max_cost,
    );

    const sliced = (try budgetUnderOrg(gpa, null, .{ .max_cost = 1.25 }, null)).?;
    try testing.expectEqual(@as(f64, 1.25), sliced.max_cost);
    try testing.expectEqualStrings("USD", sliced.currency);

    const in_yen = (try budgetUnderOrg(gpa, file_cap, .{
        .max_cost = 900.0,
        .currency = "JPY",
    }, null)).?;
    try testing.expectEqual(@as(f64, 900.0), in_yen.max_cost);
    try testing.expectEqualStrings("JPY", in_yen.currency);

    try testing.expectEqual(
        @as(?chock_cost.budget.Budget, null),
        try budgetUnderOrg(gpa, null, .{}, null),
    );
}

pub fn writeBundle(gpa: std.mem.Allocator, dir: std.Io.Dir, name: []const u8, source: []const u8) ![]u8 {
    const io = testing.io;
    try dir.writeFile(io, .{ .sub_path = name, .data = source });
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const written = try dir.realPath(io, &buffer);
    return std.fs.path.join(gpa, &.{ buffer[0..written], name });
}

test "an installation with no org bundle reads no layer above the project and says nothing" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const written = try tmp.dir.realPath(testing.io, &buffer);
    const data_dir = buffer[0..written];

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const none = try loadOrgBundle(arena, testing.io, data_dir, .{});
    try testing.expectEqual(@as(?*const chock_policy.org.Bundle, null), none);
    try testing.expectEqualStrings("", said.err());
    try testing.expectEqualStrings("", said.out());

    const org_rules: []const chock_policy.table.Rule = if (none) |b| b.rules else &.{};
    try testing.expectEqual(@as(usize, 0), org_rules.len);
    const source = ".{ .policy = .{ .rules = .{ .{ .action = \"git.push\", .decision = .allow } } } }";
    const under = try chock_policy.table.Table.parseUnder(arena, source, org_rules, null);
    const plain = try chock_policy.table.Table.parse(arena, source, null);
    const key = chock_policy.table.Key{
        .agent_kind = "main",
        .model = "local",
        .tool = "request_action",
        .action = "git.push",
    };
    try testing.expectEqual(
        plain.evaluateChain(&.{"main"}, key, null),
        under.evaluateChain(&.{"main"}, key, null),
    );
    try testing.expectEqual(
        chock_policy.table.Decision.allow,
        under.evaluateChain(&.{"main"}, key, null),
    );
}

test "a bundle the caller named and Chock cannot find is a fault, and a broken one names why" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const written = try tmp.dir.realPath(testing.io, &buffer);
    const data_dir = buffer[0..written];

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const missing = try std.fs.path.join(arena, &.{ data_dir, "not-here.zon" });
    try testing.expectError(
        error.Reported,
        loadOrgBundle(arena, testing.io, data_dir, .{ .org_bundle = missing }),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "no org policy bundle") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), missing) != null);

    said.clear();
    const broken = try writeBundle(arena, tmp.dir, "broken.zon", ".{ .rules = ");
    try testing.expectError(
        error.Reported,
        loadOrgBundle(arena, testing.io, data_dir, .{ .org_bundle = broken }),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "not valid") != null);

    said.clear();
    const newer = try writeBundle(arena, tmp.dir, "newer.zon", ".{ .version = 99, .rules = .{} }");
    try testing.expectError(
        error.Reported,
        loadOrgBundle(arena, testing.io, data_dir, .{ .org_bundle = newer }),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "version 99") != null);

    said.clear();
    const good = try writeBundle(
        arena,
        tmp.dir,
        "good.zon",
        ".{ .subject = \"ross@example.org\", .rules = .{ .{ .action = \"git.push\", .decision = .deny } } }",
    );
    const bundle = try loadOrgBundle(arena, testing.io, data_dir, .{ .org_bundle = good });
    try testing.expectEqualStrings("ross@example.org", bundle.?.subject);
    try testing.expectEqual(@as(usize, 1), bundle.?.rules.len);
    try testing.expect(std.mem.indexOf(u8, said.err(), "org policy for ross@example.org") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "could not") == null);

    said.clear();
    try testing.expectError(error.Reported, loadOrgBundle(arena, testing.io, data_dir, .{
        .org_bundle = good,
        .parent_chain = &.{.{ .agent_kind = "main", .reason = "" }},
    }));
    try testing.expect(std.mem.indexOf(u8, said.err(), "subagent takes") != null);

    said.clear();
    try tmp.dir.writeFile(testing.io, .{
        .sub_path = chock_policy.org.file_name,
        .data = ".{ .subject = \"ross@example.org\", .rules = .{} }",
    });
    const asChild = try loadOrgBundle(arena, testing.io, data_dir, .{
        .parent_chain = &.{.{ .agent_kind = "main", .reason = "" }},
    });
    try testing.expectEqualStrings("ross@example.org", asChild.?.subject);
}

test "an installed bundle that expired still binds, and the session is told how stale it is" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const source =
        \\.{
        \\    .subject = "ross@example.org",
        \\    .issuer = "example.org",
        \\    .expires_ms = 5000,
        \\    .rules = .{ .{ .action = "provider.public.*", .decision = .deny } },
        \\}
    ;
    const bundle = try chock_policy.org.parse(arena, source, null);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const three_days_later: i64 = 5000 + 3 * std.time.ms_per_day + 1;
    reportOrgBundle(bundle, three_days_later);
    try testing.expect(std.mem.indexOf(u8, said.err(), "org policy for ross@example.org") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "issued by example.org") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "expired 3 days ago") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "still binds") != null);

    said.clear();
    reportOrgBundle(bundle, 5000 + std.time.ms_per_day);
    try testing.expect(std.mem.indexOf(u8, said.err(), "expired 1 day ago") != null);

    said.clear();
    reportOrgBundle(bundle, 4000);
    try testing.expect(std.mem.indexOf(u8, said.err(), "expired") == null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "org policy for ross@example.org") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "1 rule") != null);

    const under = try chock_policy.table.Table.parseUnder(arena, ".{}", bundle.rules, null);
    const rows = try chock_policy.access.rowsFor("public", "gpt-5");
    try testing.expectEqual(chock_policy.table.Decision.deny, chock_policy.access.ceiling(under, .{
        .chain = &.{"main"},
        .agent_kind = "main",
        .model_alias = "public",
    }, &rows, null));

    said.clear();
    try testing.expectError(
        error.Reported,
        refuseUninstallableBundle(bundle, three_days_later, "/somewhere/org-policy.zon"),
    );
    try testing.expect(std.mem.indexOf(u8, said.err(), "expired before it was given") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "/somewhere/org-policy.zon") != null);
    said.clear();
    try refuseUninstallableBundle(bundle, 4000, "/somewhere/org-policy.zon");
    try testing.expectEqualStrings("", said.err());
}

test "an org subagent ceiling binds this session, and it is the session's own limits that carry it" {
    const capped: chock_policy.org.Bundle = .{ .subagents = .{ .max_depth = 3, .max_width = 2 } };
    const greedy = chock_policy.subagents.Limits{ .max_depth = 9, .max_width = 9 };

    const held = subagentsUnderOrg(greedy, &capped);
    try testing.expectEqual(@as(u16, 3), held.max_depth);
    try testing.expectEqual(@as(u16, 2), held.max_width);
    try testing.expect(held.depth_from_org);
    try testing.expect(held.width_from_org);

    const rules_only: chock_policy.org.Bundle = .{};
    const untouched = subagentsUnderOrg(greedy, &rules_only);
    try testing.expectEqual(@as(u16, 9), untouched.max_depth);
    try testing.expect(!untouched.depth_from_org);

    const unmanaged = subagentsUnderOrg(greedy, null);
    try testing.expectEqual(@as(u16, 9), unmanaged.max_depth);
    try testing.expectEqual(@as(u16, 9), unmanaged.max_width);
}

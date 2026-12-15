//! The credentials this session keeps out of its own log. Every credential the
//! configuration holds is in the set, and not only the one in use.

const std = @import("std");
const chock_auth = @import("chock-auth");
const chock_core = @import("chock-core");
const chock_policy = @import("chock-policy");

const tty = @import("../tty.zig");
const run = @import("../run.zig");
const StartError = run.StartError;
const start = run.start;

const testing = std.testing;

pub fn redactionFor(
    arena: std.mem.Allocator,
    instance_name: []const u8,
    token: []const u8,
    instances: []const chock_auth.config.Instance,
    search_key: ?[]const u8,
    session_slots: usize,
) std.mem.Allocator.Error!chock_core.redact.Policy {
    const Named = struct { name: []const u8, value: []const u8 };

    var named: std.ArrayList(Named) = .empty;
    if (token.len != 0) try named.append(arena, .{ .name = instance_name, .value = token });

    if (search_key) |key_value| {
        if (key_value.len != 0) try named.append(arena, .{ .name = "the search engine", .value = key_value });
    }

    for (instances) |one| {
        const inline_token = switch (one.credential) {
            .token => |value| value,
            .token_file, .absent => continue,
        };
        if (inline_token.len == 0) continue;
        var already = false;
        for (named.items) |seen| {
            if (std.mem.eql(u8, seen.value, inline_token)) already = true;
        }
        if (already) continue;
        try named.append(arena, .{ .name = one.name, .value = inline_token });
    }

    const reserved = 2 * session_slots + tool_secret_slots + 1;
    const secrets = try arena.alloc(chock_core.redact.Secret, named.items.len + reserved);
    for (named.items, secrets[0..named.items.len]) |one, *slot| {
        slot.* = .{ .value = one.value, .source = .credential };
    }
    for (secrets[named.items.len..]) |*slot| slot.* = .{ .value = "", .source = .credential };

    for (named.items) |one| warnIfTooShort("credential", one.name, one.value);

    return .{ .secrets = secrets };
}

/// Says that a value went into a redaction slot that will never match it. The
/// redactor skips anything under `min_secret_bytes`, because a value that short
/// appears inside ordinary words. Every caller that fills a slot says this, or
/// the session keeps a secret it does not hide.
pub fn warnIfTooShort(what: []const u8, name: []const u8, value: []const u8) void {
    if (value.len == 0 or value.len >= chock_core.redact.min_secret_bytes) return;
    tty.print(
        .warn,
        "chock run: the {s} for {s} is shorter than {d} bytes. It is not kept out of " ++
            "this session's log, and it is not kept out of what this session sends to the " ++
            "provider. A value that short appears inside ordinary words, so matching it would " ++
            "replace half of every request.\n",
        .{ what, name, chock_core.redact.min_secret_bytes },
    );
}

pub const tool_secret_slots: usize = 8;

/// The tool region holds one slot for each name the secrets block can grant
/// beside the fixed few, because a session keeps every value it gave out.
pub fn toolSecretSlots(policy: chock_core.redact.Policy, count: usize) []chock_core.redact.Secret {
    const size = count + tool_secret_slots;
    const total = policy.secrets.len;
    if (total < size + 1) return &.{};
    return @constCast(policy.secrets)[total - size - 1 .. total - 1];
}

pub fn sessionSecretSlots(policy: chock_core.redact.Policy, count: usize) []chock_core.redact.Secret {
    const reserved = 2 * count + tool_secret_slots + 1;
    if (count == 0 or policy.secrets.len < reserved) return &.{};
    const first = policy.secrets.len - reserved;
    return @constCast(policy.secrets)[first .. first + count];
}

pub fn brokerRedaction(
    arena: std.mem.Allocator,
    policy: chock_core.redact.Policy,
) std.mem.Allocator.Error![]const []const u8 {
    var values: std.ArrayList([]const u8) = .empty;
    for (policy.secrets) |secret| {
        if (secret.value.len < chock_core.redact.min_secret_bytes) continue;
        try values.append(arena, secret.value);
    }
    return values.toOwnedSlice(arena);
}

pub fn resolveSecrets(
    arena: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
) StartError!chock_policy.secrets.Block {
    var diag: ?chock_policy.secrets.Diagnostic = null;
    defer if (diag) |*d| d.deinit(arena);

    return chock_policy.secrets.load(arena, io, project_root, &diag) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (diag) |*d| {
            tty.print(.err, "chock run: the secrets block could not be read: {f}\n", .{d});
        } else {
            tty.print(.err, "chock run: the secrets block could not be read: {t}\n", .{err});
        }
        return error.Reported;
    };
}

pub fn refuseProviderSecrets(
    gpa: std.mem.Allocator,
    io: std.Io,
    store: chock_auth.store.Store,
    block: chock_policy.secrets.Block,
) StartError!void {
    for (block.entries) |entry| {
        var diag: ?chock_auth.store.Diagnostic = null;
        defer if (diag) |*d| d.deinit(gpa);
        const refused = store.holdsProviderLogin(gpa, io, entry.name, &diag) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            if (diag) |*d| {
                tty.print(.err, "chock run: the credential store could not be checked for the secret \"{s}\": {f}\n", .{ entry.name, d });
            } else {
                tty.print(.err, "chock run: the credential store could not be checked for the secret \"{s}\": {t}\n", .{ entry.name, err });
            }
            return error.Reported;
        };
        if (refused or chock_auth.store.nameIsReserved(entry.name)) {
            tty.print(
                .err,
                "chock run: the secrets block names \"{s}\", which is a provider login. " ++
                    "Store the secret under another name and name that one.\n",
                .{entry.name},
            );
            return error.Reported;
        }
    }
}

test "this session's own credential is what the redactor is given" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const token = "sk-not-a-real-key-0123456789";
    const policy = try redactionFor(arena, "hub", token, &.{}, null, 0);

    try testing.expectEqual(@as(usize, 1 + 1 + tool_secret_slots), policy.secrets.len);
    try testing.expectEqualStrings(token, policy.secrets[0].value);
    try testing.expectEqualStrings("", policy.secrets[policy.secrets.len - 1].value);
    try testing.expectEqual(chock_core.redact.Source.credential, policy.secrets[0].source);
    try testing.expect(!policy.isEmpty());
    try testing.expectEqual(@as(usize, 0), policy.tooShort());
    try testing.expect(!policy.heuristics);

    try testing.expectEqualStrings("", said.err());
    try testing.expectEqualStrings("", said.out());
}

test "a tool call's secrets have somewhere to be kept out of the log" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const policy = try redactionFor(arena, "hub", "sk-not-a-real-key-0123456789", &.{}, null, 0);

    try testing.expectEqual(@as(usize, 1 + 1 + tool_secret_slots), policy.secrets.len);

    const slots = toolSecretSlots(policy, 0);
    try testing.expectEqual(tool_secret_slots, slots.len);

    for (slots) |slot| try testing.expectEqualStrings("", slot.value);
    try testing.expectEqual(@as(usize, 0), policy.tooShort());

    const git_slot = &policy.secrets[policy.secrets.len - 1];
    for (slots) |*slot| try testing.expect(slot != git_slot);

    slots[0].value = "tool-secret-not-a-real-one";
    const cleaned = try chock_core.redact.text(
        arena,
        policy,
        "the token is tool-secret-not-a-real-one here",
    );
    try testing.expect(std.mem.indexOf(u8, cleaned, "tool-secret-not-a-real-one") == null);
}

test "the search key is kept out of the log beside the provider credential" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const token = "sk-not-a-real-key-0123456789";
    const search_key = "BSA-not-a-real-search-key-0123";
    const policy = try redactionFor(arena, "hub", token, &.{}, search_key, 0);

    try testing.expectEqual(@as(usize, 2 + 1 + tool_secret_slots), policy.secrets.len);
    try testing.expectEqualStrings(token, policy.secrets[0].value);
    try testing.expectEqualStrings(search_key, policy.secrets[1].value);

    const values = try brokerRedaction(arena, policy);
    var carried = false;
    for (values) |one| {
        if (std.mem.eql(u8, one, search_key)) carried = true;
    }
    try testing.expect(carried);

    try testing.expectEqualStrings("", said.err());
}

test "a credential nobody could match is skipped and said out loud, and an absent one is silent" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const short = "abc";
    const policy = try redactionFor(arena, "hub", short, &.{}, null, 0);
    try testing.expectEqual(@as(usize, 1), policy.tooShort());
    try testing.expect(policy.isEmpty());

    const warned = said.err();
    try testing.expect(std.mem.indexOf(u8, warned, "hub") != null);
    try testing.expect(std.mem.indexOf(u8, warned, "not kept out") != null);
    try testing.expect(std.mem.indexOf(u8, warned, short) == null);

    said.clear();
    const none = try redactionFor(arena, "local", "", &.{}, null, 0);
    try testing.expectEqual(@as(usize, 0 + 1 + tool_secret_slots), none.secrets.len);
    try testing.expectEqualStrings("", none.secrets[0].value);
    try testing.expectEqual(@as(usize, 0), none.tooShort());
    try testing.expect(none.isEmpty());
    try testing.expectEqualStrings("", said.err());
}

test "no line this file writes about redaction can hold a credential" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    for ([_][]const u8{ "Zqx", "ZqxJv", "ZqxJvWk42", &repeated("Zqx", 70) }) |token| {
        said.clear();
        const others = [_]chock_auth.config.Instance{.{
            .name = "second",
            .kind = .anthropic,
            .base_url = "https://example.invalid",
            .credential = .{ .token = token },
            .context_tokens = null,
            .capabilities = .{},
        }};
        _ = try redactionFor(arena, "hub", token, &others, null, 0);
        try testing.expect(std.mem.indexOf(u8, said.err(), token) == null);
        try testing.expect(std.mem.indexOf(u8, said.out(), token) == null);
    }
}

test "every credential the configuration holds is in the set, and not only the one in use" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const in_use = "sk-in-use-00000000000000";
    const idle = "sk-idle-1111111111111111";

    const instances = [_]chock_auth.config.Instance{
        .{
            .name = "hub",
            .kind = .anthropic,
            .base_url = "https://example.invalid",
            .credential = .{ .token = in_use },
            .context_tokens = null,
            .capabilities = .{},
        },
        .{
            .name = "spare",
            .kind = .anthropic,
            .base_url = "https://example.invalid",
            .credential = .{ .token = idle },
            .context_tokens = null,
            .capabilities = .{},
        },
        .{
            .name = "by-path",
            .kind = .anthropic,
            .base_url = "https://example.invalid",
            .credential = .{ .token_file = "/run/secrets/spare" },
            .context_tokens = null,
            .capabilities = .{},
        },
        .{
            .name = "local",
            .kind = .openai_compat,
            .base_url = "http://127.0.0.1:5000/v1",
            .credential = .absent,
            .context_tokens = null,
            .capabilities = .{},
        },
    };

    const policy = try redactionFor(arena, "hub", in_use, &instances, null, 0);
    try testing.expectEqual(@as(usize, 2 + 1 + tool_secret_slots), policy.secrets.len);
    try testing.expectEqualStrings("", policy.secrets[policy.secrets.len - 1].value);

    var saw_in_use = false;
    var saw_idle = false;
    for (policy.secrets) |secret| {
        try testing.expectEqual(chock_core.redact.Source.credential, secret.source);
        if (std.mem.eql(u8, secret.value, in_use)) saw_in_use = true;
        if (std.mem.eql(u8, secret.value, idle)) saw_idle = true;
    }
    try testing.expect(saw_in_use);
    try testing.expect(saw_idle);

    try testing.expectEqualStrings("", said.err());
}

test "a short credential on another provider is named, and the good one still works" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const good = "sk-in-use-00000000000000";
    const tiny = "abc";

    const instances = [_]chock_auth.config.Instance{.{
        .name = "spare",
        .kind = .anthropic,
        .base_url = "https://example.invalid",
        .credential = .{ .token = tiny },
        .context_tokens = null,
        .capabilities = .{},
    }};

    const policy = try redactionFor(arena, "hub", good, &instances, null, 0);
    try testing.expectEqual(@as(usize, 1), policy.tooShort());
    try testing.expect(!policy.isEmpty());

    const warned = said.err();
    try testing.expect(std.mem.indexOf(u8, warned, "spare") != null);
    try testing.expect(std.mem.indexOf(u8, warned, "not kept out of this session's log") != null);
    try testing.expect(std.mem.indexOf(u8, warned, "hub") == null);
    try testing.expect(std.mem.indexOf(u8, warned, good) == null);
}

test "the broker is given the same values, without the ones nobody can match" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const good = "sk-in-use-00000000000000";
    const tiny = "abc";

    const instances = [_]chock_auth.config.Instance{.{
        .name = "spare",
        .kind = .anthropic,
        .base_url = "https://example.invalid",
        .credential = .{ .token = tiny },
        .context_tokens = null,
        .capabilities = .{},
    }};

    const policy = try redactionFor(arena, "hub", good, &instances, null, 0);
    const values = try brokerRedaction(arena, policy);

    try testing.expectEqual(@as(usize, 1), values.len);
    try testing.expect(std.mem.eql(u8, values[0], good));
    for (values) |value| try testing.expect(!std.mem.eql(u8, value, tiny));
    try testing.expect(std.mem.indexOf(u8, said.err(), "spare") != null);

    const empty = try brokerRedaction(arena, .{});
    try testing.expectEqual(@as(usize, 0), empty.len);
}

test "a session long secret has a slot of its own, apart from a call's and from git's" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var said: tty.Capture = undefined;
    said.start(testing.io, gpa);
    defer said.stop(testing.io);

    const entries: usize = 3;
    const policy = try redactionFor(arena, "hub", "sk-not-a-real-key-0123456789", &.{}, null, entries);

    try testing.expectEqual(@as(usize, 1 + 2 * entries + tool_secret_slots + 1), policy.secrets.len);

    const session = sessionSecretSlots(policy, entries);
    const per_call = toolSecretSlots(policy, entries);
    const git_slot = &policy.secrets[policy.secrets.len - 1];

    try testing.expectEqual(entries, session.len);
    try testing.expectEqual(entries + tool_secret_slots, per_call.len);

    for (session) |*one| {
        try testing.expect(one != git_slot);
        for (per_call) |*other| try testing.expect(one != other);
    }
    for (per_call) |*one| try testing.expect(one != git_slot);

    try testing.expectEqualStrings("sk-not-a-real-key-0123456789", policy.secrets[0].value);
    try testing.expect(&policy.secrets[0] != &session[0]);

    const none = try redactionFor(arena, "hub", "sk-not-a-real-key-0123456789", &.{}, null, 0);
    try testing.expectEqual(@as(usize, 0), sessionSecretSlots(none, 0).len);
    try testing.expectEqual(tool_secret_slots, toolSecretSlots(none, 0).len);

    try testing.expectEqualStrings("", said.err());
}

/// `piece` laid end to end `times` over, at comptime.
///
/// Zig 0.17 took the `**` operator away and `@splat` fills an array with ONE
/// element, so a repeated phrase has no operator of its own any more.
pub fn repeated(comptime piece: []const u8, comptime times: usize) [piece.len * times]u8 {
    var out: [piece.len * times]u8 = undefined;
    for (0..times) |i| @memcpy(out[i * piece.len ..][0..piece.len], piece);
    return out;
}

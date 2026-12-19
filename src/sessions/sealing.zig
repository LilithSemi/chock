//! Sealing a session's log with a card. The signature covers the chain head, so
//! a sealed log cannot be edited without the seal saying so.

const std = @import("std");
const chock_auth = @import("chock-auth");
const chock_policy = @import("chock-policy");
const chock_proto = @import("chock-proto");
const oauth = @import("oauth-core");
const pcsc = @import("pcsc");
const event = chock_proto.event;
const state = chock_proto.state;
const chain = chock_proto.chain;
const seal = pcsc.seal;
const sidecar = pcsc.sidecar;

const approval = @import("../approval.zig");
const audit_sink = @import("../audit_sink.zig");
const directory_help = @import("../directory_help.zig");
const trust = @import("../trust.zig");
const tty = @import("../tty.zig");
const Exit = @import("../exit.zig").Exit;
const sessions_cmd = @import("../sessions.zig");
const eventWord = sessions_cmd.eventWord;
const fingerprintOf = sessions_cmd.fingerprintOf;
const log_suffix = sessions_cmd.log_suffix;
const pinsFor = sessions_cmd.pinsFor;
const pinsPath = sessions_cmd.pinsPath;
const scratchDir = sessions_cmd.scratchDir;
const sealPathIn = sessions_cmd.sealPathIn;
const test_seal_seed = sessions_cmd.test_seal_seed;
const sessions_listing = @import("listing.zig");
const Session = sessions_listing.Session;
const fold = sessions_listing.fold;
const levelRank = sessions_listing.levelRank;
const levelText = sessions_listing.levelText;
const list = sessions_listing.list;
const logPathIn = sessions_listing.logPathIn;
const pinKey = sessions_listing.pinKey;

const testing = std.testing;
const sessions_testing = @import("testing.zig");
const makeCountedLog = sessions_testing.makeCountedLog;

pub const Choice = struct {
    signer: seal.Signer,
    level: seal.Level,
    card: pcsc.attempt.Outcome,
    reader: []const u8 = "",
    detail: []const u8 = "",
    pin_bytes: ?usize = null,
    tries: ?pcsc.piv.Tries = null,
    require_card: bool = false,

    pub fn fallback(self: Choice) Fallback {
        return .{
            .found = self.card,
            .require_card = self.require_card,
            .tries = self.tries,
            .pin_bytes = self.pin_bytes,
            .detail = self.detail,
        };
    }
};

/// What a sealed log needs to reach a platform that already holds it.
pub const SealShipping = struct {
    gpa: std.mem.Allocator,
    data_dir: []const u8,
    secrets: chock_auth.store.Secrets,
    env: *const std.process.Environ.Map,
    where: audit_sink.Where,
    /// Holds the slices `where` points into.
    index: chock_auth.platform.Logins,

    pub fn deinit(self: *SealShipping) void {
        self.index.deinit();
    }
};

/// Where this installation ships its logs, so a seal lands beside the copy the
/// platform holds. The org policy's own platform comes first, because an
/// installation that was given one ships there whatever a configuration says.
pub fn sealShipping(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    data_dir: []const u8,
    config_dir: []const u8,
    secrets: chock_auth.store.Secrets,
) ?SealShipping {
    var index = chock_auth.platform.read(gpa, io, data_dir, null) catch return null;
    var kept = false;
    defer if (!kept) index.deinit();

    const where = issuerShipping(arena, io, data_dir, &index) orelse
        configShipping(arena, io, config_dir, &index) orelse
        return null;

    kept = true;
    return .{
        .gpa = gpa,
        .data_dir = data_dir,
        .secrets = secrets,
        .env = env,
        .where = where,
        .index = index,
    };
}

pub fn issuerShipping(
    arena: std.mem.Allocator,
    io: std.Io,
    data_dir: []const u8,
    index: *const chock_auth.platform.Logins,
) ?audit_sink.Where {
    const path = std.fs.path.join(arena, &.{ data_dir, chock_policy.org.file_name }) catch return null;
    const bundle = chock_policy.org.load(arena, io, path, null) catch return null;
    for (bundle.sinks) |one| {
        if (one.kind != .issuer) continue;
        return audit_sink.whereForIssuer(index, bundle.issuer);
    }
    return null;
}

pub fn configShipping(
    arena: std.mem.Allocator,
    io: std.Io,
    config_dir: []const u8,
    index: *const chock_auth.platform.Logins,
) ?audit_sink.Where {
    const config = chock_auth.config.load(arena, io, config_dir, null) catch return null;
    const url = config.audit_sink orelse return null;
    audit_sink.checkUrl(url) catch return null;
    return audit_sink.whereOnPlatform(index, url);
}

/// Puts the seal beside the copy the platform holds. A failure is said and
/// leaves the seal on this machine, which is where a verifier reads it anyway.
pub fn sendSeal(
    io: std.Io,
    shipping: SealShipping,
    id: []const u8,
    record: []const u8,
) void {
    audit_sink.checkSession(id) catch return;

    var tokens: audit_sink.LoginTokens = .{
        .gpa = shipping.gpa,
        .secrets = shipping.secrets,
        .data_dir = shipping.data_dir,
        .transport = undefined,
        .org = shipping.where.org,
    };
    var renewal: oauth.ZurlTransport = .init(io);
    renewal.ca = trust.fromEnv(shipping.env);
    tokens.transport = renewal.transport();
    defer tokens.close();

    var platform: audit_sink.Platform = .{
        .gpa = shipping.gpa,
        .base = shipping.where.url,
        .session = id,
        .ca = trust.ownFromEnv(shipping.env),
    };
    defer platform.close();

    var http: chock_proto.ship.Http = .{
        .gpa = shipping.gpa,
        .transport = platform.transport(),
        .tokens = tokens.source(),
    };
    defer http.deinit();

    const held = http.heldBytes(io) catch |err| {
        tty.print(
            .warn,
            "{s}  {s} could not say what it holds of this session ({s}), so the seal is only on this machine\n",
            .{ id, shipping.where.url, @errorName(err) },
        );
        return;
    } orelse return;
    _ = held;

    const answer = http.sendSeal(io, record) catch |err| {
        tty.print(
            .warn,
            "{s}  the seal did not reach {s} ({s}), so it is only on this machine\n",
            .{ id, shipping.where.url, @errorName(err) },
        );
        return;
    };
    switch (answer) {
        .delivered => tty.detail("{s}  the seal is at {s} as well\n", .{ id, shipping.where.url }),
        .refused => |why| tty.print(
            .warn,
            "{s}  {s} did not take the seal ({s}), so it is only on this machine\n",
            .{ id, shipping.where.url, why },
        ),
    }
}

pub fn sealSessions(
    arena: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    pins: []const u8,
    project_root: []const u8,
    id: []const u8,
    choice: Choice,
    shipping: ?SealShipping,
) !u8 {
    if (try sealRefusal(arena, choice.fallback())) |why| {
        tty.print(.err, "{s}", .{why});
        return Exit.faulted.code();
    }

    const signer = choice.signer;
    const level = choice.level;
    const sessions = if (id.len == 0)
        try list(arena, io, dir)
    else one: {
        const one = try fold(arena, io, dir, id) orelse {
            tty.print(.err, "chock sessions seal: this project has no session {s} ({s})\n", .{ id, dir });
            return Exit.usage.code();
        };
        const only = try arena.alloc(Session, 1);
        only[0] = one;
        break :one only;
    };

    if (sessions.len == 0) {
        tty.print(.plain, "chock sessions seal: this project has no sessions ({s})\n", .{dir});
        return Exit.finished.code();
    }

    tty.detail("{s}\n{s}\n\n", .{ project_root, dir });

    var refused: usize = 0;
    for (sessions, 0..) |one, index| {
        if (!one.readable) {
            tty.out(.warn, "{s}  this log could not be read at all, so there is nothing to sign\n", .{one.id});
            refused += 1;
            continue;
        }
        if (one.live == .live) {
            tty.out(
                .warn,
                "{s}  this session is running now, so its head moves with the next event; not sealed\n",
                .{one.id},
            );
            refused += 1;
            continue;
        }

        var held = seal.Held{};
        const written = seal.sign(.{
            .session = one.id,
            .header = one.header_digest,
            .head = one.head_digest,
            .events = one.chain.events,
            .level = level,
        }, signer, &held) catch |err| {
            refused += 1;
            const why = signer.reason() orelse {
                tty.print(.err, "{s}  this log could not be signed: {s}\n", .{ one.id, @errorName(err) });
                continue;
            };
            tty.print(.err, "{s}  this log was not sealed: {s}\n", .{ one.id, why });
            const left = sessions.len - (index + 1);
            if (left != 0) tty.print(
                .err,
                "chock sessions seal: {d} more {s} not asked about, because a refusal ends the run.\n",
                .{ left, if (left == 1) "log was" else "logs were" },
            );
            refused += left;
            break;
        };

        pinKey(arena, io, pins, fingerprintOf(written.key)) catch |err| {
            tty.print(.err, "{s}  the key of this seal could not be recorded, so nothing was sealed: {s}\n", .{ one.id, @errorName(err) });
            refused += 1;
            continue;
        };

        var record_buffer = seal.Buffer{};
        const record = seal.toRecord(written, &record_buffer) catch |err| {
            tty.print(.err, "{s}  this seal could not be written: {s}\n", .{ one.id, @errorName(err) });
            refused += 1;
            continue;
        };

        const log_path = try logPathIn(arena, dir, one.id);
        var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const path = sidecar.pathFor(&path_buffer, log_path) catch {
            tty.print(.err, "{s}  the path for this seal is too long to write\n", .{one.id});
            refused += 1;
            continue;
        };
        sidecar.write(arena, io, path, record) catch |err| {
            tty.print(.err, "{s}  the seal could not be written: {s}\n", .{ one.id, @errorName(err) });
            refused += 1;
            continue;
        };

        // The same bytes the file holds, so a verifier at the platform reads
        // what a verifier here reads.
        if (shipping) |where| {
            if (std.json.Stringify.valueAlloc(arena, record, .{})) |text| {
                const body = std.mem.concat(arena, u8, &.{ text, "\n" }) catch text;
                sendSeal(io, where, one.id, body);
            } else |_| {}
        }

        tty.out(.plain, "{s}  sealed over {d} {s}, {s}\n", .{
            one.id,
            one.chain.events,
            eventWord(one.chain.events),
            levelRank(level),
        });
    }

    tty.out(.plain, "\n{s}\n", .{try signedWithText(arena, choice, sessions.len - refused)});

    if (refused == 0) return Exit.finished.code();
    tty.print(
        .err,
        "\nchock sessions seal: {d} of {d} {s} not sealed.\n",
        .{ refused, sessions.len, if (sessions.len == 1) "log was" else "logs were" },
    );
    return Exit.faulted.code();
}

pub fn signedWithText(
    allocator: std.mem.Allocator,
    choice: Choice,
    sealed: usize,
) std.mem.Allocator.Error![]u8 {
    const subject = if (sealed == 1) "The seal above" else "Every seal above";

    if (choice.card == .ready) {
        if (choice.reader.len == 0) return std.fmt.allocPrint(
            allocator,
            "{s} was signed on a card in a reader on this machine, " ++
                "PIV slot {X:0>2}, and that is {s}: {s}.",
            .{
                subject,
                @backingInt(pcsc.attempt.seal_slot),
                levelRank(choice.level),
                levelText(choice.level),
            },
        );
        return std.fmt.allocPrint(
            allocator,
            "{s} was signed on the card in reader \"{s}\", PIV slot {X:0>2}, " ++
                "and that is {s}: {s}.",
            .{
                subject,
                choice.reader,
                @backingInt(pcsc.attempt.seal_slot),
                levelRank(choice.level),
                levelText(choice.level),
            },
        );
    }

    var room: [pcsc.attempt.max_sentence_len]u8 = undefined;
    const why = choice.card.sentenceWith(choice.pin_bytes, &room);

    if (choice.detail.len == 0) return std.fmt.allocPrint(
        allocator,
        "No card key signed on this run, because {s}. " ++
            "{s} was signed with this installation's software key, and that is {s}: {s}.",
        .{ why, subject, levelRank(choice.level), levelText(choice.level) },
    );

    return std.fmt.allocPrint(
        allocator,
        "No card key signed on this run, because {s}: {s}. " ++
            "{s} was signed with this installation's software key, and that is {s}: {s}.",
        .{
            why,
            choice.detail,
            subject,
            levelRank(choice.level),
            levelText(choice.level),
        },
    );
}

pub fn sealMain(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *const std.process.Environ.Map,
    dir: []const u8,
    project_root: []const u8,
    id: []const u8,
    require_card: bool,
) !u8 {
    const data_dir = chock_auth.paths.dataDir(arena, env) catch |err| switch (err) {
        error.NoHomeDirectory => {
            directory_help.report("sessions seal", .data);
            return Exit.usage.code();
        },
        error.OutOfMemory => return error.OutOfMemory,
    };
    const pins = pinsPath(arena, env) catch |err| switch (err) {
        error.NoHomeDirectory => {
            directory_help.report("sessions seal", .state);
            return Exit.usage.code();
        },
        error.OutOfMemory => return error.OutOfMemory,
    };
    const config_dir = chock_auth.paths.configDir(arena, env) catch |err| switch (err) {
        error.NoHomeDirectory => {
            directory_help.report("sessions seal", .config);
            return Exit.usage.code();
        },
        error.OutOfMemory => return error.OutOfMemory,
    };
    var driver = chock_auth.store.Driver{
        .data_dir = data_dir,
        .store = chock_auth.config.credentialStore(arena, io, config_dir),
        .env = env,
    };

    // It must not move: the attempt below points at it, and the signer points at the attempt.
    var transport = pcsc.default(io);
    defer transport.deinit();
    var scratch: [pcsc.piv.max_object_len]u8 = undefined;
    var attempt = pcsc.attempt.Attempt.init(transport.pcsc(), &scratch);
    defer attempt.deinit();

    var shipping = sealShipping(arena, gpa, io, env, data_dir, config_dir, driver.secrets());
    defer if (shipping) |*one| one.deinit();

    var asking = TerminalPin{ .io = io, .at_terminal = approval.hasTerminal(io) };
    attempt.asker = asking.asker();
    const found = attempt.open();

    if (attempt.metadata) |slot| tty.detail(
        "PIV slot {X:0>2}: {s}, PIN policy {s}, touch policy {s}\n",
        .{
            @backingInt(pcsc.attempt.seal_slot),
            slot.algorithm.text(),
            @tagName(slot.pin_policy),
            @tagName(slot.touch_policy),
        },
    );

    if (attempt.signer()) |card_signer| return sealSessions(arena, io, dir, pins, project_root, id, .{
        .signer = card_signer,
        .level = attempt.level().?,
        .card = found,
        .reader = attempt.reader(),
    }, shipping);

    const measured = Fallback{
        .found = found,
        .require_card = require_card,
        .tries = attempt.tries,
        .pin_bytes = attempt.pin_bytes,
        .detail = transportDetail(arena, &transport, found),
    };
    if (try sealRefusal(arena, measured)) |why| {
        tty.print(.err, "{s}", .{why});
        return Exit.faulted.code();
    }

    var key = signingKey(gpa, io, data_dir, driver.secrets()) orelse return Exit.faulted.code();
    return sealSessions(arena, io, dir, pins, project_root, id, .{
        .signer = key.signer(),
        .level = .software,
        .card = found,
        .detail = measured.detail,
        .pin_bytes = measured.pin_bytes,
        .tries = measured.tries,
        .require_card = require_card,
    }, shipping);
}

pub const Fallback = struct {
    found: pcsc.attempt.Outcome,
    require_card: bool,
    tries: ?pcsc.piv.Tries = null,
    pin_bytes: ?usize = null,
    detail: []const u8 = "",
};

pub fn sealRefusal(
    allocator: std.mem.Allocator,
    fallback: Fallback,
) std.mem.Allocator.Error!?[]u8 {
    if (fallback.found == .ready) return null;

    var room: [pcsc.attempt.max_sentence_len]u8 = undefined;
    const why = fallback.found.sentenceWith(fallback.pin_bytes, &room);

    if (fallback.found.pinAttemptFailed()) {
        var left_room: [64]u8 = undefined;
        const left = switch (fallback.tries orelse pcsc.piv.Tries.unknown) {
            .left => |count| std.fmt.bufPrint(
                &left_room,
                "The card has {d} {s} left. ",
                .{ count, if (count == 1) "try" else "tries" },
            ) catch "",
            .blocked, .verified, .unknown => "",
        };
        return try std.fmt.allocPrint(
            allocator,
            "chock sessions seal: the PIN question was answered and no card key signed, " ++
                "so nothing was sealed.\n" ++
                "{s}.\n" ++
                "{s}Nothing here tries again, because a card blocks after the last try.\n" ++
                "Run the command again for another try, or press Enter at the prompt to sign " ++
                "with this installation's software key instead.\n",
            .{ why, left },
        );
    }

    if (!fallback.require_card) return null;

    if (fallback.detail.len == 0) return try std.fmt.allocPrint(
        allocator,
        "chock sessions seal: --require-card was given and no card key signed, " ++
            "so nothing was sealed.\n" ++
            "{s}.\n" ++
            "Put the card in a reader and run the command again, or leave --require-card out " ++
            "to sign with this installation's software key.\n",
        .{why},
    );
    return try std.fmt.allocPrint(
        allocator,
        "chock sessions seal: --require-card was given and no card key signed, " ++
            "so nothing was sealed.\n" ++
            "{s}: {s}.\n" ++
            "Put the card in a reader and run the command again, or leave --require-card out " ++
            "to sign with this installation's software key.\n",
        .{ why, fallback.detail },
    );
}

pub const TerminalPin = struct {
    io: std.Io,
    at_terminal: bool,
    asked: usize = 0,

    pub fn asker(self: *TerminalPin) pcsc.pin.Asker {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = pcsc.pin.Asker.VTable{ .ask = askFn };

    pub fn askFn(
        ptr: *anyopaque,
        question: pcsc.pin.Question,
        out: *pcsc.pin.Buffer,
    ) pcsc.pin.Answer {
        const self: *TerminalPin = @ptrCast(@alignCast(ptr));
        if (!self.at_terminal) return .nobody;
        self.asked += 1;

        sayTries(question);

        var text: [96]u8 = undefined;
        const asked = std.fmt.bufPrint(
            &text,
            "PIN for the card in PIV slot {X:0>2}: ",
            .{@backingInt(question.slot)},
        ) catch "PIN for the card: ";

        const typed = tty.readSecret(self.io, asked, out[0..]) catch |err|
            return answerFor(err);
        return .{ .pin = typed };
    }
};

pub fn answerFor(err: tty.SecretError) pcsc.pin.Answer {
    return switch (err) {
        error.Empty => .declined,
        error.NotATerminal => .nobody,
        error.EchoStuck, error.Unreadable => .unreadable,
        error.TooLong => .too_long,
    };
}

pub fn sayTries(question: pcsc.pin.Question) void {
    if (question.reader.len != 0) {
        tty.print(.plain, "\nA card in reader \"{s}\" wants its PIN before it will sign.\n", .{question.reader});
    } else {
        tty.print(.plain, "\nA card in a reader on this machine wants its PIN before it will sign.\n", .{});
    }

    switch (question.tries) {
        .left => |left| tty.print(
            if (left <= 1) .err else .warn,
            "It has {d} {s} left. After the last one the card blocks and only the PUK unblocks it. " ++
                "Nothing here tries again: press Enter to sign with the software key instead.\n",
            .{ left, if (left == 1) "try" else "tries" },
        ),
        .blocked => tty.print(.err, "It has no tries left and needs the PUK.\n", .{}),
        .verified => tty.print(.plain, "It has already taken the PIN on this connection.\n", .{}),
        .unknown => tty.print(
            .warn,
            "It did not say how many tries are left. A PIV card blocks after three wrong ones. " ++
                "Nothing here tries again: press Enter to sign with the software key instead.\n",
            .{},
        ),
    }
}

pub fn transportDetail(
    arena: std.mem.Allocator,
    transport: *pcsc.Driver,
    found: pcsc.attempt.Outcome,
) []const u8 {
    if (comptime !@hasDecl(pcsc.platform, "Failure")) {
        return "";
    } else {
        if (!found.fromTransport()) return "";
        const failure = transport.failure orelse return "";
        return std.fmt.allocPrint(arena, "{f}", .{failure}) catch "";
    }
}

pub fn signingKey(
    gpa: std.mem.Allocator,
    io: std.Io,
    data_dir: []const u8,
    secrets: chock_auth.store.Secrets,
) ?pcsc.software.Key {
    var diag: ?chock_auth.store.Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);

    if (chock_auth.signing.load(gpa, io, secrets, &diag) catch |err| {
        reportKeyFault(err, diag);
        return null;
    }) |secret| {
        return pcsc.software.Key.fromSecret(secret) catch {
            tty.print(
                .err,
                "chock sessions seal: the stored signing key is not a key on the curve. " ++
                    "Nothing was signed, and nothing was replaced.\n",
                .{},
            );
            return null;
        };
    }

    const made = pcsc.software.Key.generate(io);
    chock_auth.store.ensureDir(io, data_dir, &diag) catch |err| {
        reportKeyFault(err, diag);
        return null;
    };
    chock_auth.signing.save(gpa, io, secrets, made.toSecret(), &diag) catch |err| {
        reportKeyFault(err, diag);
        return null;
    };
    tty.print(
        .plain,
        "chock sessions seal: made this installation's signing key and kept it in the credential store.\n",
        .{},
    );
    return made;
}

pub fn reportKeyFault(err: anyerror, diag: ?chock_auth.store.Diagnostic) void {
    if (diag) |d| {
        tty.print(.err, "chock sessions seal: the signing key could not be reached: {f}\n", .{&d});
    } else {
        tty.print(
            .err,
            "chock sessions seal: the signing key could not be reached: {s}\n",
            .{@errorName(err)},
        );
    }
}

pub fn sealForTest(arena: std.mem.Allocator, dir: []const u8, id: []const u8) !u8 {
    var key = try pcsc.software.Key.fromSeed(test_seal_seed);
    return sealSessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", id, .{
        .signer = key.signer(),
        .level = .software,
        .card = .no_reader,
    }, null);
}

pub const MemorySecrets = struct {
    gpa: std.mem.Allocator,
    name: []const u8 = "",
    value: []const u8 = "",

    pub fn secrets(self: *MemorySecrets) chock_auth.store.Secrets {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = chock_auth.store.Secrets.VTable{ .get = getFn, .put = putFn };

    pub fn deinit(self: *MemorySecrets) void {
        self.gpa.free(self.name);
        self.gpa.free(self.value);
        self.* = undefined;
    }

    pub fn getFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        name: []const u8,
        diag: ?*?chock_auth.store.Diagnostic,
    ) chock_auth.store.Error!?[]u8 {
        _ = io;
        _ = diag;
        const self: *MemorySecrets = @ptrCast(@alignCast(ptr));
        if (!std.mem.eql(u8, self.name, name)) return null;
        return try gpa.dupe(u8, self.value);
    }

    pub fn putFn(
        ptr: *anyopaque,
        gpa: std.mem.Allocator,
        io: std.Io,
        name: []const u8,
        value: []const u8,
        diag: ?*?chock_auth.store.Diagnostic,
    ) chock_auth.store.Error!void {
        _ = io;
        _ = diag;
        const self: *MemorySecrets = @ptrCast(@alignCast(ptr));
        self.gpa.free(self.name);
        self.gpa.free(self.value);
        self.name = try gpa.dupe(u8, name);
        self.value = try gpa.dupe(u8, value);
    }
};

pub const RefusingSigner = struct {
    key: pcsc.software.Key,
    good: usize,
    signed: usize = 0,
    why: []const u8,

    pub fn signer(self: *RefusingSigner) seal.Signer {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = seal.Signer.VTable{
        .publicKey = publicKeyFn,
        .signDigest = signDigestFn,
        .reason = reasonFn,
    };

    pub fn publicKeyFn(
        ptr: *anyopaque,
        out: *[seal.max_public_key_len]u8,
    ) seal.SignError![]const u8 {
        const self: *RefusingSigner = @ptrCast(@alignCast(ptr));
        out[0..seal.public_key_len].* = self.key.publicKey();
        return out[0..seal.public_key_len];
    }

    pub fn signDigestFn(
        ptr: *anyopaque,
        digest: [32]u8,
        out: *[seal.max_signature_len]u8,
    ) seal.SignError![]const u8 {
        const self: *RefusingSigner = @ptrCast(@alignCast(ptr));
        if (self.signed >= self.good) return error.Unusable;
        self.signed += 1;
        out[0..seal.signature_len].* = self.key.signDigest(digest) catch return error.Unusable;
        return out[0..seal.signature_len];
    }

    pub fn reasonFn(ptr: *anyopaque) ?[]const u8 {
        const self: *RefusingSigner = @ptrCast(@alignCast(ptr));
        return if (self.signed >= self.good) self.why else null;
    }
};

test "a seal ships where the installation ships its logs, and the org policy wins" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const data_dir = try chock_proto.log.absoluteDirPath(io, &buffer, tmp.dir);

    var config_tmp = testing.tmpDir(.{});
    defer config_tmp.cleanup();
    var config_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const config_dir = try chock_proto.log.absoluteDirPath(io, &config_buffer, config_tmp.dir);

    var kept = MemorySecrets{ .gpa = gpa };
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();

    // Nothing is configured and nothing is logged in, so nothing ships.
    try testing.expectEqual(
        @as(?SealShipping, null),
        sealShipping(arena, gpa, io, &env, data_dir, config_dir, kept.secrets()),
    );

    try tmp.dir.writeFile(io, .{
        .sub_path = chock_auth.config.file_name,
        .data = ".{ .audit = .{ .sink = \"https://named.example\" } }",
    });
    try config_tmp.dir.writeFile(io, .{
        .sub_path = chock_auth.config.file_name,
        .data = ".{ .audit = .{ .sink = \"https://named.example\" } }",
    });
    try chock_auth.platform.record(gpa, io, data_dir, .{
        .platform_url = "https://named.example",
        .org = "acme",
        .subject = "ross",
        .subject_kind = .person,
        .stored_ms = 1000,
    }, null);

    var named = sealShipping(arena, gpa, io, &env, data_dir, config_dir, kept.secrets()).?;
    defer named.deinit();
    try testing.expectEqualStrings("https://named.example", named.where.url);
    try testing.expectEqualStrings("acme", named.where.org);

    // An org policy that ships to its issuer beats the configured address.
    try chock_auth.platform.record(gpa, io, data_dir, .{
        .platform_url = "https://issuer.example",
        .org = "other",
        .subject = "ross",
        .subject_kind = .person,
        .stored_ms = 2000,
    }, null);
    try tmp.dir.writeFile(io, .{
        .sub_path = chock_policy.org.file_name,
        .data = ".{ .issuer = \"https://issuer.example/orgs/other\", " ++
            ".sinks = .{ .{ .kind = .issuer, .path = \"\" } }, .rules = .{} }",
    });

    var issued = sealShipping(arena, gpa, io, &env, data_dir, config_dir, kept.secrets()).?;
    defer issued.deinit();
    try testing.expectEqualStrings("https://issuer.example", issued.where.url);
    try testing.expectEqualStrings("other", issued.where.org);
}

test "the line that says which key signed is built from what the run measured" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var key = try pcsc.software.Key.fromSeed(test_seal_seed);
    const cases = [_]struct { outcome: pcsc.attempt.Outcome, words: []const u8 }{
        .{ .outcome = .no_reader, .words = "no reader is attached" },
        .{ .outcome = .no_card, .words = "holds no card" },
        .{ .outcome = .no_key, .words = "it says its signature slot holds no key" },
        .{ .outcome = .no_certificate, .words = "holds no certificate" },
        .{ .outcome = .key_unsupported, .words = "cannot sign with" },
        .{ .outcome = .pin_required, .words = "nobody to ask" },
        .{ .outcome = .pin_declined, .words = "none was given" },
        .{ .outcome = .pin_too_long, .words = "bytes were typed" },
        .{ .outcome = .pin_unreadable, .words = "could not be read" },
        .{ .outcome = .pin_too_short, .words = "the six a PIV PIN is at least" },
        .{ .outcome = .pin_too_long_for_card, .words = "more than one PIN" },
        .{ .outcome = .pin_holds_pad, .words = "byte FF" },
        .{ .outcome = .pin_wrong, .words = "one try is gone" },
        .{ .outcome = .pin_blocked, .words = "PUK" },
        .{ .outcome = .no_daemon, .words = "no PC/SC daemon answered" },
    };
    for (cases) |one| {
        const line = try signedWithText(arena, .{
            .signer = key.signer(),
            .level = .software,
            .card = one.outcome,
        }, 4);
        try testing.expect(std.mem.indexOf(u8, line, one.words) != null);
        try testing.expect(std.mem.indexOf(u8, line, "software key") != null);
        try testing.expect(std.mem.indexOf(u8, line, "links no PC/SC") == null);
        const why = std.mem.indexOf(u8, line, one.words).?;
        const what = std.mem.indexOf(u8, line, "software key").?;
        try testing.expect(why < what);
    }

    const detailed = try signedWithText(arena, .{
        .signer = key.signer(),
        .level = .software,
        .card = .no_daemon,
        .detail = "there is no pcscd socket at /run/pcscd/pcscd.comm",
    }, 4);
    try testing.expect(std.mem.indexOf(u8, detailed, "/run/pcscd/pcscd.comm") != null);

    const carded = try signedWithText(arena, .{
        .signer = key.signer(),
        .level = .card,
        .card = .ready,
        .reader = "Yubico YubiKey OTP+FIDO+CCID 00 00",
    }, 4);
    try testing.expect(std.mem.indexOf(u8, carded, "Yubico YubiKey OTP+FIDO+CCID 00 00") != null);
    try testing.expect(std.mem.indexOf(u8, carded, "9C") != null);
    try testing.expect(std.mem.indexOf(u8, carded, "software key") == null);

    const nameless = try signedWithText(arena, .{
        .signer = key.signer(),
        .level = .card,
        .card = .ready,
    }, 4);
    try testing.expect(std.mem.indexOf(u8, nameless, "9C") != null);
    try testing.expect(std.mem.indexOf(u8, nameless, "\"\"") == null);
}

test "the line says the number of bytes that were typed, and only where a length refused them" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var key = try pcsc.software.Key.fromSeed(test_seal_seed);
    const counted = try signedWithText(arena, .{
        .signer = key.signer(),
        .level = .software,
        .card = .pin_too_long_for_card,
        .pin_bytes = 12,
    }, 1);
    try testing.expect(std.mem.indexOf(u8, counted, "because 12 bytes were typed") != null);
    try testing.expect(std.mem.indexOf(u8, counted, "six to eight bytes") != null);
    try testing.expect(std.mem.indexOf(u8, counted, "Bytes are not characters") != null);
    try testing.expect(std.mem.indexOf(u8, counted, "more than one PIN") != null);

    const uncounted = try signedWithText(arena, .{
        .signer = key.signer(),
        .level = .software,
        .card = .pin_too_long_for_card,
    }, 1);
    try testing.expect(std.mem.indexOf(u8, uncounted, "because more bytes were typed") != null);
    try testing.expect(std.mem.indexOf(u8, uncounted, "six to eight bytes") == null);

    const padded = try signedWithText(arena, .{
        .signer = key.signer(),
        .level = .software,
        .card = .pin_holds_pad,
        .pin_bytes = 6,
    }, 1);
    try testing.expect(std.mem.indexOf(u8, padded, "6 bytes were typed") == null);
    try testing.expect(std.mem.indexOf(u8, padded, "byte FF") != null);
}

test "a PIN was answered and no card signed, so nothing is sealed and the run faults" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const allowed = [_]pcsc.attempt.Outcome{
        .no_transport,
        .no_daemon,
        .not_authorized,
        .protocol_mismatch,
        .no_reader,
        .no_card,
        .no_piv,
        .no_key,
        .no_certificate,
        .key_unreadable,
        .key_unsupported,
        .card_refused,
        .pin_required,
        .pin_nobody,
        .pin_declined,
        .pin_blocked,
    };
    for (allowed) |one| {
        try testing.expectEqual(
            @as(?[]u8, null),
            try sealRefusal(arena, .{ .found = one, .require_card = false }),
        );
    }

    const refused = [_]pcsc.attempt.Outcome{
        .pin_too_long,
        .pin_unreadable,
        .pin_too_short,
        .pin_too_long_for_card,
        .pin_holds_pad,
        .pin_wrong,
        .pin_not_enough,
    };
    for (refused) |one| {
        const why = (try sealRefusal(arena, .{ .found = one, .require_card = false })).?;
        try testing.expect(std.mem.indexOf(u8, why, "nothing was sealed") != null);
        try testing.expect(std.mem.indexOf(u8, why, "Run the command again") != null);
        try testing.expect(std.mem.indexOf(u8, why, "press Enter") != null);
        try testing.expect(std.mem.indexOf(u8, why, "Nothing here tries again") != null);
        try testing.expect(std.mem.indexOf(u8, why, one.sentence()) != null);
    }

    try testing.expectEqual(
        @as(?[]u8, null),
        try sealRefusal(arena, .{ .found = .ready, .require_card = true }),
    );

    const counted = (try sealRefusal(arena, .{
        .found = .pin_wrong,
        .require_card = false,
        .tries = .{ .left = 2 },
    })).?;
    try testing.expect(std.mem.indexOf(u8, counted, "The card has 2 tries left") != null);
    const one_left = (try sealRefusal(arena, .{
        .found = .pin_wrong,
        .require_card = false,
        .tries = .{ .left = 1 },
    })).?;
    try testing.expect(std.mem.indexOf(u8, one_left, "The card has 1 try left") != null);
    const no_count = (try sealRefusal(arena, .{ .found = .pin_wrong, .require_card = false })).?;
    try testing.expect(std.mem.indexOf(u8, no_count, "tries left") == null);

    const typed = (try sealRefusal(arena, .{
        .found = .pin_too_long_for_card,
        .require_card = false,
        .pin_bytes = 12,
    })).?;
    try testing.expect(std.mem.indexOf(u8, typed, "12 bytes were typed") != null);
}

test "--require-card refuses every software seal, including the one nobody chose against" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    for ([_]pcsc.attempt.Outcome{ .no_reader, .no_card, .pin_declined, .pin_blocked }) |one| {
        try testing.expectEqual(
            @as(?[]u8, null),
            try sealRefusal(arena, .{ .found = one, .require_card = false }),
        );
        const why = (try sealRefusal(arena, .{ .found = one, .require_card = true })).?;
        try testing.expect(std.mem.indexOf(u8, why, "--require-card was given") != null);
        try testing.expect(std.mem.indexOf(u8, why, "nothing was sealed") != null);
        try testing.expect(std.mem.indexOf(u8, why, "Put the card in a reader") != null);
        try testing.expect(std.mem.indexOf(u8, why, "leave --require-card out") != null);
    }

    const detailed = (try sealRefusal(arena, .{
        .found = .no_daemon,
        .require_card = true,
        .detail = "there is no pcscd socket at /run/pcscd/pcscd.comm",
    })).?;
    try testing.expect(std.mem.indexOf(u8, detailed, "/run/pcscd/pcscd.comm") != null);

    const attempted = (try sealRefusal(arena, .{ .found = .pin_wrong, .require_card = true })).?;
    try testing.expect(std.mem.indexOf(u8, attempted, "--require-card") == null);
    try testing.expect(std.mem.indexOf(u8, attempted, "the PIN question was answered") != null);
}

test "one seal is not called every seal, because a reader looks for the set and finds one" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var key = try pcsc.software.Key.fromSeed(test_seal_seed);
    const choice = Choice{ .signer = key.signer(), .level = .software, .card = .no_reader };

    const one = try signedWithText(arena, choice, 1);
    try testing.expect(std.mem.indexOf(u8, one, "The seal above") != null);
    try testing.expect(std.mem.indexOf(u8, one, "Every seal above") == null);

    const many = try signedWithText(arena, choice, 2);
    try testing.expect(std.mem.indexOf(u8, many, "Every seal above") != null);

    const carded = Choice{ .signer = key.signer(), .level = .card, .card = .ready, .reader = "R" };
    try testing.expect(std.mem.indexOf(u8, try signedWithText(arena, carded, 1), "The seal above") != null);
    try testing.expect(std.mem.indexOf(u8, try signedWithText(arena, carded, 3), "Every seal above") != null);
}

test "a signer that refuses part way through says why, and the run stops asking" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    for (0..3) |i| {
        const id = try std.fmt.allocPrint(arena, "01JQ{c}" ++ @as([21]u8, @splat('A')), .{@as(u8, 'A') + @as(u8, @intCast(i))});
        try makeCountedLog(arena, testing.io, dir, id, 2);
    }

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const sentence = pcsc.attempt.Outcome.pin_too_long.sentence();
    var refusing = RefusingSigner{
        .key = try pcsc.software.Key.fromSeed(test_seal_seed),
        .good = 1,
        .why = sentence,
    };
    const code = try sealSessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", "", .{
        .signer = refusing.signer(),
        .level = .card,
        .card = .ready,
        .reader = "Recorded Reader 00 00",
    }, null);
    try testing.expectEqual(Exit.faulted.code(), code);

    const complained = said.err();
    const first = std.mem.indexOf(u8, complained, sentence) orelse return error.NoSentenceWasPrinted;
    try testing.expect(std.mem.indexOf(u8, complained, "Unusable") == null);
    try testing.expect(std.mem.indexOf(u8, said.out(), "Unusable") == null);
    try testing.expectEqual(
        @as(?usize, null),
        std.mem.indexOf(u8, complained[first + sentence.len ..], sentence),
    );
    try testing.expect(std.mem.indexOf(u8, complained, "1 more log was not asked about") != null);
    try testing.expect(std.mem.indexOf(u8, complained, "2 of 3 logs were not sealed") != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), "sealed over") != null);

    try testing.expectEqual(@as(usize, 1), refusing.signed);
}

test "sealing refuses a session that is running now, because that log's head still moves" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try makeCountedLog(arena, testing.io, dir, id, 2);
    const path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}" ++ log_suffix, .{ dir, id }, 0);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    var owner = try chock_proto.log.Log.open(testing.io, path, id);
    var held = try owner.lock(testing.io);

    const code = try sealForTest(arena, dir, id);
    try testing.expect(code != Exit.finished.code());
    try testing.expect(std.mem.indexOf(u8, said.out(), "running now") != null);
    try testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().statFile(testing.io, try sealPathIn(arena, dir, id), .{}),
    );

    try held.unlock(testing.io);
    owner.close(testing.io);
    said.clear();

    try testing.expectEqual(
        Exit.finished.code(),
        try sealForTest(arena, dir, id),
    );
    _ = try std.Io.Dir.cwd().statFile(testing.io, try sealPathIn(arena, dir, id), .{});
}

test "the signing key is made once and read back after, so two runs share one signer" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const data_dir = try scratchDir(arena_state.allocator(), &tmp, "data");

    var memory = MemorySecrets{ .gpa = testing.allocator };
    defer memory.deinit();

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const made = signingKey(testing.allocator, testing.io, data_dir, memory.secrets()).?;
    try testing.expect(std.mem.indexOf(u8, said.err(), "made this installation's signing key") != null);
    said.clear();

    const again = signingKey(testing.allocator, testing.io, data_dir, memory.secrets()).?;
    try testing.expectEqualSlices(u8, &made.publicKey(), &again.publicKey());
    try testing.expect(std.mem.indexOf(u8, said.err(), "made this installation's") == null);
    said.clear();

    var empty = MemorySecrets{ .gpa = testing.allocator };
    defer empty.deinit();
    const other = signingKey(testing.allocator, testing.io, data_dir, empty.secrets()).?;
    try testing.expect(!std.mem.eql(u8, &made.publicKey(), &other.publicKey()));
    said.clear();

    var broken = MemorySecrets{
        .gpa = testing.allocator,
        .name = try testing.allocator.dupe(u8, chock_auth.signing.key_name),
        .value = try testing.allocator.dupe(u8, "not a secret"),
    };
    defer broken.deinit();
    try testing.expectEqual(
        @as(?pcsc.software.Key, null),
        signingKey(testing.allocator, testing.io, data_dir, broken.secrets()),
    );
    try testing.expectEqualStrings("not a secret", broken.value);
    try testing.expect(std.mem.indexOf(u8, said.err(), "could not be reached") != null);
}

test "nobody at a keyboard is a refusal, decided before a byte is written" {
    var said = tty.Capture{
        .out_sink = undefined,
        .err_sink = undefined,
        .out_tap = undefined,
        .err_tap = undefined,
    };
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    var asking = TerminalPin{ .io = testing.io, .at_terminal = false };
    var buffer: pcsc.pin.Buffer = undefined;
    const answer = asking.asker().ask(.{
        .reader = "Yubico YubiKey OTP+FIDO+CCID 00 00",
        .slot = .digital_signature,
        .tries = .{ .left = 3 },
    }, &buffer);

    try testing.expectEqual(pcsc.pin.Answer.nobody, answer);
    try testing.expectEqualStrings("", said.out());
    try testing.expectEqualStrings("", said.err());
    try testing.expectEqual(@as(usize, 0), asking.asked);
}

test "a read that failed says what happened, and only an empty answer is a decline" {
    const cases = [_]struct { err: tty.SecretError, want: pcsc.pin.Answer }{
        .{ .err = error.Empty, .want = .declined },
        .{ .err = error.NotATerminal, .want = .nobody },
        .{ .err = error.EchoStuck, .want = .unreadable },
        .{ .err = error.Unreadable, .want = .unreadable },
        .{ .err = error.TooLong, .want = .too_long },
    };

    var declines: usize = 0;
    for (cases) |one| {
        const answer = answerFor(one.err);
        try testing.expectEqual(std.meta.activeTag(one.want), std.meta.activeTag(answer));
        if (answer == .declined) declines += 1;
    }
    try testing.expectEqual(@as(usize, 1), declines);

    inline for (@typeInfo(tty.SecretError).error_set.error_names.?) |name| {
        var decided = false;
        for (cases) |one| {
            if (std.mem.eql(u8, @errorName(one.err), name)) decided = true;
        }
        try testing.expect(decided);
    }
}

test "the count of tries left is said before anybody types, and it names the reader" {
    var said = tty.Capture{
        .out_sink = undefined,
        .err_sink = undefined,
        .out_tap = undefined,
        .err_tap = undefined,
    };
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    sayTries(.{
        .reader = "Yubico YubiKey OTP+FIDO+CCID 00 00",
        .slot = .digital_signature,
        .tries = .{ .left = 3 },
    });
    try testing.expect(std.mem.indexOf(u8, said.err(), "3 tries left") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "Yubico YubiKey") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "PUK") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "software key instead") != null);

    said.clear();
    sayTries(.{ .reader = "", .slot = .digital_signature, .tries = .{ .left = 1 } });
    try testing.expect(std.mem.indexOf(u8, said.err(), "1 try left") != null);

    said.clear();
    sayTries(.{ .reader = "", .slot = .digital_signature, .tries = .unknown });
    try testing.expect(std.mem.indexOf(u8, said.err(), "did not say") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "three") != null);

    said.clear();
    sayTries(.{ .reader = "", .slot = .digital_signature, .tries = .blocked });
    try testing.expect(std.mem.indexOf(u8, said.err(), "no tries left") != null);
}

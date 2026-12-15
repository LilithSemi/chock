//! What `chock sessions list` reads and prints. Each row is folded from the
//! session's own log, so it says what happened and never what was asked for.

const std = @import("std");
const chock_core = @import("chock-core");
const chock_proto = @import("chock-proto");
const pcsc = @import("pcsc");
const event = chock_proto.event;
const state = chock_proto.state;
const chain = chock_proto.chain;
const seal = pcsc.seal;
const sidecar = pcsc.sidecar;

const session_paths = @import("../session.zig");
const tty = @import("../tty.zig");
const Exit = @import("../exit.zig").Exit;
const sessions_cmd = @import("../sessions.zig");
const Action = sessions_cmd.Action;
const parseOptions = sessions_cmd.parseOptions;
const Fingerprint = sessions_cmd.Fingerprint;
const Forked = sessions_cmd.Forked;
const Liveness = sessions_cmd.Liveness;
const contains = sessions_cmd.contains;
const day_ms = sessions_cmd.day_ms;
const eventWord = sessions_cmd.eventWord;
const fingerprintOf = sessions_cmd.fingerprintOf;
const livenessOf = sessions_cmd.livenessOf;
const log_suffix = sessions_cmd.log_suffix;
const max_pin_bytes = sessions_cmd.max_pin_bytes;
const olderFirst = sessions_cmd.olderFirst;
const pinsFor = sessions_cmd.pinsFor;
const probe_lock = sessions_cmd.probe_lock;
const readLog = sessions_cmd.readLog;
const root_suffix = sessions_cmd.root_suffix;
const scratchDir = sessions_cmd.scratchDir;
const sealPathIn = sessions_cmd.sealPathIn;
const stateText = sessions_cmd.stateText;
const time_text_bytes = sessions_cmd.time_text_bytes;
const title_legend = sessions_cmd.title_legend;
const title_marker = sessions_cmd.title_marker;
const title_not_text = sessions_cmd.title_not_text;
const turnWord = sessions_cmd.turnWord;
const usage_cmd = sessions_cmd.usage_cmd;
const work_suffix = sessions_cmd.work_suffix;
const year_10000_ms = sessions_cmd.year_10000_ms;

const testing = std.testing;
const sessions_testing = @import("testing.zig");
const FakeConsole = sessions_testing.FakeConsole;
const makeLog = sessions_testing.makeLog;
const makeWorkspace = sessions_testing.makeWorkspace;
const readLogLineAt = sessions_testing.readLogLineAt;
const editLog = sessions_testing.editLog;
const tearLog = sessions_testing.tearLog;
const repairLog = sessions_testing.repairLog;
const makeCountedLog = sessions_testing.makeCountedLog;
const test_seal_seed = sessions_cmd.test_seal_seed;
const writeLog = sessions_cmd.writeLog;
const sessions_removal = @import("removal.zig");
const prunable = sessions_removal.prunable;
const planRemoval = sessions_removal.planRemoval;
const pruneSessions = sessions_removal.pruneSessions;
const forkSession = sessions_removal.forkSession;
const sessions_sealing = @import("sealing.zig");
const sealForTest = sessions_sealing.sealForTest;
const sealSessions = sessions_sealing.sealSessions;
const show_cmd = @import("../session_show.zig");

pub const Probe = struct {
    file: std.Io.File,
    acquired: bool,

    pub fn release(self: *Probe, io: std.Io) void {
        if (self.acquired) self.file.unlock(io);
        self.file.close(io);
        self.* = undefined;
    }
};

pub fn probe(io: std.Io, log_path: [:0]const u8) ?Probe {
    var file = std.Io.Dir.openFileAbsolute(io, log_path, .{}) catch return null;
    const acquired = file.tryLock(io, probe_lock) catch {
        file.close(io);
        return null;
    };
    return .{ .file = file, .acquired = acquired };
}

pub const Readiness = enum {
    ready,
    no_such_session,
    nothing_to_carry_on,
    running,
    unknown,
};

pub fn readinessOf(
    gpa: std.mem.Allocator,
    io: std.Io,
    log_path: [:0]const u8,
    id: []const u8,
) Readiness {
    std.debug.assert(session_paths.isValidId(id));

    _ = std.Io.Dir.cwd().statFile(io, log_path, .{}) catch return .no_such_session;

    const opened = chock_proto.log.Log.open(io, log_path, id) catch return .unknown;
    var backing = chock_proto.storage.JsonLines{ .log = opened };
    const store = backing.storage();
    defer store.close(io);

    var replay = store.replay(gpa, io, 0) catch return .unknown;
    defer replay.deinit();
    const first = replay.next(io) catch return .unknown;
    if (first) |parsed| parsed.deinit() else return .nothing_to_carry_on;

    return switch (livenessOf(io, log_path)) {
        .idle => .ready,
        .live => .running,
        .unknown => .unknown,
    };
}

pub const Session = struct {
    id: []const u8,
    started_ms: u64,
    /// The direct parent recorded by the last session.fork event. A fork of a
    /// fork inherits the older event in its prefix, then records its own.
    forked_from: []const u8 = "",
    forked_at: u64 = 0,
    model: []const u8 = "",
    model_count: usize = 0,
    title: []const u8 = "",
    model_alias: []const u8 = "",
    end: ?event.SessionEndReason = null,
    spend: state.Spend = .{},
    live: Liveness = .unknown,
    readable: bool = true,
    complete: bool = true,
    chain: chain.Report = .{},
    seal: seal.Reading = .{},
    seal_key: ?Fingerprint = null,
    header_digest: chain.Digest = @as([chain.digest_len]u8, @splat('?')),
    head_digest: chain.Digest = @as([chain.digest_len]u8, @splat('?')),
    has_work: bool = false,
    has_root: bool = false,
};

pub fn holdsAnything(io: std.Io, dir_path: []const u8) bool {
    var dir = std.Io.Dir.openDirAbsolute(io, dir_path, .{ .iterate = true }) catch return false;
    defer dir.close(io);
    var it = dir.iterateAssumeFirstIteration();
    const first = it.next(io) catch return false;
    return first != null;
}

pub fn logPathIn(
    allocator: std.mem.Allocator,
    dir: []const u8,
    id: []const u8,
) std.mem.Allocator.Error![:0]u8 {
    std.debug.assert(session_paths.isValidId(id));
    return std.fmt.allocPrintSentinel(allocator, "{s}/{s}" ++ log_suffix, .{ dir, id }, 0);
}

pub fn fold(
    allocator: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    id: []const u8,
) std.mem.Allocator.Error!?Session {
    std.debug.assert(session_paths.isValidId(id));
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/{s}" ++ log_suffix, .{ dir, id }, 0);
    _ = std.Io.Dir.cwd().statFile(io, path, .{}) catch return null;

    const work = try std.fmt.allocPrint(allocator, "{s}/{s}" ++ work_suffix, .{ dir, id });
    const root = try std.fmt.allocPrint(allocator, "{s}/{s}" ++ root_suffix, .{ dir, id });

    var one = Session{
        .id = try allocator.dupe(u8, id),
        .started_ms = session_paths.startedMs(id),
        .live = livenessOf(io, path),
        .has_work = holdsAnything(io, work),
        .has_root = holdsAnything(io, root),
    };

    const log = chock_proto.log.Log.open(io, path, id) catch {
        one.readable = false;
        one.complete = false;
        return one;
    };
    var backing = chock_proto.storage.JsonLines{ .log = log };
    const store = backing.storage();
    defer store.close(io);

    one.header_digest = store.headerDigest(io) catch {
        one.readable = false;
        one.complete = false;
        return one;
    };
    var reader = chain.Verifier.init(one.header_digest);

    var replay = store.replay(allocator, io, 0) catch {
        one.readable = false;
        one.complete = false;
        return one;
    };
    defer replay.deinit();

    var models: std.ArrayList([]const u8) = .empty;
    defer models.deinit(allocator);

    while (true) {
        const line_start = replay.at();
        const parsed = replay.next(io) catch {
            one.complete = false;
            one.chain = reader.finish(.undecodable, line_start);
            break;
        } orelse {
            const torn = replay.truncated();
            if (torn) one.complete = false;
            one.chain = reader.finish(if (torn) .torn else .complete, line_start);
            break;
        };
        defer parsed.deinit();
        reader.take(parsed.value.id, replay.line(), parsed.value.prev);

        switch (parsed.value.event) {
            .session_start => |start| {
                if (one.model_alias.len == 0 and start.model_alias.len != 0) {
                    one.model_alias = try allocator.dupe(u8, start.model_alias);
                }
            },
            .session_end => |ended| one.end = try dupeReason(allocator, ended.reason),
            .session_fork => |forked| {
                one.end = null;
                one.spend = .{};
                one.model = "";
                models.clearRetainingCapacity();
                one.forked_from = try allocator.dupe(u8, forked.source_session);
                one.forked_at = forked.source_event;
            },
            .session_title => |named| one.title = try allocator.dupe(u8, named.title),
            .usage => |turn| {
                var counted = turn;
                if (counted.cost == .known) counted.cost = .{ .known = .{
                    .value = counted.cost.known.value,
                    .currency = try allocator.dupe(u8, counted.cost.known.currency),
                } };
                one.spend.add(counted);

                if (turn.model.len == 0) continue;
                if (!contains(models.items, turn.model)) {
                    const name = try allocator.dupe(u8, turn.model);
                    try models.append(allocator, name);
                    if (one.model.len == 0) one.model = name;
                }
            },
            else => {},
        }
    }

    one.model_count = models.items.len;
    one.head_digest = reader.expected;
    one.seal = readSeal(allocator, io, path, one, &one.seal_key);
    return one;
}

pub fn readSeal(
    allocator: std.mem.Allocator,
    io: std.Io,
    log_path: []const u8,
    one: Session,
    key_out: *?Fingerprint,
) seal.Reading {
    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const path = sidecar.pathFor(&path_buffer, log_path) catch return .{ .verdict = .absent };

    var certs = seal.ReadBuffer{};
    const found = sidecar.read(allocator, io, path, &certs);
    return switch (found) {
        .absent => .{ .verdict = .absent },
        .malformed => .{ .verdict = .malformed },
        .seal => |written| read: {
            key_out.* = fingerprintOf(written.key);
            break :read seal.read(written, .{
                .session = one.id,
                .header = &one.header_digest,
                .head = &one.head_digest,
                .events = one.chain.events,
            }, .{
                .root = null,
                .now_sec = 0,
            });
        },
    };
}

/// Eight groups of eight hex digits, so two keys compare by eye group by group.
pub fn fingerprintText(allocator: std.mem.Allocator, fingerprint: Fingerprint) std.mem.Allocator.Error![]u8 {
    const hex = std.fmt.bytesToHex(fingerprint, .lower);
    return std.fmt.allocPrint(allocator, "SHA-256 {s} {s} {s} {s} {s} {s} {s} {s}", .{
        hex[0..8],   hex[8..16],  hex[16..24], hex[24..32],
        hex[32..40], hex[40..48], hex[48..56], hex[56..64],
    });
}

pub fn isPinned(arena: std.mem.Allocator, io: std.Io, pins: []const u8, fingerprint: Fingerprint) bool {
    const hex = std.fmt.bytesToHex(fingerprint, .lower);
    const text = std.Io.Dir.cwd().readFileAlloc(io, pins, arena, .limited(max_pin_bytes)) catch return false;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (std.mem.eql(u8, line, &hex)) return true;
    }
    return false;
}

pub fn pinKey(arena: std.mem.Allocator, io: std.Io, pins: []const u8, fingerprint: Fingerprint) !void {
    if (isPinned(arena, io, pins, fingerprint)) return;
    const hex = std.fmt.bytesToHex(fingerprint, .lower);
    const before = std.Io.Dir.cwd().readFileAlloc(io, pins, arena, .limited(max_pin_bytes)) catch |err| switch (err) {
        error.FileNotFound => "",
        else => return err,
    };
    const joined = try std.fmt.allocPrint(arena, "{s}{s}{s}\n", .{
        before,
        if (before.len != 0 and before[before.len - 1] != '\n') "\n" else "",
        hex,
    });
    var file = try std.Io.Dir.cwd().createFile(io, pins, .{ .truncate = true });
    defer file.close(io);
    try file.writeStreamingAll(io, joined);
}

pub fn dupeReason(
    allocator: std.mem.Allocator,
    reason: event.SessionEndReason,
) std.mem.Allocator.Error!event.SessionEndReason {
    return switch (reason) {
        .unknown => |name| .{ .unknown = try allocator.dupe(u8, name) },
        else => reason,
    };
}

pub fn list(
    allocator: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
) std.mem.Allocator.Error![]Session {
    var handle = std.Io.Dir.openDirAbsolute(io, dir, .{ .iterate = true }) catch return &.{};
    defer handle.close(io);

    var found: std.ArrayList(Session) = .empty;
    var walker = handle.iterate();
    while (walker.next(io) catch null) |entry| {
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.name, log_suffix)) continue;
        const stem = entry.name[0 .. entry.name.len - log_suffix.len];
        if (!session_paths.isValidId(stem)) continue;

        const one = try fold(allocator, io, dir, stem) orelse continue;
        try found.append(allocator, one);
    }

    const sessions = try found.toOwnedSlice(allocator);
    std.mem.sort(Session, sessions, {}, olderFirst);
    return sessions;
}

pub fn timeText(buffer: *[time_text_bytes]u8, started_ms: u64) []const u8 {
    if (started_ms >= year_10000_ms) return "a time no session was started at";

    const seconds = std.time.epoch.EpochSeconds{ .secs = started_ms / 1000 };
    const year_day = seconds.getEpochDay().calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const day = seconds.getDaySeconds();

    return std.fmt.bufPrint(buffer, "{d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2} UTC", .{
        year_day.year,
        month_day.month.numeric(),
        @as(u32, month_day.day_index) + 1,
        day.getHoursIntoDay(),
        day.getMinutesIntoHour(),
    }) catch "a time no session was started at";
}

pub fn titleText(
    allocator: std.mem.Allocator,
    raw: []const u8,
) std.mem.Allocator.Error!?[]u8 {
    if (raw.len == 0) return null;
    if (!std.unicode.utf8ValidateSlice(raw)) return try allocator.dupe(u8, title_not_text);

    var kept: std.ArrayList(u8) = .empty;
    defer kept.deinit(allocator);
    for (raw) |byte| {
        const drives_the_terminal = byte < 0x20 or byte == 0x7F;
        try kept.append(allocator, if (drives_the_terminal) '?' else byte);
    }

    const cut = chock_core.notices.cutToCharacter(kept.items, chock_core.Loop.max_title_bytes);
    if (cut.len == kept.items.len) return try allocator.dupe(u8, cut);
    return try std.fmt.allocPrint(allocator, "{s} (the rest of this title is not shown)", .{cut});
}

pub fn modelText(
    allocator: std.mem.Allocator,
    one: Session,
) std.mem.Allocator.Error![]u8 {
    if (one.model.len != 0) {
        if (one.model_count > 1) {
            return std.fmt.allocPrint(
                allocator,
                "{s} and {d} more",
                .{ one.model, one.model_count - 1 },
            );
        }
        return allocator.dupe(u8, one.model);
    }
    if (one.model_alias.len != 0) {
        return std.fmt.allocPrint(allocator, "the {s} alias, unanswered", .{one.model_alias});
    }
    return allocator.dupe(u8, "no model recorded");
}

pub fn chainText(
    allocator: std.mem.Allocator,
    report: chain.Report,
) std.mem.Allocator.Error![]u8 {
    return switch (report.verdict) {
        .intact => if (report.events == 0)
            allocator.dupe(u8, "this log holds no event at all, so there was nothing to check")
        else
            std.fmt.allocPrint(
                allocator,
                "the chain holds over all {d} {s}",
                .{ report.events, eventWord(report.events) },
            ),
        .partly_chained => std.fmt.allocPrint(
            allocator,
            "the chain holds over {d} of {d} events; the first {d} were written before the chain existed",
            .{ report.chained, report.events, report.events - report.chained },
        ),
        .unchained => if (report.events == 1)
            allocator.dupe(
                u8,
                "no chain at all: the one event in this log was written before the chain " ++
                    "existed, so nothing can say whether this log was edited",
            )
        else
            std.fmt.allocPrint(
                allocator,
                "no chain at all: all {d} events were written before the chain existed, " ++
                    "so nothing can say whether this log was edited",
                .{report.events},
            ),
        .broken => std.fmt.allocPrint(
            allocator,
            "this log was changed after it was written: event {d} carries the hash of bytes " ++
                "that are no longer in front of it, so the change is between event {d} and event {d}",
            .{ report.at, report.after, report.at },
        ),
        .torn => std.fmt.allocPrint(
            allocator,
            "the last line is unfinished, which is a crash or a power loss and not an edit; " ++
                "the chain holds over the {d} {s} before it, at byte {d}",
            .{ report.events, eventWord(report.events), report.at },
        ),
        .undecodable => std.fmt.allocPrint(
            allocator,
            "a whole line at byte {d} will not decode; the chain holds over the {d} {s} before it",
            .{ report.at, report.events, eventWord(report.events) },
        ),
        .unreadable => allocator.dupe(u8, "this log could not be read at all, so nothing was checked"),
    };
}

pub fn sealText(
    allocator: std.mem.Allocator,
    reading: seal.Reading,
) std.mem.Allocator.Error![]u8 {
    return switch (reading.verdict) {
        .absent => allocator.dupe(
            u8,
            "no seal: nothing has signed this log, so a rewrite of the whole file is not defeated",
        ),
        .malformed => allocator.dupe(
            u8,
            "a seal that could not be read at all, so nothing was checked; read this log as unsealed",
        ),
        .signature_bad => allocator.dupe(
            u8,
            "the seal does not check out against the key it carries: somebody changed it, " ++
                "or that key never signed this",
        ),
        .head_mismatch => std.fmt.allocPrint(
            allocator,
            "the seal checks out and it is about a different log: the {s} does not match. " ++
                "A chain repaired by hand looks exactly like this",
            .{@tagName(reading.mismatched orelse .head)},
        ),
        .signed_software, .signed_card, .signed_card_attested => std.fmt.allocPrint(
            allocator,
            "sealed with an {s} key, {s}: {s}",
            .{
                (reading.scheme orelse seal.Scheme.ecdsa_p256).text(),
                levelRank(reading.claimed),
                levelText(reading.claimed),
            },
        ),
        .claim_unsupported => std.fmt.allocPrint(
            allocator,
            "the seal claims a key made on a card and shows nothing that supports it ({s}); " ++
                "read this log as unsealed",
            .{@tagName(reading.attestation)},
        ),
    };
}

pub fn levelRank(level: ?seal.Level) []const u8 {
    return switch (level orelse .software) {
        .card_attested => "level 1 of 3, the strongest of the three",
        .card => "level 2 of 3, the middle of the three",
        .software => "level 3 of 3, the weakest of the three",
    };
}

pub fn levelText(level: ?seal.Level) []const u8 {
    return switch (level orelse .software) {
        .card_attested => "a card key, with an attestation saying it was made there and never left",
        .card => "a card key, with no attestation, so nothing here can check that claim",
        .software => "a software key, which proves one key signed and nothing about where it lives",
    };
}

pub fn chainNote(
    allocator: std.mem.Allocator,
    report: chain.Report,
) std.mem.Allocator.Error!?[]u8 {
    return switch (report.verdict) {
        .broken => try std.fmt.allocPrint(
            allocator,
            "  (this log was edited: the chain breaks between event {d} and event {d})",
            .{ report.after, report.at },
        ),
        .torn => try allocator.dupe(u8, "  (the log ends mid write)"),
        .undecodable => try std.fmt.allocPrint(
            allocator,
            "  (a whole line at byte {d} will not decode)",
            .{report.at},
        ),
        .intact, .partly_chained, .unchained, .unreadable => null,
    };
}

pub fn listSessions(
    arena: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    project_root: []const u8,
) !u8 {
    const sessions = try list(arena, io, dir);
    if (sessions.len == 0) {
        tty.print(.plain, "chock sessions: this project has no sessions ({s})\n", .{dir});
        return Exit.finished.code();
    }

    tty.detail("{s}\n{s}\n\n", .{ project_root, dir });

    for (sessions) |one| {
        if (one.title.len == 0) continue;
        tty.out(.plain, "{s}\n\n", .{title_legend});
        break;
    }

    var live_count: usize = 0;
    var with_work: usize = 0;
    var edited_count: usize = 0;
    for (sessions) |one| {
        if (one.live == .live) live_count += 1;
        if (one.has_work) with_work += 1;

        var time_buffer: [time_text_bytes]u8 = undefined;
        tty.out(.plain, "{s} {s}  {s}  {s: <20}  {d:>4} {s}  {s}  {s}", .{
            if (one.live == .live) "*" else " ",
            one.id,
            timeText(&time_buffer, one.started_ms),
            stateText(one),
            one.spend.turns,
            turnWord(one.spend.turns),
            try modelText(arena, one),
            try usage_cmd.costText(arena, one.spend),
        });
        if (one.has_work) tty.out(.plain, "  (holds a workspace)", .{});
        if (one.forked_from.len != 0) tty.out(.plain, "  (fork of {s} at event {d})", .{
            one.forked_from,
            one.forked_at,
        });
        if (!one.readable) tty.out(.warn, "  (this log could not be read)", .{});
        if (one.readable) {
            if (try chainNote(arena, one.chain)) |note| {
                const rank: tty.Rank = if (one.chain.edited()) .err else .warn;
                if (one.chain.edited()) edited_count += 1;
                tty.out(rank, "{s}", .{note});
            }
        }
        tty.out(.plain, "\n", .{});

        if (try titleText(arena, one.title)) |named| {
            tty.out(.plain, title_marker ++ "{s}\n", .{named});
        }
    }

    tty.out(.plain, "\n{d} {s}", .{
        sessions.len,
        if (sessions.len == 1) "session" else "sessions",
    });
    if (live_count != 0) {
        tty.out(.plain, ", {d} running now", .{live_count});
    }
    if (with_work != 0) {
        tty.out(.plain, ", {d} still holding a workspace", .{with_work});
    }
    tty.out(.plain, ".\n", .{});

    if (edited_count != 0) {
        tty.print(
            .err,
            "\nchock sessions: {d} of these logs {s} edited after {s} written. " ++
                "Read {s} with: chock sessions verify\n",
            .{
                edited_count,
                if (edited_count == 1) "was" else "were",
                if (edited_count == 1) "it was" else "they were",
                if (edited_count == 1) "it" else "them",
            },
        );
        return Exit.faulted.code();
    }
    return Exit.finished.code();
}

pub fn verifySessions(
    arena: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    pins: []const u8,
    project_root: []const u8,
    id: []const u8,
) !u8 {
    const sessions = if (id.len == 0)
        try list(arena, io, dir)
    else one: {
        const one = try fold(arena, io, dir, id) orelse {
            tty.print(.err, "chock sessions verify: this project has no session {s} ({s})\n", .{ id, dir });
            return Exit.usage.code();
        };
        const only = try arena.alloc(Session, 1);
        only[0] = one;
        break :one only;
    };

    if (sessions.len == 0) {
        tty.print(.plain, "chock sessions verify: this project has no sessions ({s})\n", .{dir});
        return Exit.finished.code();
    }

    tty.detail("{s}\n{s}\n\n", .{ project_root, dir });

    var damaged: usize = 0;
    var read_count: usize = 0;
    var sealed_count: usize = 0;
    for (sessions) |one| {
        if (!one.readable) {
            tty.out(.warn, "{s}  this log could not be read at all, so nothing was checked\n", .{one.id});
            continue;
        }
        read_count += 1;
        const rank: tty.Rank = switch (one.chain.verdict) {
            .intact, .partly_chained => .plain,
            .unchained, .torn => .warn,
            .broken, .undecodable, .unreadable => .err,
        };
        tty.out(rank, "{s}  {s}\n", .{ one.id, try chainText(arena, one.chain) });

        const known = one.seal_key != null and isPinned(arena, io, pins, one.seal_key.?);
        const unknown = one.seal.signed() and !known;
        if (one.seal.signed() and known) sealed_count += 1;
        const seal_rank: tty.Rank = switch (one.seal.verdict) {
            .signed_software, .signed_card, .signed_card_attested => if (unknown) .err else .plain,
            .absent => .plain,
            .malformed => .warn,
            .signature_bad, .head_mismatch, .claim_unsupported => .err,
        };
        var indent_buffer: [session_paths.id_length]u8 = @splat(' ');
        const indent = indent_buffer[0..@min(one.id.len, indent_buffer.len)];
        if (unknown) {
            tty.out(seal_rank, "{s}  signed by an unknown key: no seal made on this machine used it, so the seal proves nothing about who rewrote this log\n", .{indent});
        } else {
            tty.out(seal_rank, "{s}  {s}\n", .{ indent, try sealText(arena, one.seal) });
        }
        if (one.seal_key) |key| tty.out(
            if (unknown) .err else .plain,
            "{s}  key {s}\n",
            .{ indent, try fingerprintText(arena, key) },
        );

        if (rank == .err or seal_rank == .err) damaged += 1;
    }

    if (read_count != 0 and sealed_count == read_count) {
        tty.out(.plain, "\n{s}\n", .{seal.defeats_a_rewrite});
    } else {
        tty.out(.plain, "\n{s}\n", .{chain.not_a_signature});
    }

    if (damaged == 0) return Exit.finished.code();
    tty.print(
        .err,
        "\nchock sessions verify: {d} of {d} {s} did not check out.\n",
        .{ damaged, sessions.len, if (sessions.len == 1) "log" else "logs" },
    );
    return Exit.faulted.code();
}

test "the command line names an action and exactly what that action needs" {
    try testing.expectEqual(Action.list, (try parseOptions(&.{})).action);
    try testing.expectEqual(Action.list, (try parseOptions(&.{"list"})).action);

    const removing = try parseOptions(&.{ "remove", "01JQ" ++ @as([22]u8, @splat('A')) });
    try testing.expectEqual(Action.remove, removing.action);
    try testing.expectEqualStrings("01JQ" ++ @as([22]u8, @splat('A')), removing.session);
    try testing.expect(!removing.yes);

    const forking = try parseOptions(&.{ "fork", "01JQ" ++ @as([22]u8, @splat('F')), "--at", "42" });
    try testing.expectEqual(Action.fork, forking.action);
    try testing.expectEqualStrings("01JQ" ++ @as([22]u8, @splat('F')), forking.session);
    try testing.expectEqual(@as(?u64, 42), forking.at);

    const tree = try parseOptions(&.{ "tree", "01JQ" ++ @as([22]u8, @splat('T')), "--format", "json" });
    try testing.expectEqual(Action.tree, tree.action);
    try testing.expectEqual(show_cmd.Format.json, tree.show_format);

    const pruning = try parseOptions(&.{ "prune", "--older-than", "30", "--yes" });
    try testing.expectEqual(Action.prune, pruning.action);
    try testing.expectEqual(@as(?u32, 30), pruning.older_than_days);
    try testing.expect(pruning.yes);

    const with_project = try parseOptions(&.{ "--project", "/somewhere", "remove", "01JQ" ++ @as([22]u8, @splat('B')) });
    try testing.expectEqualStrings("/somewhere", with_project.project.?);
    try testing.expectEqualStrings("01JQ" ++ @as([22]u8, @splat('B')), with_project.session);

    try testing.expectError(error.BadArguments, parseOptions(&.{"remove"}));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "list", "01JQ" ++ @as([22]u8, @splat('A')) }));
    try testing.expectError(error.BadArguments, parseOptions(&.{"prune"}));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "prune", "--older-than", "not-a-number" }));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "list", "--older-than", "30" }));
    try testing.expectError(error.BadArguments, parseOptions(&.{"fork"}));
    try testing.expectError(error.BadArguments, parseOptions(&.{"tree"}));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "tree", "01JQ" ++ @as([22]u8, @splat('T')), "--full" }));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "tree", "01JQ" ++ @as([22]u8, @splat('T')), "--only", "subagents" }));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "list", "--at", "42" }));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "fork", "01JQ" ++ @as([22]u8, @splat('F')), "--at", "nope" }));

    try testing.expectError(error.BadArguments, parseOptions(&.{"forget-everything"}));
    try testing.expectError(error.BadArguments, parseOptions(&.{"--project"}));
    try testing.expectError(error.HelpWanted, parseOptions(&.{"--help"}));
}

test "fork copies an exact completed prefix and records where the child diverged" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const state_home = try scratchDir(arena, &tmp, "state");
    const project = try scratchDir(arena, &tmp, "project");
    try std.Io.Dir.createDirAbsolute(io, project, .default_dir);

    var env = std.process.Environ.Map.init(arena);
    try env.put("XDG_STATE_HOME", state_home);

    const source_id = "01JQ" ++ @as([22]u8, @splat('S'));
    const source_paths = try session_paths.pathsFor(arena, &env, project, source_id);
    try session_paths.create(io, source_paths);
    try makeLog(arena, io, source_paths.dir, source_id, &.{
        .{ .workspace_open = .{
            .kind = .worktree,
            .attempt = "01JQ" ++ @as([22]u8, @splat('W')),
            .path = "/source/work",
            .base_commit = "aaaa1111",
        } },
        .{ .message = .{ .role = .user, .content = &.{.{ .text = "fork from here" }} } },
        .{ .usage = .{ .model = "source-model", .input_tokens = 100, .cost = .free } },
        .{ .session_end = .{ .reason = .finished, .detail = "" } },
        // The default boundary is the last end, not merely the end of file.
        .{ .session_title = .{ .title = "not inherited" } },
    });

    var output: tty.Capture = undefined;
    output.start(io, testing.allocator);
    defer output.stop(io);
    var fork_result: Forked = undefined;
    try testing.expectEqual(
        Exit.finished.code(),
        try forkSession(arena, io, &env, source_paths.dir, project, source_id, null, &fork_result),
    );

    const child_id = fork_result.id;
    try testing.expect(fork_result.latest);
    try testing.expect(!fork_result.workspace);
    try testing.expect(!std.mem.eql(u8, &child_id, source_id));
    const child_path = try logPathIn(arena, source_paths.dir, &child_id);
    var child_backing = chock_proto.storage.JsonLines{
        .log = try chock_proto.log.Log.open(io, child_path, &child_id),
    };
    const child = child_backing.storage();
    defer child.close(io);

    const report = try chock_proto.storage.verify(child, arena, io);
    try testing.expectEqual(chain.Verdict.intact, report.verdict);

    var folded = state.Session.init(testing.allocator);
    defer folded.deinit();
    var replay = try child.replay(arena, io, 0);
    defer replay.deinit();
    var fork_offset: ?u64 = null;
    var fork_head: ?chain.Digest = null;
    var source_end_offset: ?u64 = null;
    while (try replay.next(io)) |parsed| {
        defer parsed.deinit();
        try folded.apply(parsed.value);
        switch (parsed.value.event) {
            .session_fork => |forked| {
                fork_offset = parsed.value.id;
                source_end_offset = forked.source_event;
                try testing.expectEqualStrings(source_id, forked.source_session);
                var digest: chain.Digest = undefined;
                try testing.expectEqual(digest.len, forked.source_head.len);
                @memcpy(&digest, forked.source_head);
                fork_head = digest;
            },
            .session_title => return error.TestUnexpectedResult,
            else => {},
        }
    }

    try testing.expect(fork_offset != null);
    try testing.expect(source_end_offset != null);
    try testing.expect(!folded.ended);
    try testing.expect(folded.workspace == null);
    try testing.expectEqualStrings(source_id, folded.forked_from);
    try testing.expectEqual(@as(usize, 1), folded.context.items.len);
    try testing.expectEqual(@as(u64, 0), folded.spend.turns);

    const listed = (try fold(arena, io, source_paths.dir, &child_id)).?;
    try testing.expect(listed.end == null);
    try testing.expectEqual(@as(u64, 0), listed.spend.turns);
    try testing.expectEqual(@as(usize, 0), listed.model_count);
    try testing.expectEqualStrings(source_id, listed.forked_from);
    try testing.expectEqual(source_end_offset.?, listed.forked_at);

    const source_bytes = try readLog(arena, io, source_paths.dir, source_id);
    const child_bytes = try readLog(arena, io, source_paths.dir, &child_id);
    const inherited_len: usize = @intCast(fork_offset.?);
    try testing.expect(inherited_len < source_bytes.len);
    try testing.expectEqualSlices(u8, source_bytes[0..inherited_len], child_bytes[0..inherited_len]);

    const end_line = try readLogLineAt(arena, io, source_paths.log, source_end_offset.?);
    try testing.expectEqualStrings(&chain.of(end_line), &fork_head.?);
}

test "show takes one session and keeps its rendering options to itself" {
    const id = "01JQ" ++ @as([22]u8, @splat('S'));
    const showing = try parseOptions(&.{ "show", id, "--only", "messages,tools", "--full" });
    try testing.expectEqual(Action.show, showing.action);
    try testing.expectEqualStrings(id, showing.session);
    try testing.expectEqual(show_cmd.Format.human, showing.show_format);
    try testing.expect(showing.show_filters.messages);
    try testing.expect(showing.show_filters.tools);
    try testing.expect(!showing.show_filters.approvals);
    try testing.expect(showing.show_full);

    try testing.expectEqual(
        show_cmd.Format.compact,
        (try parseOptions(&.{ "show", id, "--format", "compact" })).show_format,
    );

    try testing.expectError(error.BadArguments, parseOptions(&.{"show"}));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "show", id, "another" }));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "show", id, "--format", "xml" }));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "show", id, "--only", "messages,unknown-group" }));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "show", id, "--format", "compact", "--full" }));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "list", "--format", "human" }));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "verify", "--only", "all" }));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "seal", "--full" }));
}

test "a session another process owns reads as live, and the probe leaves its lock alone" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try makeLog(arena, testing.io, dir, id, &.{});
    const path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}" ++ log_suffix, .{ dir, id }, 0);

    try testing.expectEqual(Liveness.idle, livenessOf(testing.io, path));

    var owner = try chock_proto.log.Log.open(testing.io, path, id);
    var held = try owner.lock(testing.io);

    try testing.expectEqual(Liveness.live, livenessOf(testing.io, path));

    try testing.expectEqual(Liveness.live, livenessOf(testing.io, path));
    _ = try held.append(arena, testing.io, .{ .message = .{
        .role = .assistant,
        .content = &.{.{ .text = "still working" }},
    } }, 1);
    {
        var taker = try chock_proto.log.Log.open(testing.io, path, id);
        defer taker.close(testing.io);
        try testing.expectError(error.Busy, taker.lock(testing.io));
    }

    try held.unlock(testing.io);
    owner.close(testing.io);
    try testing.expectEqual(Liveness.idle, livenessOf(testing.io, path));

    const missing = try std.fmt.allocPrintSentinel(arena, "{s}/never-made" ++ log_suffix, .{dir}, 0);
    try testing.expectEqual(Liveness.unknown, livenessOf(testing.io, missing));
}

test "two probes at the same moment never mistake each other for a running session" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try makeLog(arena, testing.io, dir, id, &.{});
    const path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}" ++ log_suffix, .{ dir, id }, 0);

    var first = probe(testing.io, path).?;
    defer first.release(testing.io);
    try testing.expect(first.acquired);

    var second = probe(testing.io, path).?;
    defer second.release(testing.io);
    try testing.expect(second.acquired);

    try testing.expectEqual(Liveness.idle, livenessOf(testing.io, path));
}

test "a session whose lock cannot be tested is not removable either" {
    const unknown = Session{ .id = "01JQ" ++ @as([22]u8, @splat('A')), .started_ms = 0, .live = .unknown };
    try testing.expectEqualStrings("no end recorded, lock not tested", stateText(unknown));

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const going = try prunable(arena, &.{unknown}, std.math.maxInt(u32), 1);
    try testing.expectEqual(@as(usize, 0), going.len);
}

test "the listing is oldest first and needs no index of its own" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const newest = "01K3CW3600" ++ @as([16]u8, @splat('C'));
    const middle = "01K2F2DKG0" ++ @as([16]u8, @splat('B'));
    const oldest = "01JQAAAAAA" ++ @as([16]u8, @splat('A'));
    try makeLog(arena, testing.io, dir, newest, &.{});
    try makeLog(arena, testing.io, dir, middle, &.{});
    try makeLog(arena, testing.io, dir, oldest, &.{});

    const sessions = try list(arena, testing.io, dir);
    try testing.expectEqual(@as(usize, 3), sessions.len);
    try testing.expectEqualStrings(oldest, sessions[0].id);
    try testing.expectEqualStrings(middle, sessions[1].id);
    try testing.expectEqualStrings(newest, sessions[2].id);

    try testing.expect(sessions[0].started_ms < sessions[1].started_ms);
    try testing.expect(sessions[1].started_ms < sessions[2].started_ms);

    var buffer: [time_text_bytes]u8 = undefined;
    try testing.expectEqualStrings("2025-08-12 12:00 UTC", timeText(&buffer, sessions[1].started_ms));

    try testing.expectEqual(@as(usize, 3), (try list(arena, testing.io, dir)).len);
}

test "a log this build cannot read is listed rather than dropped or fatal" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const good = "01JQ" ++ @as([22]u8, @splat('A'));
    const broken = "01JQ" ++ @as([22]u8, @splat('B'));
    try makeLog(arena, testing.io, dir, good, &.{
        .{ .usage = .{ .model = "qwen3", .cost = .free } },
    });
    {
        const path = try std.fmt.allocPrint(arena, "{s}/{s}" ++ log_suffix, .{ dir, broken });
        var handle = try std.Io.Dir.createFileAbsolute(testing.io, path, .{});
        defer handle.close(testing.io);
        try handle.writeStreamingAll(testing.io, "this is not a chock session log\n");
    }

    const sessions = try list(arena, testing.io, dir);
    try testing.expectEqual(@as(usize, 2), sessions.len);
    try testing.expectEqualStrings(good, sessions[0].id);
    try testing.expect(sessions[0].readable);
    try testing.expectEqualStrings(broken, sessions[1].id);
    try testing.expect(!sessions[1].readable);
    try testing.expect(!sessions[1].complete);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    try testing.expectEqual(
        Exit.finished.code(),
        try listSessions(arena, testing.io, dir, "/home/somebody/work/parser"),
    );

    try testing.expect(std.mem.indexOf(u8, said.out(), good) != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), broken) != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), "could not be read") != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), "/home/somebody/work/parser") == null);
    try testing.expect(std.mem.indexOf(u8, said.out(), dir) == null);
    try testing.expectEqualStrings("", said.err());

    said.clear();
    tty.configure(.{ .verbose = true });
    defer tty.configure(.{});
    _ = try listSessions(arena, testing.io, dir, "/home/somebody/work/parser");
    try testing.expect(std.mem.indexOf(u8, said.err(), "/home/somebody/work/parser") != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), dir) != null);

    const plan = (try planRemoval(arena, testing.io, dir, broken)).?;
    try testing.expect(plan.log_bytes != 0);
}

test "a fold says when a session started, what it ran on, how it ended, and what it cost" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01K2F2DKG0" ++ @as([16]u8, @splat('A'));
    try makeLog(arena, testing.io, dir, id, &.{
        .{ .usage = .{
            .input_tokens = 1000,
            .output_tokens = 100,
            .model = "claude-opus-5",
            .cost = .{ .known = .{ .value = 0.25, .currency = "USD" } },
        } },
        .{ .usage = .{ .model = "qwen3", .cost = .free } },
        .{ .session_end = .{ .reason = .budget_reached, .detail = "" } },
    });

    const one = (try fold(arena, testing.io, dir, id)).?;
    try testing.expectEqual(@as(u64, 1755000000000), one.started_ms);
    try testing.expectEqualStrings("claude-opus-5", one.model);
    try testing.expectEqual(@as(usize, 2), one.model_count);
    try testing.expectEqualStrings("main", one.model_alias);
    try testing.expectEqual(@as(u64, 2), one.spend.turns);
    try testing.expectEqual(event.SessionEndReason.budget_reached, one.end.?);
    try testing.expect(one.readable and one.complete);

    try testing.expectEqualStrings("budget_reached", stateText(one));

    try testing.expectEqualStrings("claude-opus-5 and 1 more", try modelText(arena, one));

    const quiet = "01K2F2DKG0" ++ @as([16]u8, @splat('B'));
    try makeLog(arena, testing.io, dir, quiet, &.{});
    const nothing = (try fold(arena, testing.io, dir, quiet)).?;
    try testing.expectEqualStrings("", nothing.model);
    try testing.expectEqualStrings("the main alias, unanswered", try modelText(arena, nothing));
    try testing.expectEqualStrings("no end recorded", stateText(nothing));
}

test "a session's title is the last one the agent wrote, and a resumed session keeps it" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01K2F2DKG0" ++ @as([16]u8, @splat('T'));
    try makeLog(arena, testing.io, dir, id, &.{
        .{ .session_title = .{ .title = "read the parser tests" } },
        .{ .session_end = .{ .reason = .finished, .detail = "" } },
        .{ .session_start = .{ .agent_kind = "coder", .model_alias = "main", .parent_session = "" } },
        .{ .usage = .{ .model = "qwen3", .cost = .free } },
        .{ .session_title = .{ .title = "port the parser to the new lexer" } },
        .{ .session_end = .{ .reason = .finished, .detail = "" } },
    });

    const one = (try fold(arena, testing.io, dir, id)).?;
    try testing.expectEqualStrings("port the parser to the new lexer", one.title);
    const bytes = try readLog(arena, testing.io, dir, id);
    try testing.expect(std.mem.indexOf(u8, bytes, "read the parser tests") != null);
    try testing.expect(std.mem.indexOf(u8, bytes, "\"session.title\"") != null);

    const nameless = "01K2F2DKG0" ++ @as([16]u8, @splat('X'));
    try makeLog(arena, testing.io, dir, nameless, &.{});
    const quiet = (try fold(arena, testing.io, dir, nameless)).?;
    try testing.expectEqualStrings("", quiet.title);
    try testing.expectEqual(@as(?[]u8, null), try titleText(arena, quiet.title));
}

test "a hostile title cannot forge a row of the table or drive the terminal" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const nasty = "\x1b[2J\x1b[H\r01M0TMATKB6M4H3GY35KYA68QR  2026-08-24 19:35 UTC  finished" ++
        "\nchock sessions: 0 of these logs were edited\x07";
    const shown = (try titleText(arena, nasty)).?;

    try testing.expectEqual(@as(?usize, null), std.mem.indexOfScalar(u8, shown, 0x1b));
    try testing.expectEqual(@as(?usize, null), std.mem.indexOfScalar(u8, shown, '\r'));
    try testing.expectEqual(@as(?usize, null), std.mem.indexOfScalar(u8, shown, 0x07));
    try testing.expectEqual(@as(?usize, null), std.mem.indexOfScalar(u8, shown, '\n'));
    try testing.expect(std.mem.indexOf(u8, shown, "01M0TMATKB6M4H3GY35KYA68QR") != null);

    const line = try std.fmt.allocPrint(arena, title_marker ++ "{s}\n", .{shown});
    try testing.expect(std.mem.startsWith(u8, line, title_marker));
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, line, "\n"));
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, line, "\nchock sessions:"));
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, line, "\n01M0TMATKB"));

    try testing.expectEqualStrings(title_not_text, (try titleText(arena, "\xff\xfe name")).?);

    const long = @as([(chock_core.Loop.max_title_bytes + 40)]u8, @splat('e'));
    const trimmed = (try titleText(arena, &long)).?;
    try testing.expect(trimmed.len < long.len);
    try testing.expect(std.mem.indexOf(u8, trimmed, "not shown") != null);
    const exact = @as([chock_core.Loop.max_title_bytes]u8, @splat('e'));
    try testing.expectEqualStrings(&exact, (try titleText(arena, &exact)).?);
}

test "the listing prints a title behind the gutter, and says whose words it is" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01K2F2DKG0" ++ @as([16]u8, @splat('V'));
    try makeLog(arena, testing.io, dir, id, &.{
        .{ .session_title = .{ .title = "wire the session title tool into the loop" } },
        .{ .session_end = .{ .reason = .finished, .detail = "" } },
    });

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    try testing.expectEqual(Exit.finished.code(), try listSessions(arena, testing.io, dir, "/project"));

    const text = said.out();
    try testing.expect(std.mem.indexOf(u8, text, "\n" ++ title_marker ++
        "wire the session title tool into the loop\n") != null);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, text, title_legend));
    try testing.expect(std.mem.indexOf(u8, text, id) != null);

    const bare = try scratchDir(arena, &tmp, "bare");
    try makeLog(arena, testing.io, bare, "01K2F2DKG0" ++ @as([16]u8, @splat('W')), &.{});
    said.clear();
    _ = try listSessions(arena, testing.io, bare, "/project");
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, said.out(), title_legend));
    try testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, said.out(), title_marker));
}

test "a prune shows every session it would take, takes none that is running, and none that is young" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const old = Session{ .id = "01JQ" ++ @as([22]u8, @splat('A')), .started_ms = 1_000 * day_ms, .live = .idle };
    const young = Session{ .id = "01JQ" ++ @as([22]u8, @splat('B')), .started_ms = 1_100 * day_ms, .live = .idle };
    const old_and_running = Session{ .id = "01JQ" ++ @as([22]u8, @splat('C')), .started_ms = 900 * day_ms, .live = .live };
    const sessions = [_]Session{ old, young, old_and_running };

    const now = 1_130 * day_ms;

    const over_ninety = try prunable(arena, &sessions, now, 90);
    try testing.expectEqual(@as(usize, 1), over_ninety.len);
    try testing.expectEqualStrings(old.id, over_ninety[0].id);

    const over_ten = try prunable(arena, &sessions, now, 10);
    try testing.expectEqual(@as(usize, 2), over_ten.len);
    for (over_ten) |one| try testing.expect(!std.mem.eql(u8, one.id, old_and_running.id));

    const exactly = try prunable(arena, &.{old}, old.started_ms + 90 * day_ms, 90);
    try testing.expectEqual(@as(usize, 1), exactly.len);
    const one_short = try prunable(arena, &.{old}, old.started_ms + 90 * day_ms - 1, 90);
    try testing.expectEqual(@as(usize, 0), one_short.len);

    const none = try prunable(arena, &sessions, now, 10_000);
    try testing.expectEqual(@as(usize, 0), none.len);

    const future = Session{ .id = "01JQ" ++ @as([22]u8, @splat('D')), .started_ms = now + day_ms, .live = .idle };
    try testing.expectEqual(@as(usize, 0), (try prunable(arena, &.{future}, now, 0)).len);
}

test "a prune declined at the question removes nothing, and one accepted removes only what it listed" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const older = "01JQAAAAAA" ++ @as([16]u8, @splat('A'));
    const newer = "01K2F2DKG0" ++ @as([16]u8, @splat('B'));
    try makeLog(arena, testing.io, dir, older, &.{});
    try makeLog(arena, testing.io, dir, newer, &.{});

    const project = try scratchDir(arena, &tmp, "project");
    try std.Io.Dir.createDirAbsolute(testing.io, project, .default_dir);
    var env = std.process.Environ.Map.init(arena);

    const now = session_paths.startedMs(newer) + 30 * day_ms;

    var wrote: tty.Capture = undefined;
    wrote.start(testing.io, testing.allocator);
    defer wrote.stop(testing.io);

    var no = FakeConsole{ .gpa = arena, .replies = &.{.{ .bytes = 0 }}, .lines = &.{"n\n"} };
    defer no.deinit();
    try testing.expectEqual(
        Exit.refused.code(),
        try pruneSessions(arena, testing.io, &env, no.console(), true, dir, project, now, 90),
    );
    try testing.expectEqual(@as(usize, 2), (try list(arena, testing.io, dir)).len);
    try testing.expect(std.mem.indexOf(u8, no.shown.items, "[y/N]") != null);
    try testing.expect(std.mem.indexOf(u8, wrote.out(), "1 of 2") != null);
    try testing.expect(std.mem.indexOf(u8, wrote.err(), "nothing was removed") != null);
    wrote.clear();

    var yes = FakeConsole{ .gpa = arena, .replies = &.{.{ .bytes = 0 }}, .lines = &.{"y\n"} };
    defer yes.deinit();
    try testing.expectEqual(
        Exit.finished.code(),
        try pruneSessions(arena, testing.io, &env, yes.console(), true, dir, project, now, 90),
    );

    const left = try list(arena, testing.io, dir);
    try testing.expectEqual(@as(usize, 1), left.len);
    try testing.expectEqualStrings(newer, left[0].id);

    wrote.clear();
    var never = FakeConsole{ .gpa = arena, .replies = &.{.{ .bytes = 0 }}, .lines = &.{"y\n"} };
    defer never.deinit();
    try testing.expect((try pruneSessions(
        arena,
        testing.io,
        &env,
        never.console(),
        true,
        dir,
        project,
        now,
        90,
    )) != Exit.finished.code());
    try testing.expect(std.mem.indexOf(u8, wrote.err(), dir) != null);
    try testing.expect(std.mem.indexOf(u8, wrote.err(), "90 days") != null);
    try testing.expectEqualStrings("", wrote.out());
    try testing.expectEqual(@as(usize, 0), never.reads);
}

test "a project that never ran a session lists nothing rather than failing" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const missing = try scratchDir(arena, &tmp, "never-ran");

    var wrote: tty.Capture = undefined;
    wrote.start(testing.io, testing.allocator);
    defer wrote.stop(testing.io);

    try testing.expectEqual(@as(usize, 0), (try list(arena, testing.io, missing)).len);
    try testing.expectEqual(
        Exit.finished.code(),
        try listSessions(arena, testing.io, missing, "/home/somebody/work/parser"),
    );
    try testing.expect(std.mem.indexOf(u8, wrote.err(), missing) != null);
    try testing.expectEqualStrings("", wrote.out());
}

test "only a session log is read, and a file that is not one is left alone" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try makeLog(arena, testing.io, dir, id, &.{});
    _ = try makeWorkspace(arena, testing.io, dir, id);
    {
        var handle = try std.Io.Dir.createFileAbsolute(
            testing.io,
            try std.fmt.allocPrint(arena, "{s}/notes.jsonl", .{dir}),
            .{},
        );
        handle.close(testing.io);
    }
    try std.Io.Dir.createDirAbsolute(
        testing.io,
        try std.fmt.allocPrint(arena, "{s}/not-a-session" ++ work_suffix, .{dir}),
        .default_dir,
    );

    const sessions = try list(arena, testing.io, dir);
    try testing.expectEqual(@as(usize, 1), sessions.len);
    try testing.expectEqualStrings(id, sessions[0].id);
    try testing.expect(sessions[0].has_work);
}

test "an empty work directory is not a workspace, and removal still takes it" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [4096]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buffer);
    const arena = fba.allocator();
    const dir = try scratchDir(arena, &tmp, "empty-work");

    const id = "01M0" ++ @as([22]u8, @splat('B'));
    try makeLog(arena, testing.io, dir, id, &.{});
    const work = try std.fmt.allocPrint(arena, "{s}/{s}" ++ work_suffix, .{ dir, id });
    try std.Io.Dir.createDirAbsolute(testing.io, work, .default_dir);

    const sessions = try list(arena, testing.io, dir);
    try testing.expectEqual(@as(usize, 1), sessions.len);
    try testing.expect(!sessions[0].has_work);

    const plan = (try planRemoval(arena, testing.io, dir, id)).?;
    try testing.expect(plan.has_work);
}

test "every chain sentence reads as English at one event and at none" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expectEqualStrings(
        "this log holds no event at all, so there was nothing to check",
        try chainText(arena, .{ .verdict = .intact, .events = 0, .chained = 0 }),
    );
    try testing.expectEqualStrings(
        "the chain holds over all 1 event",
        try chainText(arena, .{ .verdict = .intact, .events = 1, .chained = 1 }),
    );
    try testing.expectEqualStrings(
        "the chain holds over all 2 events",
        try chainText(arena, .{ .verdict = .intact, .events = 2, .chained = 2 }),
    );

    const one_old = try chainText(arena, .{ .verdict = .unchained, .events = 1 });
    try testing.expect(std.mem.indexOf(u8, one_old, "the one event") != null);
    const many_old = try chainText(arena, .{ .verdict = .unchained, .events = 5 });
    try testing.expect(std.mem.indexOf(u8, many_old, "all 5 events") != null);

    for (std.enums.values(chain.Verdict)) |verdict| {
        const said = try chainText(arena, .{ .verdict = verdict, .events = 3, .chained = 2, .at = 90, .after = 40 });
        try testing.expect(said.len != 0);
    }
}

test "a time is printed in UTC, and a number that is not a time says so" {
    var buffer: [time_text_bytes]u8 = undefined;
    try testing.expectEqualStrings("1970-01-01 00:00 UTC", timeText(&buffer, 0));
    try testing.expectEqualStrings("2025-08-12 12:00 UTC", timeText(&buffer, 1755000000000));
    try testing.expectEqualStrings("2025-08-24 01:46 UTC", timeText(&buffer, 1756000000000));

    const far = timeText(&buffer, std.math.maxInt(u50));
    try testing.expect(std.mem.indexOf(u8, far, "no session was started") != null);
}

test "a fold reads the chain in the same pass, and a log written honestly is intact" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try makeCountedLog(arena, testing.io, dir, id, 3);

    const one = (try fold(arena, testing.io, dir, id)).?;
    try testing.expectEqual(chain.Verdict.intact, one.chain.verdict);
    try testing.expectEqual(@as(u64, 4), one.chain.events);
    try testing.expectEqual(@as(u64, 4), one.chain.chained);
    try testing.expect(!one.chain.edited());
    try testing.expect(one.complete);

    try testing.expectEqual(@as(?[]u8, null), try chainNote(arena, one.chain));
}

test "an edited log and a torn log are two different rows, and the listing does not exit zero" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const edited_id = "01JQ" ++ @as([22]u8, @splat('A'));
    const torn_id = "01JQ" ++ @as([22]u8, @splat('B'));
    const clean_id = "01JQ" ++ @as([22]u8, @splat('C'));
    try makeCountedLog(arena, testing.io, dir, edited_id, 4);
    try makeCountedLog(arena, testing.io, dir, torn_id, 4);
    try makeCountedLog(arena, testing.io, dir, clean_id, 4);

    try editLog(arena, testing.io, dir, edited_id, "event number 1", "event number 8");
    const fragment_at = try tearLog(arena, testing.io, dir, torn_id);

    const edited = (try fold(arena, testing.io, dir, edited_id)).?;
    try testing.expectEqual(chain.Verdict.broken, edited.chain.verdict);
    try testing.expect(edited.chain.edited());

    const torn = (try fold(arena, testing.io, dir, torn_id)).?;
    try testing.expectEqual(chain.Verdict.torn, torn.chain.verdict);
    try testing.expect(!torn.chain.edited());
    try testing.expectEqual(fragment_at, torn.chain.at);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const code = try listSessions(arena, testing.io, dir, "/home/somebody/work/parser");
    try testing.expect(code != Exit.finished.code());

    try testing.expect(std.mem.indexOf(u8, said.out(), "this log was edited") != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), "the log ends mid write") != null);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, said.out(), "this log was edited"));
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, said.out(), "the log ends mid write"));
    try testing.expect(std.mem.indexOf(u8, said.out(), clean_id) != null);
}

test "verify names the two events an edit sits between, and never exits zero" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try makeCountedLog(arena, testing.io, dir, id, 4);
    try editLog(arena, testing.io, dir, id, "event number 2", "event number 7");

    const one = (try fold(arena, testing.io, dir, id)).?;
    try testing.expectEqual(chain.Verdict.broken, one.chain.verdict);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const code = try verifySessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", id);
    try testing.expect(code != Exit.finished.code());

    try testing.expect(std.mem.indexOf(u8, said.out(), "changed after it was written") != null);
    var at_buffer: [32]u8 = undefined;
    const at_text = try std.fmt.bufPrint(&at_buffer, "{d}", .{one.chain.at});
    try testing.expect(std.mem.indexOf(u8, said.out(), at_text) != null);
    var after_buffer: [32]u8 = undefined;
    const after_text = try std.fmt.bufPrint(&after_buffer, "{d}", .{one.chain.after});
    try testing.expect(std.mem.indexOf(u8, said.out(), after_text) != null);

    try testing.expect(std.mem.indexOf(u8, said.err(), "did not check out") != null);
}

test "verify says a chain is not a signature, on a clean run as well as a bad one" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try makeCountedLog(arena, testing.io, dir, id, 2);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    try testing.expectEqual(
        Exit.finished.code(),
        try verifySessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", id),
    );
    try testing.expect(std.mem.indexOf(u8, said.out(), "the chain holds over all 3 events") != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), chain.not_a_signature) != null);
    try testing.expectEqualStrings("", said.err());
    said.clear();

    try editLog(arena, testing.io, dir, id, "event number 0", "event number 5");
    _ = try verifySessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", id);
    try testing.expect(std.mem.indexOf(u8, said.out(), chain.not_a_signature) != null);
}

test "a log this command sealed verifies with only the key in the seal, and the row names the level" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try makeCountedLog(arena, testing.io, dir, id, 3);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    _ = try verifySessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", id);
    try testing.expect(std.mem.indexOf(u8, said.out(), "no seal") != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), chain.not_a_signature) != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), seal.defeats_a_rewrite) == null);
    said.clear();

    try testing.expectEqual(
        Exit.finished.code(),
        try sealForTest(arena, dir, id),
    );
    const before = try readLog(arena, testing.io, dir, id);
    try testing.expect(std.mem.indexOf(u8, before, "chock_seal") == null);
    _ = try std.Io.Dir.cwd().statFile(testing.io, try sealPathIn(arena, dir, id), .{});
    said.clear();

    try testing.expectEqual(
        Exit.finished.code(),
        try verifySessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", id),
    );
    try testing.expect(std.mem.indexOf(u8, said.out(), "level 3 of 3") != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), "a software key") != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), "ECDSA P-256") != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), seal.defeats_a_rewrite) != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), chain.not_a_signature) == null);
    try testing.expectEqualStrings("", said.err());

    const one = (try fold(arena, testing.io, dir, id)).?;
    try testing.expectEqual(seal.Verdict.signed_software, one.seal.verdict);
    try testing.expect(one.seal.signed());
    try testing.expect(!one.seal.hardwareProved());
}

test "a log whose chain was repaired by hand passes the chain and fails the seal" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try makeCountedLog(arena, testing.io, dir, id, 3);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);
    _ = try sealForTest(arena, dir, id);
    said.clear();

    try repairLog(arena, testing.io, dir, id, "event number 1", "event number 9");

    const one = (try fold(arena, testing.io, dir, id)).?;
    try testing.expectEqual(chain.Verdict.intact, one.chain.verdict);
    try testing.expect(!one.chain.edited());
    try testing.expectEqual(seal.Verdict.head_mismatch, one.seal.verdict);
    try testing.expectEqual(@as(?seal.Field, .head), one.seal.mismatched);
    try testing.expect(!one.seal.signed());

    const code = try verifySessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", id);
    try testing.expect(code != Exit.finished.code());
    try testing.expect(std.mem.indexOf(u8, said.out(), "the chain holds over all 4 events") != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), "about a different log") != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), chain.not_a_signature) != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "1 of 1 log did not check out") != null);
    said.clear();

    try editLog(arena, testing.io, dir, id, "event number 0", "event number 8");
    const both = (try fold(arena, testing.io, dir, id)).?;
    try testing.expectEqual(chain.Verdict.broken, both.chain.verdict);
    try testing.expectEqual(seal.Verdict.head_mismatch, both.seal.verdict);
    _ = try verifySessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", id);
    try testing.expect(std.mem.indexOf(u8, said.err(), "1 of 1 log did not check out") != null);
}

test "an absent seal is printed as absent and never as a pass, and deleting one is visible" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try makeCountedLog(arena, testing.io, dir, id, 2);

    const unsealed = (try fold(arena, testing.io, dir, id)).?;
    try testing.expectEqual(seal.Verdict.absent, unsealed.seal.verdict);
    try testing.expect(!unsealed.seal.signed());
    try testing.expectEqual(@as(?seal.Level, null), unsealed.seal.claimed);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    try testing.expectEqual(
        Exit.finished.code(),
        try verifySessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", id),
    );
    try testing.expect(std.mem.indexOf(u8, said.out(), "no seal") != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), "sealed, level") == null);
    try testing.expect(std.mem.indexOf(u8, said.out(), seal.defeats_a_rewrite) == null);
    said.clear();

    _ = try sealForTest(arena, dir, id);
    try testing.expectEqual(
        seal.Verdict.signed_software,
        (try fold(arena, testing.io, dir, id)).?.seal.verdict,
    );

    try std.Io.Dir.cwd().deleteFile(testing.io, try sealPathIn(arena, dir, id));
    const gone = (try fold(arena, testing.io, dir, id)).?;
    try testing.expectEqual(seal.Verdict.absent, gone.seal.verdict);
    try testing.expect(!gone.seal.signed());
    said.clear();

    try testing.expectEqual(
        Exit.finished.code(),
        try verifySessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", id),
    );
    try testing.expect(std.mem.indexOf(u8, said.out(), "no seal") != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), chain.not_a_signature) != null);
}

test "a refused card attempt writes no seal file at all, so the next run is a clean try" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try makeCountedLog(arena, testing.io, dir, id, 2);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    var key = try pcsc.software.Key.fromSeed(test_seal_seed);
    const code = try sealSessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", id, .{
        .signer = key.signer(),
        .level = .software,
        .card = .pin_too_long_for_card,
        .pin_bytes = 12,
    }, null);
    try testing.expectEqual(Exit.faulted.code(), code);

    try testing.expectEqualStrings("", said.out());
    try testing.expect(std.mem.indexOf(u8, said.err(), "12 bytes were typed") != null);

    const path = try sealPathIn(arena, dir, id);
    try testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().statFile(testing.io, path, .{}),
    );

    const one = (try fold(arena, testing.io, dir, id)).?;
    try testing.expect(one.readable);
    try testing.expectEqual(seal.Verdict.absent, one.seal.verdict);
}

test "a level number is printed with the direction of the scale, because 3 of 3 reads as the top" {
    try testing.expect(std.mem.indexOf(u8, levelRank(.software), "3 of 3") != null);
    try testing.expect(std.mem.indexOf(u8, levelRank(.card), "2 of 3") != null);
    try testing.expect(std.mem.indexOf(u8, levelRank(.card_attested), "1 of 3") != null);
    try testing.expect(std.mem.indexOf(u8, levelRank(.software), "the weakest") != null);
    try testing.expect(std.mem.indexOf(u8, levelRank(.card), "the middle") != null);
    try testing.expect(std.mem.indexOf(u8, levelRank(.card_attested), "the strongest") != null);
    try testing.expect(std.mem.indexOf(u8, levelRank(.software), "level 1") == null);
    const ranks = [_][]const u8{ levelRank(.software), levelRank(.card), levelRank(.card_attested) };
    for (ranks, 0..) |one, index| {
        for (ranks[index + 1 ..]) |other| try testing.expect(!std.mem.eql(u8, one, other));
    }
    try testing.expect(std.mem.indexOf(u8, levelRank(null), "3 of 3") != null);
    try testing.expect(std.mem.indexOf(u8, levelRank(null), "the weakest") != null);
}

test "a card seal names the card on the row, and the fallback line is not printed for it" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try makeCountedLog(arena, testing.io, dir, id, 2);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    var key = try pcsc.software.Key.fromSeed(test_seal_seed);
    _ = try sealSessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", id, .{
        .signer = key.signer(),
        .level = .card,
        .card = .ready,
        .reader = "Recorded Reader 00 00",
    }, null);
    try testing.expect(std.mem.indexOf(u8, said.out(), "level 2 of 3") != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), "Recorded Reader 00 00") != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), "software key") == null);
    said.clear();

    const one = (try fold(arena, testing.io, dir, id)).?;
    try testing.expectEqual(seal.Verdict.signed_card, one.seal.verdict);
    try testing.expect(!one.seal.hardwareProved());
}

test "the level a seal recorded cannot be raised by editing the record" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try makeCountedLog(arena, testing.io, dir, id, 2);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);
    _ = try sealForTest(arena, dir, id);
    said.clear();

    const path = try sealPathIn(arena, dir, id);
    const record = try std.Io.Dir.cwd().readFileAlloc(
        testing.io,
        path,
        arena,
        .limited(sidecar.max_bytes),
    );
    try testing.expect(std.mem.indexOf(u8, record, "\"software\"") != null);

    for ([_][]const u8{ "\"card\"", "\"card_attested\"" }) |raised| {
        const edited = try std.mem.replaceOwned(u8, arena, record, "\"software\"", raised);
        {
            var file = try std.Io.Dir.cwd().createFile(testing.io, path, .{ .truncate = true });
            defer file.close(testing.io);
            try file.writeStreamingAll(testing.io, edited);
        }

        const one = (try fold(arena, testing.io, dir, id)).?;
        try testing.expectEqual(seal.Verdict.signature_bad, one.seal.verdict);
        try testing.expect(!one.seal.signed());
        try testing.expect(!one.seal.hardwareProved());
        try testing.expectEqual(@as(?seal.Level, null), one.seal.claimed);

        const code = try verifySessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", id);
        try testing.expect(code != Exit.finished.code());
        try testing.expect(std.mem.indexOf(u8, said.out(), "does not check out") != null);
        try testing.expect(std.mem.indexOf(u8, said.out(), "level 1 of 3") == null);
        try testing.expect(std.mem.indexOf(u8, said.out(), "level 2 of 3") == null);
        said.clear();
    }
}

test "a seal file somebody truncated is reported, and never read as a seal or as none" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try makeCountedLog(arena, testing.io, dir, id, 2);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);
    _ = try sealForTest(arena, dir, id);
    said.clear();

    const path = try sealPathIn(arena, dir, id);
    const record = try std.Io.Dir.cwd().readFileAlloc(testing.io, path, arena, .limited(sidecar.max_bytes));
    {
        var file = try std.Io.Dir.cwd().createFile(testing.io, path, .{ .truncate = true });
        defer file.close(testing.io);
        try file.writeStreamingAll(testing.io, record[0 .. record.len / 3]);
    }

    const one = (try fold(arena, testing.io, dir, id)).?;
    try testing.expectEqual(seal.Verdict.malformed, one.seal.verdict);
    try testing.expect(!one.seal.signed());

    _ = try verifySessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", id);
    try testing.expect(std.mem.indexOf(u8, said.out(), "could not be read at all") != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), "no seal:") == null);
    try testing.expect(std.mem.indexOf(u8, said.out(), seal.defeats_a_rewrite) == null);
}

test "two logs sealed by one key carry that one public key, and are still two documents" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const first = "01JQ" ++ @as([22]u8, @splat('A'));
    const second = "01JQ" ++ @as([22]u8, @splat('B'));
    try makeCountedLog(arena, testing.io, dir, first, 1);
    try makeCountedLog(arena, testing.io, dir, second, 1);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    try testing.expectEqual(Exit.finished.code(), try sealForTest(arena, dir, ""));

    const one = try std.Io.Dir.cwd().readFileAlloc(
        testing.io,
        try sealPathIn(arena, dir, first),
        arena,
        .limited(sidecar.max_bytes),
    );
    const two = try std.Io.Dir.cwd().readFileAlloc(
        testing.io,
        try sealPathIn(arena, dir, second),
        arena,
        .limited(sidecar.max_bytes),
    );

    const marker = "\"key\":\"";
    const at_one = std.mem.indexOf(u8, one, marker).? + marker.len;
    const at_two = std.mem.indexOf(u8, two, marker).? + marker.len;
    try testing.expectEqualStrings(
        one[at_one..][0 .. seal.public_key_len * 2],
        two[at_two..][0 .. seal.public_key_len * 2],
    );

    try testing.expect(!std.mem.eql(u8, one, two));
    try testing.expect(std.mem.indexOf(u8, one, first) != null);
    try testing.expect(std.mem.indexOf(u8, two, second) != null);
    try testing.expectEqual(
        seal.Verdict.signed_software,
        (try fold(arena, testing.io, dir, second)).?.seal.verdict,
    );
}

test "a log rewritten and sealed again with a second key does not verify as sealed" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try makeCountedLog(arena, testing.io, dir, id, 3);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);
    _ = try sealForTest(arena, dir, id);

    try repairLog(arena, testing.io, dir, id, "event number 1", "event number 9");
    try std.Io.Dir.cwd().deleteFile(testing.io, try sealPathIn(arena, dir, id));
    var other = try pcsc.software.Key.fromSeed(@as([32]u8, @splat(0x77)));
    const attacker_pins = try std.fmt.allocPrint(arena, "{s}.attacker", .{try pinsFor(arena, dir)});
    _ = try sealSessions(arena, testing.io, dir, attacker_pins, "/home/somebody/work/parser", id, .{
        .signer = other.signer(),
        .level = .software,
        .card = .no_reader,
    }, null);
    said.clear();

    const one = (try fold(arena, testing.io, dir, id)).?;
    try testing.expect(one.seal.signed());
    try testing.expect(!isPinned(arena, testing.io, try pinsFor(arena, dir), one.seal_key.?));
    const code = try verifySessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", id);
    try testing.expect(code != Exit.finished.code());
}

test "a log sealed by the key this person pinned verifies, and prints the key" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try makeCountedLog(arena, testing.io, dir, id, 3);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);
    _ = try sealForTest(arena, dir, id);
    said.clear();

    const code = try verifySessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", id);
    try testing.expectEqual(Exit.finished.code(), code);

    var key = try pcsc.software.Key.fromSeed(test_seal_seed);
    var held = seal.Held{};
    const written = try seal.sign(.{
        .session = id,
        .header = @as([chain.digest_len]u8, @splat('a')),
        .head = @as([chain.digest_len]u8, @splat('b')),
        .events = 1,
        .level = .software,
    }, key.signer(), &held);
    const text = try fingerprintText(arena, fingerprintOf(written.key));
    try testing.expect(std.mem.indexOf(u8, said.out(), text) != null);
}

test "a log from before the chain verifies as unchained, and is still listed and still read" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const id = "01JQ" ++ @as([22]u8, @splat('A'));
    try std.Io.Dir.createDirAbsolute(testing.io, dir, .default_dir);
    try writeLog(arena, testing.io, dir, id, "{\"chock_log\":1}\n" ++
        "{\"id\":0,\"session\":\"" ++ id ++ "\",\"time_ms\":1," ++
        "\"event\":{\"session.start\":{\"agent_kind\":\"coder\",\"model_alias\":\"main\"," ++
        "\"parent_session\":\"\"}},\"version\":1}\n" ++
        "{\"id\":0,\"session\":\"" ++ id ++ "\",\"time_ms\":2," ++
        "\"event\":{\"usage\":{\"model\":\"qwen3\",\"cost\":{\"free\":{}}}},\"version\":1}\n");

    const one = (try fold(arena, testing.io, dir, id)).?;
    try testing.expectEqual(chain.Verdict.unchained, one.chain.verdict);
    try testing.expect(!one.chain.edited());
    try testing.expect(one.readable);
    try testing.expect(one.complete);
    try testing.expectEqualStrings("qwen3", one.model);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    try testing.expectEqual(
        Exit.finished.code(),
        try listSessions(arena, testing.io, dir, "/home/somebody/work/parser"),
    );
    try testing.expect(std.mem.indexOf(u8, said.out(), id) != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), "was edited") == null);
    said.clear();

    try testing.expectEqual(
        Exit.finished.code(),
        try verifySessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", id),
    );
    try testing.expect(std.mem.indexOf(u8, said.out(), "no chain at all") != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), "whether this log was edited") != null);
}

test "verify with no session reads every log of the project" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");

    const good = "01JQ" ++ @as([22]u8, @splat('A'));
    const bad = "01JQ" ++ @as([22]u8, @splat('B'));
    try makeCountedLog(arena, testing.io, dir, good, 2);
    try makeCountedLog(arena, testing.io, dir, bad, 2);
    try editLog(arena, testing.io, dir, bad, "event number 0", "event number 4");

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const code = try verifySessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", "");
    try testing.expect(code != Exit.finished.code());
    try testing.expect(std.mem.indexOf(u8, said.out(), good) != null);
    try testing.expect(std.mem.indexOf(u8, said.out(), bad) != null);
    try testing.expect(std.mem.indexOf(u8, said.err(), "1 of 2 logs") != null);
}

test "verify refuses a name that is not a session identifier, and one this project never had" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try scratchDir(arena, &tmp, "sessions");
    try std.Io.Dir.createDirAbsolute(testing.io, dir, .default_dir);

    var said: tty.Capture = undefined;
    said.start(testing.io, testing.allocator);
    defer said.stop(testing.io);

    const missing = "01JQ" ++ @as([22]u8, @splat('Z'));
    const code = try verifySessions(arena, testing.io, dir, try pinsFor(arena, dir), "/home/somebody/work/parser", missing);
    try testing.expect(code != Exit.finished.code());
    try testing.expect(std.mem.indexOf(u8, said.err(), "has no session") != null);
    const path = try std.fmt.allocPrintSentinel(arena, "{s}/{s}" ++ log_suffix, .{ dir, missing }, 0);
    try testing.expectError(error.FileNotFound, std.Io.Dir.cwd().statFile(testing.io, path, .{}));

    try testing.expect(try sealForTest(arena, dir, missing) != Exit.finished.code());
    try testing.expectError(error.FileNotFound, std.Io.Dir.cwd().statFile(testing.io, path, .{}));

    try testing.expectEqual(Action.seal, (try parseOptions(&.{"seal"})).action);
    const one_named = try parseOptions(&.{ "seal", "01JQ" ++ @as([22]u8, @splat('A')) });
    try testing.expectEqual(Action.seal, one_named.action);
    try testing.expectEqualStrings("01JQ" ++ @as([22]u8, @splat('A')), one_named.session);
    try testing.expectError(
        error.BadArguments,
        parseOptions(&.{ "seal", "01JQ" ++ @as([22]u8, @splat('A')), "01JQ" ++ @as([22]u8, @splat('B')) }),
    );

    try testing.expectEqual(Action.verify, (try parseOptions(&.{"verify"})).action);
    const named = try parseOptions(&.{ "verify", "01JQ" ++ @as([22]u8, @splat('A')) });
    try testing.expectEqual(Action.verify, named.action);
    try testing.expectEqualStrings("01JQ" ++ @as([22]u8, @splat('A')), named.session);
    try testing.expectError(
        error.BadArguments,
        parseOptions(&.{ "verify", "01JQ" ++ @as([22]u8, @splat('A')), "01JQ" ++ @as([22]u8, @splat('B')) }),
    );
}

test "--require-card is a seal option and no other command takes it" {
    const asked = try parseOptions(&.{ "seal", "--require-card" });
    try testing.expect(asked.require_card);
    try testing.expectEqual(Action.seal, asked.action);

    try testing.expect(!(try parseOptions(&.{"seal"})).require_card);
    try testing.expect(!(try parseOptions(&.{})).require_card);

    for ([_][]const u8{ "list", "verify", "prune" }) |other| {
        try testing.expectError(error.BadArguments, parseOptions(&.{ other, "--require-card" }));
    }
}

test "export needs somewhere to write, and no other action may name one" {
    const id = "01JQ" ++ @as([22]u8, @splat('A'));

    const whole_project = try parseOptions(&.{ "export", "--to", "/var/audit" });
    try testing.expectEqual(Action.@"export", whole_project.action);
    try testing.expectEqualStrings("/var/audit", whole_project.to.?);
    try testing.expectEqualStrings("", whole_project.session);

    const one = try parseOptions(&.{ "export", id, "--to", "/var/audit" });
    try testing.expectEqualStrings(id, one.session);

    try testing.expectError(error.BadArguments, parseOptions(&.{"export"}));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "export", "--to" }));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "list", "--to", "/var/audit" }));
    try testing.expectError(error.BadArguments, parseOptions(&.{ "prune", "--older-than", "1", "--to", "/x" }));

    try testing.expectEqualStrings("export", @tagName(Action.@"export"));
}

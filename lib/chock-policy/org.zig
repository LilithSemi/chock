//! The org bundle: the policy an organisation gives an installation, above the
//! project's own `chock.zon`, which may only narrow it.

const std = @import("std");
const table = @import("table.zig");
const subagent = @import("subagents.zig");
const limits_mod = @import("limits.zig");
const nix_mod = @import("nix.zig");
const search_mod = @import("search.zig");
const sandbox_mod = @import("sandbox.zig");

const Ed25519 = std.crypto.sign.Ed25519;

pub const file_name = "org-policy.zon";

pub const max_file_bytes = 1 << 20;

pub const max_subject_bytes = 256;

pub const max_issuer_bytes = 256;

/// A file above this was written by a newer Chock.
pub const max_version: u32 = 1;

pub const max_sinks: usize = 4;

pub const max_sink_path_bytes = 4096;

pub const RequiredSink = struct {
    kind: Kind,
    path: []const u8,

    pub const Kind = enum {
        directory,
        syslog,
        /// The platform that issued this bundle. It names no path,
        /// because a bundle holds no address and no secret.
        issuer,
    };
};

pub const BudgetCeiling = struct {
    max_cost: f64,
    currency: []const u8 = "",
};

pub const Bundle = struct {
    subject: []const u8 = "",
    issuer: []const u8 = "",
    issued_ms: i64 = 0,
    expires_ms: i64 = 0,
    rules: []const table.Rule = &.{},
    sinks: []const RequiredSink = &.{},
    budget: ?BudgetCeiling = null,
    subagents: ?subagent.Ceiling = null,
    limits: ?limits_mod.Ceiling = null,
    nix: ?nix_mod.Ceiling = null,
    search: ?search_mod.Ceiling = null,
    /// Absent is not empty: an empty list would forbid the driver every
    /// session uses today.
    sandbox: ?sandbox_mod.Ceiling = null,
    /// A union, not a minimum: a project adds to this list and can take
    /// nothing off it.
    deny_read: []const []const u8 = &.{},
    version: u32 = 1,

    /// An expired bundle keeps binding, in full and for ever: dropping one
    /// can only widen. `refusalForInstall` refuses to install one, but does
    /// not stop it binding a machine that already has it.
    pub fn expiredAt(self: *const Bundle, now_ms: i64) bool {
        if (self.expires_ms == 0) return false;
        return now_ms > self.expires_ms;
    }

    pub fn expiredForMs(self: *const Bundle, now_ms: i64) ?i64 {
        if (!self.expiredAt(now_ms)) return null;
        return now_ms -| self.expires_ms;
    }
};

pub const ParseError = error{
    OutOfMemory,
    InvalidBundle,
    InvalidPattern,
    TooManyRules,
    NameTooLong,
    VersionTooNew,
    TooManySinks,
    InvalidSinkPath,
    InvalidBudgetCeiling,
    InvalidSubagentCeiling,
    InvalidLimitsCeilingEmpty,
    InvalidLimitsCeilingSetting,
    InvalidNixCeilingEmpty,
    InvalidNixCeilingSetting,
};

pub const LoadError = ParseError || error{
    /// The ordinary answer for an installation nobody gave a bundle.
    NoBundleFile,
    BundleTooLarge,
    ReadFailed,
};

pub const Diagnostic = union(enum) {
    not_valid: ZonFailure,
    read_failed: anyerror,
    too_many_rules: usize,
    pattern_matches_everything: []const u8,
    pattern_malformed: []const u8,
    name_too_long: NameTooLong,
    version_too_new: u32,
    too_many_sinks: usize,
    /// A position, never the path itself: a borrowed string would dangle
    /// once `parse` frees a bundle that fails to validate.
    sink_path_empty: usize,
    sink_path_relative: usize,
    sink_path_too_long: usize,
    sink_path_on_issuer: usize,
    budget_max_cost_not_positive: f64,
    subagent_ceiling_names_nothing,
    limits_ceiling_names_nothing,
    invalid_limits_ceiling: InvalidLimitsCeiling,
    nix_ceiling_names_nothing,
    invalid_nix_ceiling: InvalidNixCeiling,

    pub const InvalidLimitsCeiling = struct {
        field: []const u8,
        reason: limits_mod.SettingError,
    };

    pub const InvalidNixCeiling = struct {
        field: []const u8,
        reason: nix_mod.BytesError,
    };

    pub const NameTooLong = struct {
        field: []const u8,
        held: usize,
        bound: usize,
    };

    /// `arena` backs `diag`'s messages and must outlive it; `deinit` frees both together.
    pub const ZonFailure = struct {
        arena: std.heap.ArenaAllocator,
        diag: std.zon.parse.Diagnostics,
    };

    pub fn deinit(self: *Diagnostic, gpa: std.mem.Allocator) void {
        _ = gpa;
        switch (self.*) {
            .not_valid => |*zf| zf.arena.deinit(),
            else => {},
        }
        self.* = undefined;
    }

    pub fn format(self: *const Diagnostic, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self.*) {
            .not_valid => |*zf| try writer.print(
                "the org policy bundle is not valid:\n{f}",
                .{zf.diag.fmt(file_name)},
            ),
            .read_failed => |err| try writer.print(
                "reading the org policy bundle failed: {s}",
                .{@errorName(err)},
            ),
            .too_many_rules => |held| try writer.print(
                "the org policy bundle holds {d} rules, and this reader accepts {d}",
                .{ held, table.max_rules },
            ),
            .pattern_matches_everything => |field| try writer.print(
                "the org policy bundle has a rule whose {s} holds \"*\". Leave the field out to match every value.",
                .{field},
            ),
            .pattern_malformed => |field| try writer.print(
                "the org policy bundle has a rule whose {s} holds an invalid name. A name matches itself, and a name that ends in \".*\" matches every name below it.",
                .{field},
            ),
            .name_too_long => |name| try writer.print(
                "the org policy bundle holds a {s} of {d} bytes, and this reader accepts {d}",
                .{ name.field, name.held, name.bound },
            ),
            .version_too_new => |held| try writer.print(
                "the org policy bundle names version {d}, and this Chock reads up to version {d}. " ++
                    "A bundle this build cannot fully read is refused rather than applied in part, " ++
                    "because the part it cannot read may be the part that narrows something. Update Chock.",
                .{ held, max_version },
            ),
            .too_many_sinks => |held| try writer.print(
                "the org policy bundle requires {d} audit sinks, and this reader accepts {d}. " ++
                    "Every sink is written on the session's own path, once per event.",
                .{ held, max_sinks },
            ),
            .sink_path_empty => |which| try writer.print(
                "audit sink {d} of the org policy bundle names no path.",
                .{which},
            ),
            .sink_path_relative => |which| try writer.print(
                "audit sink {d} of the org policy bundle names a path that is not absolute. " ++
                    "A relative path resolves against whatever directory a session started in, " ++
                    "which is the project the session works on, so the audit trail would land " ++
                    "inside the tree the person under audit owns. Name the path from the root.",
                .{which},
            ),
            .sink_path_on_issuer => |which| try writer.print(
                "audit sink {d} of the org policy bundle names a path and ships to the " ++
                    "platform that issued the bundle, which is one or the other. The " ++
                    "platform is named by the login this machine already holds.",
                .{which},
            ),
            .sink_path_too_long => |which| try writer.print(
                "audit sink {d} of the org policy bundle names a path longer than {d} bytes.",
                .{ which, max_sink_path_bytes },
            ),
            .subagent_ceiling_names_nothing => try writer.writeAll(
                "the org policy bundle's subagent ceiling names neither max_depth nor " ++
                    "max_width, so it caps nothing. Name at least one, or remove the block.",
            ),
            .limits_ceiling_names_nothing => try writer.writeAll(
                "the org policy bundle's limits ceiling names neither processes nor " ++
                    "memory, so it caps nothing. Name at least one, or remove the block.",
            ),
            .invalid_limits_ceiling => |ceiling| try writer.print(
                "the org policy bundle's limits ceiling names a {s} field that {s}",
                .{ ceiling.field, limits_mod.reasonText(ceiling.reason) },
            ),
            .nix_ceiling_names_nothing => try writer.writeAll(
                "the org policy bundle's nix ceiling names none of max_object_bytes, " ++
                    "max_session_bytes, or max_store_bytes, so it caps nothing. Name at least one, or remove the block.",
            ),
            .invalid_nix_ceiling => |ceiling| try writer.print(
                "the org policy bundle's nix ceiling names a {s} field that {s}",
                .{ ceiling.field, nix_mod.reasonText(ceiling.reason) },
            ),
            .budget_max_cost_not_positive => |value| try writer.print(
                "the org policy bundle's budget ceiling must be a number above zero, and this " ++
                    "one is {d}. A ceiling of zero stops every session in this installation on " ++
                    "its first turn, which is not a cap anybody writes on purpose.",
                .{value},
            ),
        }
    }
};

fn note(out: ?*?Diagnostic, value: Diagnostic) bool {
    const slot = out orelse return false;
    if (slot.* != null) return false;
    slot.* = value;
    return true;
}

/// `Bundle` is the wire shape ZON parses directly, so the arena that backs
/// its slices cannot live inside it; this pairs them so `destroy` can find
/// the arena again from the bare `*const Bundle` a caller holds.
const Owned = struct {
    arena: std.heap.ArenaAllocator,
    bundle: Bundle,
};

/// Looser about a field name than `chock.zon`'s reader, on purpose: this
/// layer is a ceiling, so a misspelled key matching more only narrows more.
pub fn parse(
    gpa: std.mem.Allocator,
    source: [:0]const u8,
    diag: ?*?Diagnostic,
) ParseError!*const Bundle {
    const owned = try gpa.create(Owned);
    owned.arena = .init(gpa);
    var arena_owned = true;
    defer if (arena_owned) {
        owned.arena.deinit();
        gpa.destroy(owned);
    };

    var zon_diag: std.zon.parse.Diagnostics = undefined;
    owned.bundle = std.zon.parse.fromSlice(Bundle, .{
        .gpa = gpa,
        .arena = owned.arena.allocator(),
        .source = source,
        .diagnostics = &zon_diag,
        // A member this build has no field for is kept out, not refused: only
        // an unknown version refuses.
        .ignore_unknown_fields = true,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ParseZon => {
            if (note(diag, .{ .not_valid = .{ .arena = owned.arena, .diag = zon_diag } })) {
                arena_owned = false;
                gpa.destroy(owned);
            }
            return error.InvalidBundle;
        },
    };

    try validate(owned.bundle, diag);

    arena_owned = false;
    return &owned.bundle;
}

pub fn load(
    gpa: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    diag: ?*?Diagnostic,
) LoadError!*const Bundle {
    const source = std.Io.Dir.cwd().readFileAllocOptions(
        io,
        path,
        gpa,
        .limited(max_file_bytes),
        .of(u8),
        0,
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.StreamTooLong => return error.BundleTooLarge,
        error.FileNotFound, error.NotDir => return error.NoBundleFile,
        else => {
            _ = note(diag, .{ .read_failed = err });
            return error.ReadFailed;
        },
    };
    defer gpa.free(source);

    return parse(gpa, source, diag);
}

pub fn destroy(gpa: std.mem.Allocator, self: *const Bundle) void {
    const owned: *const Owned = @fieldParentPtr("bundle", self);
    owned.arena.deinit();
    gpa.destroy(owned);
}

fn validate(bundle: Bundle, diag: ?*?Diagnostic) ParseError!void {
    // The version first: every other check assumes a schema this build reads.
    if (bundle.version > max_version) {
        _ = note(diag, .{ .version_too_new = bundle.version });
        return error.VersionTooNew;
    }
    if (bundle.rules.len > table.max_rules) {
        _ = note(diag, .{ .too_many_rules = bundle.rules.len });
        return error.TooManyRules;
    }
    if (bundle.subject.len > max_subject_bytes) {
        _ = note(diag, .{ .name_too_long = .{
            .field = "subject",
            .held = bundle.subject.len,
            .bound = max_subject_bytes,
        } });
        return error.NameTooLong;
    }
    if (bundle.issuer.len > max_issuer_bytes) {
        _ = note(diag, .{ .name_too_long = .{
            .field = "issuer",
            .held = bundle.issuer.len,
            .bound = max_issuer_bytes,
        } });
        return error.NameTooLong;
    }

    for (bundle.rules) |rule| {
        inline for (.{ "agent_kind", "model", "tool", "action" }) |field| {
            try validatePattern(field, @field(rule, field), diag);
        }
    }

    if (bundle.sinks.len > max_sinks) {
        _ = note(diag, .{ .too_many_sinks = bundle.sinks.len });
        return error.TooManySinks;
    }
    for (bundle.sinks, 1..) |sink, which| {
        if (sink.kind == .issuer) {
            if (sink.path.len != 0) {
                _ = note(diag, .{ .sink_path_on_issuer = which });
                return error.InvalidSinkPath;
            }
            continue;
        }
        if (sink.path.len == 0) {
            _ = note(diag, .{ .sink_path_empty = which });
            return error.InvalidSinkPath;
        }
        if (sink.path.len > max_sink_path_bytes) {
            _ = note(diag, .{ .sink_path_too_long = which });
            return error.InvalidSinkPath;
        }
        if (!std.fs.path.isAbsolute(sink.path)) {
            _ = note(diag, .{ .sink_path_relative = which });
            return error.InvalidSinkPath;
        }
    }

    if (bundle.budget) |ceiling| {
        if (!(ceiling.max_cost > 0) or !std.math.isFinite(ceiling.max_cost)) {
            _ = note(diag, .{ .budget_max_cost_not_positive = ceiling.max_cost });
            return error.InvalidBudgetCeiling;
        }
    }

    // Zero is a real ceiling here. An empty block is not.
    if (bundle.subagents) |ceiling| {
        if (ceiling.max_depth == null and ceiling.max_width == null) {
            _ = note(diag, .subagent_ceiling_names_nothing);
            return error.InvalidSubagentCeiling;
        }
    }

    if (bundle.limits) |ceiling| {
        if (ceiling.processes == null and ceiling.memory == null) {
            _ = note(diag, .limits_ceiling_names_nothing);
            return error.InvalidLimitsCeilingEmpty;
        }
        if (ceiling.processes) |text| {
            _ = limits_mod.parseSetting(text) catch |err| {
                _ = note(diag, .{ .invalid_limits_ceiling = .{ .field = "processes", .reason = err } });
                return error.InvalidLimitsCeilingSetting;
            };
        }
        if (ceiling.memory) |text| {
            _ = limits_mod.parseSetting(text) catch |err| {
                _ = note(diag, .{ .invalid_limits_ceiling = .{ .field = "memory", .reason = err } });
                return error.InvalidLimitsCeilingSetting;
            };
        }
    }

    if (bundle.nix) |ceiling| {
        if (ceiling.max_object_bytes == null and ceiling.max_session_bytes == null and
            ceiling.max_store_bytes == null)
        {
            _ = note(diag, .nix_ceiling_names_nothing);
            return error.InvalidNixCeilingEmpty;
        }
        if (ceiling.max_object_bytes) |text| {
            _ = nix_mod.parseBytes(text) catch |err| {
                _ = note(diag, .{ .invalid_nix_ceiling = .{ .field = "max_object_bytes", .reason = err } });
                return error.InvalidNixCeilingSetting;
            };
        }
        if (ceiling.max_session_bytes) |text| {
            _ = nix_mod.parseBytes(text) catch |err| {
                _ = note(diag, .{ .invalid_nix_ceiling = .{ .field = "max_session_bytes", .reason = err } });
                return error.InvalidNixCeilingSetting;
            };
        }
        if (ceiling.max_store_bytes) |text| {
            _ = nix_mod.parseBytes(text) catch |err| {
                _ = note(diag, .{ .invalid_nix_ceiling = .{ .field = "max_store_bytes", .reason = err } });
                return error.InvalidNixCeilingSetting;
            };
        }
    }
}

fn validatePattern(field: []const u8, pattern: ?[]const u8, diag: ?*?Diagnostic) ParseError!void {
    const text = pattern orelse return;
    if (std.mem.eql(u8, text, "*")) {
        _ = note(diag, .{ .pattern_matches_everything = field });
        return error.InvalidPattern;
    }
    if (!table.patternIsWellFormed(text)) {
        _ = note(diag, .{ .pattern_malformed = field });
        return error.InvalidPattern;
    }
}

pub fn refusalForInstall(bundle: *const Bundle, now_ms: i64) ?[]const u8 {
    if (bundle.expiredAt(now_ms)) {
        return "this org policy bundle expired before it was given to Chock. Ask whoever issued " ++
            "it for a current one. A bundle already installed on this machine keeps binding " ++
            "whatever its date says, so nothing is lost by refusing this file.";
    }
    return null;
}

/// What a signature covers, in front of the bundle body. The version is in
/// the signed bytes, so a signature made for one format cannot be read as
/// another.
pub const signature_preamble = "chock-org-policy-v1\n";

/// Where the header value is kept, beside the bundle it signs.
pub const signature_file_name = file_name ++ ".sig";

pub const max_signature_header_bytes = 256;

pub const max_key_id_bytes = 32;

pub const SignatureError = error{
    MalformedSignature,
    MalformedKey,
    SignatureNotValid,
};

/// The two halves of a `chock-signature` header: which key signed, and what
/// it signed with.
pub const Signature = struct {
    key_id: []const u8,
    bytes: [Ed25519.Signature.encoded_length]u8,
};

/// A key id names one key in the list a platform publishes, and this is the
/// set that is read.
pub fn keyIdIsAcceptable(id: []const u8) bool {
    if (id.len == 0 or id.len > max_key_id_bytes) return false;
    for (id) |c| {
        const ok = switch (c) {
            'a'...'z', '0'...'9', '-' => true,
            else => false,
        };
        if (!ok) return false;
    }
    return true;
}

/// Reads a `<key id>:<base64 signature>` header value.
pub fn parseSignature(header: []const u8) error{MalformedSignature}!Signature {
    if (header.len > max_signature_header_bytes) return error.MalformedSignature;
    const colon = std.mem.indexOfScalar(u8, header, ':') orelse return error.MalformedSignature;

    const id = header[0..colon];
    if (!keyIdIsAcceptable(id)) return error.MalformedSignature;

    var bytes: [Ed25519.Signature.encoded_length]u8 = undefined;
    if (!decodedExactly(&bytes, header[colon + 1 ..])) return error.MalformedSignature;
    return .{ .key_id = id, .bytes = bytes };
}

/// Verifies `signature` over `signature_preamble` and then `body`, with the
/// key the platform published under `signature.key_id`.
///
/// The key stays base64 encoded from the moment it is served to the moment it
/// is read here, so a stored key of the wrong length is reported here.
pub fn verifySignature(
    signature: Signature,
    public_key_base64: []const u8,
    body: []const u8,
) SignatureError!void {
    var key_bytes: [Ed25519.PublicKey.encoded_length]u8 = undefined;
    if (!decodedExactly(&key_bytes, public_key_base64)) return error.MalformedKey;
    const key = Ed25519.PublicKey.fromBytes(key_bytes) catch return error.MalformedKey;

    var verifier = (Ed25519.Signature.fromBytes(signature.bytes)).verifier(key) catch
        return error.SignatureNotValid;
    verifier.update(signature_preamble);
    verifier.update(body);
    verifier.verify() catch return error.SignatureNotValid;
}

/// Decodes standard base64 that must fill `out` exactly. A length this does
/// not expect is a fault, never a short read, so the caller says which fault
/// it is.
fn decodedExactly(out: []u8, encoded: []const u8) bool {
    const decoder = std.base64.standard.Decoder;
    const size = decoder.calcSizeForSlice(encoded) catch return false;
    if (size != out.len) return false;
    decoder.decode(out, encoded) catch return false;
    return true;
}

const testing = std.testing;

fn bundleSource(
    gpa: std.mem.Allocator,
    body: []const u8,
) ![:0]u8 {
    return std.fmt.allocPrintSentinel(gpa, ".{{{s}}}", .{body}, 0);
}

test "a bundle states a subject, and reading it verifies nothing about that subject" {
    const gpa = testing.allocator;

    const source = try bundleSource(gpa,
        \\ .subject = "ross@example.org",
        \\ .issuer = "example.org",
        \\ .issued_ms = 1000,
        \\ .expires_ms = 5000,
        \\ .rules = .{ .{ .action = "git.push", .decision = .deny } },
    );
    defer gpa.free(source);

    const bundle = try parse(gpa, source, null);
    defer destroy(gpa, bundle);

    try testing.expectEqualStrings("ross@example.org", bundle.subject);
    try testing.expectEqualStrings("example.org", bundle.issuer);
    try testing.expectEqual(@as(i64, 1000), bundle.issued_ms);
    try testing.expectEqual(@as(i64, 5000), bundle.expires_ms);
    try testing.expectEqual(@as(usize, 1), bundle.rules.len);
    try testing.expectEqualStrings("git.push", bundle.rules[0].action.?);
    try testing.expectEqual(table.Decision.deny, bundle.rules[0].decision);
    try testing.expectEqual(@as(?[]const u8, null), bundle.rules[0].agent_kind);
    try testing.expectEqual(@as(?[]const u8, null), bundle.rules[0].model);
    try testing.expectEqual(@as(?[]const u8, null), bundle.rules[0].tool);

    const anonymous = try parse(gpa, ".{ .rules = .{ .{ .action = \"git.push\", .decision = .deny } } }", null);
    defer destroy(gpa, anonymous);
    try testing.expectEqualStrings("", anonymous.subject);
    try testing.expectEqualStrings("", anonymous.issuer);
    try testing.expectEqual(@as(i64, 0), anonymous.expires_ms);
}

test "an expired bundle keeps binding, says how long ago, and may not be installed" {
    const gpa = testing.allocator;

    const source = try bundleSource(gpa,
        \\ .subject = "ross@example.org",
        \\ .expires_ms = 5000,
        \\ .rules = .{ .{ .action = "provider.public.*", .decision = .deny } },
    );
    defer gpa.free(source);

    const bundle = try parse(gpa, source, null);
    defer destroy(gpa, bundle);

    try testing.expect(bundle.expiredAt(9000));
    try testing.expectEqual(@as(usize, 1), bundle.rules.len);
    try testing.expectEqualStrings("provider.public.*", bundle.rules[0].action.?);

    try testing.expectEqual(@as(?i64, 4000), bundle.expiredForMs(9000));
    try testing.expectEqual(@as(?i64, null), bundle.expiredForMs(4999));
    try testing.expect(!bundle.expiredAt(5000));
    try testing.expect(bundle.expiredAt(5001));

    try testing.expect(refusalForInstall(bundle, 9000) != null);
    try testing.expectEqual(@as(?[]const u8, null), refusalForInstall(bundle, 5000));
    try testing.expectEqual(@as(?[]const u8, null), refusalForInstall(bundle, 1));

    const forever = try parse(gpa, ".{ .rules = .{} }", null);
    defer destroy(gpa, forever);
    try testing.expect(!forever.expiredAt(9000));
    try testing.expect(!forever.expiredAt(std.math.maxInt(i64)));
    try testing.expectEqual(@as(?i64, null), forever.expiredForMs(std.math.maxInt(i64)));
    try testing.expectEqual(@as(?[]const u8, null), refusalForInstall(forever, std.math.maxInt(i64)));
}

test "a bundle from a newer Chock is refused whole, and an unknown field is not" {
    const gpa = testing.allocator;

    var diag: ?Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);
    try testing.expectError(
        error.VersionTooNew,
        parse(gpa, ".{ .version = 2, .rules = .{} }", &diag),
    );
    try testing.expect(diag != null);

    const current = try parse(gpa, ".{ .version = 1, .rules = .{} }", null);
    defer destroy(gpa, current);
    try testing.expectEqual(@as(u32, 1), current.version);

    const with_extra = try parse(
        gpa,
        ".{ .display_name = \"Example Org\", .rules = .{ .{ .action = \"git.push\", .decision = .deny } } }",
        null,
    );
    defer destroy(gpa, with_extra);
    try testing.expectEqual(@as(usize, 1), with_extra.rules.len);
    try testing.expectEqual(table.Decision.deny, with_extra.rules[0].decision);
}

test "a bundle with a pattern the language does not allow is refused before it binds" {
    const gpa = testing.allocator;

    inline for (.{ "agent_kind", "model", "tool", "action" }) |field| {
        var diag: ?Diagnostic = null;
        defer if (diag) |*d| d.deinit(gpa);
        const source = ".{ .rules = .{ .{ ." ++ field ++ " = \"*\", .decision = .deny } } }";
        try testing.expectError(error.InvalidPattern, parse(gpa, source, &diag));
        try testing.expect(diag.? == .pattern_matches_everything);
        try testing.expectEqualStrings(field, diag.?.pattern_matches_everything);
    }

    var malformed: ?Diagnostic = null;
    defer if (malformed) |*d| d.deinit(gpa);
    try testing.expectError(
        error.InvalidPattern,
        parse(gpa, ".{ .rules = .{ .{ .action = \"a.*.b\", .decision = .deny } } }", &malformed),
    );
    try testing.expect(malformed.? == .pattern_malformed);

    const good = try parse(gpa, ".{ .rules = .{ .{ .action = \"provider.*\", .decision = .deny } } }", null);
    defer destroy(gpa, good);
    try testing.expectEqualStrings("provider.*", good.rules[0].action.?);
}

test "a bundle larger than the reader accepts is refused by count and by name length" {
    const gpa = testing.allocator;

    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(gpa);
    try body.appendSlice(gpa, " .rules = .{");
    for (0..table.max_rules + 1) |index| {
        try body.print(gpa, " .{{ .action = \"a{d}\", .decision = .deny }},", .{index});
    }
    try body.appendSlice(gpa, " },");

    const too_many = try bundleSource(gpa, body.items);
    defer gpa.free(too_many);
    var count_diag: ?Diagnostic = null;
    defer if (count_diag) |*d| d.deinit(gpa);
    try testing.expectError(error.TooManyRules, parse(gpa, too_many, &count_diag));
    try testing.expectEqual(@as(usize, table.max_rules + 1), count_diag.?.too_many_rules);

    const long_subject = @as([(max_subject_bytes + 1)]u8, @splat('s'));
    var name_diag: ?Diagnostic = null;
    defer if (name_diag) |*d| d.deinit(gpa);
    try testing.expectError(
        error.NameTooLong,
        parse(gpa, ".{ .subject = \"" ++ long_subject ++ "\", .rules = .{} }", &name_diag),
    );
    try testing.expectEqualStrings("subject", name_diag.?.name_too_long.field);
    try testing.expectEqual(@as(usize, max_subject_bytes + 1), name_diag.?.name_too_long.held);

    const at_bound = @as([max_subject_bytes]u8, @splat('s'));
    const accepted = try parse(gpa, ".{ .subject = \"" ++ at_bound ++ "\", .rules = .{} }", null);
    defer destroy(gpa, accepted);
    try testing.expectEqual(@as(usize, max_subject_bytes), accepted.subject.len);
}

test "a file that is not there is not a fault, and one that is broken names its line" {
    const gpa = testing.allocator;

    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const written = tmp.dir.realPath(io, &path_buffer) catch return error.RealPathFailed;
    const dir_path = path_buffer[0..written];

    const missing = try std.fs.path.join(gpa, &.{ dir_path, file_name });
    defer gpa.free(missing);
    try testing.expectError(error.NoBundleFile, load(gpa, io, missing, null));

    try tmp.dir.writeFile(io, .{ .sub_path = file_name, .data = ".{ .rules = " });
    var diag: ?Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);
    try testing.expectError(error.InvalidBundle, load(gpa, io, missing, &diag));
    try testing.expect(diag.? == .not_valid);

    try tmp.dir.writeFile(io, .{
        .sub_path = file_name,
        .data = ".{ .subject = \"ross\", .rules = .{ .{ .action = \"git.push\", .decision = .deny } } }",
    });
    const bundle = try load(gpa, io, missing, null);
    defer destroy(gpa, bundle);
    try testing.expectEqualStrings("ross", bundle.subject);
    try testing.expectEqual(@as(usize, 1), bundle.rules.len);
}

test "a bundle requires a sink, and an installation that requires none reads as empty" {
    const gpa = testing.allocator;

    const source = try bundleSource(gpa,
        \\ .subject = "ross@example.org",
        \\ .sinks = .{
        \\   .{ .kind = .directory, .path = "/var/audit/chock" },
        \\   .{ .kind = .syslog, .path = "/dev/log" },
        \\ },
        \\ .rules = .{},
    );
    defer gpa.free(source);

    const bundle = try parse(gpa, source, null);
    defer destroy(gpa, bundle);

    try testing.expectEqual(@as(usize, 2), bundle.sinks.len);
    try testing.expectEqual(RequiredSink.Kind.directory, bundle.sinks[0].kind);
    try testing.expectEqualStrings("/var/audit/chock", bundle.sinks[0].path);
    try testing.expectEqual(RequiredSink.Kind.syslog, bundle.sinks[1].kind);
    try testing.expectEqualStrings("/dev/log", bundle.sinks[1].path);

    const none = try parse(gpa, ".{ .rules = .{ .{ .action = \"git.push\", .decision = .deny } } }", null);
    defer destroy(gpa, none);
    try testing.expectEqual(@as(usize, 0), none.sinks.len);
}

test "an expired bundle keeps requiring its sinks, the same way it keeps binding its rules" {
    const gpa = testing.allocator;

    const source = try bundleSource(gpa,
        \\ .expires_ms = 5000,
        \\ .sinks = .{ .{ .kind = .directory, .path = "/var/audit/chock" } },
        \\ .rules = .{},
    );
    defer gpa.free(source);

    const bundle = try parse(gpa, source, null);
    defer destroy(gpa, bundle);

    try testing.expect(bundle.expiredAt(9000));
    try testing.expectEqual(@as(usize, 1), bundle.sinks.len);
    try testing.expectEqualStrings("/var/audit/chock", bundle.sinks[0].path);
    try testing.expectEqual(@as(?i64, 4000), bundle.expiredForMs(9000));
}

test "a required sink that is not an absolute path is refused before it binds" {
    const gpa = testing.allocator;

    var relative: ?Diagnostic = null;
    defer if (relative) |*d| d.deinit(gpa);
    try testing.expectError(error.InvalidSinkPath, parse(
        gpa,
        ".{ .sinks = .{ .{ .kind = .directory, .path = \"audit\" } }, .rules = .{} }",
        &relative,
    ));
    try testing.expectEqual(@as(usize, 1), relative.?.sink_path_relative);

    const said = try std.fmt.allocPrint(gpa, "{f}", .{&relative.?});
    defer gpa.free(said);
    try testing.expect(std.mem.indexOf(u8, said, "the tree the person under audit owns") != null);

    var second: ?Diagnostic = null;
    defer if (second) |*d| d.deinit(gpa);
    try testing.expectError(error.InvalidSinkPath, parse(
        gpa,
        ".{ .sinks = .{ .{ .kind = .syslog, .path = \"/dev/log\" }, " ++
            ".{ .kind = .directory, .path = \"./here\" } }, .rules = .{} }",
        &second,
    ));
    try testing.expectEqual(@as(usize, 2), second.?.sink_path_relative);

    var empty: ?Diagnostic = null;
    defer if (empty) |*d| d.deinit(gpa);
    try testing.expectError(error.InvalidSinkPath, parse(
        gpa,
        ".{ .sinks = .{ .{ .kind = .directory, .path = \"\" } }, .rules = .{} }",
        &empty,
    ));
    try testing.expectEqual(@as(usize, 1), empty.?.sink_path_empty);

    const long = "/" ++ @as([max_sink_path_bytes]u8, @splat('p'));
    var too_long: ?Diagnostic = null;
    defer if (too_long) |*d| d.deinit(gpa);
    try testing.expectError(error.InvalidSinkPath, parse(
        gpa,
        ".{ .sinks = .{ .{ .kind = .directory, .path = \"" ++ long ++ "\" } }, .rules = .{} }",
        &too_long,
    ));
    try testing.expectEqual(@as(usize, 1), too_long.?.sink_path_too_long);

    const at_bound = "/" ++ @as([(max_sink_path_bytes - 1)]u8, @splat('p'));
    const accepted = try parse(
        gpa,
        ".{ .sinks = .{ .{ .kind = .directory, .path = \"" ++ at_bound ++ "\" } }, .rules = .{} }",
        null,
    );
    defer destroy(gpa, accepted);
    try testing.expectEqual(@as(usize, max_sink_path_bytes), accepted.sinks[0].path.len);
}

test "a bundle that requires more sinks than the reader accepts is refused" {
    const gpa = testing.allocator;

    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(gpa);
    try body.appendSlice(gpa, " .rules = .{}, .sinks = .{");
    for (0..max_sinks + 1) |index| {
        try body.print(gpa, " .{{ .kind = .directory, .path = \"/var/audit/{d}\" }},", .{index});
    }
    try body.appendSlice(gpa, " },");

    const source = try bundleSource(gpa, body.items);
    defer gpa.free(source);

    var diag: ?Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);
    try testing.expectError(error.TooManySinks, parse(gpa, source, &diag));
    try testing.expectEqual(@as(usize, max_sinks + 1), diag.?.too_many_sinks);
}

test "no two faults of this module read the same" {
    const gpa = testing.allocator;

    const faults = [_]Diagnostic{
        .{ .read_failed = error.AccessDenied },
        .{ .too_many_rules = 900 },
        .{ .pattern_matches_everything = "action" },
        .{ .pattern_malformed = "model" },
        .{ .name_too_long = .{ .field = "subject", .held = 300, .bound = max_subject_bytes } },
        .{ .version_too_new = 7 },
        .{ .too_many_sinks = 9 },
        .{ .sink_path_empty = 1 },
        .{ .sink_path_relative = 1 },
        .{ .sink_path_too_long = 1 },
        .{ .budget_max_cost_not_positive = 0 },
    };

    var rendered: [faults.len][]u8 = undefined;
    var written: usize = 0;
    defer for (rendered[0..written]) |one| gpa.free(one);
    for (&faults, &rendered) |*fault, *slot| {
        slot.* = try std.fmt.allocPrint(gpa, "{f}", .{fault});
        written += 1;
    }
    for (rendered, 0..) |left, index| {
        for (rendered[index + 1 ..]) |right| {
            try testing.expect(!std.mem.eql(u8, left, right));
        }
        try testing.expect(left.len > 0);
    }
}

test "a caller that wants no diagnostic allocates nothing extra for one" {
    var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, parse(failing.allocator(), ".{ .rules = .{} }", null));

    try testing.expectError(error.InvalidBundle, parse(testing.allocator, ".{ .rules = ", null));
    try testing.expectError(
        error.VersionTooNew,
        parse(testing.allocator, ".{ .version = 99, .rules = .{} }", null),
    );
}

test "a bundle sets a budget ceiling, and one that names none sets no ceiling" {
    const gpa = testing.allocator;

    const source = try bundleSource(gpa,
        \\ .subject = "ross@example.org",
        \\ .budget = .{ .max_cost = 5.0, .currency = "USD" },
    );
    defer gpa.free(source);

    const bundle = try parse(gpa, source, null);
    defer destroy(gpa, bundle);
    try testing.expectApproxEqAbs(@as(f64, 5.0), bundle.budget.?.max_cost, 1e-12);
    try testing.expectEqualStrings("USD", bundle.budget.?.currency);

    const no_ceiling = try parse(gpa, ".{ .rules = .{} }", null);
    defer destroy(gpa, no_ceiling);
    try testing.expectEqual(@as(?BudgetCeiling, null), no_ceiling.budget);
}

test "a budget ceiling that names no currency leaves the field empty for the folder to fill" {
    const gpa = testing.allocator;
    const bundle = try parse(gpa, ".{ .budget = .{ .max_cost = 5.0 } }", null);
    defer destroy(gpa, bundle);
    try testing.expectEqualStrings("", bundle.budget.?.currency);
}

test "a budget ceiling of zero or below is refused when the bundle is read" {
    const gpa = testing.allocator;
    var diag: ?Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);

    try testing.expectError(
        error.InvalidBudgetCeiling,
        parse(gpa, ".{ .budget = .{ .max_cost = 0.0 } }", &diag),
    );
    try testing.expectApproxEqAbs(
        @as(f64, 0.0),
        diag.?.budget_max_cost_not_positive,
        1e-12,
    );

    try testing.expectError(
        error.InvalidBudgetCeiling,
        parse(gpa, ".{ .budget = .{ .max_cost = -1.0 } }", null),
    );
}

test "a bundle carries a subagent ceiling, and one that caps nothing is refused" {
    const gpa = testing.allocator;

    const both = try parse(gpa, ".{ .subagents = .{ .max_depth = 3, .max_width = 2 } }", null);
    defer destroy(gpa, both);
    try testing.expectEqual(@as(?u16, 3), both.subagents.?.max_depth);
    try testing.expectEqual(@as(?u16, 2), both.subagents.?.max_width);

    const width_only = try parse(gpa, ".{ .subagents = .{ .max_width = 0 } }", null);
    defer destroy(gpa, width_only);
    try testing.expectEqual(@as(?u16, null), width_only.subagents.?.max_depth);
    try testing.expectEqual(@as(?u16, 0), width_only.subagents.?.max_width);

    const older = try parse(gpa, ".{ .rules = .{} }", null);
    defer destroy(gpa, older);
    try testing.expectEqual(@as(?subagent.Ceiling, null), older.subagents);

    var diag: ?Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);
    try testing.expectError(
        error.InvalidSubagentCeiling,
        parse(gpa, ".{ .subagents = .{} }", &diag),
    );
    const text = try std.fmt.allocPrint(gpa, "{f}", .{diag.?});
    defer gpa.free(text);
    try testing.expect(std.mem.indexOf(u8, text, "max_depth") != null);
    try testing.expect(std.mem.indexOf(u8, text, "max_width") != null);
}

test "a bundle carries a limits ceiling, and one that caps nothing is refused" {
    const gpa = testing.allocator;

    const both = try parse(gpa, ".{ .limits = .{ .processes = \"256\", .memory = \"8GiB\" } }", null);
    defer destroy(gpa, both);
    try testing.expectEqualStrings("256", both.limits.?.processes.?);
    try testing.expectEqualStrings("8GiB", both.limits.?.memory.?);

    const memory_only = try parse(gpa, ".{ .limits = .{ .memory = \"50%\" } }", null);
    defer destroy(gpa, memory_only);
    try testing.expectEqual(@as(?[]const u8, null), memory_only.limits.?.processes);
    try testing.expectEqualStrings("50%", memory_only.limits.?.memory.?);

    const older = try parse(gpa, ".{ .rules = .{} }", null);
    defer destroy(gpa, older);
    try testing.expectEqual(@as(?limits_mod.Ceiling, null), older.limits);

    var empty_diag: ?Diagnostic = null;
    defer if (empty_diag) |*d| d.deinit(gpa);
    try testing.expectError(
        error.InvalidLimitsCeilingEmpty,
        parse(gpa, ".{ .limits = .{} }", &empty_diag),
    );
    const empty_text = try std.fmt.allocPrint(gpa, "{f}", .{empty_diag.?});
    defer gpa.free(empty_text);
    try testing.expect(std.mem.indexOf(u8, empty_text, "processes") != null);
    try testing.expect(std.mem.indexOf(u8, empty_text, "memory") != null);
}

test "a nix ceiling naming only the store bound is accepted and not called empty" {
    const gpa = testing.allocator;

    const store_only = try parse(gpa, ".{ .nix = .{ .max_store_bytes = \"8GiB\" } }", null);
    defer destroy(gpa, store_only);
    try testing.expectEqualStrings("8GiB", store_only.nix.?.max_store_bytes.?);

    var diag: ?Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);
    try testing.expectError(
        error.InvalidNixCeilingSetting,
        parse(gpa, ".{ .nix = .{ .max_store_bytes = \"not a number\" } }", &diag),
    );
    try testing.expectEqualStrings("max_store_bytes", diag.?.invalid_nix_ceiling.field);
}

test "a limits ceiling that cannot parse is refused when the bundle is read" {
    const gpa = testing.allocator;
    var diag: ?Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);

    try testing.expectError(
        error.InvalidLimitsCeilingSetting,
        parse(gpa, ".{ .limits = .{ .processes = \"200%\" } }", &diag),
    );
    try testing.expectEqualStrings("processes", diag.?.invalid_limits_ceiling.field);
    try testing.expectEqual(limits_mod.SettingError.PercentOverHundred, diag.?.invalid_limits_ceiling.reason);

    var other_diag: ?Diagnostic = null;
    defer if (other_diag) |*d| d.deinit(gpa);
    try testing.expectError(
        error.InvalidLimitsCeilingSetting,
        parse(gpa, ".{ .limits = .{ .memory = \"not a number\" } }", &other_diag),
    );
    try testing.expectEqualStrings("memory", other_diag.?.invalid_limits_ceiling.field);
}

test "a bundle carries a search ceiling, and it reaches the fold that enforces it" {
    const gpa = testing.allocator;

    const bundle = try parse(gpa,
        \\.{ .search = .{ .kinds = .{ .self_hosted, .api } } }
    , null);
    defer destroy(gpa, bundle);

    const ceiling = bundle.search.?;
    try testing.expectEqual(@as(usize, 2), ceiling.kinds.?.len);

    var wanted = try search_mod.parse(gpa,
        \\.{ .search = .{ .kind = "scrape", .provider = "duckduckgo", .base_url = "https://example.org" } }
    , null);
    defer wanted.deinit(gpa);
    try testing.expectError(
        search_mod.CeilingError.KindNotPermitted,
        search_mod.foldLayers(wanted, ceiling, null),
    );

    const none = try parse(gpa, ".{}", null);
    defer destroy(gpa, none);
    try testing.expectEqual(@as(?search_mod.Ceiling, null), none.search);
}

test "a bundle carries a sandbox ceiling, and it reaches the check that enforces it" {
    const gpa = std.testing.allocator;

    const parsed = try parse(gpa,
        \\.{ .sandbox = .{ .drivers = .{.microvm} } }
    , null);
    defer destroy(gpa, parsed);

    const ceiling = parsed.sandbox.?;
    try sandbox_mod.underCeiling(ceiling, .microvm);
    try std.testing.expectError(
        sandbox_mod.CeilingError.DriverNotPermitted,
        sandbox_mod.underCeiling(ceiling, .native),
    );

    const quiet = try parse(gpa, ".{}", null);
    defer destroy(gpa, quiet);
    try std.testing.expectEqual(@as(?sandbox_mod.Ceiling, null), quiet.sandbox);
    try sandbox_mod.underCeiling(.{}, .native);
}

fn aKeyPair(seed: u8) Ed25519.KeyPair {
    return Ed25519.KeyPair.generateDeterministic(@splat(seed)) catch unreachable;
}

fn base64Of(gpa: std.mem.Allocator, bytes: []const u8) ![]const u8 {
    const encoder = std.base64.standard.Encoder;
    const out = try gpa.alloc(u8, encoder.calcSize(bytes.len));
    return encoder.encode(out, bytes);
}

fn signatureOver(gpa: std.mem.Allocator, pair: Ed25519.KeyPair, body: []const u8) ![]const u8 {
    const signed = try std.mem.concat(gpa, u8, &.{ signature_preamble, body });
    defer gpa.free(signed);
    const sig = try pair.sign(signed, null);
    return base64Of(gpa, &sig.toBytes());
}

test "a signature header names a key and carries 64 bytes, and anything else is refused" {
    const gpa = testing.allocator;
    const pair = aKeyPair(7);
    const encoded = try signatureOver(gpa, pair, "body");
    defer gpa.free(encoded);

    const header = try std.fmt.allocPrint(gpa, "org-2026-01:{s}", .{encoded});
    defer gpa.free(header);
    const read = try parseSignature(header);
    try testing.expectEqualStrings("org-2026-01", read.key_id);

    try testing.expectError(error.MalformedSignature, parseSignature(encoded));
    try testing.expectError(error.MalformedSignature, parseSignature("org-1:"));
    try testing.expectError(error.MalformedSignature, parseSignature("ORG-1:AAAA"));
    try testing.expectError(error.MalformedSignature, parseSignature("org/1:AAAA"));
    try testing.expectError(error.MalformedSignature, parseSignature(":AAAA"));

    // The right length, decoded from a key that is too short to be one.
    const short = try std.fmt.allocPrint(gpa, "org-1:{s}", .{encoded[0 .. encoded.len - 4]});
    defer gpa.free(short);
    try testing.expectError(error.MalformedSignature, parseSignature(short));
}

test "a bundle verifies against the key that signed it and no other" {
    const gpa = testing.allocator;
    const body = ".{ .subject = \"ross\" }";

    const pair = aKeyPair(1);
    const encoded = try signatureOver(gpa, pair, body);
    defer gpa.free(encoded);
    const header = try std.fmt.allocPrint(gpa, "org-2026-01:{s}", .{encoded});
    defer gpa.free(header);
    const signature = try parseSignature(header);

    const key = try base64Of(gpa, &pair.public_key.toBytes());
    defer gpa.free(key);
    try verifySignature(signature, key, body);

    const other = try base64Of(gpa, &aKeyPair(2).public_key.toBytes());
    defer gpa.free(other);
    try testing.expectError(error.SignatureNotValid, verifySignature(signature, other, body));

    // One byte of the body changed, and the same signature no longer answers.
    const changed = ".{ .subject = \"rosz\" }";
    try testing.expectError(error.SignatureNotValid, verifySignature(signature, key, changed));
}

test "the preamble is part of what is signed, so a bare body signature is refused" {
    const gpa = testing.allocator;
    const body = ".{ .subject = \"ross\" }";
    const pair = aKeyPair(3);

    const bare = try pair.sign(body, null);
    const signature: Signature = .{ .key_id = "org-1", .bytes = bare.toBytes() };
    const key = try base64Of(gpa, &pair.public_key.toBytes());
    defer gpa.free(key);
    try testing.expectError(error.SignatureNotValid, verifySignature(signature, key, body));
}

test "a stored key that is not 32 bytes is reported as the key, not the signature" {
    const gpa = testing.allocator;
    const body = "anything";
    const pair = aKeyPair(4);
    const encoded = try signatureOver(gpa, pair, body);
    defer gpa.free(encoded);
    const header = try std.fmt.allocPrint(gpa, "org-1:{s}", .{encoded});
    defer gpa.free(header);
    const signature = try parseSignature(header);

    try testing.expectError(error.MalformedKey, verifySignature(signature, "AAAA", body));
    try testing.expectError(error.MalformedKey, verifySignature(signature, "not base64 at all", body));
    try testing.expectError(error.MalformedKey, verifySignature(signature, "", body));
}

test "an issuer sink names no path, and a path on one is refused" {
    const gpa = testing.allocator;

    const bundle = try parse(
        gpa,
        ".{ .sinks = .{ .{ .kind = .issuer, .path = \"\" } }, .rules = .{} }",
        null,
    );
    defer destroy(gpa, bundle);
    try testing.expectEqual(@as(usize, 1), bundle.sinks.len);
    try testing.expectEqual(RequiredSink.Kind.issuer, bundle.sinks[0].kind);
    try testing.expectEqualStrings("", bundle.sinks[0].path);

    var diag: ?Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);
    try testing.expectError(error.InvalidSinkPath, parse(
        gpa,
        ".{ .sinks = .{ .{ .kind = .issuer, .path = \"/var/audit/chock\" } }, .rules = .{} }",
        &diag,
    ));
    try testing.expectEqual(@as(usize, 1), diag.?.sink_path_on_issuer);
}

test "a bundle naming a sink kind this build does not know is refused whole" {
    const gpa = testing.allocator;

    var diag: ?Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);
    try testing.expectError(error.InvalidBundle, parse(
        gpa,
        ".{ .sinks = .{ .{ .kind = .carrier_pigeon, .path = \"\" } }, .rules = .{} }",
        &diag,
    ));
}

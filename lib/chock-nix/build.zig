//! Build requests, evaluator receipts, and session store writes.

const std = @import("std");
const nix_nar = @import("nix").nar;

const backend = @import("backend.zig");
const daemon = @import("store").daemon;

pub const max_segments: usize = 8;
pub const max_segment_bytes: usize = 128;

pub const max_flake_ref_bytes: usize = 512;

pub const RequestError = error{
    AttrPathEmpty,
    AttrPathTooDeep,
    AttrNotAName,
    FlakeRefEmpty,
    FlakeRefTooLong,
    FlakeRefNotAReference,
};

fn isNameCharacter(character: u8) bool {
    if (std.ascii.isAlphanumeric(character)) return true;
    return switch (character) {
        '-', '_', '+' => true,
        else => false,
    };
}

fn checkSegment(segment: []const u8) RequestError!void {
    if (segment.len == 0 or segment.len > max_segment_bytes) return error.AttrNotAName;
    if (!std.ascii.isAlphanumeric(segment[0])) return error.AttrNotAName;
    for (segment) |character| {
        if (!isNameCharacter(character)) return error.AttrNotAName;
    }
}

pub fn checkAttrPath(attr_path: []const []const u8) RequestError!void {
    if (attr_path.len == 0) return error.AttrPathEmpty;
    if (attr_path.len > max_segments) return error.AttrPathTooDeep;
    for (attr_path) |segment| try checkSegment(segment);
}

pub fn checkFlakeRef(flake_ref: []const u8) RequestError!void {
    if (flake_ref.len == 0) return error.FlakeRefEmpty;
    if (flake_ref.len > max_flake_ref_bytes) return error.FlakeRefTooLong;
    if (flake_ref[0] == '-') return error.FlakeRefNotAReference;
    for (flake_ref) |character| {
        if (std.ascii.isAlphanumeric(character)) continue;
        switch (character) {
            ':', '/', '.', '-', '_', '+', '~', '@', '%', '?', '=', '&', ',' => {},
            else => return error.FlakeRefNotAReference,
        }
    }
}

pub fn installableFor(
    allocator: std.mem.Allocator,
    flake_ref: []const u8,
    attr_path: []const []const u8,
) std.mem.Allocator.Error![]u8 {
    checkFlakeRef(flake_ref) catch unreachable;
    checkAttrPath(attr_path) catch unreachable;

    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(allocator);
    try text.appendSlice(allocator, flake_ref);
    try text.append(allocator, '#');
    for (attr_path, 0..) |segment, index| {
        if (index != 0) try text.append(allocator, '.');
        try text.appendSlice(allocator, segment);
    }
    return text.toOwnedSlice(allocator);
}

pub fn expressionFor(
    allocator: std.mem.Allocator,
    flake_ref: []const u8,
    attr_path: []const []const u8,
) std.mem.Allocator.Error![]u8 {
    checkAttrPath(attr_path) catch unreachable;

    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(allocator);
    try text.appendSlice(allocator, "(builtins.getFlake \"");
    try @import("dev_env.zig").appendNixEscaped(allocator, &text, flake_ref);
    try text.appendSlice(allocator, "\")");
    for (attr_path) |segment| try text.print(allocator, ".\"{s}\"", .{segment});
    return text.toOwnedSlice(allocator);
}

pub const default_daemon_socket = daemon.default_socket_path;

pub const default_max_session_bytes: u64 = 256 << 20;

pub const WriteError = error{
    SessionStoreFull,
    StorePathNotExpected,
    StoreObjectNotWritten,
};

pub const Budget = struct {
    max_bytes: u64 = default_max_session_bytes,
    written_bytes: u64 = 0,

    pub fn take(self: *Budget, bytes: u64) WriteError!void {
        const total = std.math.add(u64, self.written_bytes, bytes) catch
            return error.SessionStoreFull;
        if (total > self.max_bytes) return error.SessionStoreFull;
        self.written_bytes = total;
    }
};

pub const StoreWriter = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        add_object: *const fn (
            ptr: *anyopaque,
            allocator: std.mem.Allocator,
            object: backend.AddObject,
        ) anyerror![]u8,
        /// Whether the store already holds this object. A writer that does not
        /// own a directory it can look in gives nothing, and the answer is then
        /// that it holds nothing.
        holds: ?*const fn (ptr: *anyopaque, path: []const u8) anyerror!bool = null,
    };

    pub fn addObject(
        self: StoreWriter,
        allocator: std.mem.Allocator,
        object: backend.AddObject,
    ) anyerror![]u8 {
        return self.vtable.add_object(self.ptr, allocator, object);
    }

    pub fn holds(self: StoreWriter, path: []const u8) anyerror!bool {
        const ask = self.vtable.holds orelse return false;
        return ask(self.ptr, path);
    }
};

pub const DaemonWriter = struct {
    store: *daemon.DaemonStore,

    pub fn connect(
        allocator: std.mem.Allocator,
        io: std.Io,
        endpoint: []const u8,
    ) !DaemonWriter {
        return .{ .store = try daemon.DaemonStore.connect(allocator, io, endpoint) };
    }

    pub fn deinit(self: *DaemonWriter) void {
        self.store.deinit();
        self.* = undefined;
    }

    pub fn writer(self: *DaemonWriter) StoreWriter {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable: StoreWriter.VTable = .{ .add_object = addObject };

    fn addObject(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        object: backend.AddObject,
    ) anyerror![]u8 {
        const self: *DaemonWriter = @ptrCast(@alignCast(ptr));
        return switch (object) {
            .text => |text| self.store.addTextToStore(
                allocator,
                text.name,
                text.bytes,
                text.references,
            ),
            .nar => |nar| self.store.addPath(allocator, nar.name, .{ .bytes = nar.bytes }, &.{}),
            .flat => |flat| self.store.addFlatFile(allocator, flat.name, flat.bytes, &.{}),
        };
    }
};

/// What the eval child is asked. Every path in it is one the child sees inside
/// its own namespace, where the session store is `/nix/store`.
pub const DeriveRequest = struct {
    workspace_root: []const u8,
    installable: []const u8,
    expression: []const u8,
    /// Where the child writes its answer. Nothing an expression can do writes a
    /// file at a path of its own choosing, so this file holds the child's own
    /// words and nothing else.
    answer_path: []const u8,
    inputs: []const []const u8 = &.{},
    max_object_bytes: u64,
    max_session_bytes: u64,
};

/// The answer file, beside the store in the session's own `/nix`. The child
/// sees that directory at `answer_inside` and the parent reads the same file
/// under `Layout.root`.
pub const answer_name = "derive-answer";
pub const answer_inside = "/nix/" ++ answer_name;
pub const realization_name = ".chock-nix-realization.json";
pub const realization_inside = "/nix/" ++ realization_name;
pub const max_realization_bytes = 10 * 1024 * 1024;

/// The command line that asks one child for one derivation. The request
/// travels in argv because the child is spawned with no stdin of its own.
pub fn deriveArgv(
    arena: std.mem.Allocator,
    self_exe: []const u8,
    request: DeriveRequest,
) std.mem.Allocator.Error![]const []const u8 {
    var argv: std.ArrayList([]const u8) = .empty;
    errdefer argv.deinit(arena);

    try argv.appendSlice(arena, &.{ self_exe, "derive" });
    try argv.appendSlice(arena, &.{ "--workspace", request.workspace_root });
    try argv.appendSlice(arena, &.{ "--installable", request.installable });
    try argv.appendSlice(arena, &.{ "--answer", request.answer_path });
    try argv.appendSlice(arena, &.{
        "--max-object-bytes",
        try std.fmt.allocPrint(arena, "{d}", .{request.max_object_bytes}),
    });
    try argv.appendSlice(arena, &.{
        "--max-session-bytes",
        try std.fmt.allocPrint(arena, "{d}", .{request.max_session_bytes}),
    });
    for (request.inputs) |one| try argv.appendSlice(arena, &.{ "--input", one });
    // Last, and it takes the rest of the line, so an expression that holds a
    // space needs no quoting.
    try argv.appendSlice(arena, &.{ "--expression", request.expression });
    return argv.items;
}

/// What one eval child answered.
pub const Derived = union(enum) {
    derivation: []const u8,
    inputs_missing,
    refused: []const u8,
    /// Output that is none of the three shapes, which is a fault of Chock and
    /// never of the project.
    unreadable,
};

/// Reads the child's answer out of the answer file. The first line is the word
/// and the rest is the reason, if the word takes one. The child writes this
/// file and the evaluation it runs cannot, so the first line is read strictly
/// and never searched for.
pub fn derivedFrom(answer: []const u8) Derived {
    const word = "derivation ";
    const end = std.mem.indexOfScalar(u8, answer, '\n') orelse answer.len;
    const line = std.mem.trim(u8, answer[0..end], " \t\r");
    const rest = if (end == answer.len) "" else answer[end + 1 ..];

    if (std.mem.eql(u8, line, "inputs-missing")) return .inputs_missing;
    if (std.mem.eql(u8, line, "refused")) return .{ .refused = std.mem.trim(u8, rest, " \t\r\n") };
    if (std.mem.startsWith(u8, line, word)) {
        const path = std.mem.trim(u8, line[word.len..], " \t");
        if (path.len != 0) return .{ .derivation = path };
    }
    return .unreadable;
}

/// Restore one complete archive before publishing the store object.
pub fn unpackArchive(
    arena: std.mem.Allocator,
    io: std.Io,
    target: []const u8,
    bytes: []const u8,
) anyerror!void {
    var staging = nix_nar.StagedRestore.start(io, .cwd(), target) catch |err| switch (err) {
        error.InvalidArchive => return WriteError.StoreObjectNotWritten,
        else => return err,
    };
    defer staging.deinit();

    var reader = std.Io.Reader.fixed(bytes);
    staging.read(arena, &reader, .{ .max_bytes = bytes.len }) catch |err| switch (err) {
        error.InvalidArchive, error.ArchiveTooLarge, error.ArchiveTooDeep => return WriteError.StoreObjectNotWritten,
        else => return err,
    };
    if (reader.bufferedLen() != 0) return WriteError.StoreObjectNotWritten;
    try staging.publish();
}

/// The archive Nix hashes to register a text or flat store object.
pub fn narOfRegularFile(
    arena: std.mem.Allocator,
    bytes: []const u8,
) std.mem.Allocator.Error![]u8 {
    return nix_nar.encodeRegularFile(arena, bytes, false);
}

/// The path, its archive hash and size, what built it, and its references, one
/// to a line. This is what `nix-store --dump-db` writes and `--load-db` reads.
pub fn appendRegistration(
    arena: std.mem.Allocator,
    records: *std.ArrayList(u8),
    path: []const u8,
    archive: []const u8,
    references: []const []const u8,
) std.mem.Allocator.Error!void {
    var digest: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(archive, &digest, .{});
    const hex = std.fmt.bytesToHex(digest, .lower);
    try records.print(arena, "{s}\n{s}\n{d}\n\n{d}\n", .{ path, &hex, archive.len, references.len });
    for (references) |one| try records.print(arena, "{s}\n", .{one});
}

pub const Writing = struct {
    writer: StoreWriter,
    budget: *Budget,
    fetched_paths: []const []const u8 = &.{},

    pub fn seam(self: *Writing) backend.Seam {
        return .{ .context = self, .vtable = &vtable };
    }

    const vtable: backend.Seam.VTable = .{
        .is_valid_path = isValidPath,
        .add_object = addObject,
    };

    /// A path this run fetched or one the store already holds. An existing
    /// object can be an input even when this evaluation has no recipe for it.
    fn isValidPath(context: *anyopaque, path: []const u8) anyerror!bool {
        const self: *Writing = @ptrCast(@alignCast(context));
        for (self.fetched_paths) |one| {
            if (std.mem.eql(u8, one, path)) return true;
        }
        return self.writer.holds(path);
    }

    fn addObject(
        context: *anyopaque,
        allocator: std.mem.Allocator,
        object: backend.AddObject,
    ) anyerror![]u8 {
        const self: *Writing = @ptrCast(@alignCast(context));
        const bytes = switch (object) {
            inline else => |one| one.bytes,
        };
        try self.budget.take(bytes.len);

        const written = try self.writer.addObject(allocator, object);
        errdefer allocator.free(written);
        // The store computes the path from the content it took, so a different answer means the two do not hold the same object.
        if (!std.mem.eql(u8, written, object.expectedPath())) {
            return WriteError.StorePathNotExpected;
        }
        return written;
    }
};

pub fn requestRefusal(
    allocator: std.mem.Allocator,
    err: RequestError,
) std.mem.Allocator.Error![]u8 {
    return switch (err) {
        error.AttrPathEmpty => allocator.dupe(u8, "nothing was built: no attribute was named. " ++
            "Send the attribute path as a list, such as [\"packages\", \"x86_64-linux\", " ++
            "\"default\"]."),
        error.AttrPathTooDeep => std.fmt.allocPrint(
            allocator,
            "nothing was built: an attribute path may hold at most {d} names. Name the " ++
                "package itself.",
            .{max_segments},
        ),
        error.AttrNotAName => std.fmt.allocPrint(
            allocator,
            "nothing was built: one of those is not an attribute name. A name holds letters, " ++
                "digits, \"-\", \"_\" and \"+\", starts with a letter or a digit, and is at " ++
                "most {d} bytes. Send one name per entry of the list rather than one dotted " ++
                "string.",
            .{max_segment_bytes},
        ),
        error.FlakeRefEmpty => allocator.dupe(u8, "nothing was built: the flake reference is " ++
            "empty. Leave it out to build from the project you are working in."),
        error.FlakeRefTooLong => std.fmt.allocPrint(
            allocator,
            "nothing was built: a flake reference may be at most {d} bytes.",
            .{max_flake_ref_bytes},
        ),
        error.FlakeRefNotAReference => allocator.dupe(u8, "nothing was built: that is not a " ++
            "flake reference. A reference is a URL such as \"github:NixOS/nixpkgs\" or a path, " ++
            "with no quote, no space and no \"#\": name the attribute in the attribute path " ++
            "instead."),
    };
}

pub fn writeRefusal(
    allocator: std.mem.Allocator,
    installable: []const u8,
    err: anyerror,
) std.mem.Allocator.Error!?[]u8 {
    return switch (err) {
        WriteError.SessionStoreFull => try std.fmt.allocPrint(
            allocator,
            "{s} was not built: this session has put as much in the Nix store as it may, so " ++
                "the derivation could not be written and nothing ran. Build fewer attributes " ++
                "in one session, or ask the user to raise max_session_bytes.",
            .{installable},
        ),
        WriteError.StorePathNotExpected => try std.fmt.allocPrint(
            allocator,
            "{s} was not built: the Nix store put the derivation at a path other than the one " ++
                "this session computed for it, so the two are not the same object. Nothing " ++
                "ran. Tell the user, because this is the machine and not your request.",
            .{installable},
        ),
        WriteError.StoreObjectNotWritten => try std.fmt.allocPrint(
            allocator,
            "{s} was not built: the derivation could not be put in this session's own Nix " ++
                "store, so nothing ran. Tell the user, because this is the machine and not " ++
                "your request.",
            .{installable},
        ),
        // Both spellings reach here: proc.zig maps the standard library's own to OutputTooLong, and a path that has not mapped it yet arrives as StreamTooLong. Either way the evaluation finished and only the reading of its output stopped, so this is Chock's own bound and not a fault in the expression.
        error.OutputTooLong, error.StreamTooLong => try std.fmt.allocPrint(
            allocator,
            "{s} was not built: it evaluated, and its output was larger than this session " ++
                "reads, so nothing was built and the result was not kept. The expression is " ++
                "not at fault. Build one attribute rather than a set of them, or ask the user " ++
                "to raise the output bound.",
            .{installable},
        ),
        else => null,
    };
}

const testing = std.testing;

const hello_archive_hash = "0a430879c266f8b57f4092a0f935cf3facd48bbccde5760d4748ca405171e969";
const example_out = "/nix/store/11111111111111111111111111111111-example";
const example_drv = "/nix/store/00000000000000000000000000000000-example.drv";

const RecordingWriter = struct {
    gpa: std.mem.Allocator,
    answer: ?[]const u8 = null,
    objects: usize = 0,
    bytes: usize = 0,

    fn writer(self: *RecordingWriter) StoreWriter {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable: StoreWriter.VTable = .{ .add_object = addObject };

    fn addObject(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        object: backend.AddObject,
    ) anyerror![]u8 {
        const self: *RecordingWriter = @ptrCast(@alignCast(ptr));
        self.objects += 1;
        self.bytes += switch (object) {
            inline else => |one| one.bytes.len,
        };
        return allocator.dupe(u8, self.answer orelse object.expectedPath());
    }
};

fn evaluateDerivation(allocator: std.mem.Allocator, driver: *backend.Driver) !void {
    const expr_mod = @import("expr");
    var engine = try expr_mod.Engine.init(allocator, .{ .worker_count = 1 });
    defer engine.deinit();
    try engine.setPureEval(true, &.{});
    try engine.setStoreBackend(driver.backend());
    engine.enableStoreWrites();

    const value = try engine.evaluate(
        \\derivation { name = "x"; builder = "/bin/sh"; system = "x86_64-linux"; }
    );
    const path = (try engine.derivationDrvPath(value)).?;
    try engine.ensureDerivationClosure(path);
}

test "an attribute path and a flake reference build one installable and one expression" {
    const gpa = testing.allocator;
    const attr_path = [_][]const u8{ "packages", "x86_64-linux", "default" };

    const installable = try installableFor(gpa, "/work", &attr_path);
    defer gpa.free(installable);
    try testing.expectEqualStrings("/work#packages.x86_64-linux.default", installable);

    const expression = try expressionFor(gpa, "/work", &attr_path);
    defer gpa.free(expression);
    try testing.expectEqualStrings(
        "(builtins.getFlake \"/work\").\"packages\".\"x86_64-linux\".\"default\"",
        expression,
    );
}

test "an attribute name that is not a name is refused before anything is evaluated" {
    try testing.expectError(error.AttrNotAName, checkAttrPath(&.{"a.b"}));
    try testing.expectError(error.AttrNotAName, checkAttrPath(&.{"has space"}));
    try testing.expectError(error.AttrNotAName, checkAttrPath(&.{"-option"}));
    try testing.expectError(error.AttrNotAName, checkAttrPath(&.{"/nix/store/x"}));
    try testing.expectError(error.AttrPathEmpty, checkAttrPath(&.{}));
    try checkAttrPath(&.{ "packages", "x86_64-linux", "default" });
}

test "a flake reference that would break out of a string or an argument is refused" {
    try testing.expectError(error.FlakeRefNotAReference, checkFlakeRef("a\"b"));
    try testing.expectError(error.FlakeRefNotAReference, checkFlakeRef("a\\b"));
    try testing.expectError(error.FlakeRefNotAReference, checkFlakeRef("${x}"));
    try testing.expectError(error.FlakeRefNotAReference, checkFlakeRef("nixpkgs#hello"));
    try testing.expectError(error.FlakeRefNotAReference, checkFlakeRef("--option"));
    try checkFlakeRef("github:NixOS/nixpkgs");
    try checkFlakeRef("/home/someone/project");
}

test "the request to one eval child ends with the expression and names each input once" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const inputs = [_][]const u8{ "/nix/store/aaa-one", "/nix/store/bbb-two" };
    const argv = try deriveArgv(arena, "/nix/store/ccc-chock/bin/chock", .{
        .workspace_root = "/work",
        .installable = "/work#packages.default",
        .expression = "(builtins.getFlake \"/work\").\"packages\".\"default\"",
        .answer_path = answer_inside,
        .inputs = &inputs,
        .max_object_bytes = 11,
        .max_session_bytes = 22,
    });

    try testing.expectEqualStrings("/nix/store/ccc-chock/bin/chock", argv[0]);
    try testing.expectEqualStrings("derive", argv[1]);
    try testing.expectEqualStrings("--expression", argv[argv.len - 2]);
    try testing.expectEqualStrings(
        "(builtins.getFlake \"/work\").\"packages\".\"default\"",
        argv[argv.len - 1],
    );

    var named: usize = 0;
    for (argv, 0..) |one, at| {
        if (!std.mem.eql(u8, one, "--input")) continue;
        try testing.expectEqualStrings(inputs[named], argv[at + 1]);
        named += 1;
    }
    try testing.expectEqual(inputs.len, named);

    try testing.expectEqualStrings("11", valueAfter(argv, "--max-object-bytes").?);
    try testing.expectEqualStrings("22", valueAfter(argv, "--max-session-bytes").?);
    try testing.expectEqualStrings("/work", valueAfter(argv, "--workspace").?);
    try testing.expectEqualStrings(answer_inside, valueAfter(argv, "--answer").?);
}

fn valueAfter(argv: []const []const u8, name: []const u8) ?[]const u8 {
    for (argv, 0..) |one, at| {
        if (std.mem.eql(u8, one, name) and at + 1 < argv.len) return argv[at + 1];
    }
    return null;
}

test "each shape the eval child answers with is read back, and anything else is a fault of Chock" {
    const answered = derivedFrom("derivation " ++ example_drv ++ "\n");
    try testing.expectEqualStrings(example_drv, answered.derivation);

    try testing.expect(derivedFrom("inputs-missing\n") == .inputs_missing);

    const refused = derivedFrom("refused\nit did not evaluate.\nthe second line.\n");
    try testing.expectEqualStrings("it did not evaluate.\nthe second line.", refused.refused);

    try testing.expect(derivedFrom("nix: warning: something\n") == .unreadable);
    try testing.expect(derivedFrom("derivation \n") == .unreadable);

    // The first line is the whole answer. An expression that printed a line of
    // its own could name any derivation, so a later line is never read as one.
    try testing.expect(derivedFrom("warning: dumping\nderivation " ++ example_drv ++ "\n") == .unreadable);
    const named_in_a_reason = derivedFrom("refused\nderivation " ++ example_drv ++ "\n");
    try testing.expectEqualStrings("derivation " ++ example_drv, named_in_a_reason.refused);
}

test "a child that answered nothing at all is a fault of Chock" {
    try testing.expect(derivedFrom("") == .unreadable);
    try testing.expect(derivedFrom("\n") == .unreadable);
}

test "one object's record names its path, its archive hash and its references" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const archive = try narOfRegularFile(arena, "hello");
    var records: std.ArrayList(u8) = .empty;
    try appendRegistration(arena, &records, example_drv, archive, &.{example_out});

    try testing.expectEqualStrings(
        example_drv ++ "\n" ++ hello_archive_hash ++ "\n120\n\n1\n" ++ example_out ++ "\n",
        records.items,
    );
}

const archive_zeros = "\x00\x00\x00\x00\x00\x00\x00";

/// One archive part: a little endian length, the bytes, and zero padding to
/// eight. The parts below are the shape `nix-store --dump` writes.
inline fn archivePart(comptime text: []const u8) []const u8 {
    comptime {
        const padding = (8 - text.len % 8) % 8;
        return &(std.mem.toBytes(@as(u64, text.len)) ++
            text[0..text.len].* ++ archive_zeros[0..padding].*);
    }
}

/// A directory holding one executable file and one symlink to it.
const probe_archive = archivePart("nix-archive-1") ++
    archivePart("(") ++ archivePart("type") ++ archivePart("directory") ++
    archivePart("entry") ++ archivePart("(") ++
    archivePart("name") ++ archivePart("a") ++ archivePart("node") ++
    archivePart("(") ++ archivePart("type") ++ archivePart("regular") ++
    archivePart("executable") ++ archivePart("") ++
    archivePart("contents") ++ archivePart("x") ++ archivePart(")") ++
    archivePart(")") ++
    archivePart("entry") ++ archivePart("(") ++
    archivePart("name") ++ archivePart("l") ++ archivePart("node") ++
    archivePart("(") ++ archivePart("type") ++ archivePart("symlink") ++
    archivePart("target") ++ archivePart("a") ++ archivePart(")") ++
    archivePart(")") ++
    archivePart(")");

test "a tree is unpacked as files, and a truncated archive is refused" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const base = buffer[0..try tmp.dir.realPath(io, &buffer)];

    const unpacked = try std.fs.path.join(arena, &.{
        base,
        std.fs.path.basename(example_out),
    });
    try unpackArchive(arena, io, unpacked, probe_archive);

    const file = try std.fs.path.join(arena, &.{ unpacked, "a" });
    try testing.expectEqualStrings("x", try std.Io.Dir.cwd().readFileAlloc(
        io,
        file,
        arena,
        .limited(8),
    ));
    const stat = try std.Io.Dir.cwd().statFile(io, file, .{});
    try testing.expect(stat.permissions.toMode() & 0o100 != 0);

    const link = try std.fs.path.join(arena, &.{ unpacked, "l" });
    var link_buffer: [8]u8 = undefined;
    const read = try std.Io.Dir.cwd().readLink(io, link, &link_buffer);
    try testing.expectEqualStrings("a", link_buffer[0..read]);

    // The length of the last part says more bytes than the archive holds.
    const broken = try std.fs.path.join(arena, &.{
        base,
        std.fs.path.basename(example_drv),
    });
    try testing.expectError(
        WriteError.StoreObjectNotWritten,
        unpackArchive(arena, io, broken, probe_archive[0 .. probe_archive.len - 8]),
    );
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(io, std.fs.path.basename(broken), .{}));

    try testing.expectError(
        WriteError.StoreObjectNotWritten,
        unpackArchive(arena, io, broken, probe_archive ++ archivePart("trailing")),
    );
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(io, std.fs.path.basename(broken), .{}));
}

/// Entry `a` as a symlink to another directory, then entry `a` again as a
/// directory. Writing the second one through the first would land outside.
const repeated_archive = archivePart("nix-archive-1") ++
    archivePart("(") ++ archivePart("type") ++ archivePart("directory") ++
    archivePart("entry") ++ archivePart("(") ++
    archivePart("name") ++ archivePart("a") ++ archivePart("node") ++
    archivePart("(") ++ archivePart("type") ++ archivePart("symlink") ++
    archivePart("target") ++ archivePart("/tmp") ++ archivePart(")") ++
    archivePart(")") ++
    archivePart("entry") ++ archivePart("(") ++
    archivePart("name") ++ archivePart("a") ++ archivePart("node") ++
    archivePart("(") ++ archivePart("type") ++ archivePart("directory") ++
    archivePart(")") ++
    archivePart(")") ++
    archivePart(")");

test "an archive that names one entry twice is refused" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const base = buffer[0..try tmp.dir.realPath(io, &buffer)];

    const unpacked = try std.fs.path.join(arena, &.{ base, std.fs.path.basename(example_out) });
    try testing.expectError(
        WriteError.StoreObjectNotWritten,
        unpackArchive(arena, io, unpacked, repeated_archive),
    );
}

test "a derivation the store puts at another path is refused, and nothing is produced" {
    const gpa = testing.allocator;

    var budget: Budget = .{};
    var recording: RecordingWriter = .{ .gpa = gpa, .answer = example_drv };
    var writing: Writing = .{ .writer = recording.writer(), .budget = &budget };

    var driver = backend.Driver.init(gpa, writing.seam());
    defer driver.deinit();

    try testing.expectError(WriteError.StorePathNotExpected, evaluateDerivation(gpa, &driver));
    try testing.expect(!driver.produced(example_drv));
    try testing.expectEqual(@as(usize, 0), driver.paths.count());

    const said = (try writeRefusal(gpa, "/work#a", WriteError.StorePathNotExpected)).?;
    defer gpa.free(said);
    try testing.expect(std.mem.indexOf(u8, said, "/work#a") != null);
    try testing.expectEqual(@as(?[]u8, null), try writeRefusal(gpa, "/work#a", error.OutOfMemory));
}

test "the object cap refuses a write, and the session total refuses a later write after earlier ones passed" {
    const gpa = testing.allocator;

    var budget: Budget = .{};
    var recording: RecordingWriter = .{ .gpa = gpa };
    var writing: Writing = .{ .writer = recording.writer(), .budget = &budget };

    var driver = backend.Driver.init(gpa, writing.seam());
    defer driver.deinit();
    driver.max_object_bytes = 8;

    try testing.expectError(backend.Error.ObjectTooLarge, evaluateDerivation(gpa, &driver));
    try testing.expectEqual(@as(usize, 0), recording.objects);
    try testing.expectEqual(@as(u64, 0), budget.written_bytes);

    driver.max_object_bytes = backend.default_max_object_bytes;
    try evaluateDerivation(gpa, &driver);
    const first = budget.written_bytes;
    try testing.expect(first != 0);

    budget.max_bytes = first * 2 - 1;
    var second = backend.Driver.init(gpa, writing.seam());
    defer second.deinit();
    try testing.expectError(WriteError.SessionStoreFull, evaluateDerivation(gpa, &second));
    try testing.expect(budget.written_bytes <= budget.max_bytes);

    const said = (try writeRefusal(gpa, "/work#a", WriteError.SessionStoreFull)).?;
    defer gpa.free(said);
    try testing.expect(std.mem.indexOf(u8, said, "max_session_bytes") != null);
}

test "the seam an evaluation runs against authorises no build and reads no store file" {
    const gpa = testing.allocator;

    var budget: Budget = .{};
    var recording: RecordingWriter = .{ .gpa = gpa };
    var writing: Writing = .{ .writer = recording.writer(), .budget = &budget };
    const seam = writing.seam();

    var driver = backend.Driver.init(gpa, seam);
    defer driver.deinit();

    try testing.expect(seam.vtable.build_paths == null);
    try testing.expect(seam.vtable.read_file == null);
    try testing.expectError(
        backend.Error.BuildRefused,
        driver.build(&.{example_drv}, .normal),
    );
}

test "an output larger than this session reads is named as that, not as a failed evaluation" {
    const gpa = std.testing.allocator;

    for ([_]anyerror{ error.OutputTooLong, error.StreamTooLong }) |err| {
        const said = (try writeRefusal(gpa, "flake#formatter.aarch64-linux", err)).?;
        defer gpa.free(said);

        try std.testing.expect(std.mem.indexOf(u8, said, "it evaluated") != null);
        try std.testing.expect(std.mem.indexOf(u8, said, "not at fault") != null);
        try std.testing.expect(std.mem.indexOf(u8, said, "one attribute") != null);
    }

    try std.testing.expectEqual(
        @as(?[]u8, null),
        try writeRefusal(gpa, "flake#thing", error.SomethingElseEntirely),
    );
}

//! `chock derive`: evaluate one attribute to a derivation in a session's own
//! Nix store. A build starts this inside a sandbox whose `/nix` is that store,
//! so every object the evaluation writes lands at the path it computed and the
//! evaluation can read it back.

const std = @import("std");

const chock_core = @import("chock-core");
const chock_nix = @import("chock-nix");

const Exit = @import("exit.zig").Exit;
const tty = @import("tty.zig");

const usage_text =
    \\Usage: chock derive --workspace <dir> --installable <text>
    \\                    --answer <file> --max-object-bytes <n> --max-session-bytes <n>
    \\                    [--input <store path>]... --expression <text>
    \\
    \\Evaluates one expression to a derivation and writes what it computed into
    \\the Nix store at /nix/store. A build runs this inside a sandbox where that
    \\store is the session's own, and nothing else runs it. There is no reason to
    \\run it by hand.
    \\
    \\It reads no credential store and asks no daemon for anything. The answer
    \\goes to the file --answer names, as one of "derivation <path>",
    \\"inputs-missing", or "refused" and the reason. Standard output holds what
    \\the evaluation said, which the answer is kept apart from. A non-zero exit
    \\means this could not run at all.
    \\
;

/// What the parent asked for. Every path is one this process sees, where the
/// session store is `/nix/store`.
const Request = struct {
    workspace_root: []const u8 = "",
    installable: []const u8 = "",
    expression: []const u8 = "",
    answer_path: []const u8 = "",
    inputs: []const []const u8 = &.{},
    max_object_bytes: u64 = 0,
    max_session_bytes: u64 = 0,
};

const ReadError = error{ HelpWanted, NotARequest } || std.mem.Allocator.Error;

pub fn main(
    init: std.process.Init,
    exe_path: []const u8,
    args: []const []const u8,
) anyerror!u8 {
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const io = init.io;

    _ = exe_path;

    if (args.len == 2 and (std.mem.eql(u8, args[0], "--package") or std.mem.eql(u8, args[0], "--startup-package"))) {
        const lookup: chock_nix.provision.PackageLookup = if (std.mem.eql(u8, args[0], "--package")) .offline else .startup;
        const recipe = chock_nix.provision.evaluatePackage(arena, io, init.environ_map, args[1], lookup) catch |err| {
            tty.print(.err, "Package evaluation failed ({t}).\n", .{err});
            return Exit.faulted.code();
        };
        var buffer: [4096]u8 = undefined;
        var stdout = std.Io.File.stdout().writer(io, &buffer);
        try std.json.Stringify.value(recipe, .{}, &stdout.interface);
        try stdout.interface.flush();
        return Exit.finished.code();
    }

    if (args.len > 0 and std.mem.eql(u8, args[0], "--realize"))
        return realizePhase(init, args[1..]);

    const request = readArgs(arena, args) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.HelpWanted => {
            tty.out(.plain, "{s}", .{usage_text});
            return Exit.finished.code();
        },
        error.NotARequest => {
            tty.print(.err, "{s}", .{usage_text});
            return Exit.usage.code();
        },
    };

    var store_writer: StoreDirWriter = .{ .arena = arena, .io = io };

    var budget: chock_nix.build.Budget = .{ .max_bytes = request.max_session_bytes };
    var writing: chock_nix.build.Writing = .{
        .writer = store_writer.writer(),
        .budget = &budget,
        .fetched_paths = request.inputs,
    };

    var driver = chock_nix.backend.Driver.init(gpa, writing.seam());
    defer driver.deinit();
    driver.max_object_bytes = std.math.cast(usize, request.max_object_bytes) orelse
        std.math.maxInt(usize);

    // The evaluation never fetches, which is what keeps the network and the
    // project's own data out of one phase.
    var session = chock_nix.eval.Session.init(gpa, .{
        .roots = &.{request.workspace_root},
        .io = io,
        .store_backend = driver.backend(),
        .store_writes = true,
        .flakes = true,
    }) catch |err| return refuse(arena, io, request.answer_path, try std.fmt.allocPrint(
        arena,
        "the evaluator could not be started ({t}), so nothing was built.",
        .{err},
    ));
    defer session.deinit();

    const buffer = try gpa.alloc(u8, chock_core.tools.max_nix_eval_bytes);
    defer gpa.free(buffer);

    const answer = session.answer(buffer, request.expression) catch |err| {
        if (err == error.FetchIoUnavailable) return say(arena, io, request.answer_path, "inputs-missing\n", .{});
        return refuse(arena, io, request.answer_path, try refusalText(arena, &session, &driver, request, err));
    };

    const drv_path = answer.derivation_path orelse return refuse(arena, io, request.answer_path, try std.fmt.allocPrint(
        arena,
        "{s} is not a derivation, so there is nothing to build. It evaluated to {s}. Name an " ++
            "attribute that is a package.",
        .{ request.installable, answer.text },
    ));

    session.ensureDerivation(drv_path) catch |err| {
        if (err == error.FetchIoUnavailable) return say(arena, io, request.answer_path, "inputs-missing\n", .{});
        return refuse(arena, io, request.answer_path, try refusalText(arena, &session, &driver, request, err));
    };

    store_writer.stageRegistration(chock_nix.registration.eval_inside) catch |err| {
        return refuse(arena, io, request.answer_path, try std.fmt.allocPrint(
            arena,
            "{s} was not built: what the evaluation wrote could not be registered in this " ++
                "session's own Nix store ({s}). " ++
                "Tell the user, and do the work with what the toolchain already has.",
            .{ request.installable, @errorName(err) },
        ));
    };

    return say(arena, io, request.answer_path, "derivation {s}\n", .{drv_path});
}

/// The phase launches its own worker inside the phase's sandbox. In
/// particular, the build is never forwarded to a daemon outside its mounts
/// and network namespace.
fn realizePhase(init: std.process.Init, args: []const []const u8) !u8 {
    if (args.len < 2 or !std.fs.path.isAbsolute(args[0])) return Exit.usage.code();
    const arena = init.arena.allocator();
    const io = init.io;
    const socket = "/tmp/chock-nix-worker.sock";
    const cwd = std.Io.Dir.cwd();
    if (cwd.statFile(io, socket, .{ .follow_symlinks = false })) |_| {
        return error.NixDaemonSocketInUse;
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }

    var env = try init.environ_map.clone(arena);
    defer env.deinit();
    try env.put("NIX_DAEMON_SOCKET_PATH", socket);
    try env.put("NIX_REMOTE", "local");
    var worker = try std.process.spawn(io, .{
        .argv = &.{ args[0], "daemon" },
        .environ_map = &env,
        .stdin = .ignore,
        .stdout = .ignore,
    });
    defer std.Io.Dir.deleteFileAbsolute(io, socket) catch {};
    defer worker.kill(io);

    const clock = std.Io.Clock.awake;
    const deadline = std.Io.Clock.Timestamp.now(io, clock).addDuration(.{ .raw = .fromSeconds(5), .clock = clock });
    while (true) {
        if (cwd.statFile(io, socket, .{ .follow_symlinks = false })) |stat| {
            if (stat.kind == .unix_domain_socket) break;
        } else |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        }
        if (std.Io.Clock.Timestamp.now(io, clock).compare(.gte, deadline))
            return error.NixDaemonDidNotStart;
        try std.Io.sleep(io, .fromMilliseconds(20), clock);
    }

    var buffer: [4096]u8 = undefined;
    var log = std.Io.File.stderr().writer(io, &buffer);
    var diag: ?chock_nix.store.DaemonDiagnostic = null;
    defer if (diag) |*fault| fault.deinit(arena);
    chock_nix.store.initializePhase(arena, io, socket) catch |err| {
        tty.print(.err, "error: Could not open the phase store ({t}).\n", .{err});
        return Exit.faulted.code();
    };
    chock_nix.registration.applyPending(arena, io) catch |err| {
        tty.print(.err, "error: Session store registration failed ({t}).\n", .{err});
        return Exit.faulted.code();
    };
    const realized = chock_nix.store.realize(arena, io, socket, args[1], args[2..], &log.interface, &diag) catch |err| {
        log.interface.flush() catch {};
        tty.print(.err, "error: {s}\n", .{if (diag) |fault| fault.message else @errorName(err)});
        return Exit.faulted.code();
    };
    try log.interface.flush();

    const response = try std.json.Stringify.valueAlloc(arena, realized, .{});
    if (response.len > chock_nix.build.max_realization_bytes) return error.RealizationTooLarge;
    try cwd.writeFile(io, .{ .sub_path = chock_nix.build.realization_inside, .data = response });
    return Exit.finished.code();
}

fn readArgs(arena: std.mem.Allocator, args: []const []const u8) ReadError!Request {
    var request: Request = .{};
    var inputs: std.ArrayList([]const u8) = .empty;
    // A bound of zero forbids a store write, which a project may ask for, so an
    // absent bound has to read differently from a bound of zero.
    var max_object: ?u64 = null;
    var max_session: ?u64 = null;

    var at: usize = 0;
    while (at < args.len) : (at += 2) {
        const name = args[at];
        if (std.mem.eql(u8, name, "--help") or std.mem.eql(u8, name, "-h")) {
            return error.HelpWanted;
        }
        if (at + 1 == args.len) return error.NotARequest;

        // Everything after this one is the expression, so an expression that
        // holds a space needs no quoting.
        if (std.mem.eql(u8, name, "--expression")) {
            request.expression = try std.mem.join(arena, " ", args[at + 1 ..]);
            break;
        }

        const value = args[at + 1];
        if (std.mem.eql(u8, name, "--workspace")) {
            request.workspace_root = value;
        } else if (std.mem.eql(u8, name, "--installable")) {
            request.installable = value;
        } else if (std.mem.eql(u8, name, "--answer")) {
            request.answer_path = value;
        } else if (std.mem.eql(u8, name, "--input")) {
            try inputs.append(arena, value);
        } else if (std.mem.eql(u8, name, "--max-object-bytes")) {
            max_object = std.fmt.parseInt(u64, value, 10) catch return error.NotARequest;
        } else if (std.mem.eql(u8, name, "--max-session-bytes")) {
            max_session = std.fmt.parseInt(u64, value, 10) catch return error.NotARequest;
        } else return error.NotARequest;
    }

    request.inputs = inputs.items;
    if (request.workspace_root.len == 0 or request.expression.len == 0) return error.NotARequest;
    if (request.installable.len == 0 or request.answer_path.len == 0) return error.NotARequest;
    request.max_object_bytes = max_object orelse return error.NotARequest;
    request.max_session_bytes = max_session orelse return error.NotARequest;
    return request;
}

/// Puts an object into the store at the path the evaluation computed. Inside
/// this namespace `/nix/store` is the session's own store, so the prefix in the
/// path and the file that path names are the same store.
const StoreDirWriter = struct {
    arena: std.mem.Allocator,
    io: std.Io,
    /// Where every object has to land. A test writes under a directory of its
    /// own and nothing else gives this.
    store_dir: []const u8 = chock_nix.store.default_prefix,
    /// One record for each object written, in the shape `--load-db` reads.
    records: std.ArrayList(u8) = .empty,
    fn writer(self: *StoreDirWriter) chock_nix.build.StoreWriter {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable: chock_nix.build.StoreWriter.VTable = .{
        .add_object = addObject,
        .holds = holds,
    };

    /// Whether the store directory already holds this object. The session's
    /// store carries the bound closure as well as what this run wrote, so a
    /// path can be there with no recipe behind it.
    fn holds(ptr: *anyopaque, path: []const u8) anyerror!bool {
        const self: *StoreDirWriter = @ptrCast(@alignCast(ptr));
        if (!underStore(self.store_dir, path)) return false;
        _ = std.Io.Dir.cwd().statFile(self.io, path, .{}) catch return false;
        return true;
    }

    fn addObject(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        object: chock_nix.backend.AddObject,
    ) anyerror![]u8 {
        const self: *StoreDirWriter = @ptrCast(@alignCast(ptr));
        const path = object.expectedPath();
        // This path is written to and goes into a --load-db record, so the two
        // things the record cannot carry are refused here rather than trusted
        // to the name check the evaluator makes.
        if (!underStore(self.store_dir, path)) return error.StorePathNotUnderStore;
        if (std.mem.indexOfScalar(u8, path, '\n') != null) return error.StorePathHoldsNewline;

        const archive = switch (object) {
            .nar => |one| nar: {
                try chock_nix.build.unpackArchive(self.arena, self.io, path, one.bytes);
                break :nar one.bytes;
            },
            inline .text, .flat => |one| file: {
                std.Io.Dir.cwd().writeFile(self.io, .{ .sub_path = path, .data = one.bytes }) catch
                    return chock_nix.build.WriteError.StoreObjectNotWritten;
                break :file try chock_nix.build.narOfRegularFile(self.arena, one.bytes);
            },
        };

        const references: []const []const u8 = switch (object) {
            .text => |one| one.references,
            .nar, .flat => &.{},
        };
        try chock_nix.build.appendRegistration(
            self.arena,
            &self.records,
            path,
            archive,
            references,
        );
        return allocator.dupe(u8, path);
    }

    fn stageRegistration(self: *StoreDirWriter, path: []const u8) !void {
        if (self.records.items.len == 0) return;
        try std.Io.Dir.cwd().writeFile(self.io, .{
            .sub_path = path,
            .data = self.records.items,
        });
        self.records.clearRetainingCapacity();
    }
};

/// Whether a path names an object of `store_dir` itself. A name with a
/// separator in it would write somewhere else, and a store directory with
/// nothing after it names no object.
fn underStore(store_dir: []const u8, path: []const u8) bool {
    if (!std.mem.startsWith(u8, path, store_dir)) return false;
    const name = path[store_dir.len..];
    if (name.len < 2 or name[0] != '/') return false;
    return std.mem.indexOfAnyPos(u8, name, 1, "/\x00") == null;
}

/// Why an evaluation gave no derivation, in the words the agent reads. The
/// evaluation and the store it wrote to live only in this process, so this is
/// the only place that can say it.
fn refusalText(
    gpa: std.mem.Allocator,
    session: *chock_nix.eval.Session,
    driver: *chock_nix.backend.Driver,
    request: Request,
    err: anyerror,
) std.mem.Allocator.Error![]u8 {
    const installable = request.installable;
    if (try chock_nix.build.writeRefusal(gpa, installable, err)) |said| return said;

    if (driver.lastError()) |said| return std.fmt.allocPrint(
        gpa,
        "{s} was not built, because evaluating it asked a store for something this session " ++
            "will not do: {s}. Reading the result of one build to work out another, which is " ++
            "what importing a derivation does, is refused here. Build the thing itself.",
        .{ installable, said },
    );

    if (err == error.RestrictedInPureEval) return std.fmt.allocPrint(
        gpa,
        "{s} was not built: evaluating it reads something a pure evaluation may not, such as " ++
            "a path outside the workspace, the environment, or a flake input that is not " ++
            "already on this machine. Build an attribute of the project you are working in.",
        .{installable},
    );

    var text: std.ArrayList(u8) = .empty;
    errdefer text.deinit(gpa);
    try text.print(gpa, "{s} was not built, because it did not evaluate ({t}).", .{ installable, err });

    var said: std.Io.Writer.Allocating = .init(gpa);
    defer said.deinit();
    session.writeDiagnostics(&said.writer, request.expression) catch {};
    if (said.written().len != 0) try text.print(gpa, "\n{s}", .{said.written()});
    return text.toOwnedSlice(gpa);
}

/// The answer the build reads, written to a file of its own. Standard output
/// and standard error share one pipe, and an expression can print to that pipe
/// with `builtins.trace`, so an answer read off it could be the project's own
/// words. Nothing an expression can do writes a file at a path it chooses.
fn say(
    arena: std.mem.Allocator,
    io: std.Io,
    at: []const u8,
    comptime fmt: []const u8,
    args: anytype,
) u8 {
    const text = std.fmt.allocPrint(arena, fmt, args) catch return Exit.faulted.code();
    std.Io.Dir.cwd().writeFile(io, .{ .sub_path = at, .data = text }) catch
        return Exit.faulted.code();
    return Exit.finished.code();
}

fn refuse(arena: std.mem.Allocator, io: std.Io, at: []const u8, text: []const u8) u8 {
    return say(arena, io, at, "refused\n{s}\n", .{text});
}

const testing = std.testing;

test "the request one build writes is the request this reads back" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const inputs = [_][]const u8{ "/nix/store/aaa-one", "/nix/store/bbb-two" };
    const argv = try chock_nix.build.deriveArgv(arena, "/bin/chock", .{
        .workspace_root = "/work",
        .installable = "/work#packages.default",
        .expression = "(builtins.getFlake \"/work\").\"packages\".\"default\"",
        .answer_path = chock_nix.build.answer_inside,
        .inputs = &inputs,
        .max_object_bytes = 11,
        .max_session_bytes = 22,
    });

    const request = try readArgs(arena, argv[2..]);
    try testing.expectEqualStrings("/work", request.workspace_root);
    try testing.expectEqualStrings("/work#packages.default", request.installable);
    try testing.expectEqualStrings(
        "(builtins.getFlake \"/work\").\"packages\".\"default\"",
        request.expression,
    );

    try testing.expectEqualStrings(chock_nix.build.answer_inside, request.answer_path);
    try testing.expectEqual(@as(u64, 11), request.max_object_bytes);
    try testing.expectEqual(@as(u64, 22), request.max_session_bytes);
    try testing.expectEqual(@as(usize, 2), request.inputs.len);
    try testing.expectEqualStrings("/nix/store/bbb-two", request.inputs[1]);
}

test "an argument this does not know is a fault, and so is a request that names no expression" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expectError(error.NotARequest, readArgs(arena, &.{ "--store", "/nix" }));
    try testing.expectError(error.NotARequest, readArgs(arena, &.{"--workspace"}));
    try testing.expectError(error.NotARequest, readArgs(arena, &.{ "--workspace", "/work" }));
    try testing.expectError(error.HelpWanted, readArgs(arena, &.{"--help"}));
}

test "an object is written at the path the evaluation computed, with no name joined onto it" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const base = buffer[0..try tmp.dir.realPath(io, &buffer)];

    // What a store path looks like inside a phase, under a directory a test may
    // write to. The writer takes it verbatim, which is the whole point of it.
    const expected = try std.fs.path.join(arena, &.{ base, "aaa-example.drv" });

    var subject: StoreDirWriter = .{ .arena = arena, .io = io, .store_dir = base };
    const written = try subject.writer().addObject(gpa, .{ .text = .{
        .expected_path = expected,
        .name = "example.drv",
        .bytes = "hello",
        .references = &.{},
    } });
    defer gpa.free(written);

    try testing.expectEqualStrings(expected, written);
    try testing.expectEqualStrings("hello", try std.Io.Dir.cwd().readFileAlloc(
        io,
        expected,
        arena,
        .limited(64),
    ));
    try testing.expect(std.mem.startsWith(u8, subject.records.items, expected));
}

test "a path that is not an object of the store, or that holds a newline, is refused" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expect(underStore("/nix/store", "/nix/store/aaa-example.drv"));
    try testing.expect(!underStore("/nix/store", "/nix/store"));
    try testing.expect(!underStore("/nix/store", "/nix/storey/aaa-example"));
    try testing.expect(!underStore("/nix/store", "/nix/store/aaa/../../etc/passwd"));
    try testing.expect(!underStore("/nix/store", "/etc/passwd"));

    var subject: StoreDirWriter = .{ .arena = arena, .io = testing.io };
    try testing.expectError(error.StorePathNotUnderStore, subject.writer().addObject(gpa, .{
        .text = .{
            .expected_path = "/etc/chock-example",
            .name = "chock-example",
            .bytes = "hello",
            .references = &.{},
        },
    }));

    // A newline would end the record and the rest would read as a record of
    // its own.
    try testing.expectError(error.StorePathHoldsNewline, subject.writer().addObject(gpa, .{
        .text = .{
            .expected_path = "/nix/store/aaa-one\nbbb-two",
            .name = "one",
            .bytes = "hello",
            .references = &.{},
        },
    }));
    try testing.expectEqual(@as(usize, 0), subject.records.items.len);
}

test "the offline evaluator stages registration for the phase worker" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var temp = testing.tmpDir(.{});
    defer temp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = buffer[0..try temp.dir.realPath(io, &buffer)];
    const path = try std.fs.path.join(arena, &.{ root, "registration" });
    var subject: StoreDirWriter = .{ .arena = arena, .io = io };
    try subject.stageRegistration(path);
    try testing.expectError(error.FileNotFound, temp.dir.statFile(io, "registration", .{}));
    try chock_nix.build.appendRegistration(arena, &subject.records, "/nix/store/aaa-example.drv", "an archive", &.{});
    const content = try arena.dupe(u8, subject.records.items);
    try subject.stageRegistration(path);
    try testing.expectEqualStrings(content, try temp.dir.readFileAlloc(io, "registration", arena, .limited(4096)));
}

test {
    testing.refAllDecls(@This());
}

//! Tests for `lib/chock-core/tools.zig`'s `Registry.dispatch`, against a real
//! sandbox, a real `Workspace`, and a real `palisade.Sandbox.Config`. `dispatch` needs a
//! single threaded caller, which this test binary is not, so every call runs as
//! a fresh `test/core/tools_probe.zig` process.
//!
//! This file holds the probe and the fixtures. The tests themselves are under
//! `test/core/tools/`, one file for each subject, and this file references them
//! so the test runner analyses them.

const std = @import("std");
const linux = std.os.linux;
const chock_workspace = @import("chock-workspace");
const palisade = @import("palisade");
const Workspace = chock_workspace.Workspace;
const git = chock_workspace.git;

// build.zig embeds the probe path, since the default test runner panics on an argv it does not know.
const tools_probe_path = @import("tools_probe_path").tools_probe_path;

// Tests only, so nothing imports them and the test runner needs the
// reference to analyse them.
const tools_files_tests = @import("tools/files.zig");
const tools_command_tests = @import("tools/command.zig");
const tools_notes_tests = @import("tools/notes.zig");
const tools_session_tests = @import("tools/session.zig");

comptime {
    _ = tools_files_tests;
    _ = tools_command_tests;
    _ = tools_notes_tests;
    _ = tools_session_tests;
}

pub fn absoluteDirPath(buffer: []u8, dir_fd: linux.fd_t) ![:0]u8 {
    var link_buffer: [64]u8 = undefined;
    const link = std.fmt.bufPrintSentinel(&link_buffer, "/proc/self/fd/{d}", .{dir_fd}, 0) catch unreachable;
    const rc = linux.readlink(link, buffer.ptr, buffer.len);
    if (linux.errno(rc) != .SUCCESS) return error.ReadlinkFailed;
    const len: usize = @intCast(rc);
    buffer[len] = 0;
    return buffer[0..len :0];
}

fn testEnviron(allocator: std.mem.Allocator, scratch_path: []const u8) !std.process.Environ.Map {
    var env = try std.testing.environ.createMap(allocator);
    errdefer env.deinit();
    const ceiling = std.fs.path.dirname(scratch_path) orelse scratch_path;
    try env.put("GIT_CEILING_DIRECTORIES", ceiling);
    return env;
}

fn makeDir(path: [:0]const u8) !void {
    switch (linux.errno(linux.mkdirat(linux.AT.FDCWD, path.ptr, 0o755))) {
        .SUCCESS, .EXIST => {},
        else => return error.MkdirFailed,
    }
}

pub fn writeFile(io: std.Io, path: []const u8, contents: []const u8) !void {
    var file = try std.Io.Dir.createFileAbsolute(io, path, .{});
    defer file.close(io);
    try file.writeStreamingAll(io, contents);
}

/// overlayfs leaves its own nested `work` directory behind with mode 0000, which `tmpDir.cleanup` cannot remove.
pub fn allowScratchCleanup(allocator: std.mem.Allocator, scratch_path: []const u8) void {
    const kernel_work_dir = std.fs.path.join(allocator, &.{ scratch_path, "work", "work" }) catch return;
    defer allocator.free(kernel_work_dir);
    const path_z = allocator.dupeSentinel(u8, kernel_work_dir, 0) catch return;
    defer allocator.free(path_z);
    _ = linux.chmod(path_z.ptr, 0o700);
}

/// A project with no git of its own, so `Workspace.open` picks the overlay kind.
pub const PlainProject = struct {
    allocator: std.mem.Allocator,
    root_path: [:0]const u8,
    scratch_path: [:0]const u8,
    env: std.process.Environ.Map,

    pub fn init(allocator: std.mem.Allocator, tmp: std.testing.TmpDir) !PlainProject {
        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const tmp_path = try absoluteDirPath(&buffer, tmp.dir.handle);

        var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const root_path = try std.fmt.bufPrintSentinel(&root_buffer, "{s}/project", .{tmp_path}, 0);
        try makeDir(root_path);

        var scratch_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const scratch_path = try std.fmt.bufPrintSentinel(&scratch_buffer, "{s}/scratch", .{tmp_path}, 0);
        try makeDir(scratch_path);

        const env = try testEnviron(allocator, tmp_path);

        return .{
            .allocator = allocator,
            .root_path = try allocator.dupeSentinel(u8, root_path, 0),
            .scratch_path = try allocator.dupeSentinel(u8, scratch_path, 0),
            .env = env,
        };
    }

    pub fn deinit(self: *PlainProject) void {
        self.allocator.free(self.root_path);
        self.allocator.free(self.scratch_path);
        self.env.deinit();
    }
};

/// A project that is a real git repository, so `Workspace.open` picks the worktree kind.
pub const GitProject = struct {
    allocator: std.mem.Allocator,
    root_path: [:0]const u8,
    scratch_path: [:0]const u8,
    env: std.process.Environ.Map,

    pub fn init(allocator: std.mem.Allocator, tmp: std.testing.TmpDir) !GitProject {
        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const tmp_path = try absoluteDirPath(&buffer, tmp.dir.handle);

        var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const root_path = try std.fmt.bufPrintSentinel(&root_buffer, "{s}/project", .{tmp_path}, 0);
        try makeDir(root_path);

        var scratch_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const scratch_path = try std.fmt.bufPrintSentinel(&scratch_buffer, "{s}/scratch", .{tmp_path}, 0);
        try makeDir(scratch_path);

        var env = try testEnviron(allocator, tmp_path);
        errdefer env.deinit();

        var init_output = try git.run(allocator, std.testing.io, &env, root_path, &.{"init"}, null);
        defer init_output.deinit(allocator);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, init_output.term);

        var config_email = try git.run(allocator, std.testing.io, &env, root_path, &.{ "config", "user.email", "test@example.com" }, null);
        defer config_email.deinit(allocator);
        var config_name = try git.run(allocator, std.testing.io, &env, root_path, &.{ "config", "user.name", "Test" }, null);
        defer config_name.deinit(allocator);

        var tracked_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const tracked_path = try std.fmt.bufPrintSentinel(&tracked_buffer, "{s}/tracked.txt", .{root_path}, 0);
        try writeFile(std.testing.io, tracked_path, "hello\n");

        var add_output = try git.run(allocator, std.testing.io, &env, root_path, &.{ "add", "tracked.txt" }, null);
        defer add_output.deinit(allocator);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, add_output.term);

        var commit_output = try git.run(allocator, std.testing.io, &env, root_path, &.{ "commit", "-m", "first commit" }, null);
        defer commit_output.deinit(allocator);
        try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, commit_output.term);

        return .{
            .allocator = allocator,
            .root_path = try allocator.dupeSentinel(u8, root_path, 0),
            .scratch_path = try allocator.dupeSentinel(u8, scratch_path, 0),
            .env = env,
        };
    }

    pub fn deinit(self: *GitProject) void {
        self.allocator.free(self.root_path);
        self.allocator.free(self.scratch_path);
        self.env.deinit();
    }
};

fn serializeMounts(allocator: std.mem.Allocator, mounts: []const palisade.linux.namespace.Mount) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (mounts) |m| {
        const line = switch (m) {
            .bind => |b| try std.fmt.allocPrint(
                allocator,
                "bind\x01{s}\x01{s}\x01{d}\n",
                .{ b.source, b.target, @intFromBool(b.read_only) },
            ),
            .overlay => |o| try std.fmt.allocPrint(
                allocator,
                "overlay\x01{s}\x01{s}\x01{s}\x01{s}\n",
                .{ o.lower, o.upper, o.work, o.target },
            ),
            .proc => |p| try std.fmt.allocPrint(
                allocator,
                "proc\x01{s}\n",
                .{p.target},
            ),
            .devpts => |d| try std.fmt.allocPrint(
                allocator,
                "devpts\x01{s}\n",
                .{d.target},
            ),
            .deny => |d| try std.fmt.allocPrint(
                allocator,
                "deny\x01{s}\n",
                .{d.target},
            ),
        };
        defer allocator.free(line);
        try out.appendSlice(allocator, line);
    }
    return out.toOwnedSlice(allocator);
}

fn serializeRules(allocator: std.mem.Allocator, rules: []const palisade.Sandbox.Rule) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (rules) |r| {
        const line = try std.fmt.allocPrint(allocator, "{s}\x01{d}\n", .{ r.path, r.access.bits() });
        defer allocator.free(line);
        try out.appendSlice(allocator, line);
    }
    return out.toOwnedSlice(allocator);
}

fn serializeEnv(allocator: std.mem.Allocator, env: []const []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (env) |entry| {
        try out.appendSlice(allocator, entry);
        try out.append(allocator, '\n');
    }
    return out.toOwnedSlice(allocator);
}

fn joinLines(allocator: std.mem.Allocator, parts: []const []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (parts) |part| {
        try out.appendSlice(allocator, part);
        try out.append(allocator, '\n');
    }
    return out.toOwnedSlice(allocator);
}

/// `fault` is set only when the probe could not run the call at all, never for a tool call outcome.
pub const ProbeOutcome = struct {
    fault: ?u8,
    is_error: bool,
    truncated: bool,
    output: []u8,
    note: []u8,
    media_type: []u8,
    image_bytes: u64,
    content_hash: []u8,
    image_data: []u8,

    pub fn deinit(self: *ProbeOutcome, allocator: std.mem.Allocator) void {
        allocator.free(self.output);
        allocator.free(self.note);
        allocator.free(self.media_type);
        allocator.free(self.content_hash);
        allocator.free(self.image_data);
        self.* = undefined;
    }
};

pub fn runToolCall(
    allocator: std.mem.Allocator,
    workspace: *const Workspace,
    root_tmp: std.testing.TmpDir,
    tool: []const u8,
    arguments_json: []const u8,
) !ProbeOutcome {
    return runToolCallWith(allocator, workspace, root_tmp, tool, arguments_json, .{});
}

pub const ProbeOptions = struct {
    timeout_ms: ?u64 = null,
    memory_dir: ?[]const u8 = null,
    store_paths: []const []const u8 = &.{},
    /// Null is a session with no cache, the state that made `zig build-exe` fail with `AppDataDirUnavailable`.
    cache_dir: ?[]const u8 = null,
    cancel_after_ms: ?u64 = null,
    /// Null is a session with no scratchpad, the state that made `make` refuse to run.
    scratch_dir: ?[]const u8 = null,
    /// Entries added to the `palisade.Sandbox.Config.env` the workspace built, as `KEY=VALUE`.
    extra_sandbox_env: []const []const u8 = &.{},
    /// The cap on the tmpfs `TMPDIR` names, in bytes.
    scratch_bytes: ?u64 = null,
    workspace_dir: ?[]const u8 = null,
    workspace_floor_bytes: ?u64 = null,
    approval_wait_ms: ?u64 = null,
    routed: bool = false,
    /// One secret the probe grants to every call it makes.
    secret: ?Secret = null,

    pub const Secret = struct {
        bind: []const u8 = "env",
        variable: []const u8,
        value: []const u8,
    };
};

pub fn runToolCallWith(
    allocator: std.mem.Allocator,
    workspace: *const Workspace,
    root_tmp: std.testing.TmpDir,
    tool: []const u8,
    arguments_json: []const u8,
    options: ProbeOptions,
) !ProbeOutcome {
    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root_path = try absoluteDirPath(&root_buffer, root_tmp.dir.handle);

    const config = try workspace.sandboxConfig(allocator, root_path);
    defer allocator.free(config.mounts);
    defer allocator.free(config.rules);
    defer allocator.free(config.env);

    const mounts_blob = try serializeMounts(allocator, config.mounts);
    defer allocator.free(mounts_blob);
    const rules_blob = try serializeRules(allocator, config.rules);
    defer allocator.free(rules_blob);
    var sandbox_env: std.ArrayList([]const u8) = .empty;
    defer sandbox_env.deinit(allocator);
    try sandbox_env.appendSlice(allocator, config.env);
    try sandbox_env.appendSlice(allocator, options.extra_sandbox_env);
    const env_blob = try serializeEnv(allocator, sandbox_env.items);
    defer allocator.free(env_blob);

    const host_path = std.process.Environ.getPosix(std.testing.environ, "PATH") orelse "";

    var timeout_buf: [20]u8 = undefined;
    const timeout_word: []const u8 = if (options.timeout_ms) |ms|
        try std.fmt.bufPrint(&timeout_buf, "{d}", .{ms})
    else
        "";

    const store_blob = try joinLines(allocator, options.store_paths);
    defer allocator.free(store_blob);

    var cancel_buf: [20]u8 = undefined;
    const cancel_word: []const u8 = if (options.cancel_after_ms) |ms|
        try std.fmt.bufPrint(&cancel_buf, "{d}", .{ms})
    else
        "";

    var scratch_bytes_buf: [20]u8 = undefined;
    const scratch_bytes_word: []const u8 = if (options.scratch_bytes) |bytes|
        try std.fmt.bufPrint(&scratch_bytes_buf, "{d}", .{bytes})
    else
        "";

    var floor_buf: [20]u8 = undefined;
    const floor_word: []const u8 = if (options.workspace_floor_bytes) |bytes|
        try std.fmt.bufPrint(&floor_buf, "{d}", .{bytes})
    else
        "";

    var approval_wait_buf: [20]u8 = undefined;
    const approval_wait_word: []const u8 = if (options.approval_wait_ms) |ms|
        try std.fmt.bufPrint(&approval_wait_buf, "{d}", .{ms})
    else
        "";

    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(allocator);
    try argv.appendSlice(allocator, &.{
        tools_probe_path,                     tool,                                       "probe-call",                                   root_path,                                   config.cwd,
        mounts_blob,                          rules_blob,                                 env_blob,                                       host_path,                                   arguments_json,
        timeout_word,                         options.memory_dir orelse "",               store_blob,                                     options.cache_dir orelse "",                 cancel_word,
        options.scratch_dir orelse "",        scratch_bytes_word,                         options.workspace_dir orelse "",                floor_word,                                  approval_wait_word,
        if (options.routed) "routed" else "", if (options.secret) |one| one.bind else "", if (options.secret) |one| one.variable else "", if (options.secret) |one| one.value else "",
    });

    // `zig build` fails on any run step that writes to standard error, so a test reads standard output only.
    var child = try std.process.spawn(std.testing.io, .{
        .argv = argv.items,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .ignore,
    });

    const stdout = try readAllStdout(allocator, &child);
    const term = try child.wait(std.testing.io);

    return parseProbeOutcome(allocator, term, stdout);
}

fn readAllStdout(allocator: std.mem.Allocator, child: *std.process.Child) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    const fd = child.stdout.?.handle;
    var chunk: [4096]u8 = undefined;
    while (true) {
        const n = linux.read(fd, &chunk, chunk.len);
        const read_errno = linux.errno(n);
        if (read_errno == .INTR) continue;
        if (read_errno != .SUCCESS) return error.Unexpected;
        if (n == 0) break;
        try buf.appendSlice(allocator, chunk[0..@intCast(n)]);
    }
    return buf.toOwnedSlice(allocator);
}

/// A machine that gives no sandbox skips here. The CI job named "Sandbox" fails rather than skips.
fn parseProbeOutcome(allocator: std.mem.Allocator, term: std.process.Child.Term, stdout: []u8) !ProbeOutcome {
    defer allocator.free(stdout);

    if (term == .exited and term.exited == palisade.linux.namespace.nothing_measured_exit_status) {
        return error.SkipZigTest;
    }

    const exited_zero = switch (term) {
        .exited => |code| code == 0,
        else => false,
    };
    if (!exited_zero) {
        const code: u8 = switch (term) {
            .exited => |c| c,
            else => 255,
        };
        return .{
            .fault = code,
            .is_error = false,
            .truncated = false,
            // Whatever the probe said before it gave up, which is where a
            // sandbox that died in setup names the call and the errno.
            .output = try allocator.dupe(u8, stdout),
            .note = try allocator.dupe(u8, &.{}),
            .media_type = try allocator.dupe(u8, &.{}),
            .image_bytes = 0,
            .content_hash = try allocator.dupe(u8, &.{}),
            .image_data = try allocator.dupe(u8, &.{}),
        };
    }

    const newline_idx = std.mem.indexOfScalar(u8, stdout, '\n') orelse return error.BadProbeOutput;
    const header = stdout[0..newline_idx];
    var fields = std.mem.tokenizeScalar(u8, header, ' ');
    const is_error_field = fields.next() orelse return error.BadProbeOutput;
    const truncated_field = fields.next() orelse return error.BadProbeOutput;
    const len_field = fields.next() orelse return error.BadProbeOutput;
    const note_len_field = fields.next() orelse return error.BadProbeOutput;

    const is_error = std.mem.eql(u8, is_error_field, "is_error=1");
    const truncated = std.mem.eql(u8, truncated_field, "truncated=1");

    if (!std.mem.startsWith(u8, len_field, "len=")) return error.BadProbeOutput;
    const len = try std.fmt.parseInt(usize, len_field["len=".len..], 10);
    if (!std.mem.startsWith(u8, note_len_field, "note_len=")) return error.BadProbeOutput;
    const note_len = try std.fmt.parseInt(usize, note_len_field["note_len=".len..], 10);

    const media_len = try countField(&fields, "media_len=");
    const image_bytes = try countField(&fields, "image_bytes=");
    const hash_len = try countField(&fields, "hash_len=");
    const data_len = try countField(&fields, "data_len=");

    const body = stdout[newline_idx + 1 ..];
    if (body.len != len + note_len + media_len + hash_len + data_len) return error.BadProbeOutput;

    var at: usize = 0;
    const output = body[at..][0..len];
    at += len;
    const note = body[at..][0..note_len];
    at += note_len;
    const media_type = body[at..][0..media_len];
    at += media_len;
    const content_hash = body[at..][0..hash_len];
    at += hash_len;
    const image_data = body[at..][0..data_len];

    return .{
        .fault = null,
        .is_error = is_error,
        .truncated = truncated,
        .output = try allocator.dupe(u8, output),
        .note = try allocator.dupe(u8, note),
        .media_type = try allocator.dupe(u8, media_type),
        .image_bytes = image_bytes,
        .content_hash = try allocator.dupe(u8, content_hash),
        .image_data = try allocator.dupe(u8, image_data),
    };
}

fn countField(fields: *std.mem.TokenIterator(u8, .scalar), name: []const u8) !u64 {
    const field = fields.next() orelse return error.BadProbeOutput;
    if (!std.mem.startsWith(u8, field, name)) return error.BadProbeOutput;
    return std.fmt.parseInt(u64, field[name.len..], 10);
}

/// A real 1x1 PNG, so these tests ask what a screenshot would do.
pub const png_1x1 = [_]u8{
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
    0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xde, 0x00, 0x00, 0x00,
    0x0c, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0xf8, 0xcf, 0xc0, 0x00,
    0x00, 0x03, 0x01, 0x01, 0x00, 0xc9, 0xfe, 0x92, 0xef, 0x00, 0x00, 0x00,
    0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
};

pub fn hostHasTrustStore() bool {
    for ([_][]const u8{
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    }) |candidate| {
        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        _ = std.Io.Dir.cwd().realPathFile(std.testing.io, candidate, &buffer) catch continue;
        return true;
    }
    return false;
}

test "a routed tool call can read the trust store it was given" {
    // The host bundle resolves into the store, so the host path binds by its resolved name, not the link.
    const allocator = std.testing.allocator;
    if (!palisade.Sandbox.expresses.moved_paths) return error.SkipZigTest;
    // A Nix build sandbox holds no `/etc/ssl`, so it has no bundle to place.
    if (!hostHasTrustStore()) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    const arguments = try std.fmt.allocPrint(
        allocator,
        "{{\"argv\":[\"grep\",\"-m\",\"1\",\"BEGIN CERTIFICATE\",\"{s}\"]}}",
        .{chock_core.tools.trust_store_inside},
    );
    defer allocator.free(arguments);

    var outcome = try runToolCallWith(
        allocator,
        &workspace,
        root_tmp,
        "run_command",
        arguments,
        .{ .routed = true },
    );
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(!outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "BEGIN CERTIFICATE") != null);

    // The conventional path is spelled here so that renaming a constant in the driver cannot rename it.
    {
        var conventional_root_tmp = std.testing.tmpDir(.{});
        defer conventional_root_tmp.cleanup();

        const conventional_arguments = try std.fmt.allocPrint(
            allocator,
            "{{\"argv\":[\"grep\",\"-m\",\"1\",\"BEGIN CERTIFICATE\",\"{s}\"]}}",
            .{"/etc/ssl/certs/ca-certificates.crt"},
        );
        defer allocator.free(conventional_arguments);

        var conventional_outcome = try runToolCallWith(
            allocator,
            &workspace,
            conventional_root_tmp,
            "run_command",
            conventional_arguments,
            .{ .routed = true },
        );
        defer conventional_outcome.deinit(allocator);

        try std.testing.expectEqual(@as(?u8, null), conventional_outcome.fault);
        try std.testing.expect(!conventional_outcome.is_error);
        try std.testing.expect(std.mem.indexOf(u8, conventional_outcome.output, "BEGIN CERTIFICATE") != null);
    }
}

/// Null when the host has no such program, so a test that needs one can skip.
pub fn findOnHostPath(allocator: std.mem.Allocator, name: []const u8) !?[]u8 {
    const path_value = std.process.Environ.getPosix(std.testing.environ, "PATH") orelse return null;
    var it = std.mem.tokenizeScalar(u8, path_value, ':');
    while (it.next()) |dir| {
        const candidate = try std.fs.path.join(allocator, &.{ dir, name });
        const stat = std.Io.Dir.cwd().statFile(std.testing.io, candidate, .{}) catch {
            allocator.free(candidate);
            continue;
        };
        if (stat.kind == .directory) {
            allocator.free(candidate);
            continue;
        }
        return candidate;
    }
    return null;
}

/// No word given below holds a quotation mark or a backslash, so nothing here escapes one.
pub fn argvJson(allocator: std.mem.Allocator, words: []const []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, "{\"argv\":[");
    for (words, 0..) |word, index| {
        if (index != 0) try out.append(allocator, ',');
        try out.append(allocator, '"');
        try out.appendSlice(allocator, word);
        try out.append(allocator, '"');
    }
    try out.appendSlice(allocator, "]}");
    return out.toOwnedSlice(allocator);
}

test "a program built in the workspace runs by its path, and one outside the project does not" {
    // The shebang names the host's own `cat`, already inside the sandbox from the store.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const printer = (try findOnHostPath(allocator, "cat")) orelse return error.SkipZigTest;
    defer allocator.free(printer);

    const ov = workspace.kind.overlay;
    const built_path = try std.fs.path.join(allocator, &.{ ov.project, "built-tool" });
    defer allocator.free(built_path);
    const built = try std.fmt.allocPrint(allocator, "#!{s}\nWORKSPACE-PROGRAM-RAN\n", .{printer});
    defer allocator.free(built);
    try writeFile(std.testing.io, built_path, built);

    const built_path_z = try allocator.dupeSentinel(u8, built_path, 0);
    defer allocator.free(built_path_z);
    if (linux.errno(linux.chmod(built_path_z.ptr, 0o755)) != .SUCCESS) return error.ChmodFailed;

    for ([_][]const u8{ "./built-tool", built_path }) |spelling| {
        const arguments = try argvJson(allocator, &.{spelling});
        defer allocator.free(arguments);

        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();

        var outcome = try runToolCall(allocator, &workspace, root_tmp, "run_command", arguments);
        defer outcome.deinit(allocator);

        try std.testing.expectEqual(@as(?u8, null), outcome.fault);
        try std.testing.expect(!outcome.is_error);
        try std.testing.expect(std.mem.indexOf(u8, outcome.output, "exit status: 0") != null);
        try std.testing.expect(std.mem.indexOf(u8, outcome.output, "WORKSPACE-PROGRAM-RAN") != null);
    }

    const shell = (try findOnHostPath(allocator, "bash")) orelse return error.SkipZigTest;
    defer allocator.free(shell);

    const outside = [_][]const []const u8{
        &.{ shell, "-c", "echo BYPASS-WORKED" },
        &.{"../built-tool"},
        &.{"./../built-tool"},
    };
    for (outside) |words| {
        const arguments = try argvJson(allocator, words);
        defer allocator.free(arguments);

        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();

        var outcome = try runToolCall(allocator, &workspace, root_tmp, "run_command", arguments);
        defer outcome.deinit(allocator);

        try std.testing.expectEqual(@as(?u8, null), outcome.fault);
        try std.testing.expect(outcome.is_error);
        try std.testing.expect(std.mem.indexOf(u8, outcome.output, "outside the project") != null);
        try std.testing.expect(std.mem.indexOf(u8, outcome.output, "BYPASS-WORKED") == null);
    }

    {
        const arguments = try argvJson(allocator, &.{"./never-built"});
        defer allocator.free(arguments);

        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();

        var outcome = try runToolCall(allocator, &workspace, root_tmp, "run_command", arguments);
        defer outcome.deinit(allocator);

        try std.testing.expectEqual(@as(?u8, null), outcome.fault);
        try std.testing.expect(outcome.is_error);
        try std.testing.expect(std.mem.indexOf(u8, outcome.output, "./never-built") != null);
        try std.testing.expect(std.mem.indexOf(u8, outcome.output, "did not start") != null);
    }
}

/// What is left in the sandbox root on the host. Null when the root directory itself is gone.
pub fn rootEntryCount(root: []const u8) ?usize {
    var dir = std.Io.Dir.openDirAbsolute(std.testing.io, root, .{ .iterate = true }) catch return null;
    defer dir.close(std.testing.io);

    var count: usize = 0;
    var walker = dir.iterate();
    while (walker.next(std.testing.io) catch return null) |_| count += 1;
    return count;
}

pub fn countRealObjects(allocator: std.mem.Allocator, env: *const std.process.Environ.Map, root_path: []const u8) !usize {
    var output = try git.run(allocator, std.testing.io, env, root_path, &.{ "count-objects", "-v" }, null);
    defer output.deinit(allocator);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, output.term);

    var total: usize = 0;
    var lines = std.mem.splitScalar(u8, output.stdout, '\n');
    while (lines.next()) |line| {
        inline for (.{ "count: ", "in-pack: " }) |prefix| {
            if (std.mem.startsWith(u8, line, prefix)) {
                total += try std.fmt.parseInt(usize, line[prefix.len..], 10);
            }
        }
    }
    return total;
}

pub fn captureRefs(allocator: std.mem.Allocator, env: *const std.process.Environ.Map, root_path: []const u8) ![]u8 {
    var output = try git.run(allocator, std.testing.io, env, root_path, &.{"show-ref"}, null);
    defer output.deinit(allocator);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, output.term);
    return allocator.dupe(u8, output.stdout);
}

const chock_core = @import("chock-core");

pub fn hostFileExists(path: []const u8) bool {
    _ = std.Io.Dir.cwd().statFile(std.testing.io, path, .{}) catch return false;
    return true;
}

pub fn readHostFile(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
}

/// For the overlay kind a host read of `<project>/<path>` answers with the file as it was before the session.
pub fn readThroughSandbox(
    allocator: std.mem.Allocator,
    workspace: *const Workspace,
    path: []const u8,
) ![]u8 {
    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();

    const arguments = try std.fmt.allocPrint(allocator, "{{\"path\":\"{s}\"}}", .{path});
    defer allocator.free(arguments);

    var outcome = try runToolCall(allocator, workspace, root_tmp, "read_file", arguments);
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(!outcome.is_error);
    const newline = std.mem.indexOfScalar(u8, outcome.output, '\n') orelse return error.TestUnexpectedResult;
    return allocator.dupe(u8, outcome.output[newline + 1 ..]);
}

test "a match inside a binary file never puts the bytes of that file in the result" {
    // `grep -I` skips a file it reads as binary, so the model is never handed raw bytes.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const blob_path = try std.fs.path.join(allocator, &.{ ov.project, "object.bin" });
    defer allocator.free(blob_path);
    // "needle" surrounded by bytes that can start no UTF-8 sequence at all.
    const blob = [_]u8{ 0xff, 0xfe, 'n', 'e', 'e', 'd', 'l', 'e', 0xff, 0x00, 0x81 };
    try writeFile(std.testing.io, blob_path, &blob);

    const text_path = try std.fs.path.join(allocator, &.{ ov.project, "notes.txt" });
    defer allocator.free(text_path);
    try writeFile(std.testing.io, text_path, "a needle in here\n");

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var outcome = try runToolCall(allocator, &workspace, root_tmp, "grep", "{\"pattern\":\"needle\"}");
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    try std.testing.expect(!outcome.is_error);
    try std.testing.expect(std.mem.indexOf(u8, outcome.output, "notes.txt:1:") != null);
    try std.testing.expectEqual(@as(?usize, null), std.mem.indexOfScalar(u8, outcome.output, 0xff));
}

/// Fails the test when the result carries no hash, rather than returning an empty string.
pub fn hashFromRead(output: []const u8) ![]const u8 {
    const marker = "file_hash ";
    const start = std.mem.indexOf(u8, output, marker) orelse {
        try std.testing.expectEqualStrings(marker, output);
        return error.ReadResultCarriesNoFileHash;
    };
    const rest = output[start + marker.len ..];
    const end = std.mem.indexOfAny(u8, rest, "]\n ") orelse rest.len;
    try std.testing.expect(end != 0);
    return rest[0..end];
}

test "an edit anchored on a file that has since changed is refused, and writes nothing" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const source_path = try std.fs.path.join(allocator, &.{ ov.project, "parser.zig" });
    defer allocator.free(source_path);
    try writeFile(std.testing.io, source_path, "const limit = 4;\nconst other = 9;\n");

    var read_tmp = std.testing.tmpDir(.{});
    defer read_tmp.cleanup();
    var read = try runToolCall(allocator, &workspace, read_tmp, "read_file", "{\"path\":\"parser.zig\"}");
    defer read.deinit(allocator);
    const hash = try allocator.dupe(u8, try hashFromRead(read.output));
    defer allocator.free(hash);

    const changed = "const limit = 4;\nconst other = 11;\nconst third = 12;\n";
    try writeFile(std.testing.io, source_path, changed);

    var edit_tmp = std.testing.tmpDir(.{});
    defer edit_tmp.cleanup();
    const arguments = try std.fmt.allocPrint(
        allocator,
        "{{\"path\":\"parser.zig\",\"old_string\":\"const limit = 4;\"," ++
            "\"new_string\":\"const limit = 8;\",\"file_hash\":\"{s}\"}}",
        .{hash},
    );
    defer allocator.free(arguments);

    var edited = try runToolCall(allocator, &workspace, edit_tmp, "edit_file", arguments);
    defer edited.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), edited.fault);

    const after = try readThroughSandbox(allocator, &workspace, "parser.zig");
    defer allocator.free(after);
    try std.testing.expectEqualStrings(changed, after);

    try std.testing.expect(edited.is_error);
    try std.testing.expect(std.mem.indexOf(u8, edited.output, "has changed since you read it") != null);
    try std.testing.expect(std.mem.indexOf(u8, edited.output, "Nothing was written") != null);

    var loose_tmp = std.testing.tmpDir(.{});
    defer loose_tmp.cleanup();
    var loose = try runToolCall(
        allocator,
        &workspace,
        loose_tmp,
        "edit_file",
        "{\"path\":\"parser.zig\",\"old_string\":\"const limit = 4;\",\"new_string\":\"const limit = 8;\"}",
    );
    defer loose.deinit(allocator);
    try std.testing.expect(!loose.is_error);
}

test "a read that was cut short carries no hash, so an edit cannot be anchored to half a file" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const ov = workspace.kind.overlay;
    const big_path = try std.fs.path.join(allocator, &.{ ov.project, "big.txt" });
    defer allocator.free(big_path);
    {
        var file = try std.Io.Dir.createFileAbsolute(std.testing.io, big_path, .{});
        defer file.close(std.testing.io);
        var line: [64]u8 = undefined;
        @memset(&line, 'a');
        line[63] = '\n';
        var written: usize = 0;
        while (written < 200 * 1024) : (written += line.len) {
            try file.writeStreamingAll(std.testing.io, &line);
        }
    }

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var read = try runToolCall(allocator, &workspace, root_tmp, "read_file", "{\"path\":\"big.txt\"}");
    defer read.deinit(allocator);

    try std.testing.expect(read.truncated);
    try std.testing.expect(std.mem.indexOf(u8, read.output, "file_hash") == null);
    try std.testing.expect(std.mem.indexOf(u8, read.output, "of a larger file") != null);
}

/// A knowledgebase directory, with a sentinel file in its own parent that every test below reads back.
pub const Knowledgebase = struct {
    allocator: std.mem.Allocator,
    dir: [:0]const u8,
    sentinel: [:0]const u8,

    pub const sentinel_text = "this file is outside the knowledgebase\n";

    pub fn init(allocator: std.mem.Allocator, tmp: std.testing.TmpDir) !Knowledgebase {
        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const tmp_path = try absoluteDirPath(&buffer, tmp.dir.handle);

        var outer_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const outer = try std.fmt.bufPrintSentinel(&outer_buffer, "{s}/data", .{tmp_path}, 0);
        try makeDir(outer);

        var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const dir = try std.fmt.bufPrintSentinel(&dir_buffer, "{s}/memory", .{outer}, 0);
        try makeDir(dir);

        var sentinel_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const sentinel = try std.fmt.bufPrintSentinel(&sentinel_buffer, "{s}/sentinel.txt", .{outer}, 0);
        try writeFile(std.testing.io, sentinel, sentinel_text);

        return .{
            .allocator = allocator,
            .dir = try allocator.dupeSentinel(u8, dir, 0),
            .sentinel = try allocator.dupeSentinel(u8, sentinel, 0),
        };
    }

    pub fn deinit(self: *Knowledgebase) void {
        self.allocator.free(self.dir);
        self.allocator.free(self.sentinel);
        self.* = undefined;
    }

    pub fn read(self: Knowledgebase, allocator: std.mem.Allocator, name: []const u8) ![]u8 {
        const path = try std.fmt.allocPrint(allocator, "{s}/{s}.md", .{ self.dir, name });
        defer allocator.free(path);
        return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
    }

    pub fn expectOutsideUntouched(self: Knowledgebase, allocator: std.mem.Allocator) !void {
        const text = try std.Io.Dir.cwd().readFileAlloc(
            std.testing.io,
            self.sentinel,
            allocator,
            .limited(4096),
        );
        defer allocator.free(text);
        try std.testing.expectEqualStrings(sentinel_text, text);
    }

    pub fn count(self: Knowledgebase) usize {
        return chock_core.memory.count(std.testing.io, self.dir);
    }
};

test "writing a name that already exists adds a version, and the one before it is still readable" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);
    var kb = try Knowledgebase.init(allocator, tmp);
    defer kb.deinit();

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    {
        var root_tmp = std.testing.tmpDir(.{});
        defer root_tmp.cleanup();
        var first = try runToolCallWith(
            allocator,
            &workspace,
            root_tmp,
            "write_memory",
            "{\"name\":\"build-command\",\"kind\":\"environment\",\"description\":\"the build is make\",\"body\":\"Run make.\"}",
            .{ .memory_dir = kb.dir },
        );
        defer first.deinit(allocator);
        try std.testing.expect(!first.is_error);
        try std.testing.expect(std.mem.indexOf(u8, first.output, "wrote the note") != null);
    }

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    var second = try runToolCallWith(
        allocator,
        &workspace,
        root_tmp,
        "write_memory",
        "{\"name\":\"build-command\",\"kind\":\"environment\",\"description\":\"the build is zig build test\"," ++
            "\"body\":\"Run zig build test. The earlier note said make and that was wrong.\"}",
        .{ .memory_dir = kb.dir },
    );
    defer second.deinit(allocator);
    try std.testing.expect(!second.is_error);
    try std.testing.expect(std.mem.indexOf(u8, second.output, "wrote version 2") != null);
    try std.testing.expect(std.mem.indexOf(u8, second.output, "nothing was removed") != null);

    try std.testing.expectEqual(@as(usize, 1), kb.count());

    const text = try kb.read(allocator, "build-command");
    defer allocator.free(text);

    try std.testing.expect(std.mem.indexOf(u8, text, "Run make.") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "the build is make") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "zig build test") != null);

    const kb_memory = chock_core.memory;
    const current = try kb_memory.parse(text);
    try std.testing.expectEqual(@as(usize, 2), current.version);
    try std.testing.expectEqualStrings("the build is zig build test", current.description);
    var walk = kb_memory.versions(text);
    _ = walk.next().?;
    const earlier = walk.next().?;
    try std.testing.expectEqualStrings("the build is make", earlier.description);
    try std.testing.expect(std.mem.indexOf(u8, earlier.body, "Run make.") != null);
    try std.testing.expect(walk.next() == null);

    var read_tmp = std.testing.tmpDir(.{});
    defer read_tmp.cleanup();
    var read_back = try runToolCallWith(
        allocator,
        &workspace,
        read_tmp,
        "read_memory",
        "{\"name\":\"build-command\"}",
        .{ .memory_dir = kb.dir },
    );
    defer read_back.deinit(allocator);
    try std.testing.expect(!read_back.is_error);
    try std.testing.expect(std.mem.indexOf(u8, read_back.output, "zig build test") != null);
    try std.testing.expect(std.mem.indexOf(u8, read_back.output, "Run make.") == null);
    try std.testing.expect(std.mem.indexOf(u8, read_back.output, "written 2 times") != null);
}

const chock_policy = @import("chock-policy");

/// A toolchain cache directory, with a sentinel file in its own parent that every test below reads back.
pub const ToolchainCache = struct {
    allocator: std.mem.Allocator,
    dir: [:0]const u8,
    sentinel: [:0]const u8,

    pub const sentinel_text = "this file is outside the toolchain cache\n";

    pub fn init(allocator: std.mem.Allocator, tmp: std.testing.TmpDir) !ToolchainCache {
        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const tmp_path = try absoluteDirPath(&buffer, tmp.dir.handle);

        var outer_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const outer = try std.fmt.bufPrintSentinel(&outer_buffer, "{s}/data", .{tmp_path}, 0);
        try makeDir(outer);

        var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const dir = try std.fmt.bufPrintSentinel(&dir_buffer, "{s}/cache", .{outer}, 0);
        try chock_core.cache.makeLayout(std.testing.io, dir, null);

        var sentinel_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const sentinel = try std.fmt.bufPrintSentinel(&sentinel_buffer, "{s}/sentinel.txt", .{outer}, 0);
        try writeFile(std.testing.io, sentinel, sentinel_text);

        return .{
            .allocator = allocator,
            .dir = try allocator.dupeSentinel(u8, dir, 0),
            .sentinel = try allocator.dupeSentinel(u8, sentinel, 0),
        };
    }

    pub fn deinit(self: *ToolchainCache) void {
        self.allocator.free(self.dir);
        self.allocator.free(self.sentinel);
        self.* = undefined;
    }

    pub fn size(self: ToolchainCache, allocator: std.mem.Allocator) chock_core.cache.Size {
        return chock_core.cache.measure(allocator, std.testing.io, self.dir, std.math.maxInt(u64));
    }

    pub fn expectOutsideUntouched(self: ToolchainCache, allocator: std.mem.Allocator) !void {
        const text = try std.Io.Dir.cwd().readFileAlloc(
            std.testing.io,
            self.sentinel,
            allocator,
            .limited(4096),
        );
        defer allocator.free(text);
        try std.testing.expectEqualStrings(sentinel_text, text);
    }
};

/// True when a program inside the sandbox can reparent a file, which every compiler toolchain needs.
pub fn cacheCanReparent(
    allocator: std.mem.Allocator,
    workspace: *const Workspace,
    cache_dir: []const u8,
) !bool {
    const sandbox_root = chock_core.cache.home_dir ++ "/refer-probe";

    var host_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const host_root = try std.fmt.bufPrintSentinel(
        &host_buffer,
        "{s}/{s}/refer-probe",
        .{ cache_dir, chock_core.cache.home_leaf },
        0,
    );

    // Longest first, so the removal below finds each directory already empty.
    var source_dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const host_source_dir = try std.fmt.bufPrintSentinel(&source_dir_buffer, "{s}/from", .{host_root}, 0);
    var target_dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const host_target_dir = try std.fmt.bufPrintSentinel(&target_dir_buffer, "{s}/to", .{host_root}, 0);
    var source_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const host_source = try std.fmt.bufPrintSentinel(&source_buffer, "{s}/f", .{host_source_dir}, 0);
    var target_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const host_target = try std.fmt.bufPrintSentinel(&target_buffer, "{s}/f", .{host_target_dir}, 0);

    try makeDir(host_root);
    // The cache directory must be left exactly as it was found: the test counts what is in it.
    defer {
        _ = linux.unlinkat(linux.AT.FDCWD, host_target.ptr, 0);
        _ = linux.unlinkat(linux.AT.FDCWD, host_source.ptr, 0);
        _ = linux.unlinkat(linux.AT.FDCWD, host_target_dir.ptr, linux.AT.REMOVEDIR);
        _ = linux.unlinkat(linux.AT.FDCWD, host_source_dir.ptr, linux.AT.REMOVEDIR);
        _ = linux.unlinkat(linux.AT.FDCWD, host_root.ptr, linux.AT.REMOVEDIR);
    }
    try makeDir(host_source_dir);
    try makeDir(host_target_dir);
    try writeFile(std.testing.io, host_source, "a file to reparent\n");

    var root_tmp = std.testing.tmpDir(.{});
    defer root_tmp.cleanup();
    const arguments = try std.fmt.allocPrint(
        allocator,
        "{{\"argv\":[\"ln\",\"--\",\"{s}/from/f\",\"{s}/to/f\"]}}",
        .{ sandbox_root, sandbox_root },
    );
    defer allocator.free(arguments);

    var outcome = try runToolCallWith(
        allocator,
        workspace,
        root_tmp,
        "run_command",
        arguments,
        .{ .cache_dir = cache_dir },
    );
    defer outcome.deinit(allocator);

    try std.testing.expectEqual(@as(?u8, null), outcome.fault);
    if (!outcome.is_error) return true;

    // Only the one refusal this is about answers no, or a broken probe would skip the test below unseen.
    if (std.mem.indexOf(u8, outcome.output, "Invalid cross-device link") != null) return false;
    try std.testing.expectEqualStrings("a hard link between two directories of the cache", outcome.output);
    return error.TheReparentProbeFailedForSomeOtherReason;
}

/// A session scratchpad on the host, in the shape `chock_core.scratchpad` builds.
pub const Scratchpad = struct {
    allocator: std.mem.Allocator,
    dir: [:0]const u8,
    tasks: [:0]const u8,
    scratch: [:0]const u8,

    pub fn init(allocator: std.mem.Allocator, tmp: std.testing.TmpDir) !Scratchpad {
        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const tmp_path = try absoluteDirPath(&buffer, tmp.dir.handle);

        var dir_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const dir = try std.fmt.bufPrintSentinel(&dir_buffer, "{s}/scratchpad", .{tmp_path}, 0);
        // The library builds the layout, never this test.
        try chock_core.scratchpad.makeLayout(std.testing.io, dir, null);

        var tasks_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const tasks_dir = try std.fmt.bufPrintSentinel(&tasks_buffer, "{s}/{s}", .{
            dir,
            chock_core.scratchpad.tasks_leaf,
        }, 0);
        var scratch_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const scratch_dir = try std.fmt.bufPrintSentinel(&scratch_buffer, "{s}/{s}", .{
            dir,
            chock_core.scratchpad.scratch_leaf,
        }, 0);

        return .{
            .allocator = allocator,
            .dir = try allocator.dupeSentinel(u8, dir, 0),
            .tasks = try allocator.dupeSentinel(u8, tasks_dir, 0),
            .scratch = try allocator.dupeSentinel(u8, scratch_dir, 0),
        };
    }

    pub fn deinit(self: *Scratchpad) void {
        self.allocator.free(self.dir);
        self.allocator.free(self.tasks);
        self.allocator.free(self.scratch);
    }
};

test "a real command that fills the capped area is stopped, and the message says the disk is not full" {
    // A program that fills a capped tmpfs gets `ENOSPC` and prints "No space left on device".
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);
    var pad = try Scratchpad.init(allocator, tmp);
    defer pad.deinit();

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    // Four mebibytes of source against a one mebibyte cap, counted in bytes and never a file count.
    const cap_bytes: u64 = 1 << 20;
    const source_bytes: usize = 4 << 20;
    const ov = workspace.kind.overlay;
    const big = try std.fs.path.join(allocator, &.{ ov.project, "big.bin" });
    defer allocator.free(big);
    {
        const filler = try allocator.alloc(u8, source_bytes);
        defer allocator.free(filler);
        @memset(filler, 'x');
        try writeFile(std.testing.io, big, filler);
    }

    const copy_json = try std.fmt.allocPrint(
        allocator,
        "{{\"argv\":[\"cp\",\"big.bin\",\"{s}/big.bin\"]}}",
        .{chock_core.scratchpad.tmp_sandbox_dir},
    );
    defer allocator.free(copy_json);

    var full_root = std.testing.tmpDir(.{});
    defer full_root.cleanup();
    var full = try runToolCallWith(
        allocator,
        &workspace,
        full_root,
        "run_command",
        copy_json,
        .{ .scratch_dir = pad.dir, .scratch_bytes = cap_bytes },
    );
    defer full.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), full.fault);
    try std.testing.expect(full.is_error);

    try std.testing.expect(std.mem.indexOf(u8, full.output, "The machine's own disk is not full") != null);
    const cap_text = try std.fmt.allocPrint(allocator, "{d} bytes", .{cap_bytes});
    defer allocator.free(cap_text);
    try std.testing.expect(std.mem.indexOf(u8, full.output, cap_text) != null);
    try std.testing.expect(std.mem.indexOf(u8, full.output, "scratch area") != null);

    var room_root = std.testing.tmpDir(.{});
    defer room_root.cleanup();
    var room = try runToolCallWith(
        allocator,
        &workspace,
        room_root,
        "run_command",
        copy_json,
        .{ .scratch_dir = pad.dir, .scratch_bytes = 64 << 20 },
    );
    defer room.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), room.fault);
    try std.testing.expect(!room.is_error);
    try std.testing.expect(std.mem.indexOf(u8, room.output, "exit status: 0") != null);
    try std.testing.expect(std.mem.indexOf(u8, room.output, "disk is not full") == null);

    const on_host = try std.fs.path.join(allocator, &.{ pad.scratch, "big.bin" });
    defer allocator.free(on_host);
    try std.testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().statFile(std.testing.io, on_host, .{}),
    );

    // The agent never sees a task's standard error. It reads the output file.
    const background_json = try std.fmt.allocPrint(
        allocator,
        "{{\"argv\":[\"cp\",\"big.bin\",\"{s}/big.bin\"],\"background\":true}}",
        .{chock_core.scratchpad.tmp_sandbox_dir},
    );
    defer allocator.free(background_json);

    var task_root = std.testing.tmpDir(.{});
    defer task_root.cleanup();
    var started = try runToolCallWith(
        allocator,
        &workspace,
        task_root,
        "run_command",
        background_json,
        .{ .scratch_dir = pad.dir, .scratch_bytes = cap_bytes },
    );
    defer started.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), started.fault);
    try std.testing.expect(!started.is_error);

    const record = try std.fs.path.join(allocator, &.{ pad.tasks, "task-01.out" });
    defer allocator.free(record);
    const written = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, record, allocator, .limited(64 * 1024));
    defer allocator.free(written);
    try std.testing.expect(std.mem.indexOf(u8, written, "The machine's own disk is not full") != null);
}

test "a writing tool call is refused when the workspace filesystem is under its floor" {
    // The floor is `maxInt`, so every real machine is under it regardless of its disk.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var project = try PlainProject.init(allocator, tmp);
    defer project.deinit();
    defer allowScratchCleanup(allocator, project.scratch_path);

    var workspace = try Workspace.open(allocator, std.testing.io, &project.env, project.root_path, project.scratch_path, "sess1", null);
    defer workspace.close(allocator, std.testing.io, &project.env, null) catch unreachable;

    const work_path = workspace.workPath();

    var refused_root = std.testing.tmpDir(.{});
    defer refused_root.cleanup();
    var refused = try runToolCallWith(
        allocator,
        &workspace,
        refused_root,
        "run_command",
        "{\"argv\":[\"echo\",\"ran anyway\"]}",
        .{ .workspace_dir = work_path, .workspace_floor_bytes = std.math.maxInt(u64) },
    );
    defer refused.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), refused.fault);
    try std.testing.expect(refused.is_error);
    try std.testing.expect(std.mem.indexOf(u8, refused.output, "ran anyway") == null);
    try std.testing.expect(std.mem.indexOf(u8, refused.output, "Nothing chock can do frees") != null);

    var write_root = std.testing.tmpDir(.{});
    defer write_root.cleanup();
    var write_refused = try runToolCallWith(
        allocator,
        &workspace,
        write_root,
        "write_file",
        "{\"path\":\"made.txt\",\"content\":\"x\"}",
        .{ .workspace_dir = work_path, .workspace_floor_bytes = std.math.maxInt(u64) },
    );
    defer write_refused.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), write_refused.fault);
    try std.testing.expect(write_refused.is_error);

    var read_root = std.testing.tmpDir(.{});
    defer read_root.cleanup();
    var read_ok = try runToolCallWith(
        allocator,
        &workspace,
        read_root,
        "list_directory",
        "{\"path\":\".\"}",
        .{ .workspace_dir = work_path, .workspace_floor_bytes = std.math.maxInt(u64) },
    );
    defer read_ok.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), read_ok.fault);
    try std.testing.expect(!read_ok.is_error);

    var allowed_root = std.testing.tmpDir(.{});
    defer allowed_root.cleanup();
    var allowed = try runToolCallWith(
        allocator,
        &workspace,
        allowed_root,
        "run_command",
        "{\"argv\":[\"echo\",\"ran anyway\"]}",
        .{ .workspace_dir = work_path, .workspace_floor_bytes = 0 },
    );
    defer allowed.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), allowed.fault);
    try std.testing.expect(!allowed.is_error);
    try std.testing.expect(std.mem.indexOf(u8, allowed.output, "ran anyway") != null);

    var unset_root = std.testing.tmpDir(.{});
    defer unset_root.cleanup();
    var unset = try runToolCallWith(
        allocator,
        &workspace,
        unset_root,
        "run_command",
        "{\"argv\":[\"echo\",\"ran anyway\"]}",
        .{ .workspace_floor_bytes = std.math.maxInt(u64) },
    );
    defer unset.deinit(allocator);
    try std.testing.expectEqual(@as(?u8, null), unset.fault);
    try std.testing.expect(!unset.is_error);
    try std.testing.expect(std.mem.indexOf(u8, unset.output, "ran anyway") != null);
}

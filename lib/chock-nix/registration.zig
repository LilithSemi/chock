//! Registers metadata for objects mounted or written into a phase store.

const std = @import("std");
const nix = @import("nix");
const proc = @import("proc.zig");

pub const host_inside = "/nix/.chock-host-registration";
pub const eval_inside = "/nix/.chock-eval-registration";
const max_registration_bytes = 10 * 1024 * 1024;

pub fn applyPending(
    arena: std.mem.Allocator,
    io: std.Io,
    nix_program: []const u8,
    env: *const std.process.Environ.Map,
    paths: []const []const u8,
    log: *std.Io.Writer,
) !void {
    var records: std.ArrayList(u8) = .empty;
    for (paths) |path| {
        const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(max_registration_bytes)) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        defer arena.free(bytes);
        try validate(bytes);
        try records.appendSlice(arena, bytes);
    }
    if (records.items.len == 0) return;

    const bin = std.fs.path.dirname(nix_program) orelse return error.NoRegistrationProgram;
    const nix_store = try std.fs.path.join(arena, &.{ bin, "nix-store" });
    if (!std.fs.path.isAbsolute(nix_store)) return error.NoRegistrationProgram;

    // Keep the registration in Nix's own database writer until Quarry's
    // embedded SQLite can safely round-trip Nix's database.
    // https://github.com/muhammad-fiaz/sqlite.zig/issues/3
    var output = try proc.run(arena, io, .{
        .argv = &.{ nix_store, "--load-db" },
        .env = env,
        .stdin = records.items,
        .max_output_bytes = 64 * 1024,
        .timeout_ns = 30 * std.time.ns_per_s,
    });
    defer output.deinit(arena);
    if (!output.succeeded()) {
        try log.writeAll(output.stderr);
        return error.StoreRegistrationFailed;
    }
}

fn validate(bytes: []const u8) !void {
    if (bytes.len == 0) return;
    // Host and evaluator records are fed to Nix as a single transaction.
    if (bytes[bytes.len - 1] != '\n') return error.InvalidRegistration;
    var lines = std.mem.splitScalar(u8, bytes, '\n');
    while (lines.next()) |path| {
        if (path.len == 0 and lines.peek() == null) return;
        _ = try nix.store.Path.parse("/nix/store", path);
        const hex = lines.next() orelse return error.InvalidRegistration;
        _ = try std.fmt.parseInt(u64, lines.next() orelse return error.InvalidRegistration, 10);
        const deriver = lines.next() orelse return error.InvalidRegistration;
        if (deriver.len != 0) _ = try nix.store.Path.parse("/nix/store", deriver);
        const count = try std.fmt.parseInt(usize, lines.next() orelse return error.InvalidRegistration, 10);
        var hash: [32]u8 = undefined;
        if (hex.len != 2 * hash.len or count > bytes.len / 45) return error.InvalidRegistration;
        _ = try std.fmt.hexToBytes(&hash, hex);
        for (0..count) |_| {
            const reference = lines.next() orelse return error.InvalidRegistration;
            _ = try nix.store.Path.parse("/nix/store", reference);
        }
    }
}

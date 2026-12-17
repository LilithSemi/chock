//! The Nix store's own byte caps, mirroring `lib/chock-policy/limits.zig`.

const std = @import("std");
const limits_mod = @import("limits.zig");

pub const Setting = limits_mod.Setting;
pub const parseSetting = limits_mod.parseSetting;
pub const SettingError = limits_mod.SettingError;

pub const BytesError = SettingError || error{PercentNotAllowed};

pub fn parseBytes(text: []const u8) BytesError!u64 {
    return switch (try parseSetting(text)) {
        .absolute => |value| value,
        .percent => error.PercentNotAllowed,
    };
}

pub fn reasonText(reason: BytesError) []const u8 {
    return switch (reason) {
        error.PercentNotAllowed => "names a percentage, and a store byte cap has no machine quantity to be a share of",
        error.Malformed => limits_mod.reasonText(error.Malformed),
        error.PercentOverHundred => limits_mod.reasonText(error.PercentOverHundred),
        error.Overflow => limits_mod.reasonText(error.Overflow),
    };
}

pub const default_max_object_bytes: u64 = 16 << 20;

pub const default_max_session_bytes: u64 = 256 << 20;

/// A stdenv closure is about 2 GB, so this holds several builds and still
/// refuses one that would fill the disk.
pub const default_max_store_bytes: u64 = 16 << 30;

/// At most this many stores or machines in one list. A project that needs
/// more has named a set it cannot be checking by hand.
pub const max_provenance_entries: usize = 32;

/// What a project demands of where a provisioned tool came from. Every field at
/// its default asks nothing. `lib/chock-nix/provenance.zig` does the reading.
pub const Provenance = struct {
    required: bool = false,
    from: []const []const u8 = &.{},
    built_by: []const []const u8 = &.{},
};

pub const Nix = struct {
    max_object_bytes: ?u64 = null,
    max_session_bytes: ?u64 = null,
    max_store_bytes: ?u64 = null,
    /// The attribute under `devShells.<system>`. Null is `default`.
    dev_shell: ?[]const u8 = null,
    /// Installables every session of this project gets, as `nixpkgs#zig_0_17`.
    /// A bare name is an attribute of the default registry.
    packages: ?[]const []const u8 = null,
    provenance: ?Provenance = null,
};

pub const Resolved = struct {
    max_object_bytes: u64,
    max_session_bytes: u64,
    max_store_bytes: u64,
    max_object_bytes_from_org: bool = false,
    max_session_bytes_from_org: bool = false,
    max_store_bytes_from_org: bool = false,
    dev_shell: ?[]const u8 = null,
    packages: ?[]const []const u8 = null,
    provenance: ?Provenance = null,
};

pub fn foldLayers(project: Nix, operator: Nix, ceiling: ?Ceiling) Resolved {
    const resolved = Resolved{
        .max_object_bytes = project.max_object_bytes orelse operator.max_object_bytes orelse default_max_object_bytes,
        .max_session_bytes = project.max_session_bytes orelse operator.max_session_bytes orelse default_max_session_bytes,
        .max_store_bytes = project.max_store_bytes orelse operator.max_store_bytes orelse default_max_store_bytes,
        .dev_shell = project.dev_shell orelse operator.dev_shell,
        .packages = project.packages orelse operator.packages,
        .provenance = project.provenance orelse operator.provenance,
    };
    return underCeiling(resolved, ceiling);
}

/// Text and not a number: a quoted string is the one shape both the org
/// bundle reader and `chock.zon`'s own bare integer can go through.
pub const Ceiling = struct {
    max_object_bytes: ?[]const u8 = null,
    max_session_bytes: ?[]const u8 = null,
    max_store_bytes: ?[]const u8 = null,
};

pub fn underCeiling(resolved: Resolved, ceiling: ?Ceiling) Resolved {
    const bound = ceiling orelse return resolved;
    var held = resolved;
    if (bound.max_object_bytes) |text| {
        if (parseBytes(text)) |value| {
            if (value < held.max_object_bytes) {
                held.max_object_bytes = value;
                held.max_object_bytes_from_org = true;
            }
        } else |_| {}
    }
    if (bound.max_session_bytes) |text| {
        if (parseBytes(text)) |value| {
            if (value < held.max_session_bytes) {
                held.max_session_bytes = value;
                held.max_session_bytes_from_org = true;
            }
        } else |_| {}
    }
    if (bound.max_store_bytes) |text| {
        if (parseBytes(text)) |value| {
            if (value < held.max_store_bytes) {
                held.max_store_bytes = value;
                held.max_store_bytes_from_org = true;
            }
        } else |_| {}
    }
    return held;
}

pub const Diagnostic = struct {
    source: []const u8,
    fault: Fault,

    pub const Fault = union(enum) {
        file_not_zon: ZonFailure,
        not_a_struct_literal,
        unknown_field: []const u8,
        value_not_string_or_number: []const u8,
        invalid_setting: InvalidSetting,
        dev_shell_not_a_string,
        dev_shell_empty,
        dev_shell_has_hash: []const u8,
        packages_not_a_list,
        packages_too_many,
        packages_entry_not_a_string: usize,
        packages_entry_empty: usize,
        provenance_not_a_struct,
        provenance_unknown_field: []const u8,
        provenance_required_not_a_bool,
        provenance_not_a_list: []const u8,
        provenance_list_too_long: []const u8,
        provenance_entry_not_a_string: Entry,
        provenance_entry_empty: Entry,
        negative_setting: []const u8,
        setting_overflow: []const u8,
        file_too_large: usize,
        read_failed: anyerror,
    };

    /// Which list, and which entry of it. The field name is this reader's own
    /// word and never the file's, so it is never owned memory.
    pub const Entry = struct {
        field: []const u8,
        at: usize,
    };

    pub const InvalidSetting = struct {
        field: []const u8,
        text: []const u8,
        reason: BytesError,
    };

    /// `arena` backs `diag`'s messages and must outlive it; `deinit` frees both together.
    pub const ZonFailure = struct {
        arena: std.heap.ArenaAllocator,
        diag: std.zon.parse.Diagnostics,
    };

    pub fn deinit(self: *Diagnostic, gpa: std.mem.Allocator) void {
        switch (self.fault) {
            .file_not_zon => |*zf| zf.arena.deinit(),
            .unknown_field,
            .value_not_string_or_number,
            .negative_setting,
            .setting_overflow,
            .dev_shell_has_hash,
            .provenance_unknown_field,
            => |name| gpa.free(name),
            .invalid_setting => |setting| {
                gpa.free(setting.field);
                gpa.free(setting.text);
            },
            else => {},
        }
        self.* = undefined;
    }

    pub fn format(self: *const Diagnostic, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self.fault) {
            .file_not_zon => |*zf| try writer.print(
                "{s} is not valid:\n{f}",
                .{ self.source, zf.diag.fmt(self.source) },
            ),
            .not_a_struct_literal => try writer.print(
                "{s}: the file must hold a struct literal",
                .{self.source},
            ),
            .unknown_field => |field| try writer.print(
                "{s}: the nix block names a field this reader does not know: {s}",
                .{ self.source, field },
            ),
            .value_not_string_or_number => |field| try writer.print(
                "{s}: the nix block's {s} field must be an absolute value or a number",
                .{ self.source, field },
            ),
            .invalid_setting => |setting| try writer.print(
                "{s}: the nix block's {s} field holds \"{s}\", which {s}",
                .{ self.source, setting.field, setting.text, reasonText(setting.reason) },
            ),
            .dev_shell_not_a_string => try writer.print(
                "{s}: the nix block's dev_shell field must be a string",
                .{self.source},
            ),
            .dev_shell_empty => try writer.print(
                "{s}: the nix block's dev_shell field is empty, and an attribute name cannot be",
                .{self.source},
            ),
            .dev_shell_has_hash => |name| try writer.print(
                "{s}: the nix block's dev_shell field holds \"{s}\". A # separates the flake from " ++
                    "the attribute, so the name cannot hold one",
                .{ self.source, name },
            ),
            .packages_not_a_list => try writer.print(
                "{s}: the nix block's packages field must hold a list of installables",
                .{self.source},
            ),
            .packages_too_many => try writer.print(
                "{s}: the nix block's packages field holds more than {d} installables",
                .{ self.source, max_packages },
            ),
            .packages_entry_not_a_string => |at| try writer.print(
                "{s}: entry {d} of the nix block's packages field is not a string",
                .{ self.source, at },
            ),
            .packages_entry_empty => |at| try writer.print(
                "{s}: entry {d} of the nix block's packages field is empty, and an installable cannot be",
                .{ self.source, at },
            ),
            .provenance_not_a_struct => try writer.print(
                "{s}: the nix block's provenance field must hold a struct literal",
                .{self.source},
            ),
            .provenance_unknown_field => |field| try writer.print(
                "{s}: the nix block's provenance names a field this reader does not know: {s}",
                .{ self.source, field },
            ),
            .provenance_required_not_a_bool => try writer.print(
                "{s}: the nix block's provenance.required field must be true or false",
                .{self.source},
            ),
            .provenance_not_a_list => |field| try writer.print(
                "{s}: the nix block's provenance.{s} field must be a list of strings",
                .{ self.source, field },
            ),
            .provenance_list_too_long => |field| try writer.print(
                "{s}: the nix block's provenance.{s} field names more than {d} entries",
                .{ self.source, field, max_provenance_entries },
            ),
            .provenance_entry_not_a_string => |entry| try writer.print(
                "{s}: entry {d} of the nix block's provenance.{s} field is not a string",
                .{ self.source, entry.at, entry.field },
            ),
            .provenance_entry_empty => |entry| try writer.print(
                "{s}: entry {d} of the nix block's provenance.{s} field is empty, and a name cannot be",
                .{ self.source, entry.at, entry.field },
            ),
            .negative_setting => |field| try writer.print(
                "{s}: the nix block's {s} field is a negative number, and a byte cap cannot be",
                .{ self.source, field },
            ),
            .setting_overflow => |field| try writer.print(
                "{s}: the nix block's {s} field names a number too large to hold",
                .{ self.source, field },
            ),
            .file_too_large => |limit| try writer.print(
                "{s}: the file is larger than {d} bytes, so it was not read",
                .{ self.source, limit },
            ),
            .read_failed => |err| try writer.print(
                "{s}: the file could not be read: {t}",
                .{ self.source, err },
            ),
        }
    }
};

pub const ParseError = error{
    OutOfMemory,
    InvalidNix,
};

pub const LoadError = ParseError || error{
    NixFileTooLarge,
    ReadFailed,
};

fn note(out: ?*?Diagnostic, source: []const u8, fault: Diagnostic.Fault) bool {
    const slot = out orelse return false;
    if (slot.* != null) return false;
    slot.* = .{ .source = source, .fault = fault };
    return true;
}

pub fn parse(gpa: std.mem.Allocator, source: [:0]const u8, diag: ?*?Diagnostic) ParseError!Nix {
    return parseFrom(gpa, source, limits_mod.file_name, diag);
}

pub fn parseFrom(
    gpa: std.mem.Allocator,
    source: [:0]const u8,
    source_name: []const u8,
    diag: ?*?Diagnostic,
) ParseError!Nix {
    var ast = std.zig.Ast.parse(gpa, source, .{ .mode = .zon }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
    };
    defer ast.deinit(gpa);

    var zoir = try std.zig.ZonGen.generate(gpa, ast, .{ .parse_str_lits = true });
    defer zoir.deinit(gpa);

    if (zoir.hasCompileErrors()) {
        var arena: std.heap.ArenaAllocator = .init(gpa);
        var arena_owned = true;
        defer if (arena_owned) arena.deinit();
        var zon_diag: std.zon.parse.Diagnostics = undefined;
        _ = std.zon.parse.fromZoir(Nix, .{
            .arena = arena.allocator(),
            .ast = &ast,
            .zoir = &zoir,
            .diagnostics = &zon_diag,
        }) catch {};
        if (note(diag, source_name, .{ .file_not_zon = .{ .arena = arena, .diag = zon_diag } })) {
            arena_owned = false;
        }
        return error.InvalidNix;
    }

    const node = try findNixNode(zoir, source_name, diag) orelse return .{};
    return parseFields(gpa, zoir, node, source_name, diag);
}

fn parseFields(
    gpa: std.mem.Allocator,
    zoir: std.zig.Zoir,
    node: std.zig.Zoir.Node.Index,
    source_name: []const u8,
    diag: ?*?Diagnostic,
) ParseError!Nix {
    var nix = Nix{};
    switch (node.get(&zoir)) {
        .empty_literal => return nix,
        .struct_literal => |fields| {
            for (fields.names, 0..) |name_id, index| {
                const name = name_id.get(&zoir);
                const value_node = fields.vals.at(@intCast(index));
                if (std.mem.eql(u8, name, "max_object_bytes")) {
                    nix.max_object_bytes = try readBytes(gpa, zoir, "max_object_bytes", value_node, source_name, diag);
                } else if (std.mem.eql(u8, name, "max_session_bytes")) {
                    nix.max_session_bytes = try readBytes(gpa, zoir, "max_session_bytes", value_node, source_name, diag);
                } else if (std.mem.eql(u8, name, "max_store_bytes")) {
                    nix.max_store_bytes = try readBytes(gpa, zoir, "max_store_bytes", value_node, source_name, diag);
                } else if (std.mem.eql(u8, name, "dev_shell")) {
                    nix.dev_shell = try readDevShell(gpa, zoir, value_node, source_name, diag);
                } else if (std.mem.eql(u8, name, "packages")) {
                    nix.packages = try readPackages(gpa, zoir, value_node, source_name, diag);
                } else if (std.mem.eql(u8, name, "provenance")) {
                    nix.provenance = try readProvenance(gpa, zoir, value_node, source_name, diag);
                } else {
                    _ = note(diag, source_name, .{ .unknown_field = try gpa.dupe(u8, name) });
                    return error.InvalidNix;
                }
            }
        },
        else => {
            _ = note(diag, source_name, .not_a_struct_literal);
            return error.InvalidNix;
        },
    }
    return nix;
}

fn readProvenance(
    gpa: std.mem.Allocator,
    zoir: std.zig.Zoir,
    node: std.zig.Zoir.Node.Index,
    source_name: []const u8,
    diag: ?*?Diagnostic,
) ParseError!Provenance {
    var held = Provenance{};
    errdefer freeProvenance(gpa, held);

    const fields = switch (node.get(&zoir)) {
        .empty_literal => return held,
        .struct_literal => |fields| fields,
        else => {
            _ = note(diag, source_name, .provenance_not_a_struct);
            return error.InvalidNix;
        },
    };

    for (fields.names, 0..) |name_id, index| {
        const name = name_id.get(&zoir);
        const value_node = fields.vals.at(@intCast(index));
        if (std.mem.eql(u8, name, "required")) {
            held.required = switch (value_node.get(&zoir)) {
                .true => true,
                .false => false,
                else => {
                    _ = note(diag, source_name, .provenance_required_not_a_bool);
                    return error.InvalidNix;
                },
            };
        } else if (std.mem.eql(u8, name, "from")) {
            held.from = try readNames(gpa, zoir, "from", value_node, source_name, diag);
        } else if (std.mem.eql(u8, name, "built_by")) {
            held.built_by = try readNames(gpa, zoir, "built_by", value_node, source_name, diag);
        } else {
            _ = note(diag, source_name, .{ .provenance_unknown_field = try gpa.dupe(u8, name) });
            return error.InvalidNix;
        }
    }

    return held;
}

pub fn freeProvenance(gpa: std.mem.Allocator, held: Provenance) void {
    for (held.from) |one| gpa.free(one);
    if (held.from.len != 0) gpa.free(held.from);
    for (held.built_by) |one| gpa.free(one);
    if (held.built_by.len != 0) gpa.free(held.built_by);
}

fn readNames(
    gpa: std.mem.Allocator,
    zoir: std.zig.Zoir,
    field: []const u8,
    node: std.zig.Zoir.Node.Index,
    source_name: []const u8,
    diag: ?*?Diagnostic,
) ParseError![]const []const u8 {
    const items = switch (node.get(&zoir)) {
        .empty_literal => return &.{},
        .array_literal => |list| list,
        else => {
            _ = note(diag, source_name, .{ .provenance_not_a_list = field });
            return error.InvalidNix;
        },
    };

    if (items.len > max_provenance_entries) {
        _ = note(diag, source_name, .{ .provenance_list_too_long = field });
        return error.InvalidNix;
    }

    var out: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (out.items) |one| gpa.free(one);
        out.deinit(gpa);
    }

    for (0..items.len) |at| {
        const text = switch (items.at(@intCast(at)).get(&zoir)) {
            .string_literal => |text| text,
            else => {
                _ = note(diag, source_name, .{ .provenance_entry_not_a_string = .{ .field = field, .at = at } });
                return error.InvalidNix;
            },
        };
        if (text.len == 0) {
            _ = note(diag, source_name, .{ .provenance_entry_empty = .{ .field = field, .at = at } });
            return error.InvalidNix;
        }
        try out.append(gpa, try gpa.dupe(u8, text));
    }

    return out.toOwnedSlice(gpa);
}

pub const max_packages: usize = 32;

/// The installables `.nix.packages` names. Each one is a flake reference with
/// an attribute, as `nixpkgs#zig_0_17`, or a bare attribute of the default
/// registry. Unlike `dev_shell`, a foreign flake is the point of the field.
fn readPackages(
    gpa: std.mem.Allocator,
    zoir: std.zig.Zoir,
    node: std.zig.Zoir.Node.Index,
    source_name: []const u8,
    diag: ?*?Diagnostic,
) ParseError![]const []const u8 {
    const items = switch (node.get(&zoir)) {
        .empty_literal => return &.{},
        .array_literal => |list| list,
        else => {
            _ = note(diag, source_name, .packages_not_a_list);
            return error.InvalidNix;
        },
    };

    if (items.len > max_packages) {
        _ = note(diag, source_name, .packages_too_many);
        return error.InvalidNix;
    }

    var out: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (out.items) |one| gpa.free(one);
        out.deinit(gpa);
    }

    for (0..items.len) |at| {
        const text = switch (items.at(@intCast(at)).get(&zoir)) {
            .string_literal => |text| text,
            else => {
                _ = note(diag, source_name, .{ .packages_entry_not_a_string = at });
                return error.InvalidNix;
            },
        };
        if (text.len == 0) {
            _ = note(diag, source_name, .{ .packages_entry_empty = at });
            return error.InvalidNix;
        }
        try out.append(gpa, try gpa.dupe(u8, text));
    }

    return out.toOwnedSlice(gpa);
}

fn readDevShell(
    gpa: std.mem.Allocator,
    zoir: std.zig.Zoir,
    node: std.zig.Zoir.Node.Index,
    source_name: []const u8,
    diag: ?*?Diagnostic,
) ParseError![]const u8 {
    const text = switch (node.get(&zoir)) {
        .string_literal => |text| text,
        else => {
            _ = note(diag, source_name, .dev_shell_not_a_string);
            return error.InvalidNix;
        },
    };
    if (text.len == 0) {
        _ = note(diag, source_name, .dev_shell_empty);
        return error.InvalidNix;
    }
    if (std.mem.indexOfScalar(u8, text, '#') != null) {
        _ = note(diag, source_name, .{ .dev_shell_has_hash = try gpa.dupe(u8, text) });
        return error.InvalidNix;
    }
    return gpa.dupe(u8, text);
}

fn readBytes(
    gpa: std.mem.Allocator,
    zoir: std.zig.Zoir,
    field: []const u8,
    node: std.zig.Zoir.Node.Index,
    source_name: []const u8,
    diag: ?*?Diagnostic,
) ParseError!u64 {
    switch (node.get(&zoir)) {
        .string_literal => |text| {
            return parseBytes(text) catch |err| {
                const owned_field = try gpa.dupe(u8, field);
                const owned_text = try gpa.dupe(u8, text);
                if (!note(diag, source_name, .{ .invalid_setting = .{
                    .field = owned_field,
                    .text = owned_text,
                    .reason = err,
                } })) {
                    gpa.free(owned_field);
                    gpa.free(owned_text);
                }
                return error.InvalidNix;
            };
        },
        .int_literal => |lit| {
            const value = intLiteralToU64(lit) catch |err| {
                const owned_field = try gpa.dupe(u8, field);
                const taken = switch (err) {
                    error.NegativeSetting => note(diag, source_name, .{ .negative_setting = owned_field }),
                    error.SettingOverflow => note(diag, source_name, .{ .setting_overflow = owned_field }),
                };
                if (!taken) gpa.free(owned_field);
                return error.InvalidNix;
            };
            return value;
        },
        else => {
            _ = note(diag, source_name, .{ .value_not_string_or_number = try gpa.dupe(u8, field) });
            return error.InvalidNix;
        },
    }
}

const IntLiteralError = error{ NegativeSetting, SettingOverflow };

fn intLiteralToU64(lit: anytype) IntLiteralError!u64 {
    return switch (lit) {
        .small => |v| std.math.cast(u64, v) orelse error.NegativeSetting,
        .big => |big| big.toInt(u64) catch |err| switch (err) {
            error.NegativeIntoUnsigned => error.NegativeSetting,
            error.TargetTooSmall => error.SettingOverflow,
        },
    };
}

fn findNixNode(
    zoir: std.zig.Zoir,
    source_name: []const u8,
    diag: ?*?Diagnostic,
) ParseError!?std.zig.Zoir.Node.Index {
    const root: std.zig.Zoir.Node.Index = .root;
    switch (root.get(&zoir)) {
        .struct_literal => |fields| {
            for (fields.names, 0..) |name, index| {
                if (std.mem.eql(u8, name.get(&zoir), "nix")) {
                    return fields.vals.at(@intCast(index));
                }
            }
            return null;
        },
        .empty_literal => return null,
        else => {
            _ = note(diag, source_name, .not_a_struct_literal);
            return error.InvalidNix;
        },
    }
}

pub fn load(
    gpa: std.mem.Allocator,
    io: std.Io,
    project_root: []const u8,
    diag: ?*?Diagnostic,
) LoadError!Nix {
    return loadFrom(gpa, io, project_root, limits_mod.file_name, diag);
}

pub fn loadOperator(
    gpa: std.mem.Allocator,
    io: std.Io,
    config_dir: []const u8,
    diag: ?*?Diagnostic,
) LoadError!Nix {
    return loadFrom(gpa, io, config_dir, limits_mod.operator_file_name, diag);
}

fn loadFrom(
    gpa: std.mem.Allocator,
    io: std.Io,
    dir: []const u8,
    source_name: []const u8,
    diag: ?*?Diagnostic,
) LoadError!Nix {
    const path = try std.fs.path.join(gpa, &.{ dir, source_name });
    defer gpa.free(path);

    const source = std.Io.Dir.cwd().readFileAllocOptions(
        io,
        path,
        gpa,
        .limited(limits_mod.max_file_bytes),
        .of(u8),
        0,
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.FileNotFound, error.NotDir => return .{},
        error.StreamTooLong => {
            _ = note(diag, source_name, .{ .file_too_large = limits_mod.max_file_bytes });
            return error.NixFileTooLarge;
        },
        else => {
            _ = note(diag, source_name, .{ .read_failed = err });
            return error.ReadFailed;
        },
    };
    defer gpa.free(source);

    return parseFrom(gpa, source, source_name, diag);
}

const testing = std.testing;

fn absoluteDirPath(buffer: []u8, dir: std.Io.Dir) ![]u8 {
    const len = dir.realPath(testing.io, buffer) catch return error.RealPathFailed;
    return buffer[0..len];
}

test "a nix block is read, and the rest of the file is left to other readers" {
    const source =
        \\.{
        \\    .policy = .{ .rules = .{ .{ .action = "git.push", .decision = .deny } } },
        \\    .budget = .{ .max_cost = 5.0 },
        \\    .nix = .{ .max_object_bytes = "8MiB", .max_session_bytes = "128MiB" },
        \\}
    ;
    const nix = try parse(testing.allocator, source, null);
    try testing.expectEqual(@as(u64, 8 << 20), nix.max_object_bytes.?);
    try testing.expectEqual(@as(u64, 128 << 20), nix.max_session_bytes.?);
}

test "a project can name the store bound in its own chock.zon" {
    const nix = try parse(testing.allocator, ".{ .nix = .{ .max_store_bytes = \"8GiB\" } }", null);
    try testing.expectEqual(@as(u64, 8 << 30), nix.max_store_bytes.?);
}

test "the store bound folds like every other cap, and an org ceiling narrows it" {
    const plain = foldLayers(.{}, .{}, null);
    try testing.expectEqual(default_max_store_bytes, plain.max_store_bytes);

    const project = foldLayers(.{ .max_store_bytes = 4 << 30 }, .{}, null);
    try testing.expectEqual(@as(u64, 4 << 30), project.max_store_bytes);

    const narrowed = foldLayers(
        .{ .max_store_bytes = 64 << 30 },
        .{},
        .{ .max_store_bytes = "8GiB" },
    );
    try testing.expectEqual(@as(u64, 8 << 30), narrowed.max_store_bytes);
    try testing.expect(narrowed.max_store_bytes_from_org);
}

test "a bare ZON integer is read directly, with no string in between" {
    const nix = try parse(testing.allocator, ".{ .nix = .{ .max_object_bytes = 4096 } }", null);
    try testing.expectEqual(@as(u64, 4096), nix.max_object_bytes.?);
    try testing.expectEqual(@as(?u64, null), nix.max_session_bytes);

    try testing.expectError(
        error.InvalidNix,
        parse(testing.allocator, ".{ .nix = .{ .max_object_bytes = -1 } }", null),
    );
}

test "a file with no nix block, or a block naming one field, leaves the rest null" {
    for ([_][:0]const u8{ ".{}", ".{ .policy = .{} }", ".{ .budget = .{ .max_cost = 1.0 } }" }) |source| {
        const nix = try parse(testing.allocator, source, null);
        try testing.expectEqual(@as(?u64, null), nix.max_object_bytes);
        try testing.expectEqual(@as(?u64, null), nix.max_session_bytes);
    }

    const only_object = try parse(testing.allocator, ".{ .nix = .{ .max_object_bytes = \"1MiB\" } }", null);
    try testing.expectEqual(Nix{ .max_object_bytes = 1 << 20 }, only_object);
}

test "a misspelled field inside the nix block is refused rather than silently skipped" {
    var diag: ?Diagnostic = null;
    defer if (diag) |*d| d.deinit(testing.allocator);
    try testing.expectError(
        error.InvalidNix,
        parse(testing.allocator, ".{ .nix = .{ .max_objct_bytes = \"1MiB\" } }", &diag),
    );
    try testing.expectEqualStrings("max_objct_bytes", diag.?.fault.unknown_field);
    try testing.expectEqualStrings(limits_mod.file_name, diag.?.source);

    const nix = try parse(testing.allocator, ".{ .telepathy = .{ .range_m = 3 } }", null);
    try testing.expectEqual(@as(?u64, null), nix.max_object_bytes);
}

test "a percentage is refused for a byte cap, and the reason says why" {
    var diag: ?Diagnostic = null;
    defer if (diag) |*d| d.deinit(testing.allocator);
    try testing.expectError(
        error.InvalidNix,
        parse(testing.allocator, ".{ .nix = .{ .max_object_bytes = \"50%\" } }", &diag),
    );
    try testing.expectEqualStrings("max_object_bytes", diag.?.fault.invalid_setting.field);
    try testing.expectEqual(BytesError.PercentNotAllowed, diag.?.fault.invalid_setting.reason);

    try testing.expectError(error.PercentNotAllowed, parseBytes("50%"));
    try testing.expectError(error.PercentOverHundred, parseBytes("101%"));
}

test "an absolute value is read as a bare number or a number with a unit" {
    try testing.expectEqual(@as(u64, 300), try parseBytes("300"));
    try testing.expectEqual(@as(u64, 4 << 20), try parseBytes("4MiB"));
    try testing.expectEqual(@as(u64, 16 << 20), try parseBytes("16MiB"));
    try testing.expectEqual(@as(u64, 256 << 20), try parseBytes("256MiB"));
    try testing.expectError(error.Malformed, parseBytes("four"));
}

test "the nix caps come off the disk, and a project with no file gets nothing named" {
    const gpa = testing.allocator;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = try absoluteDirPath(&path_buffer, tmp.dir);

    const missing = try load(gpa, testing.io, root, null);
    try testing.expectEqual(@as(?u64, null), missing.max_object_bytes);

    {
        var file = try tmp.dir.createFile(testing.io, limits_mod.file_name, .{});
        defer file.close(testing.io);
        try file.writeStreamingAll(testing.io, ".{ .nix = .{ .max_object_bytes = \"32MiB\" } }");
    }

    const written = try load(gpa, testing.io, root, null);
    try testing.expectEqual(@as(u64, 32 << 20), written.max_object_bytes.?);
}

test "the operator's own config.zon is read through the same loader, by a different name" {
    const gpa = testing.allocator;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = try absoluteDirPath(&path_buffer, tmp.dir);

    {
        var file = try tmp.dir.createFile(testing.io, limits_mod.operator_file_name, .{});
        defer file.close(testing.io);
        try file.writeStreamingAll(testing.io, ".{ .nix = .{ .max_session_bytes = \"512MiB\" } }");
    }

    const written = try loadOperator(gpa, testing.io, root, null);
    try testing.expectEqual(@as(u64, 512 << 20), written.max_session_bytes.?);

    const project_side = try load(gpa, testing.io, root, null);
    try testing.expectEqual(@as(?u64, null), project_side.max_session_bytes);
}

test "the fold: the project wins over the operator, and the operator wins over the built in default" {
    const nothing_named = foldLayers(.{}, .{}, null);
    try testing.expectEqual(default_max_object_bytes, nothing_named.max_object_bytes);
    try testing.expectEqual(default_max_session_bytes, nothing_named.max_session_bytes);

    const operator_only = foldLayers(.{}, .{ .max_object_bytes = 4 << 20 }, null);
    try testing.expectEqual(@as(u64, 4 << 20), operator_only.max_object_bytes);

    const both_named = foldLayers(
        .{ .max_object_bytes = 32 << 20 },
        .{ .max_object_bytes = 4 << 20 },
        null,
    );
    try testing.expectEqual(@as(u64, 32 << 20), both_named.max_object_bytes);

    const mixed = foldLayers(
        .{ .max_session_bytes = 64 << 20 },
        .{ .max_object_bytes = 4 << 20 },
        null,
    );
    try testing.expectEqual(@as(u64, 4 << 20), mixed.max_object_bytes);
    try testing.expectEqual(@as(u64, 64 << 20), mixed.max_session_bytes);
}

test "a resolved pair of nix caps is held to an org ceiling, and never widened by one" {
    const generous = Nix{ .max_object_bytes = 128 << 20, .max_session_bytes = 1 << 30 };
    const resolved = foldLayers(generous, .{}, null);

    const held = underCeiling(resolved, .{ .max_object_bytes = "16MiB", .max_session_bytes = "256MiB" });
    try testing.expectEqual(@as(u64, 16 << 20), held.max_object_bytes);
    try testing.expectEqual(@as(u64, 256 << 20), held.max_session_bytes);
    try testing.expect(held.max_object_bytes_from_org);
    try testing.expect(held.max_session_bytes_from_org);

    const modest = Nix{ .max_object_bytes = 1 << 20, .max_session_bytes = 8 << 20 };
    const untouched = underCeiling(foldLayers(modest, .{}, null), .{ .max_object_bytes = "16MiB", .max_session_bytes = "256MiB" });
    try testing.expectEqual(@as(u64, 1 << 20), untouched.max_object_bytes);
    try testing.expectEqual(@as(u64, 8 << 20), untouched.max_session_bytes);
    try testing.expect(!untouched.max_object_bytes_from_org);
    try testing.expect(!untouched.max_session_bytes_from_org);

    try testing.expectEqual(resolved, underCeiling(resolved, null));
}

test "a ceiling may cap one field and say nothing about the other" {
    const resolved = foldLayers(.{ .max_object_bytes = 128 << 20, .max_session_bytes = 1 << 30 }, .{}, null);

    const object_only = underCeiling(resolved, .{ .max_object_bytes = "16MiB" });
    try testing.expectEqual(@as(u64, 16 << 20), object_only.max_object_bytes);
    try testing.expectEqual(resolved.max_session_bytes, object_only.max_session_bytes);
    try testing.expect(object_only.max_object_bytes_from_org);
    try testing.expect(!object_only.max_session_bytes_from_org);
}

test "a ceiling this build cannot parse changes nothing, rather than crashing" {
    const resolved = foldLayers(.{ .max_object_bytes = 128 << 20 }, .{}, null);
    const held = underCeiling(resolved, .{ .max_object_bytes = "not a number" });
    try testing.expectEqual(resolved.max_object_bytes, held.max_object_bytes);
    try testing.expect(!held.max_object_bytes_from_org);

    const percent_held = underCeiling(resolved, .{ .max_object_bytes = "50%" });
    try testing.expectEqual(resolved.max_object_bytes, percent_held.max_object_bytes);
    try testing.expect(!percent_held.max_object_bytes_from_org);
}

test "dev_shell names the devShells attribute, and an empty or hashed name is refused" {
    const gpa = testing.allocator;

    const named = try parse(gpa, ".{ .nix = .{ .dev_shell = \"ci\" } }", null);
    defer gpa.free(named.dev_shell.?);
    try testing.expectEqualStrings("ci", named.dev_shell.?);

    const quiet = try parse(gpa, ".{ .nix = .{ .max_object_bytes = 8 } }", null);
    try testing.expectEqual(@as(?[]const u8, null), quiet.dev_shell);

    var diag: ?Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);
    try testing.expectError(
        error.InvalidNix,
        parse(gpa, ".{ .nix = .{ .dev_shell = \"\" } }", &diag),
    );
    try testing.expect(diag.?.fault == .dev_shell_empty);

    var hashed: ?Diagnostic = null;
    defer if (hashed) |*d| d.deinit(gpa);
    try testing.expectError(
        error.InvalidNix,
        parse(gpa, ".{ .nix = .{ .dev_shell = \".#ci\" } }", &hashed),
    );
    try testing.expectEqualStrings(".#ci", hashed.?.fault.dev_shell_has_hash);

    var typed: ?Diagnostic = null;
    defer if (typed) |*d| d.deinit(gpa);
    try testing.expectError(
        error.InvalidNix,
        parse(gpa, ".{ .nix = .{ .dev_shell = 3 } }", &typed),
    );
    try testing.expect(typed.?.fault == .dev_shell_not_a_string);
}

test "the project's dev_shell wins over the operator's, and an org ceiling says nothing about it" {
    const project = Nix{ .dev_shell = "ci" };
    const operator = Nix{ .dev_shell = "default" };

    try testing.expectEqualStrings("ci", foldLayers(project, operator, null).dev_shell.?);
    try testing.expectEqualStrings("default", foldLayers(.{}, operator, null).dev_shell.?);
    try testing.expectEqual(@as(?[]const u8, null), foldLayers(.{}, .{}, null).dev_shell);

    const bound = Ceiling{ .max_object_bytes = "1MiB" };
    const held = foldLayers(project, operator, bound);
    try testing.expectEqualStrings("ci", held.dev_shell.?);
    try testing.expectEqual(@as(u64, 1 << 20), held.max_object_bytes);
}

test "the provenance block reads the lists and the flag, and asks nothing by default" {
    const gpa = testing.allocator;

    const quiet = try parse(gpa, ".{ .nix = .{ .dev_shell = \"ci\" } }", null);
    defer gpa.free(quiet.dev_shell.?);
    try testing.expectEqual(@as(?Provenance, null), quiet.provenance);

    const read = try parse(gpa,
        \\.{ .nix = .{ .provenance = .{
        \\  .required = true,
        \\  .from = .{ "https://cache.flakehub.com", "https://cache.nixos.org" },
        \\  .built_by = .{"zeta3a"},
        \\} } }
    , null);
    defer freeProvenance(gpa, read.provenance.?);

    const held = read.provenance.?;
    try testing.expect(held.required);
    try testing.expectEqual(@as(usize, 2), held.from.len);
    try testing.expectEqualStrings("https://cache.flakehub.com", held.from[0]);
    try testing.expectEqualStrings("zeta3a", held.built_by[0]);

    const empty = try parse(gpa, ".{ .nix = .{ .provenance = .{} } }", null);
    try testing.expect(!empty.provenance.?.required);
    try testing.expectEqual(@as(usize, 0), empty.provenance.?.from.len);
}

test "a provenance block this reader cannot make sense of is refused by name" {
    const gpa = testing.allocator;

    const wrong = [_]struct { source: [:0]const u8, fault: std.meta.Tag(Diagnostic.Fault) }{
        .{ .source = ".{ .nix = .{ .provenance = 3 } }", .fault = .provenance_not_a_struct },
        .{
            .source = ".{ .nix = .{ .provenance = .{ .substituters = .{\"a\"} } } }",
            .fault = .provenance_unknown_field,
        },
        .{
            .source = ".{ .nix = .{ .provenance = .{ .required = \"yes\" } } }",
            .fault = .provenance_required_not_a_bool,
        },
        .{
            .source = ".{ .nix = .{ .provenance = .{ .from = \"one\" } } }",
            .fault = .provenance_not_a_list,
        },
        .{
            .source = ".{ .nix = .{ .provenance = .{ .built_by = .{3} } } }",
            .fault = .provenance_entry_not_a_string,
        },
        .{
            .source = ".{ .nix = .{ .provenance = .{ .from = .{\"\"} } } }",
            .fault = .provenance_entry_empty,
        },
    };

    for (wrong) |one| {
        var diag: ?Diagnostic = null;
        defer if (diag) |*d| d.deinit(gpa);
        try testing.expectError(error.InvalidNix, parse(gpa, one.source, &diag));
        try testing.expectEqual(one.fault, std.meta.activeTag(diag.?.fault));

        var text: [256]u8 = undefined;
        const said = try std.fmt.bufPrint(&text, "{f}", .{diag.?});
        try testing.expect(std.mem.indexOf(u8, said, "provenance") != null);
    }
}

test "a list longer than the bound is refused, and the bound is in the sentence" {
    const gpa = testing.allocator;

    var source: std.ArrayList(u8) = .empty;
    defer source.deinit(gpa);
    try source.appendSlice(gpa, ".{ .nix = .{ .provenance = .{ .from = .{");
    for (0..max_provenance_entries + 1) |at| try source.print(gpa, "\"https://one-{d}\",", .{at});
    try source.appendSlice(gpa, "} } } }");
    const owned = try source.toOwnedSliceSentinel(gpa, 0);
    defer gpa.free(owned);

    var diag: ?Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);
    try testing.expectError(error.InvalidNix, parse(gpa, owned, &diag));
    try testing.expectEqualStrings("from", diag.?.fault.provenance_list_too_long);

    var text: [256]u8 = undefined;
    const said = try std.fmt.bufPrint(&text, "{f}", .{diag.?});
    try testing.expect(std.mem.indexOf(u8, said, "32") != null);
}

test "the project's provenance block wins over the operator's, as every other field does" {
    const operator = Provenance{ .required = true, .from = &.{"https://cache.nixos.org"} };
    const project = Provenance{ .built_by = &.{"zeta3a"} };

    const theirs = foldLayers(.{ .provenance = project }, .{ .provenance = operator }, null);
    try testing.expectEqualStrings("zeta3a", theirs.provenance.?.built_by[0]);
    try testing.expect(!theirs.provenance.?.required);

    const only_operator = foldLayers(.{}, .{ .provenance = operator }, null);
    try testing.expect(only_operator.provenance.?.required);

    const neither = foldLayers(.{}, .{}, null);
    try testing.expectEqual(@as(?Provenance, null), neither.provenance);
}

test "packages names installables, and a foreign flake is what they are for" {
    const gpa = testing.allocator;

    const named = try parse(gpa, ".{ .nix = .{ .packages = .{ \"nixpkgs#zig_0_17\", \"ripgrep\" } } }", null);
    defer {
        for (named.packages.?) |one| gpa.free(one);
        gpa.free(named.packages.?);
    }
    try testing.expectEqual(@as(usize, 2), named.packages.?.len);
    try testing.expectEqualStrings("nixpkgs#zig_0_17", named.packages.?[0]);
    try testing.expectEqualStrings("ripgrep", named.packages.?[1]);

    const quiet = try parse(gpa, ".{ .nix = .{ .dev_shell = \"ci\" } }", null);
    defer gpa.free(quiet.dev_shell.?);
    try testing.expectEqual(@as(?[]const []const u8, null), quiet.packages);

    var diag: ?Diagnostic = null;
    defer if (diag) |*d| d.deinit(gpa);
    try testing.expectError(
        error.InvalidNix,
        parse(gpa, ".{ .nix = .{ .packages = .{ \"\" } } }", &diag),
    );
    try testing.expectEqual(
        Diagnostic.Fault.packages_entry_empty,
        std.meta.activeTag(diag.?.fault),
    );

    const operator_only = foldLayers(.{}, .{ .packages = &.{"ripgrep"} }, null);
    try testing.expectEqual(@as(usize, 1), operator_only.packages.?.len);
}

//! Binding and decoding for the two drivers behind the daemon's database, and
//! the identifier shapes every subject uses.

const std = @import("std");
const quarry = @import("quarry");

pub const ParameterTypes = struct { text: quarry.TypeId, int: quarry.TypeId };

pub fn parameterTypes(url: []const u8) ?ParameterTypes {
    if (std.mem.startsWith(u8, url, "sqlite:")) return .{ .text = quarry.sqlite.type_id.text, .int = quarry.sqlite.type_id.integer };
    if (std.mem.startsWith(u8, url, "postgres:") or std.mem.startsWith(u8, url, "postgresql:"))
        return .{ .text = quarry.postgres.oid.text, .int = quarry.postgres.oid.int8 };
    return null;
}

pub fn textParam(type_id: quarry.TypeId, bytes: []const u8) quarry.Param {
    return .{ .type_id = type_id, .format = .text, .bytes = bytes };
}

/// Prepare and execute a statement used once. The caller owns the cursor.
pub fn execute(connection: *quarry.Connection, query: []const u8, params: anytype) quarry.Error!*quarry.Cursor {
    var types: [params.len]quarry.TypeId = undefined;
    for (params, &types) |param, *type_id| type_id.* = param.type_id;
    const statement = try connection.prepare(query, &types, null);
    return connection.execute(statement, params, null);
}

/// Quarry preserves each driver's row format. Integers from embedded SQLite
/// and PostgreSQL binary results are signed big-endian bytes, 8 bytes for
/// int8 and 4 or 2 for an int4 or int2 expression such as a bare CASE.
/// Text-protocol drivers return decimal digits.
pub fn integerColumn(row: quarry.Row, index: usize) ?i64 {
    const bytes = row.get(index) orelse return null;
    if (row.formats[index] == .binary) return switch (bytes.len) {
        8 => std.mem.readInt(i64, bytes[0..8], .big),
        4 => std.mem.readInt(i32, bytes[0..4], .big),
        2 => std.mem.readInt(i16, bytes[0..2], .big),
        else => null,
    };
    return std.fmt.parseInt(i64, bytes, 10) catch null;
}

pub fn nullableTextParam(type_id: quarry.TypeId, bytes: ?[]const u8) quarry.Param {
    return .{ .type_id = type_id, .format = .text, .bytes = bytes };
}

pub fn randomUuid(io: std.Io) std.Io.RandomSecureError![36]u8 {
    var raw: [16]u8 = undefined;
    try io.randomSecure(&raw);
    raw[6] = (raw[6] & 0x0f) | 0x40;
    raw[8] = (raw[8] & 0x3f) | 0x80;
    return uuidText(raw);
}

pub fn uuidText(raw: [16]u8) [36]u8 {
    const hex = "0123456789abcdef";
    var result: [36]u8 = undefined;
    var at: usize = 0;
    for (raw, 0..) |byte, index| {
        if (index == 4 or index == 6 or index == 8 or index == 10) {
            result[at] = '-';
            at += 1;
        }
        result[at] = hex[byte >> 4];
        result[at + 1] = hex[byte & 0x0f];
        at += 2;
    }
    return result;
}

pub fn isUuid(value: []const u8) bool {
    if (value.len != 36) return false;
    for (value, 0..) |byte, index| {
        if (index == 8 or index == 13 or index == 18 or index == 23) {
            if (byte != '-') return false;
        } else if (!std.ascii.isHex(byte)) return false;
    }
    return true;
}

pub fn validSessionToken(value: []const u8) bool {
    if (value.len != 43) return false;
    for (value) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '-' and byte != '_') return false;
    }
    return true;
}

pub fn hexDigest(digest: [32]u8) [64]u8 {
    const hex = "0123456789abcdef";
    var result: [64]u8 = undefined;
    for (digest, 0..) |byte, index| {
        result[index * 2] = hex[byte >> 4];
        result[index * 2 + 1] = hex[byte & 0x0f];
    }
    return result;
}

test "database integer decoding accepts binary and text Quarry rows" {
    var binary_value: [8]u8 = undefined;
    std.mem.writeInt(i64, &binary_value, -42, .big);
    const binary_columns = [_]?[]const u8{&binary_value};
    const binary_types = [_]quarry.TypeId{quarry.sqlite.type_id.integer};
    const binary_formats = [_]quarry.Format{.binary};
    const binary_row: quarry.Row = .{
        .columns = &binary_columns,
        .types = &binary_types,
        .formats = &binary_formats,
    };
    try std.testing.expectEqual(@as(?i64, -42), integerColumn(binary_row, 0));

    const text_columns = [_]?[]const u8{"100"};
    const text_types = [_]quarry.TypeId{quarry.postgres.oid.int8};
    const text_formats = [_]quarry.Format{.text};
    const text_row: quarry.Row = .{
        .columns = &text_columns,
        .types = &text_types,
        .formats = &text_formats,
    };
    try std.testing.expectEqual(@as(?i64, 100), integerColumn(text_row, 0));
}

test "database integer decoding accepts a four byte PostgreSQL int4" {
    var one: [4]u8 = undefined;
    std.mem.writeInt(i32, &one, 1, .big);
    var negative: [4]u8 = undefined;
    std.mem.writeInt(i32, &negative, -7, .big);
    const columns = [_]?[]const u8{ &one, &negative, "abc" };
    const types = [_]quarry.TypeId{ quarry.postgres.oid.integer, quarry.postgres.oid.integer, quarry.postgres.oid.integer };
    const formats = [_]quarry.Format{ .binary, .binary, .binary };
    const row: quarry.Row = .{ .columns = &columns, .types = &types, .formats = &formats };
    try std.testing.expectEqual(@as(?i64, 1), integerColumn(row, 0));
    try std.testing.expectEqual(@as(?i64, -7), integerColumn(row, 1));
    try std.testing.expectEqual(@as(?i64, null), integerColumn(row, 2));
}

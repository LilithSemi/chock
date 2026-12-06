//! The ssh signature format, as `ssh-keygen -Y sign` writes it and as git
//! reads it out of a `gpgsig` header.
//!
//! Chock signs its own commits, because no git process ever writes one here: a
//! `git commit` in the sandbox becomes an approved action and the object is
//! built with ziggit. So the signature is made in this process, with the key in
//! memory, and nothing is handed to `ssh-keygen` and no agent socket exists.
//!
//! The format is OpenSSH's PROTOCOL.sshsig. A signature covers a hash of the
//! message rather than the message, and the namespace is inside the signed
//! bytes, so a signature for one domain cannot be replayed in another.

const std = @import("std");

const Ed25519 = std.crypto.sign.Ed25519;
const Sha512 = std.crypto.hash.sha2.Sha512;

/// The six bytes every signature and every signed blob starts with.
pub const magic = "SSHSIG";

pub const version: u32 = 1;

/// The namespace git signs a commit in. A signature made here verifies for
/// nothing else.
pub const git_namespace = "git";

pub const key_type = "ssh-ed25519";

/// The hash a signature covers. Both ends must name the same one, and this is
/// what `ssh-keygen` picks for an Ed25519 key.
pub const hash_algorithm = "sha512";

pub const Error = std.mem.Allocator.Error;

/// The public half, in the one line form an `authorized_keys` or an
/// `allowed_signers` file holds: the type, a space, and the wire form in
/// standard base64. No comment, which is what the platform wants.
pub fn publicKeyLine(gpa: std.mem.Allocator, public_key: Ed25519.PublicKey) Error![]u8 {
    const wire = try publicKeyWire(gpa, public_key);
    defer gpa.free(wire);
    const encoded = try base64(gpa, wire);
    defer gpa.free(encoded);
    return std.fmt.allocPrint(gpa, "{s} {s}", .{ key_type, encoded });
}

/// The ssh wire form of the public key: the type name, then the 32 bytes.
fn publicKeyWire(gpa: std.mem.Allocator, public_key: Ed25519.PublicKey) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try putString(gpa, &out, key_type);
    const bytes = public_key.toBytes();
    try putString(gpa, &out, &bytes);
    return out.toOwnedSlice(gpa);
}

/// Signs `message` in `namespace` and answers the armored signature, the text
/// that goes in a `gpgsig` header.
///
/// The signature covers the magic, the namespace, the hash name and the hash of
/// the message, in that order. It never covers the message itself, so a caller
/// cannot be made to sign bytes it did not hash.
pub fn sign(
    gpa: std.mem.Allocator,
    pair: Ed25519.KeyPair,
    namespace: []const u8,
    message: []const u8,
) Error![]u8 {
    var digest: [Sha512.digest_length]u8 = undefined;
    Sha512.hash(message, &digest, .{});

    const signed = try signedBlob(gpa, namespace, &digest);
    defer gpa.free(signed);

    // The key pair holds both halves and this is its own public key, so the
    // only error `sign` reports cannot happen here.
    const signature = pair.sign(signed, null) catch unreachable;

    var blob: std.ArrayList(u8) = .empty;
    defer blob.deinit(gpa);
    try putString(gpa, &blob, key_type);
    const raw = signature.toBytes();
    try putString(gpa, &blob, &raw);

    return armor(gpa, pair.public_key, namespace, blob.items);
}

/// The armored signature as a commit header value.
///
/// A commit header spans several lines by indenting every line after the
/// first with one space, and the writer adds the newline that ends the last
/// one, so the value carries no trailing newline. The commit id covers these
/// bytes, so the shape is part of the object and not a presentation choice.
pub fn headerValue(gpa: std.mem.Allocator, armored: []const u8) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);

    var lines = std.mem.tokenizeScalar(u8, armored, '\n');
    var first = true;
    while (lines.next()) |line| {
        if (!first) try out.appendSlice(gpa, "\n ");
        try out.appendSlice(gpa, line);
        first = false;
    }
    return out.toOwnedSlice(gpa);
}

/// The bytes a signature is made over.
fn signedBlob(gpa: std.mem.Allocator, namespace: []const u8, digest: []const u8) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, magic);
    try putString(gpa, &out, namespace);
    // Reserved, and empty in every version of this format so far.
    try putString(gpa, &out, "");
    try putString(gpa, &out, hash_algorithm);
    try putString(gpa, &out, digest);
    return out.toOwnedSlice(gpa);
}

/// The armored envelope, wrapped at 70 characters the way OpenSSH writes it.
fn armor(
    gpa: std.mem.Allocator,
    public_key: Ed25519.PublicKey,
    namespace: []const u8,
    signature_blob: []const u8,
) Error![]u8 {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(gpa);
    try body.appendSlice(gpa, magic);
    try putU32(gpa, &body, version);

    const wire = try publicKeyWire(gpa, public_key);
    defer gpa.free(wire);
    try putString(gpa, &body, wire);

    try putString(gpa, &body, namespace);
    try putString(gpa, &body, "");
    try putString(gpa, &body, hash_algorithm);
    try putString(gpa, &body, signature_blob);

    const encoded = try base64(gpa, body.items);
    defer gpa.free(encoded);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, "-----BEGIN SSH SIGNATURE-----\n");
    var at: usize = 0;
    while (at < encoded.len) {
        const end = @min(at + 70, encoded.len);
        try out.appendSlice(gpa, encoded[at..end]);
        try out.append(gpa, '\n');
        at = end;
    }
    try out.appendSlice(gpa, "-----END SSH SIGNATURE-----\n");
    return out.toOwnedSlice(gpa);
}

fn putU32(gpa: std.mem.Allocator, out: *std.ArrayList(u8), value: u32) Error!void {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .big);
    try out.appendSlice(gpa, &bytes);
}

/// An ssh string: the length as four big endian bytes, then the bytes.
fn putString(gpa: std.mem.Allocator, out: *std.ArrayList(u8), bytes: []const u8) Error!void {
    try putU32(gpa, out, @intCast(bytes.len));
    try out.appendSlice(gpa, bytes);
}

fn base64(gpa: std.mem.Allocator, bytes: []const u8) Error![]u8 {
    const encoder = std.base64.standard.Encoder;
    const out = try gpa.alloc(u8, encoder.calcSize(bytes.len));
    _ = encoder.encode(out, bytes);
    return out;
}

const testing = std.testing;

fn aKeyPair(seed: u8) Ed25519.KeyPair {
    return Ed25519.KeyPair.generateDeterministic(@splat(seed)) catch unreachable;
}

test "a public key line is the type and the wire form, with no comment" {
    const gpa = testing.allocator;
    const line = try publicKeyLine(gpa, aKeyPair(1).public_key);
    defer gpa.free(line);

    try testing.expect(std.mem.startsWith(u8, line, "ssh-ed25519 "));
    try testing.expectEqual(@as(?usize, null), std.mem.indexOfScalar(u8, line, '\n'));
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, line, " "));

    // The wire form is the type name and the 32 key bytes, so 4 + 11 + 4 + 32.
    const encoded = line["ssh-ed25519 ".len..];
    const decoder = std.base64.standard.Decoder;
    try testing.expectEqual(@as(usize, 51), try decoder.calcSizeForSlice(encoded));
}

test "an armored signature carries the magic, the version and the key that made it" {
    const gpa = testing.allocator;
    const pair = aKeyPair(2);
    const text = try sign(gpa, pair, git_namespace, "a commit object");
    defer gpa.free(text);

    try testing.expect(std.mem.startsWith(u8, text, "-----BEGIN SSH SIGNATURE-----\n"));
    try testing.expect(std.mem.endsWith(u8, text, "-----END SSH SIGNATURE-----\n"));

    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(gpa);
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "-----")) continue;
        try testing.expect(line.len <= 70);
        try body.appendSlice(gpa, line);
    }

    const decoder = std.base64.standard.Decoder;
    const raw = try gpa.alloc(u8, try decoder.calcSizeForSlice(body.items));
    defer gpa.free(raw);
    try decoder.decode(raw, body.items);

    try testing.expect(std.mem.startsWith(u8, raw, magic));
    try testing.expectEqual(version, std.mem.readInt(u32, raw[6..10], .big));

    // The public key the envelope names is the one that signed.
    const wire = try publicKeyWire(gpa, pair.public_key);
    defer gpa.free(wire);
    try testing.expect(std.mem.indexOf(u8, raw, wire) != null);
}

test "the namespace and the message are both inside what is signed" {
    const gpa = testing.allocator;
    const pair = aKeyPair(3);

    const in_git = try sign(gpa, pair, git_namespace, "same bytes");
    defer gpa.free(in_git);
    const in_email = try sign(gpa, pair, "email", "same bytes");
    defer gpa.free(in_email);
    try testing.expect(!std.mem.eql(u8, in_git, in_email));

    const other = try sign(gpa, pair, git_namespace, "other bytes");
    defer gpa.free(other);
    try testing.expect(!std.mem.eql(u8, in_git, other));

    // The same key, namespace and message give the same signature, because
    // Ed25519 is deterministic with no noise.
    const again = try sign(gpa, pair, git_namespace, "same bytes");
    defer gpa.free(again);
    try testing.expectEqualStrings(in_git, again);
}

test "the signed blob is the magic, the namespace, the hash name and the hash" {
    const gpa = testing.allocator;
    var digest: [Sha512.digest_length]u8 = undefined;
    Sha512.hash("payload", &digest, .{});

    const blob = try signedBlob(gpa, git_namespace, &digest);
    defer gpa.free(blob);

    var at: usize = 0;
    try testing.expectEqualStrings(magic, blob[0..magic.len]);
    at += magic.len;

    at += try expectString(blob[at..], git_namespace);
    at += try expectString(blob[at..], "");
    at += try expectString(blob[at..], hash_algorithm);
    at += try expectString(blob[at..], &digest);
    try testing.expectEqual(blob.len, at);
}

fn expectString(bytes: []const u8, want: []const u8) !usize {
    const length = std.mem.readInt(u32, bytes[0..4], .big);
    try testing.expectEqual(want.len, length);
    try testing.expectEqualStrings(want, bytes[4 .. 4 + length]);
    return 4 + length;
}

test "a signature verifies with the public key, over the hash and not the message" {
    const gpa = testing.allocator;
    const pair = aKeyPair(4);
    const message = "tree 0000\nauthor nobody\n\nmessage\n";

    const text = try sign(gpa, pair, git_namespace, message);
    defer gpa.free(text);

    // Rebuild what the signer hashed and check the raw signature against it.
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(gpa);
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "-----")) continue;
        try body.appendSlice(gpa, line);
    }
    const decoder = std.base64.standard.Decoder;
    const raw = try gpa.alloc(u8, try decoder.calcSizeForSlice(body.items));
    defer gpa.free(raw);
    try decoder.decode(raw, body.items);

    // The signature blob is the last string in the envelope, and its own last
    // string is the 64 bytes.
    const sig_start = raw.len - Ed25519.Signature.encoded_length;
    var bytes: [Ed25519.Signature.encoded_length]u8 = undefined;
    @memcpy(&bytes, raw[sig_start..]);

    var digest: [Sha512.digest_length]u8 = undefined;
    Sha512.hash(message, &digest, .{});
    const signed = try signedBlob(gpa, git_namespace, &digest);
    defer gpa.free(signed);

    try Ed25519.Signature.fromBytes(bytes).verify(signed, pair.public_key);
}

test "a header value indents every line after the first and ends without a newline" {
    const gpa = testing.allocator;
    const text = try sign(gpa, aKeyPair(5), git_namespace, "payload");
    defer gpa.free(text);

    const value = try headerValue(gpa, text);
    defer gpa.free(value);

    try testing.expect(std.mem.startsWith(u8, value, "-----BEGIN SSH SIGNATURE-----\n "));
    try testing.expect(std.mem.endsWith(u8, value, "-----END SSH SIGNATURE-----"));
    try testing.expect(!std.mem.endsWith(u8, value, "\n"));

    // Every line but the first carries exactly one space of indent, and no
    // line is empty, which a commit header may not hold.
    var lines = std.mem.splitScalar(u8, value, '\n');
    var index: usize = 0;
    while (lines.next()) |line| : (index += 1) {
        try testing.expect(line.len != 0);
        if (index == 0) {
            try testing.expect(line[0] != ' ');
        } else {
            try testing.expectEqual(@as(u8, ' '), line[0]);
            try testing.expect(line[1] != ' ');
        }
    }
    try testing.expectEqual(std.mem.count(u8, text, "\n"), index);
}

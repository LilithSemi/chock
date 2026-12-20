//! The public interface of chock-nix: what a project's Nix dev shell says,
//! and the store paths a sandbox has to mount for it.

const std = @import("std");

pub const Diagnostic = @import("chock-nix/diagnostic.zig").Diagnostic;

pub const backend = @import("chock-nix/backend.zig");
pub const build = @import("chock-nix/build.zig");
pub const diagnostic = @import("chock-nix/diagnostic.zig");
pub const DevShell = @import("chock-nix/DevShell.zig");
pub const dev_env = @import("chock-nix/dev_env.zig");
pub const ephemeral = @import("chock-nix/ephemeral.zig");
pub const eval = @import("chock-nix/eval.zig");
pub const fetch = @import("chock-nix/fetch.zig");
pub const inputs = @import("chock-nix/inputs.zig");
pub const proc = @import("chock-nix/proc.zig");
pub const provenance = @import("chock-nix/provenance.zig");
pub const provision = @import("chock-nix/provision.zig");
pub const registration = @import("chock-nix/registration.zig");
pub const store = @import("chock-nix/store.zig");
pub const uidmap = @import("chock-nix/uidmap.zig");

test {
    std.testing.refAllDecls(@This());
    _ = backend;
    _ = build;
    _ = DevShell;
    _ = dev_env;
    _ = ephemeral;
    _ = eval;
    _ = fetch;
    _ = inputs;
    _ = proc;
    _ = provenance;
    _ = provision;
    _ = store;
    _ = uidmap;
}

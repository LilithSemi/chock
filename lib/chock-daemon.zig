//! What `chock daemon` is made of, as a library. The command itself is
//! `src/daemon.zig`: it reads the arguments and the environment, then starts
//! what is here.

/// Persistent multi-user state: identities, teams, projects, and who may enter
/// a session.
pub const state = @import("chock-daemon/state.zig");

comptime {
    _ = state;
}

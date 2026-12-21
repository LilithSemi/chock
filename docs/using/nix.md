# Nix, from inside a session

`nix_eval` answers what an expression says, and `nix_build` makes one attribute
of a flake. Getting a program the session has not got is `provide_tool`, which
is in [tools.md](tools.md).

Host closure queries, dev-shell realization, and garbage-collector roots use
a Unix-domain Nix daemon socket. Chock accepts `NIX_REMOTE=daemon` or a
`unix://` socket URI for these operations. With no selector, it uses
`NIX_DAEMON_SOCKET_PATH` or Nix's default daemon socket.

`provide_tool` resolves the package offline and checks for already-realized
outputs over the Unix socket. A package that still needs a build goes to the
session's isolated Nix workers. Those workers use the phase's network rules
and have no general workspace mounts. The package's registry and flake inputs
must already be available for offline resolution. Operator-supplied `--with`
packages use the startup provisioning path.

# Asking Nix what something is

The agent sends one Nix expression and reads the value back.

```
$ nix_eval {"expression":"(import <nixpkgs> {}).hello.version"}
! the expression reads something a pure evaluation may not ...
$ nix_eval {"expression":"builtins.attrNames { a = 1; b = 2; }"}
  [ "a" "b" ]
```

Chock evaluates with `fix`, which is a second implementation of the Nix
language, and only a build uses the system's own Nix, so a value here can
differ from the one `nix eval` gives. One difference to know about: a flake's
own source, `self`, keeps the `.git` entry that Nix drops, so a derivation that
runs git on `self` fails in the build with "not a git repository", and
`lib.cleanSource self` avoids it.

## Nothing is built

Chock starts a fresh sandboxed evaluator for each expression. The child runs
Fix with no network or store writes. It has no Nix daemon connection. A
derivation answers what it is and where its derivation file would be. The
evaluator computes that path from the derivation itself.

A build is a different act, and this tool does none. An expression that needs
the result of a build, such as an import of a derivation, is refused, and the
refusal names the derivation it wanted, so the agent can ask about the
derivation instead of sending the same expression again.

## What it can read

The evaluation is pure. Nix code sees an empty environment, and `NIX_PATH`
and channels answer nothing. The sandbox gives the evaluator the throwaway
workspace and the files its executable needs to start.

## What bounds it

The evaluator gets a read-only view of the workspace. Chock refuses the call
if the sandbox cannot start. A recursion deeper than the call depth stops
with an error, and the rendered value is limited to 16384 bytes. Chock stops
the child after two minutes or when you cancel the running tool call.

## The store caps

A `nix` block in `chock.zon` bounds what an evaluation may put in a store.

```zon
.{
    .nix = .{
        .max_object_bytes = "16MiB",
        .max_session_bytes = "256MiB",
        .max_store_bytes = "16GiB",
    },
}
```

`max_object_bytes` bounds one object, and `max_session_bytes` bounds what every
build of one session puts in your store between them. `max_store_bytes` bounds
how large the session's own store may grow. The operator's own `config.zon`
names the same block, the project wins over it, and an organisation's policy
bundle is the last word over both.
[org.md](../configure/org.md) has the whole fold.

# Building one attribute

`nix_eval` says what a derivation is. `nix_build` makes it. The agent names an
attribute path, a person or your policy answers, and the host builds it.

```
$ nix_build {"attribute":["packages","x86_64-linux","default"]}
? nix.build.packages.x86_64-linux.default
  /nix/store/...-myproject was built. It produced /nix/store/...-myproject.
$ run_command {"argv":["myproject","--version"]}
  0.1.0
```

The attribute path is a list with one name per entry, never one dotted string.
A Nix attribute name may itself hold a dot, so one string would leave the tool
guessing where a level ends. `flake` is optional: left out, the build is of the
workspace the agent is already working in.

The rules for a flake reference live under `nix.build.flake`. An attribute
whose first name is `flake` is therefore asked as `nix.build.%flake`, so a rule
for one never answers for the other. Write `nix.build.%flake.*` to cover it.

A `flake` that is not your project is refused. The agent may write any
reference, and fetching one means fetching its whole input graph. What that
graph reaches is written in a lock file inside the flake, which nobody can read
until the flake has already been fetched, so there is no moment at which your
rules could answer for those hosts first. The agent is told so in one
sentence, and it builds an attribute of your project instead.

## Two rules, because a build asks two questions

What is being built is asked under `nix.build` followed by the attribute path.
A build of your own project asks that and nothing else:

```zon
.{
    .policy = .{
        .rules = .{
            .{ .action = "nix.build.packages.*", .decision = .allow },
        },
    },
}
```

A call that names a `flake` asks a second question, for the reference itself,
and both have to be allowed before anything is built:

```zon
.{ .action = "nix.build.flake.github.NixOS.*", .decision = .allow },
```

A reference that is not your project is refused whatever those rules say, so
the second rule narrows a subdirectory of your own tree and never widens to a
foreign flake. The two questions keep two names, because an attribute path and
a flake reference are both dotted paths, and one joined string cannot say where
the first ends.

The derivation hash is in neither name, because it changes on every edit of the
Nix. The rows answer the two questions a person keeps: may this agent build
this attribute, and from where. A revision or a `#fragment` on the reference is
dropped before the name is built, because what a row grants is the repository,
never the content.

## What stops a build of anything else

The attribute is evaluated inside Chock first, and that evaluation is what
registers the derivation. A build of a store path this session did not itself
produce is refused, by name, before `nix` is run at all. That check matters
because a hand written derivation can name any builder, so building a path
nobody evaluated here would be running a program of the model's choosing on
your machine with a content hash in front of it.

That evaluation runs as `chock derive`, in a sandbox of its own whose `/nix`
is the session's store. Pure evaluation refuses `builtins.storePath`. Declare
build inputs in the flake. An object an evaluation writes has to land at the
absolute path the evaluation computed, or the evaluation cannot read it back,
so the store it writes to is the store it names.

What that evaluation authorised is what your machine builds. The derivation it
computed is written into the session's store, and the store is asked where it
put it: an answer that is not the path Chock computed is refused there and
then. Chock then hands `nix` that derivation path and never the attribute, so
the attribute is read once. Your Nix and Chock's evaluator cannot read one
expression differently between the two moments, and an unpinned reference
cannot move between them.

The evaluation says what goes into the build, and never what comes out. The
builder runs under your Nix, and a substituter may answer for an output instead
of building it.

## What a build may fetch while it runs

Chock filters build traffic at the network namespace. With an internal proxy,
the broker checks each connection under `nix.net.build`. Use `nix.net.eval`
for flake input fetches or `nix.net` to cover both phases.

```zon
.{ .action = "nix.net.build.org.nixos.cache.443", .decision = .allow },
```

The labels are reversed as described in [action policy](../configure/actions.md).
Mirror selection happens inside the worker, and the broker applies the same
connection rules to the destination the worker actually selects.

Builds use the session's own store. Each phase starts its own Nix worker
inside the phase sandbox. Chock requests realization over the worker's private
socket. On native Linux, the session supervisor also owns an offline daemon
in a separate sandbox for closure queries. The supervisor stops that daemon when the
session ends.

A build runs on Linux. The store a session builds in is a bind mount, and the
sandbox Nix gives a builder is a user namespace. macOS has neither, so
`nix_build` there is refused and says so. The microVM driver answers with a
Linux guest, which has both. `chock doctor` prints the answer for your machine
on its `nix build` row.

## Where your flake inputs come from

Chock's evaluator has no fetcher. It cannot open a connection, whatever an
expression asks for, so a flake input reaches it one way: it is in your store
before the session starts.

`chock run` reads your project's `flake.lock` at startup, names every host the
inputs would be fetched from, and puts each one to the `nix.net.eval` rules
above. One question per host, whatever number of inputs share it. A `github`
input with no host of its own is fetched from `api.github.com`, which redirects
to `codeload.github.com`, so both are named. A lock file sits in your project
directory beside `chock.zon`, and Chock reads a file there as something an
attacker may have written, which is why the hosts in it are asked about at all.
Only `allow` fetches at startup, because a session that is starting up has
nobody to prompt: `ask` is off there the same way it is for a language server.

Fix stages the approved lock entries in your store without evaluating their
flake outputs. The offline evaluator takes each input from the store, by the
hash the lock pins. Prefetch only stages entries present in the lock. A node
Chock cannot turn into a host is
a refusal rather than a guess: an `indirect` input names a registry entry and
not a host, and an `ssh://` URL is not a scheme that can be named as a host and
a port.

A startup `ask` is not a permanent no. A build is a turn the agent took, so
there is somebody at the prompt. When the evaluation for a build finds an input
missing, Chock puts that input's hosts to you under the same `nix.net.eval`
rules, fetches what you allow, and evaluates once more. One retry, never a
loop: a second miss is the answer. That is why a project that has written no
`nix.net` rule can still build, and why one that has written its rules pays
nothing at build time, because its inputs arrived at startup and the build never
asks.

A session whose inputs did not arrive still starts. A project with no flake
at all is the ordinary case, and nothing else a session start does refuses the
session because an optional thing was missing. A build that then wants an input
you said no to names the input and the host, and tells the agent to work
with what is there rather than to ask you again for the host you just
refused.

Import from derivation stays refused, here as in `nix_eval`. A build the agent
asked for is not the same act as an evaluation that quietly needs one.
`nix_eval` itself still writes nothing at all: it answers through a store that
takes no object.

## Where it runs, and what it costs

The build runs on your machine, in sandboxes of its own, against a store the
session owns. What it produced is mounted by every tool call after that one and
is on their `PATH`, which is the same road a provisioned program takes. A
background task or a subagent that was already running does not get it, and
nothing survives the session.

A program out of a build asks under `exec.nix.store.*` when the agent runs it,
and not under `exec.devshell.*`. The dev shell is the toolchain your project
declared, while a build is something the agent asked for, and the two are not
the same class. [actions.md](../configure/actions.md) has both rows.

The turn waits for the build, with no deadline, exactly as `provide_tool` does.

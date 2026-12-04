# Documentation

Start with [running.md](running.md) for a session end to end.

- [running.md](running.md) - `chock run` from the command line to the exit
  code: the session log, devices, getting the work back out of the workspace,
  cost, the task list, and `chock doctor`.

## Using a session

- [using/tools.md](using/tools.md) - the 26 tools, what each one asks for, how
  every call is gated, and `provide_tool` for a program the session has not
  got.
- [using/nix.md](using/nix.md) - `nix_eval` and `nix_build`, what a build may
  fetch while it runs, mirrors, and where your flake inputs come from.
- [using/approvals.md](using/approvals.md) - what a session asks a person, how
  the question reaches them, where an approved apply lands, and what happens
  when nobody is there.
- [using/editors.md](using/editors.md) - driving Chock from an editor over the
  agent client protocol: both versions, what the editor is told, and the four
  things Chock will not take from one.
- [using/subagents.md](using/subagents.md) - `spawn_agent`, the depth and width
  limits, the budget slice, and a spawn that waits or carries on.
- [using/forks.md](using/forks.md) - branch at a completed turn, restore its Git
  workspace and latest microVM, and keep the parent and child independent.
- [using/evals.md](using/evals.md) - run a versioned evaluation or score an
  existing audited session, with separate model, harness, policy and test
  findings for regression CI.
- [using/memory.md](using/memory.md) - the notes an agent keeps between
  sessions, their bounds, and the hazard a writable memory directory is.
- [using/instructions.md](using/instructions.md) - the three layers of
  `AGENTS.md`, why they are never flattened, and how they differ from a note.
- [using/skills.md](using/skills.md) - Agent Skills read off disk, the three
  layers and their defaults, and the four things a skill may never do.
- [using/commands.md](using/commands.md) - a message saved under a name and run
  with `/name`, its arguments, and why the agent cannot run one.
- [using/hooks.md](using/hooks.md) - a program the project runs at a point in a
  session, the four triggers, and why a hook can only narrow.
- [using/remote-mcp.md](using/remote-mcp.md) - reaching an MCP server somebody
  else runs: the three rules, the credential as a header, and the five things
  it refuses to do.
- [using/style.md](using/style.md) - a tree-sitter query plus one bound, the
  write it refuses before a byte lands, and why the project writes the rules.
- [using/migrate.md](using/migrate.md) - importing configuration, a transcript,
  or memory from another harness without silently widening its permissions.

## Configuring a project

- [configure/configuration.md](configure/configuration.md) - `config.zon`,
  provider instances, how much context a model holds, and every block of the
  project's own `chock.zon`.
- [configure/policy.md](configure/policy.md) - how a rule is read: the fields,
  the decisions, precedence, wildcards, `deny_read`, and the ratchet an agent
  cannot lift.
- [configure/actions.md](configure/actions.md) - the reference for every action
  name a rule can carry, and what Chock ships for each.
- [configure/search.md](configure/search.md) - the web search engine: the three
  kinds, the key in the credential store, and what an organisation can pin.
- [configure/secrets.md](configure/secrets.md) - giving a tool call a secret the
  agent never sees: the mapping, the action every use is asked under, and what
  the log records.
- [configure/org.md](configure/org.md) - the org policy bundle, the budget, the
  subagent limits, and the `limits` and `nix` ceilings.

## Security

- [security/microvm.md](security/microvm.md) - the microVM driver: the three
  places a tool call has to get through, which platforms boot a guest, what a Mac
  cannot do yet, and what crosses the wire.
- [security/threat-model.md](security/threat-model.md) - what the sandbox is
  built against, one attack walked end to end, and what is not covered.
- [security/sandbox.md](security/sandbox.md) - the layers a tool call runs
  inside, the workspace, the mount tree, the limits, device passthrough, what
  macOS gives, and what `chock doctor` reports.
- [security/red-team.md](security/red-team.md) - the red team harness, what two
  models proved, and the one boundary that moved.

## Running the tooling

- [operate/daemon.md](operate/daemon.md) - `chock daemon`, `chock serve`, the
  control protocol, and handing a session over with `chock detach`.
- [operate/service.md](operate/service.md) - authenticated multi-user operation,
  SQL coordination, shared sessions, hosting modes, lifecycle, and Nix deployment.
- [operate/toolchains.md](operate/toolchains.md) - the dev shell, a container
  image instead, where a compiler writes, and every path in a tool call's mount
  tree.
- [operate/credentials.md](operate/credentials.md) - `chock login`, where a
  credential goes, where a lookup goes, and why there is no argument and no
  environment variable for one.
- [operate/platform.md](operate/platform.md) - `chock login --platform` and
  `chock logout`, the browser approval, enrolling a machine for CI, the one
  login a machine keeps for each organization, and why a logout revokes before
  it deletes.

## Extending Chock

- [extend/plugins.md](extend/plugins.md) - tools you supply yourself, as
  WebAssembly, and how each one is gated.

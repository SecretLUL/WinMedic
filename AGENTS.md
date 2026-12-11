# Notes for AI agents

AI coding agents are welcome to work on WinMedic. Everything in
[CONTRIBUTING.md](CONTRIBUTING.md) applies to them. This file adds how to
work so that what an agent did can be reviewed, merged and trusted.

## Ask first

Pushing, opening or merging pull requests, force-pushing, releasing and
anything else that leaves the machine happens only when the maintainer asks
for it. Talk to the maintainer in the language they write in.

## Branches, commits, pull requests

- One commit per concern, with a conventional prefix. The message says why,
  and what was verified.
- Label every pull request as it is opened
  (`gh pr create --label <label>`), by the table under "Labels" in
  CONTRIBUTING.md. `documentation` only for documentation, never to skip CI.
- **Several pull requests form a chain.** The first targets `main`; each next
  branch starts from the previous one and targets it
  (`gh pr create --base <previous-branch>`). Opened side by side against
  `main`, two pull requests that touch the same file conflict as soon as the
  first is merged. After a merge, the next one moves to `main`
  (`gh pr edit <n> --base main`).
- Merge with a merge commit. Never bypass branch protection (`--admin`).
- Rewrite only history that is not pushed yet, or pushed history with
  `--force-with-lease` when the maintainer agreed. A commit message that turns
  out to be wrong is corrected before it is pushed.

## Tests run on the maintainer's desktop

- Nothing a test reaches may open a window, a browser or a UAC prompt, create
  a restore point, or touch files outside a temp directory. What could sits
  behind a seam that is inert by default (`SystemActions`,
  `RestorePointService`, `AuditLogger`, `CommandRunner`, `CleanerPaths`);
  only the production entry points (`src/main.rs` for headless/CLI and
  `WinMedicApp::new` in `src/gui/mod.rs` via `App::enable_real_system_actions`
  for the desktop window) switch on the real implementations.
- A test that starts a real process starts a harmless one, such as
  `ping 127.0.0.1`, without a window.
- Run tests under a time limit so a deadlocked test does not hang until the
  agent's tool gives up. Do not use `timeout 400 ...` on Windows (Windows
  `timeout.exe` sleeps instead of running a command); in PowerShell run
  `cargo test --locked <name>` under a timed job (`Start-Job` +
  `Wait-Job -Timeout 400`) or your runner's command timeout.

## What Windows prints

- Capture a tool's output before writing the parser, commit the capture to
  `tests/fixtures/` and test against it ([how](tests/fixtures/README.md)). A
  test written from the code's own assumption proves nothing.
- When a capture needs Administrator rights the agent does not have, write a
  read-only capture script and ask the maintainer to run it in an elevated
  PowerShell.

## Before pushing

- Run what "Before you push" in CONTRIBUTING.md asks: format, check, and the
  tests of what changed, the new ones included. The whole suite, clippy, the
  MSRV check and the real scan run once, in the pull request's CI: do not
  repeat them on the maintainer's desktop.
- When CI fails, run that test or lint locally before pushing a fix. CI lints
  with the newest stable Rust, which can be newer than the local one.
- Look at a UI change, not only at the accessibility tree. Render it, for
  example off screen with `ViewportCommand::Screenshot`, in dark and light and
  at the smallest window size.
- In the pull request, say on which Windows it was verified, how, and what was
  not verified.

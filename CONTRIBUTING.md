# Contributing to EnvSeal

Thanks for contributing! EnvSeal is offline-first and zero-trust — please keep that philosophy intact (no cloud, no telemetry).

## Setup

```bash
git clone https://github.com/viswajith275/EnvSeal-CLI.git
cd EnvSeal-CLI
cargo build
```

Before opening a PR, run:

```bash
cargo test
cargo fmt --all
cargo clippy --all-targets -- -D warnings
```

## Guidelines

- Open an issue first for any non-trivial change
- Keep PRs focused and small
- Follow existing code style (`fmt` + `clippy`)
- Prefer clarity over cleverness

## Good first contributions

- Documentation improvements
- Better help text / error messages
- Shell completions
- Tests
- Small UX polish

## Security

Do **not** open public issues for security problems.  
See [SECURITY.md](SECURITY.md).

---

Questions? Just open an issue.

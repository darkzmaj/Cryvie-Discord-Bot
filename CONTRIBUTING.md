# Contributing to Cryvie

Thanks for helping. Bug reports, fixes and focused features are welcome.

The code is open source, but the hosted Cryvie bot only runs in KORI Network servers. To run Cryvie in your own server, self-host it (see the [README](README.md)).

1. Open an issue first for anything larger than a small fix, so we can agree on the approach.
2. Install Rust 1.85+ (rustup).
3. Before opening a pull request, run:
   ```bash
   cargo clippy --all-targets -- -D warnings
   cargo test
   ```
4. New or changed protections need a behavioural test in `src/behaviour_tests.rs` (the fake Discord harness in `src/test_support.rs`), and must never panic on hostile message content.
5. Keep pull requests small and describe what changed and how you tested it.

Every pull request needs the CI checks (`rust` and `docker`) to pass and a maintainer's approval before it can be merged.

Security issues: follow [SECURITY.md](SECURITY.md) instead of opening an issue.

By contributing you agree that your contributions are licensed under the [MIT License](LICENSE).

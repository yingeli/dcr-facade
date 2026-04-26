# AGENTS.md

## Design Principles

1. Keep the design minimal.
2. Preserve passthrough behavior as much as possible while maintaining functionality.
3. Prefer explicit compatibility flags over implicit rewrites.

## Project Constraints

- For architecture details, see `ARCHITECTURE.md`.
- One process serves one `upstream-origin`.
- Keep the service stateless.
- Do not add persistence, sessions, token storage, or discovery caching unless explicitly requested.
- The facade does not validate access tokens or act as an upstream OAuth client.

## Implementation Guidelines

- Reuse existing helpers in `src/path.rs`, `src/oauth.rs`, `src/origin.rs`, `src/discovery.rs`, and `src/proxy.rs`.
- Preserve path percent-encoding and parameter ordering where practical.
- Keep request/response passthrough behavior unless a documented facade rewrite requires otherwise.
- Avoid broad refactors when a small targeted change is enough.

## Security Notes

- Do not log access tokens, authorization headers, client secrets, or registration secrets.
- Do not trust forwarded origin headers by default.
- Prefer `--public-origin` for production deployments.

## Verification

- Run `cargo fmt --check` after Rust edits.
- Run `cargo test` for behavior changes.
- Run `cargo clippy --all-targets -- -D warnings` for non-trivial Rust changes.

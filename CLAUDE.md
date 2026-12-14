# CLAUDE.md

- User-facing changes add an entry under `## Unreleased` in `CHANGELOG.md`, breaking changes first.
- Keep the minimum Node version (`engines.node`, CI matrix) as low as the code and dependencies allow: raise it only when one of them requires it, not because a Node version reached end of life.

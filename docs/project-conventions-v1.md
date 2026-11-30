# Project Conventions v1

## Goals

- Keep `main.fzy` as a readable program story.
- Make module topology obvious from filesystem layout.
- Preserve explicit systems-language ergonomics with minimal magic.

## Suggested Layout

- `src/main.fzy`
- `src/api/mod.fzy`
- `src/model/mod.fzy`
- `src/services/mod.fzy`
- `src/runtime/mod.fzy`
- `src/cli/mod.fzy`
- `src/tests/mod.fzy`

## Suggested Main File Organization

- One useful module declaration order is:
  - `mod api;`
  - `mod model;`
  - `mod services;`
  - `mod runtime;`
  - `mod cli;`
  - `mod tests;`
- Placing `fn main` last can make the entry point easy to find.
- Tests may be declared inline or grouped under a dedicated test module.

## Testing Placement

- Larger projects can group tests under `src/tests/*`.
- In that layout, `src/tests/mod.fzy` serves as the test module entry.
- Direct `fz check src/tests/mod.fzy` or `fz check src/tests/<leaf>.fzy` still validates through the owning package root, so test modules keep normal dependency/module resolution.

## Module Story

- `api`: boundary surface (FFI, RPC)
- `model`: types/contracts/invariants
- `services`: business/data/IO workflows
- `runtime`: task/scheduler/supervisor orchestration
- `cli`: operator command entrypoints
- `tests`: deterministic and chaos test declarations

## Enforcement

- Run `fz dx-check [project] --strict` (defaults to current working directory when omitted).
- `dx-check` validates the manifest-selected source graph and language diagnostics; strict mode also rejects compiler warnings.
- These conventions are optional guidance. Module names, declaration order, test placement, and entry file paths are not prescribed by `dx-check`. Choose names and boundaries that fit the project.

## Language Contract References

- Trait/generic coding patterns and limits: `docs/traits-generics-style-guide-v1.md`.
- Production trait/generic semantics contract: `docs/traits-generics-contract-v1.md`.

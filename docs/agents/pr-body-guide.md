# Pull Request Body Guide for AI Agents (`docs/agents/pr-body-guide.md`)

The evidence-based PR description standard for AI coding agents working in **chatly-sdk** (`bharath-arch/chatly-sdk`).

---

## Core rules

1. **Never fabricate evidence.** Every test count, commit SHA, command output and `git diff --stat` claim must come from commands actually run in the session. Anything not run goes under `## Not checked`.
2. **Name the base branch** (normally the default branch, `2.0.0`) and cite short SHAs when comparing.
3. **Keep every section.** If a section has nothing to report (no API change, no migration), say so explicitly.
4. **Reference exact paths and symbols**, e.g. `src/crypto/e2e.ts:deriveSharedSecret`.
5. **Link the issue** with `Closes #<n>`.

---

## Required structure

1. `## In plain terms`: *Before*, *Now*, *What we gain*
2. `## What changed`: file:symbol walkthrough, public API / message format changes, tests added
3. `## Compatibility and rollout`: breaking or not, semver bump, migration note, README/examples/`SECURITY.md` updates
4. `## Shown working`: table `AC | Artefact | How to see it | Would have failed if`
5. `## Shown unbroken`
   - `### Baseline`: `npx tsc --noEmit`, `npm test`, `npm run build` results
   - `### Second place`: other callers of changed code (grep across `src/`, `test/`, `examples/`)
   - `### Claims re-read`: checked against `git diff --stat`
   - `*Security:*` effect on keys, encryption, logging and the threat model
6. `## Not checked`: anything not run locally (browser runtime, real S3, real Postgres, a live WebSocket server)

---

## Template

```markdown
Closes #<n>

## In plain terms
- **Before:** ...
- **Now:** ...
- **What we gain:** ... (Deliberately does not change: ...)

## What changed
- `src/...:symbol`: ...
- **Tests:** `test/...`: ...

## Compatibility and rollout
- **Breaking:** No / Yes: ... (migration note: ...)
- **Version:** patch / minor / major
- **Docs:** README / examples / SECURITY.md updated, or "no doc change needed"

## Shown working
| AC | Artefact | How to see it | Would have failed if |
|---|---|---|---|
| ... | `test/...` | `npm test -- <name>` | ... |

## Shown unbroken
### Baseline
- `npx tsc --noEmit`: ...
- `npm test`: ... passed / ... failed
- `npm run build`: ...

### Second place
- Checked callers of `<symbol>` in `src/`, `test/`, `examples/`: ...

### Claims re-read
- Verified against `git diff --stat`: ...

*Security:* No private key, shared secret or plaintext is newly stored, sent or logged. ...

## Not checked
- ...
```

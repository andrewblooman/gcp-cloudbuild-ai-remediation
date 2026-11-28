# CLAUDE.md

Security-owned pipeline: Trivy finds a critical, fixable CVE in a container image → a Cloud Run job opens a Linear ticket → Claude Code makes a minimal edit → deterministic policy checks → GitHub PR. See README.md for the architecture.

## Commands

```bash
python3.14 -m unittest discover -v tests   # run all tests (stdlib only, no install)
python3.14 -m unittest tests.test_pipeline.ImageRef   # one test class
docker build --build-arg CLAUDE_CODE_VERSION=<exact> .   # build the job image
```

Always use `python3.14`. Do not add third-party dependencies: the job image installs none, and `run.py` runs with `-s -E -B`.

## Layout

The modules are flat at the repo root. The Dockerfile copies `*.py` into `/app/`. A new module must sit at the root, and `.dockerignore` must allow it.

- `run.py`: orchestration. Fixed order: ticket → `remediate()` (the only model call) → policy → PR.
- `policy.py`: **the security boundary.** Every check on model output lives here, and it stays deterministic.
- `edit_policy.py`: the PreToolUse hook. It imports `policy` and must **fail closed** (exit 2 on any error).
- `pr.py` / `github.py`: diff checks, claim verification, GitHub App tokens, GraphQL commits.
- `ticket.py`, `enrich.py`, `base_images.py`, `lockfiles.py`: supporting steps, all script-driven.
- `skills/cve-remediation/SKILL.md`: the model's instructions. It is guidance, not enforcement.
- `scan.yaml`, `rescan.yaml`: Cloud Build configs. `$$` escapes `$` inside Cloud Build substitutions.

## Invariants (don't weaken these)

- **The model is untrusted.** Any rule the model must follow is also enforced in `policy.py` or `pr.py`. Changing `SKILL.md` alone is never enough.
- Claude gets `Read,Edit` only, a fresh env with **only** `ANTHROPIC_API_KEY`, and no GitHub or Linear secrets. Don't pass `os.environ` through.
- The read-only GitHub token is used for clone and lookup. The write token is minted **only after** every policy check passes.
- `run.py` re-validates everything from the environment (`IMAGE_REF`, `GITHUB_ORG`, `DEPLOYMENTS`, the report's `ArtifactName`, the `image_source` label). Job overrides can set any env var.
- Only enumerated scanner fields reach the model. Never pass CVE titles or descriptions.
- Any text written to tickets or PRs goes through `policy.clean()`.
- The git dir lives outside the work tree (`/work/git`), so the model cannot read or edit it.
- Image references stay pinned by digest. `REPLACE_WITH_VERIFIED_DIGEST` placeholders are intentional. Never fill them with a digest you have not verified.
- Keep `managed-settings.json`, `remediation.schema.json` and the `--allowedTools`/`--disallowedTools` in `run.remediate()` consistent with each other.

## Testing

- Every change to `policy.py`, `edit_policy.py`, `pr.py` or `run.parse_report` needs a test in `tests/test_pipeline.py`. Add a test for the bypass attempt (it must be rejected), as well as for the happy path.
- Tests must not call the network or Claude. Use a temp dir and a local `git init`.

## Conventions

- Log as one JSON line per event via `run.log()` (Cloud Logging parses the fields).
- Raise `PolicyError` for policy stops (exit code 1 plus a ticket comment). Other exceptions are failures.
- Commit messages: Conventional Commits.

# GCP Cloud Build AI Remediation

[![tests](https://github.com/andrewblooman/gcp-cloudbuild-ai-remediation/actions/workflows/tests.yml/badge.svg)](https://github.com/andrewblooman/gcp-cloudbuild-ai-remediation/actions/workflows/tests.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.14](https://img.shields.io/badge/python-3.14-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Google Cloud Build](https://img.shields.io/badge/Google_Cloud-Cloud_Build-4285F4?logo=googlecloud&logoColor=white)](https://cloud.google.com/build)
[![Cloud Run Jobs](https://img.shields.io/badge/Cloud_Run-Jobs-4285F4?logo=googlecloud&logoColor=white)](https://cloud.google.com/run/docs/create-jobs)
[![Trivy](https://img.shields.io/badge/scanner-Trivy-1904DA?logo=aqua&logoColor=white)](https://trivy.dev/)
[![Claude Code](https://img.shields.io/badge/Claude_Code-headless-D97757?logo=claude&logoColor=white)](https://code.claude.com/docs/en/headless)
[![Dependencies: stdlib only](https://img.shields.io/badge/dependencies-stdlib_only-brightgreen)](#development)

This pipeline takes a critical container CVE and turns it into a pull request. It runs **outside** the developer pipeline and is owned by security.

Each pushed image in Artifact Registry is scanned with Trivy. Every night, the image digests that Cloud Run is actually serving are scanned again. When a scan finds a critical vulnerability that has a fix, a Cloud Run job does four things:

1. Opens (or reuses) a **Linear ticket**. The ticket says where the image runs and whether the CVE is in CISA KEV, with its EPSS score.
2. Clones the repo named in the image's `image_source` label, using a **read-only** GitHub App token.
3. Asks **Claude Code** to make the smallest safe edit to a Dockerfile or a dependency manifest. The model can only read and edit files.
4. Checks the diff against a deterministic **policy**. Only if it passes does the job mint a write token and open a **pull request**, which is then linked on the ticket.

A human still reviews and merges. The goal is to remove the toil, not the judgement.

## Architecture

```mermaid
flowchart TB
  subgraph detect["Detect (security-owned)"]
    push["App build pushes<br/>labelled image"] --> ar["Artifact Registry"]
    ar -- "gcr topic" --> trig["Pub/Sub trigger"]
    sched["Cloud Scheduler<br/>nightly"] --> rescan["rescan.yaml<br/>digests Cloud Run is serving"]
    trig --> scan
    rescan -- "one build per digest" --> scan
    scan["scan.yaml<br/>1. check image ref<br/>2. Trivy: critical, with a fix<br/>3. lock per digest + findings"]
  end
  scan -- "no findings" --> done["Build succeeds<br/>nothing sent to Claude"]
  scan -- "findings" --> gcs[("Report in<br/>Cloud Storage")]
  gcs --> job
  subgraph job["Cloud Run job: vuln-remediator (run.py)"]
    t["1. Ticket (script)"] --> c["2. Remediate (Claude skill, Read + Edit only)"]
    c --> p["3. Policy check + PR (script)"]
  end
  job --> linear["Linear ticket"]
  job --> gh["GitHub pull request"]
```

Only the middle step uses a model. Scripts do the ticket, the diff checks, lockfile regeneration and the pull request.

## Security model

The model's output is treated as untrusted. The boundary is enforced in code:

| Control | Where |
| --- | --- |
| Image reference must be our registry, pinned by digest. It is re-checked inside the job, because job overrides can set any env var | `scan.yaml`, `policy.valid_image_ref` |
| The report must match the image (`ArtifactName`). `image_source` must be in `GITHUB_ORG` and, if set, in `REPO_ALLOWLIST` | `run.parse_report` |
| Only enumerated scanner fields reach the model. Free-text CVE titles and descriptions never do | `run.parse_report` |
| Claude runs with `Read,Edit` only, a fresh environment holding no GitHub or Linear secrets, and turn and budget caps | `run.remediate` |
| A root-owned managed settings file denies Bash, Write, web access and edits outside `repo/`, and blocks bypass mode | `managed-settings.json` |
| A `PreToolUse` hook rejects any edit to a non-manifest file or a symlink, and fails closed | `edit_policy.py` |
| Diff policy, per file type: only the version field of an existing entry may change (a `FROM` image, a `RUN` `pkg=ver` pin, a dependency). `USER`, `EXPOSE`, modes, ports and URLs can't change at all. Dockerfile pins, `package.json`, requirements and `go.mod` entries must be for reported packages. `pyproject.toml`, `pom.xml` and Gradle only allow dotted version numbers to move, and don't confirm which package changed. At most five files | `policy.py`, `pr.check_diffs` |
| No major upgrades (including runtime minors such as Python 3.12 to 3.13), no downgrades, and the operator and range style are kept. New pins and overrides are checked against the installed version | `policy.version_change_problem` |
| A changed base image must be a tag and digest that `base_images.py` got from the registry | `policy._check_image` |
| Each "fixed" claim must match a changed line for a reported package and reach the scanner's fixed version. A CVE counts as fixed only when every affected package is | `pr.verify_claims` |
| Only scripts regenerate lockfiles, with `--ignore-scripts`, empty npm configs and `git` forced to `/usr/bin/git`. Regeneration is skipped (and flagged for a human) when the repo has an `.npmrc`, which could name programs for npm to run. Resolved URLs must come from the expected registry | `lockfiles.py` |
| The write token is minted only after every check passes. Commits go through the GraphQL API, so GitHub shows them as Verified | `github.py`, `pr.open_pull_request` |
| Text that reaches tickets and PRs is stripped of mentions, links, HTML and slash commands | `policy.clean` |

## Repository layout

| Path | Purpose |
| --- | --- |
| `scan.yaml` | Cloud Build config: validates the image ref, runs Trivy (critical, fixable), takes a per-digest lock in GCS and starts the job |
| `rescan.yaml` | Cloud Build config, run nightly: finds the digests Cloud Run is serving and triggers `scan.yaml` for each one |
| `examples/cloudbuild.app.yaml` | Example app-repo build that adds the `image_source` / `image_revision` labels |
| `Dockerfile` | The remediation job image (Python 3.14 + Node + pinned Claude Code) |
| `run.py` | Job entrypoint and orchestration |
| `policy.py` | Deterministic rules shared by the scripts and the edit hook |
| `edit_policy.py` | Claude Code `PreToolUse` hook |
| `managed-settings.json` | Claude Code managed settings baked into the image |
| `skills/cve-remediation/` | The Claude skill: how to classify findings and pick the minimal fix |
| `remediation.schema.json` | JSON schema for Claude's structured output |
| `base_images.py` | Looks up real newer patch tags and digests from registries, so the model never guesses one |
| `lockfiles.py` | npm lockfile regeneration |
| `enrich.py` | CISA KEV and FIRST EPSS enrichment (best effort) |
| `ticket.py`, `templates/ticket.md` | Linear ticket creation and comments |
| `pr.py`, `github.py`, `templates/pr.md` | Diff checks, GitHub App tokens, commit and pull request |
| `tests/` | Unit tests for the deterministic parts |

## Setup

### Prerequisites

- A GCP project with Artifact Registry, Cloud Build, Cloud Run, Cloud Storage, Secret Manager and Cloud Scheduler
- A **GitHub App** installed on your org, with `contents` and `pull_requests` read/write
- A **Linear** API key and team ID
- An **Anthropic API key**

### 1. Label your app images

App builds need to record where each image came from. See [`examples/cloudbuild.app.yaml`](examples/cloudbuild.app.yaml):

```yaml
- --label=image_source=https://github.com/$REPO_FULL_NAME
- --label=image_revision=$COMMIT_SHA
```

### 2. Pin digests

Each `REPLACE_WITH_VERIFIED_DIGEST` placeholder in `Dockerfile`, `scan.yaml`, `rescan.yaml` and the example needs a digest you have checked yourself:

```bash
docker buildx imagetools inspect python:3.14-slim
```

### 3. Build the job image

```bash
docker build --build-arg CLAUDE_CODE_VERSION=<exact version> \
  -t europe-west2-docker.pkg.dev/my-project/security/vuln-remediator .
```

### 4. Deploy the Cloud Run job

```bash
gcloud run jobs deploy vuln-remediator \
  --image=europe-west2-docker.pkg.dev/my-project/security/vuln-remediator@sha256:REPLACE_WITH_DIGEST \
  --region=europe-west2 \
  --service-account=vuln-remediator@my-project.iam.gserviceaccount.com \
  --max-retries=0 --task-timeout=30m --memory=2Gi \
  --set-env-vars="^|^REPORT_BUCKET=my-project-trivy-reports|ALLOWED_PREFIX=europe-west2-docker.pkg.dev/my-project/apps/|GITHUB_ORG=my-org|GH_APP_ID=123456|GH_INSTALLATION_ID=7890123|LINEAR_TEAM_ID=YOUR_TEAM_ID|REPO_ALLOWLIST=my-app,payments-api" \
  --set-secrets=ANTHROPIC_API_KEY=anthropic-api-key:1,LINEAR_API_KEY=linear-api-key:1,GH_APP_KEY=github-app-key:1
```

The service account only needs to read the report bucket and access those three secrets. It needs no permission to deploy anything.

### 5. Wire up the triggers

- A Cloud Build **Pub/Sub trigger** on the `gcr` topic that runs `scan.yaml` with `_IMAGE_REF` set from the message.
- A **Cloud Scheduler** job that runs `rescan.yaml` nightly.

### Configuration

| Variable | Required | Description |
| --- | --- | --- |
| `REPORT_BUCKET` | yes | GCS bucket holding Trivy reports |
| `ALLOWED_PREFIX` | yes | Registry path prefix that images must start with |
| `GITHUB_ORG` | yes | Org that `image_source` must point to |
| `GH_APP_ID`, `GH_INSTALLATION_ID` | yes | GitHub App identifiers |
| `LINEAR_TEAM_ID` | yes | Linear team for tickets |
| `ANTHROPIC_API_KEY`, `LINEAR_API_KEY`, `GH_APP_KEY` | yes | Secrets (from Secret Manager) |
| `IMAGE_REF`, `REPORT_URI`, `DEPLOYMENTS` | per run | Set by `scan.yaml` when it starts the job |
| `REPO_ALLOWLIST` | no | Comma-separated repo names allowed for remediation |
| `CLAUDE_MODEL` | no | Model ID (default `claude-opus-5-5`) |
| `CLAUDE_MAX_TURNS` | no | Turn cap for the Claude run (default `30`) |
| `CLAUDE_MAX_BUDGET_USD` | no | Spend cap per run (default `5`) |
| `DUE_DAYS`, `KEV_DUE_DAYS` | no | Ticket due dates in days (defaults `7` / `2`) |
| `NPM_REGISTRY` | no | Expected npm registry for lockfile URLs |

## Development

The job uses only the Python standard library. No install step is needed.

```bash
python3.14 -m unittest discover -v tests
```

The tests cover the deterministic parts: image-ref validation, report parsing, text sanitising, Dockerfile and `package.json` diff policy, the edit hook, base-image tag selection, lockfile handling and ticket/PR rendering. Claude itself is not called in tests.

## Status

This is a reference implementation for a blog series on GCP security. Some flows have not been tested end to end in a real GCP project yet: the `rescan.yaml` trigger invocation, and Trivy authenticating to Artifact Registry from Cloud Build. Validate them in a non-production project first.

## License

[Apache License 2.0](LICENSE)

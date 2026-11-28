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

**Jump to:** [Architecture](#architecture) · [Security model](#security-model) · [Deployment](#deployment) · [Configuration](#configuration)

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
| A `PreToolUse` hook rejects any edit to a non-manifest file or a symlink, and blocks if its check raises an error. A missing or timed-out hook only blocks if `onFailure` is set (see deployment step 10) | `edit_policy.py` |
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

## Deployment

Follow the steps in order: several of them depend on resources created earlier. Everything runs in one project, ideally a dedicated security project, because the permission to create builds is granted across a project.

### 1. Prerequisites

| You need | Notes |
| --- | --- |
| A GCP project with billing | You need rights to enable APIs, create service accounts and grant IAM roles (for example, Owner on a sandbox project) |
| `gcloud`, `git`, Docker with `buildx`, `npm` | `npm` is only used to look up the Claude Code version |
| Your own copy of this repository on GitHub | Cloud Build reads `scan.yaml` and `rescan.yaml` from it. Keep it security-owned, with branch protection |
| A GitHub organisation | A GitHub App can only fix repositories in the one org named in `GITHUB_ORG` |
| A Linear workspace | Linear is the only ticketing system implemented |
| An Anthropic API key | Dedicated to this job, with a spend limit |

Set these variables in your shell. The later commands use them.

```bash
export PROJECT_ID=my-project
export REGION=europe-west2
export BUCKET=${PROJECT_ID}-trivy-reports
export SECURITY_REPO=https://github.com/my-org/security-pipelines   # your copy of this repo
export AR=${REGION}-docker.pkg.dev/${PROJECT_ID}

gcloud config set project "$PROJECT_ID"
sa() { echo "$1@${PROJECT_ID}.iam.gserviceaccount.com"; }
```

### 2. Enable APIs

```bash
gcloud services enable \
  artifactregistry.googleapis.com cloudbuild.googleapis.com run.googleapis.com \
  pubsub.googleapis.com storage.googleapis.com secretmanager.googleapis.com \
  cloudscheduler.googleapis.com iam.googleapis.com logging.googleapis.com
```

### 3. Create the registries, topic and report bucket

`apps` holds the images to be scanned. `security` holds the remediation job image.

```bash
gcloud artifacts repositories create apps --repository-format=docker --location="$REGION"
gcloud artifacts repositories create security --repository-format=docker --location="$REGION"

# Artifact Registry publishes push events to a topic that must be called gcr
gcloud pubsub topics create gcr        # skip if it already exists

gcloud storage buckets create "gs://$BUCKET" --location="$REGION" \
  --uniform-bucket-level-access --public-access-prevention
echo '{"rule":[{"action":{"type":"Delete"},"condition":{"age":30}}]}' > lifecycle.json
gcloud storage buckets update "gs://$BUCKET" --lifecycle-file=lifecycle.json
```

Reports double as locks. The 30-day lifecycle rule therefore sets how often an unfixed finding is raised again.

Limit who can publish to the `gcr` topic: a forged message can start a scan.

### 4. Create the service accounts

| Service account | Used by |
| --- | --- |
| `app-build` | Your application builds |
| `image-scanner` | `scan.yaml` |
| `image-rescan` | `rescan.yaml` |
| `rescan-scheduler` | Cloud Scheduler |
| `vuln-remediator` | The Cloud Run job |

```bash
for name in app-build image-scanner image-rescan rescan-scheduler vuln-remediator; do
  gcloud iam service-accounts create "$name"
done
```

### 5. Grant permissions

The two grants on the Cloud Run job and its secrets come later, once those resources exist.

```bash
# Build service accounts write their logs to Cloud Logging
for name in app-build image-scanner image-rescan; do
  gcloud projects add-iam-policy-binding "$PROJECT_ID" \
    --member="serviceAccount:$(sa $name)" --role=roles/logging.logWriter --condition=None
done

# Registry access
gcloud artifacts repositories add-iam-policy-binding apps --location="$REGION" \
  --member="serviceAccount:$(sa app-build)" --role=roles/artifactregistry.writer
for name in image-scanner vuln-remediator; do
  gcloud artifacts repositories add-iam-policy-binding apps --location="$REGION" \
    --member="serviceAccount:$(sa $name)" --role=roles/artifactregistry.reader
done

# Report bucket: the scanner creates and reads objects, the job only reads
for role in roles/storage.objectCreator roles/storage.objectViewer; do
  gcloud storage buckets add-iam-policy-binding "gs://$BUCKET" \
    --member="serviceAccount:$(sa image-scanner)" --role="$role"
done
gcloud storage buckets add-iam-policy-binding "gs://$BUCKET" \
  --member="serviceAccount:$(sa vuln-remediator)" --role=roles/storage.objectViewer

# Nightly rescan: list what is running, and start scan builds
for role in roles/run.viewer roles/cloudbuild.builds.editor; do
  gcloud projects add-iam-policy-binding "$PROJECT_ID" \
    --member="serviceAccount:$(sa image-rescan)" --role="$role" --condition=None
done
gcloud iam service-accounts add-iam-policy-binding "$(sa image-scanner)" \
  --member="serviceAccount:$(sa image-rescan)" --role=roles/iam.serviceAccountUser

# Scheduler: start the rescan build
gcloud projects add-iam-policy-binding "$PROJECT_ID" \
  --member="serviceAccount:$(sa rescan-scheduler)" \
  --role=roles/cloudbuild.builds.editor --condition=None
gcloud iam service-accounts add-iam-policy-binding "$(sa image-rescan)" \
  --member="serviceAccount:$(sa rescan-scheduler)" --role=roles/iam.serviceAccountUser
```

If base images for your apps live in another Artifact Registry repository, grant `vuln-remediator` `roles/artifactregistry.reader` there too. If you create the triggers with an account that is not a project Owner, it also needs Service Account User on `image-scanner`, `image-rescan` and `rescan-scheduler`.

### 6. Create the GitHub App

1. In your organisation settings, create a GitHub App. Disable the webhook.
2. Set repository permissions: **Contents** read and write, **Pull requests** read and write, **Metadata** read.
3. Install it on only the repositories you want fixed.
4. Note the **App ID**, and the **installation ID** (the number at the end of the installation's settings URL).
5. Generate a private key and download the `.pem` file.

On each target repository, require reviews on the default branch and keep the App off the bypass list. Do not run privileged builds automatically on the bot's pull requests: use Cloud Build comment control or an unprivileged trigger.

### 7. Set up Linear

1. Create an API key, ideally for a dedicated bot user, limited to one team. The job reads issues, creates issues and comments, and uploads the report file.
2. Find the team ID:

```bash
read -rsp 'Linear API key: ' LINEAR_KEY; echo
curl -s https://api.linear.app/graphql -H "Authorization: $LINEAR_KEY" \
  -H 'Content-Type: application/json' \
  --data '{"query":"{ teams { nodes { id name } } }"}'
```

### 8. Store the secrets

```bash
read -rsp 'Anthropic API key: ' ANTHROPIC_KEY; echo
printf '%s' "$ANTHROPIC_KEY" | gcloud secrets create anthropic-api-key --data-file=-
printf '%s' "$LINEAR_KEY"    | gcloud secrets create linear-api-key --data-file=-
gcloud secrets create github-app-key --data-file=path/to/app.private-key.pem
unset ANTHROPIC_KEY LINEAR_KEY

for secret in anthropic-api-key linear-api-key github-app-key; do
  gcloud secrets add-iam-policy-binding "$secret" \
    --member="serviceAccount:$(sa vuln-remediator)" \
    --role=roles/secretmanager.secretAccessor
done
```

Delete the downloaded `.pem` file once it is stored.

### 9. Pin the images and edit the settings

Replace every `REPLACE_WITH_VERIFIED_DIGEST` with a digest you have checked yourself.

| File | Placeholder | Image |
| --- | --- | --- |
| `Dockerfile` | `NODE_IMAGE` | `node:22-slim` |
| `Dockerfile` | `PYTHON_IMAGE` | `python:3.14-slim` |
| `scan.yaml` | `_TRIVY_IMAGE` | `aquasec/trivy:<version>` |
| `scan.yaml`, `rescan.yaml` | `_SDK_IMAGE` | `gcr.io/google.com/cloudsdktool/cloud-sdk:slim` |
| `examples/cloudbuild.app.yaml` | `_DOCKER_BUILDER` | `gcr.io/cloud-builders/docker` |

```bash
docker buildx imagetools inspect python:3.14-slim     # use the top-level Digest
```

Check Trivy's [security advisories](https://github.com/aquasecurity/trivy/security/advisories) before you choose a version.

Then set these substitution defaults to match your project:

| File | Substitutions |
| --- | --- |
| `scan.yaml` | `_REGION`, `_ALLOWED_PREFIX`, `_BUCKET`, `_JOB` |
| `rescan.yaml` | `_REGION`, `_ALLOWED_PREFIX`, `_SCAN_TRIGGER` |

`_ALLOWED_PREFIX` must end in `/` and must match the job's `ALLOWED_PREFIX`. Commit and push the changes to `main`: the triggers build from there.

### 10. Build the job image

Build from a clean Linux or macOS checkout made with a normal umask (`022`). `COPY` keeps the file modes of the checkout.

```bash
gcloud auth configure-docker "${REGION}-docker.pkg.dev"
CLAUDE_CODE_VERSION=$(npm view @anthropic-ai/claude-code version)   # review, then pin
IMAGE=$AR/security/vuln-remediator

docker buildx build --platform=linux/amd64 \
  --build-arg CLAUDE_CODE_VERSION="$CLAUDE_CODE_VERSION" \
  -t "$IMAGE:$CLAUDE_CODE_VERSION" --push .

# No file the agent relies on should be writable by group or others
docker run --rm --platform=linux/amd64 --entrypoint find "$IMAGE:$CLAUDE_CODE_VERSION" \
  /app /etc/claude-code /home/remediator/.claude/skills -perm /022 -not -type l

DIGEST=$(gcloud artifacts docker images describe "$IMAGE:$CLAUDE_CODE_VERSION" \
  --format='value(image_summary.digest)')
```

The `find` command should print nothing.

To make a missing or timed-out edit hook block the edit, use Claude Code 2.1.295 or later and add `"onFailure": "block"` to the hook in `managed-settings.json` before building.

### 11. Deploy the Cloud Run job

Replace `my-org`, the GitHub App IDs, the Linear team ID and the repository allowlist.

```bash
gcloud run jobs deploy vuln-remediator \
  --image="$IMAGE@$DIGEST" --region="$REGION" \
  --service-account="$(sa vuln-remediator)" \
  --max-retries=0 --task-timeout=30m --memory=2Gi \
  --set-env-vars="^|^REPORT_BUCKET=$BUCKET|ALLOWED_PREFIX=$AR/apps/|GITHUB_ORG=my-org|GH_APP_ID=123456|GH_INSTALLATION_ID=7890123|LINEAR_TEAM_ID=YOUR_TEAM_ID|REPO_ALLOWLIST=my-app,payments-api" \
  --set-secrets=ANTHROPIC_API_KEY=anthropic-api-key:1,LINEAR_API_KEY=linear-api-key:1,GH_APP_KEY=github-app-key:1

# Let the scan build start this one job with per-run settings. Both roles are
# needed: the executor role has no run.jobs.get, which `gcloud run jobs execute`
# calls first.
for role in roles/run.jobsExecutorWithOverrides roles/run.viewer; do
  gcloud run jobs add-iam-policy-binding vuln-remediator --region="$REGION" \
    --member="serviceAccount:$(sa image-scanner)" --role="$role"
done
```

Grant both before the first scan. `scan.yaml` writes the report (the lock) before it starts the job, so a failed start leaves that image and set of findings skipped until the lock expires.

Cloud Run job storage is held in memory, so size `--memory` for your largest repository. The job needs outbound HTTPS to the Claude API, GitHub, Linear, your registries, the npm registry, Cloud Storage, CISA and FIRST.

### 12. Create the triggers

First connect your copy of this repository to Cloud Build using the Cloud Build GitHub App (the commands below use a first-generation, `global` connection).

```bash
# Scan on push
gcloud builds triggers create pubsub \
  --name=scan-pushed-images \
  --topic="projects/$PROJECT_ID/topics/gcr" \
  --repo="$SECURITY_REPO" --repo-type=GITHUB --branch=main --build-config=scan.yaml \
  --substitutions='_IMAGE_REF=$(body.message.data.digest),_ACTION=$(body.message.data.action),_TAG=$(body.message.data.tag)' \
  --subscription-filter='_ACTION == "INSERT" && _TAG != ""' \
  --service-account="projects/$PROJECT_ID/serviceAccounts/$(sa image-scanner)"

# Same file, run on demand by the rescan
gcloud builds triggers create manual \
  --name=scan-image \
  --repo="$SECURITY_REPO" --repo-type=GITHUB --branch=main --build-config=scan.yaml \
  --service-account="projects/$PROJECT_ID/serviceAccounts/$(sa image-scanner)"

# Nightly rescan of what Cloud Run is serving
gcloud builds triggers create manual \
  --name=rescan-running \
  --repo="$SECURITY_REPO" --repo-type=GITHUB --branch=main --build-config=rescan.yaml \
  --service-account="projects/$PROJECT_ID/serviceAccounts/$(sa image-rescan)"

gcloud scheduler jobs create http nightly-rescan \
  --location="$REGION" --schedule="0 6 * * *" --time-zone="Europe/London" \
  --uri="https://cloudbuild.googleapis.com/v1/projects/$PROJECT_ID/locations/global/triggers/rescan-running:run" \
  --http-method=POST --message-body='{"branchName":"main"}' \
  --oauth-service-account-email="$(sa rescan-scheduler)"
```

The rescan covers Cloud Run services in one region. Cloud Run jobs, other regions and GKE need their own lookups (see the comment at the top of `rescan.yaml`).

### 13. Label your app images

App builds must record where each image came from. Copy [`examples/cloudbuild.app.yaml`](examples/cloudbuild.app.yaml) into the app repository, and run its trigger as `app-build`:

```yaml
- --label=image_source=https://github.com/$REPO_FULL_NAME
- --label=image_revision=$COMMIT_SHA
```

Before you run it, set `_IMAGE` to the app's path in the `apps` registry from step 3. The example hard-codes `europe-west2` and `my-app`:

```bash
echo "$AR/apps/<app-name>"     # use this as _IMAGE
```

The path must sit under `_ALLOWED_PREFIX`, or the scan rejects the image.

### 14. Test it

Start with one low-risk repository. Push an image from it that has a known critical, fixable CVE (an old patch release of a base image works well), then follow it through:

```bash
gcloud builds list --limit=5                                              # the scan build
gcloud run jobs executions list --job=vuln-remediator --region="$REGION"  # the job
gcloud logging read \
  'resource.type="cloud_run_job" AND resource.labels.job_name="vuln-remediator"' \
  --limit=50 --freshness=1h                                               # its logs
gcloud scheduler jobs run nightly-rescan --location="$REGION"             # the rescan
```

You should see a Linear ticket, then a pull request or a comment explaining why there is no safe fix.

Finally, create a Cloud Monitoring alert for failed job executions. Failures that happen before the ticket exists only appear in the logs.

### Troubleshooting

| Symptom | Check |
| --- | --- |
| No build after a push | The topic is called `gcr`, the push had a tag, and the image is under `_ALLOWED_PREFIX` |
| `Unexpected image` | `_ALLOWED_PREFIX` in `scan.yaml` matches the registry path |
| Trivy cannot pull the image | `image-scanner` has Artifact Registry Reader. Trivy authentication from Cloud Build has not been tested end to end |
| `Could not upload the report` | The bucket name and the scanner's two storage roles |
| Permission denied on `run.jobs.get` when starting the job | `image-scanner` needs `roles/run.viewer` on the job as well as the executor role (step 11). Then delete the lock (next row) to retry |
| `Already handled this image and set of findings` | Expected. To retry, delete the lock: `gcloud storage rm --recursive "gs://$BUCKET/<digest without sha256:>/"` |
| `Untrusted image_source label` | The label points to `GITHUB_ORG`, and the repo is on `REPO_ALLOWLIST` if you set one |
| Claude Code stops | The API key, its spend limit, `CLAUDE_MAX_TURNS` and `CLAUDE_MAX_BUDGET_USD` |

## Configuration

Job environment variables:

| Variable | Required | Description |
| --- | --- | --- |
| `REPORT_BUCKET` | yes | Bucket holding Trivy reports |
| `ALLOWED_PREFIX` | yes | Registry path that images must start with, ending in `/` |
| `GITHUB_ORG` | yes | Org that `image_source` must point to |
| `GH_APP_ID`, `GH_INSTALLATION_ID` | yes | GitHub App identifiers |
| `LINEAR_TEAM_ID` | yes | Linear team for tickets |
| `ANTHROPIC_API_KEY`, `LINEAR_API_KEY`, `GH_APP_KEY` | yes | Secrets from Secret Manager |
| `IMAGE_REF`, `REPORT_URI`, `DEPLOYMENTS` | per run | Set by `scan.yaml` when it starts the job |
| `REPO_ALLOWLIST` | no | Comma-separated repository names allowed for remediation |
| `CLAUDE_MODEL` | no | Model ID (default `claude-opus-5-5`) |
| `CLAUDE_MAX_TURNS` | no | Turn cap (default `30`) |
| `CLAUDE_MAX_BUDGET_USD` | no | Spend cap per run (default `5`) |
| `DUE_DAYS`, `KEV_DUE_DAYS` | no | Ticket due dates in days (defaults `7` and `2`) |
| `NPM_REGISTRY` | no | Expected npm registry for lockfile URLs |

## Development

The job uses only the Python standard library. No install step is needed.

```bash
python3.14 -m unittest discover -v tests
```

The tests cover the deterministic parts: image-ref validation, report parsing, text sanitising, Dockerfile and `package.json` diff policy, the edit hook, base-image tag selection, lockfile handling and ticket/PR rendering. Claude itself is not called in tests.

## Status

This is a reference implementation for a blog series on GCP security. Some flows have not been tested end to end in a real GCP project yet, including the deployment commands above as a whole, the `rescan.yaml` trigger invocation and Trivy authenticating to Artifact Registry from Cloud Build. Validate them in a non-production project first.

## License

[Apache License 2.0](LICENSE)

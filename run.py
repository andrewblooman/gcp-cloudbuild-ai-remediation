"""Entrypoint: fixed steps in code, with one Claude step in the middle."""
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

import base_images
import enrich
import github
import lockfiles
import policy
import pr
import ticket
from policy import PolicyError, clean

APP = Path(__file__).parent
WORK = Path("/work")  # fixed: the job has no reason to work anywhere else
RUN, REPO, GIT_DIR = WORK / "run", WORK / "run" / "repo", WORK / "git"
CLAUDE_HOME = "/home/remediator"  # where the Dockerfile puts the skill
MODEL = os.environ.get("CLAUDE_MODEL", "claude-opus-5-5")  # pinned for consistent results
MAX_FINDINGS = 200


def log(message, severity="INFO", **fields):
    """One JSON line per event, which Cloud Logging parses into fields."""
    print(json.dumps({"severity": severity, "message": message, **fields}), flush=True)


def get_json(url, headers, data=None):
    request = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def gcp_token():
    return get_json(
        "http://metadata.google.internal/computeMetadata/v1/"
        "instance/service-accounts/default/token",
        {"Metadata-Flavor": "Google"})["access_token"]


def fetch_report(uri, bucket):
    prefix = f"gs://{bucket}/"
    if not uri.startswith(prefix):
        raise PolicyError("Report URI is not in the report bucket")
    name = urllib.parse.quote(uri.removeprefix(prefix), safe="")
    return get_json(
        f"https://storage.googleapis.com/storage/v1/b/{bucket}/o/{name}?alt=media",
        {"Authorization": f"Bearer {gcp_token()}"})


def parse_report(report, image, org, allowlist=()):
    """Validate the report against the image, then keep only structured fields."""
    if report.get("ArtifactName") != image:
        raise PolicyError("The report is not for this image")
    labels = report["Metadata"]["ImageConfig"]["config"].get("Labels") or {}
    source = labels.get("image_source", "")
    match = re.fullmatch(
        rf"https://github\.com/{re.escape(org)}/([A-Za-z0-9._-]+?)(?:\.git)?",
        source, flags=re.IGNORECASE)
    if not match or match[1] in (".", ".."):
        raise PolicyError(f"Untrusted image_source label: {source[:200]!r}")
    if allowlist and match[1].lower() not in allowlist:
        raise PolicyError(f"Repository {match[1]!r} is not on the allowlist")
    revision = labels.get("image_revision", "")
    findings = {}
    # Only enumerated fields: no free-text CVE titles or descriptions
    for result in report.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            if not policy.FINDING_ID.fullmatch(v.get("VulnerabilityID", "")):
                raise PolicyError("Unexpected vulnerability ID in the report")
            finding = {"id": v["VulnerabilityID"], "package": v["PkgName"],
                       "installed": v.get("InstalledVersion", ""),
                       "fixed": v.get("FixedVersion", ""),
                       "target": result.get("Target", ""),
                       "class": result.get("Class", ""), "type": result.get("Type", ""),
                       "path": v.get("PkgPath", ""),
                       "purl": (v.get("PkgIdentifier") or {}).get("PURL", "")}
            findings[(finding["id"], finding["package"], finding["target"],
                      finding["path"])] = finding
    return {"image": image, "repo": f"{org}/{match[1]}",
            "revision": revision if policy.REVISION.fullmatch(revision) else "unknown",
            "findings": [findings[k] for k in sorted(findings)][:MAX_FINDINGS]}


def remediate(context, api_key):
    """The only step a model performs. It can read and edit files, nothing else."""
    (RUN / "context.json").write_text(json.dumps(context, indent=2))
    command = [
        "claude", "-p", "/cve-remediation",
        "--model", MODEL,
        "--output-format", "json",
        "--json-schema", (APP / "remediation.schema.json").read_text(),
        "--tools", "Read,Edit",
        "--permission-mode", "dontAsk",
        "--allowedTools", "Read(./context.json)", "Read(./repo/**)",
        "Edit(./repo/**)", "Read(~/.claude/skills/**)",
        "--disallowedTools", "mcp__*", "Bash", "Write", "WebFetch", "WebSearch",
        "Read(//proc/**)", "Read(//work/git/**)",
        "--setting-sources", "user", "--strict-mcp-config",
        "--max-turns", os.environ.get("CLAUDE_MAX_TURNS", "30"),
        "--max-budget-usd", os.environ.get("CLAUDE_MAX_BUDGET_USD", "5"),
    ]
    env = {"PATH": policy.SAFE_PATH, "HOME": CLAUDE_HOME,
           "ANTHROPIC_API_KEY": api_key,  # no GitHub or Linear secrets
           "DISABLE_AUTOUPDATER": "1",
           "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}
    done = subprocess.run(command, cwd=RUN, env=env, capture_output=True,
                          text=True, timeout=1500)
    try:
        output = json.loads(done.stdout)
    except ValueError:
        output = {}
    meta = {"cost_usd": float(output.get("total_cost_usd") or 0.0),
            "turns": int(output.get("num_turns") or 0),
            "subtype": str(output.get("subtype", ""))}
    log("Claude finished", returncode=done.returncode, **meta)
    if done.returncode != 0 or output.get("is_error"):
        log("Claude stderr", severity="ERROR", tail=done.stderr[-2000:])
        raise RuntimeError(f"Claude Code stopped ({meta['subtype'] or done.returncode})")
    result = output.get("structured_output")
    if not isinstance(result, dict):
        raise RuntimeError("Claude returned no structured output")
    return result, meta


def normalise(result, known):
    """Every known finding exactly once; anything the model invented is dropped."""
    fixed = [i for i in result["fixed"] if i["id"] in known]  # one per package
    fixed_ids = {i["id"] for i in fixed}
    outstanding = {i["id"]: i for i in result["outstanding"]
                   if i["id"] in known and i["id"] not in fixed_ids}
    for missing in sorted(known - fixed_ids - outstanding.keys()):
        outstanding[missing] = {"id": missing, "category": "other",
                                "reason": "Not reported by the model"}
    return {**result, "fixed": fixed,
            "outstanding": [outstanding[k] for k in sorted(outstanding)]}


def setting(name, pattern):
    value = os.environ.get(name, "")
    if not pattern.fullmatch(value):
        raise PolicyError(f"Invalid {name}")
    return value


def main():
    env = os.environ
    api_key = env.pop("ANTHROPIC_API_KEY")
    linear_key = env.pop("LINEAR_API_KEY")
    app_key = env.pop("GH_APP_KEY")

    # Re-check what scan.yaml checked: anyone who can run the job with
    # overrides can set these, so the job trusts nothing it is handed.
    image = env["IMAGE_REF"]
    if not policy.valid_image_ref(image, env["ALLOWED_PREFIX"]):
        raise PolicyError("Unexpected IMAGE_REF")
    deployments = [d for d in setting("DEPLOYMENTS", policy.DEPLOYMENTS).split(";") if d]
    allowlist = {r.strip().lower() for r in env.get("REPO_ALLOWLIST", "").split(",")
                 if r.strip()}

    report = fetch_report(env["REPORT_URI"], env["REPORT_BUCKET"])
    org = setting("GITHUB_ORG", policy.GITHUB_ORG)
    context = parse_report(report, image, org, allowlist)
    if not context["findings"]:
        log("Nothing to fix")
        return
    known = {f["id"] for f in context["findings"]}
    packages = policy.installed_versions(context["findings"])
    repo_name = context["repo"].split("/")[1]
    app = (env["GH_APP_ID"], env["GH_INSTALLATION_ID"], app_key)

    # Clone with a read-only token, and the Git directory outside Claude's reach
    reader = github.Repo(context["repo"], github.installation_token(
        *app, repo_name, github.READ))
    shutil.rmtree(RUN, ignore_errors=True)
    shutil.rmtree(GIT_DIR, ignore_errors=True)
    RUN.mkdir(parents=True)
    pr.clone(context["repo"], reader.token, GIT_DIR, REPO)
    context["head"] = pr.head(GIT_DIR, REPO)
    context["stale"] = context["revision"] not in ("unknown", context["head"])
    context["files"] = pr.candidate_files(GIT_DIR, REPO)

    # Step 1: ticket (script)
    linear = ticket.Linear(linear_key, env["LINEAR_TEAM_ID"])
    issue = linear.open_ticket(context, report, {
        "enrichment": enrich.enrich(known),
        "deployments": deployments,
        "owners": pr.codeowners(REPO, context["files"]),
        "due_days": int(env.get("DUE_DAYS", "7")),
        "kev_due_days": int(env.get("KEV_DUE_DAYS", "2"))})
    log("Ticket ready", ticket=issue["identifier"])
    try:
        remediate_and_raise(context, issue, linear, reader, app, repo_name,
                            known, packages, api_key)
    except PolicyError as exc:
        safe_comment(linear, issue, f"Automated remediation stopped by policy: {clean(exc, 800)}")
        log("Stopped by policy", severity="WARNING", reason=str(exc))
        sys.exit(1)
    except Exception as exc:
        execution = clean(env.get("CLOUD_RUN_EXECUTION", "unknown"), 80)
        safe_comment(linear, issue, f"Automated remediation failed "
                                    f"({type(exc).__name__}). See the logs for "
                                    f"Cloud Run execution `{execution}`.")
        raise


def remediate_and_raise(context, issue, linear, reader, app, repo_name,
                        known, packages, api_key):
    branch = f"security/{issue['identifier'].lower()}"
    existing = reader.open_pull_request(branch)
    if existing:
        linear.comment_once(issue, f"Open pull request: {existing}")
        return
    pr.reject_escaping_symlinks(REPO)
    dockerfiles = {p: (REPO / p).read_text(errors="replace")
                   for p in context["files"] if policy.is_dockerfile(p)}
    context["base_images"] = base_images.candidates(dockerfiles, gcp_token)

    # Step 2: remediation (Claude skill)
    result, meta = remediate(context, api_key)
    result = normalise(result, known)

    # Step 3: pull request (script). Policy first, then the model's claims.
    changed = pr.changed_files(GIT_DIR, REPO)
    if changed and result["status"] == "no_safe_fix":
        raise PolicyError("The model reported no safe fix but changed files")
    if changed and not result["fixed"]:
        raise PolicyError("Files changed but no fix was reported")
    pr.check_diffs(GIT_DIR, REPO, changed, packages, context["base_images"])
    result = pr.verify_claims(result, changed, GIT_DIR, REPO, context["findings"])
    if not changed or not result["fixed"]:
        reasons = "\n".join(f"- {o['id']} ({o['category']}): {clean(o['reason'])}"
                            for o in result["outstanding"])
        stale = ("\nThe image was built from an older commit; the default branch "
                 "may already contain fixes.") if context["stale"] else ""
        linear.comment_once(issue, f"No safe automatic fix.{stale}\n{reasons}")
        return
    regenerated, needs = lockfiles.refresh(
        REPO, changed, os.environ.get("NPM_REGISTRY", "https://registry.npmjs.org/"))
    meta["regenerated"] = regenerated

    # Only now is a token that can write minted
    writer = github.Repo(context["repo"], github.installation_token(
        *app, repo_name, github.WRITE))
    url = pr.open_pull_request(writer, context, issue, result,
                               sorted(changed + regenerated), needs, meta,
                               REPO, branch, writer.default_branch())
    log("Pull request raised", url=url, cost_usd=meta["cost_usd"], turns=meta["turns"])
    linear.comment_once(issue, f"Pull request raised: {url}\n"
                               f"Model cost ${meta['cost_usd']:.2f} over {meta['turns']} turns.")


def safe_comment(linear, issue, body):
    try:
        linear.comment_once(issue, body)
    except Exception as exc:  # the original error matters more
        log("Could not comment on the ticket", severity="ERROR", error=type(exc).__name__)


if __name__ == "__main__":
    try:
        main()
    except PolicyError as exc:
        log("Stopped by policy", severity="WARNING", reason=str(exc))
        sys.exit(1)

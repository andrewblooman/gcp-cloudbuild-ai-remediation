"""Step 3: check the diff against policy, then commit through the API and open a PR."""
import fnmatch
import os
import re
import subprocess
from pathlib import Path, PurePosixPath
from string import Template

import policy
from policy import PolicyError, clean

TEMPLATE = Path(__file__).parent / "templates" / "pr.md"
# The token is read from the environment of this one git process, never stored
CREDENTIALS = '!f() { echo username=x-access-token; echo "password=$GH_TOKEN"; }; f'
SAFE_GIT = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
            "-c", "protocol.file.allow=never", "-c", "protocol.ext.allow=never",
            "-c", "submodule.recurse=false",
            "-c", "credential.helper=", "-c", f"credential.helper={CREDENTIALS}"]


def run(*command, env=None):
    done = subprocess.run(command, check=True, capture_output=True, env=env)
    return done.stdout.decode("utf-8", errors="replace")


def _git_env(token=""):
    env = {"PATH": policy.SAFE_PATH, "HOME": "/tmp",
           "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull}
    if token:
        env["GH_TOKEN"] = token
    return env


def git(git_dir, work_tree, *args):
    # Explicit paths: anything written to repo/.git is ignored
    return run("git", *SAFE_GIT, f"--git-dir={git_dir}",
               f"--work-tree={work_tree}", *args, env=_git_env())


def clone(repo, token, git_dir, work_tree):
    run("git", *SAFE_GIT, "clone", "--depth=1", "--single-branch", "--no-tags",
        f"--separate-git-dir={git_dir}", "--", f"https://github.com/{repo}.git",
        str(work_tree), env=_git_env(token))


def head(git_dir, work_tree):
    return git(git_dir, work_tree, "rev-parse", "HEAD").strip()


def reject_escaping_symlinks(work_tree):
    """Refuse a clone with links that lead out of it, before the model runs."""
    root = Path(work_tree).resolve()
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            path = Path(dirpath) / name
            if path.is_symlink() and not path.resolve().is_relative_to(root):
                raise PolicyError("The repository contains a symlink that points "
                                  f"outside it: {path.relative_to(root)}")


def candidate_files(git_dir, work_tree, limit=300):
    """Only the files the model may need: manifests and their lockfiles."""
    names = git(git_dir, work_tree, "ls-files", "-z").split("\0")
    return [n for n in names
            if n and (policy.is_allowed_manifest(n) or policy.is_lockfile(n))][:limit]


def _codeowners_match(pattern, path):
    anchored = pattern.startswith("/")
    pattern = pattern.strip("/")
    if pattern in ("*", "**"):
        return True
    if fnmatch.fnmatchcase(path, pattern) or path.startswith(pattern + "/"):
        return True
    return not anchored and fnmatch.fnmatchcase(PurePosixPath(path).name, pattern)


def codeowners(work_tree, paths):
    """Owners of the given paths, from CODEOWNERS (last matching rule wins)."""
    for candidate in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"):
        file = Path(work_tree) / candidate
        if file.is_file() and not file.is_symlink():
            break
    else:
        return []
    rules = []
    for line in file.read_text(errors="replace").splitlines()[:1000]:
        words = line.split("#", 1)[0].split()
        if len(words) >= 2:
            rules.append((words[0], words[1:]))
    owners = set()
    for path in paths:
        match = []
        for pattern, names in rules:
            if _codeowners_match(pattern, path):
                match = names
        owners.update(n for n in match if re.fullmatch(
            r"@[A-Za-z0-9][A-Za-z0-9-]*(/[A-Za-z0-9._-]+)?", n))
    return sorted(owners)[:10]


def changed_files(git_dir, work_tree):
    """Changed paths, rejecting anything outside the file policy."""
    out = git(git_dir, work_tree, "status", "--porcelain", "-z",
              "--no-renames", "--untracked-files=all")
    changed = []
    for entry in filter(None, out.split("\0")):
        status, path = entry[:2], entry[3:]
        if (status != " M" or not policy.is_allowed_manifest(path)
                or (Path(work_tree) / path).is_symlink()):
            raise PolicyError(f"Rejected change: {status.strip() or '?'} {path}")
        mode = git(git_dir, work_tree, "ls-files", "-s", "--", path).split(" ", 1)[0]
        if mode not in ("100644", "100755"):
            raise PolicyError(f"Rejected change to a non-regular file: {path}")
        changed.append(path)
    if len(changed) > policy.MAX_FILES:
        raise PolicyError(f"Rejected: {len(changed)} files changed")
    return sorted(changed)


def check_diffs(git_dir, work_tree, changed, packages):
    """Only image references and version numbers may change. Enforced, not asked."""
    problems = []
    for path in changed:
        before = git(git_dir, work_tree, "show", f"HEAD:{path}")
        after = (Path(work_tree) / path).read_text(encoding="utf-8")
        problems += [f"{path}: {p}" for p in
                     policy.check_change(path, before, after, packages)]
    if problems:
        raise PolicyError("Diff policy rejected the change: " + "; ".join(problems[:20]))


def verify_claims(result, changed, work_tree):
    """Keep a "fixed" claim only if its file changed and now contains the new version."""
    fixed, outstanding = [], list(result["outstanding"])
    for item in result["fixed"]:
        path = Path(work_tree) / item["file"]
        if (item["file"] in changed and item["to"]
                and item["to"] in path.read_text(encoding="utf-8")):
            fixed.append(item)
        else:
            outstanding.append({"id": item["id"], "category": "other",
                                "reason": "Claimed fix was not found in the diff"})
    return {**result, "fixed": fixed, "outstanding": outstanding}


def advisory_link(finding_id):
    if finding_id.startswith("CVE-"):
        return f"[{finding_id}](https://nvd.nist.gov/vuln/detail/{finding_id})"
    if finding_id.startswith("GHSA-"):
        return f"[{finding_id}](https://github.com/advisories/{finding_id})"
    return finding_id


def bullets(lines):
    return "\n".join(lines) or "- None"


def render_body(context, issue, result, files, needs_lock, meta):
    fixed = {i["id"]: i for i in result["fixed"]}
    reasons = {i["id"]: i for i in result["outstanding"]}
    rows = []
    for f in context["findings"]:
        if f["id"] in fixed:
            state, note = "Fixed (unverified)", fixed[f["id"]]["change"]
        else:
            item = reasons.get(f["id"], {})
            state = "Outstanding"
            note = f"{item.get('category', 'other')}: {item.get('reason', 'Not reported')}"
        rows.append(f"| {advisory_link(f['id'])} | {clean(f['package'], 80)} | "
                    f"{clean(f['installed'], 60)} | {clean(f['fixed'], 60)} | "
                    f"{state} | {clean(note, 200)} |")
    revision = context["revision"]
    built_from = (f"[`{revision[:12]}`](https://github.com/{context['repo']}/commit/{revision})"
                  if policy.REVISION.fullmatch(revision) else "unknown")
    stale = ("> [!WARNING]\n> The image was built from an older commit than the "
             "default branch. The fix is on the current default branch; check it "
             "is still needed.") if context["stale"] else ""
    return Template(TEMPLATE.read_text()).substitute(
        marker=issue["identifier"],
        ticket=f"[{issue['identifier']}]({issue['url']})",
        image=context["image"],
        built_from=built_from,
        head=context["head"][:12],
        stale_note=stale,
        rows="\n".join(rows),
        files=bullets(f"- `{p}`" for p in files),
        lockfiles=bullets(
            [f"- `{p}`: regenerated by the bot" for p in meta["regenerated"]]
            + [f"- `{p}`: **needs regenerating before merge**" for p in needs_lock]),
        summary=clean(result["summary"], 500),
        test_notes=clean(result["test_notes"], 500),
        cost=f"{meta['cost_usd']:.2f}",
        turns=meta["turns"])


def open_pull_request(repo, context, issue, result, files, needs_lock, meta,
                      work_tree, branch, base_branch):
    title = f"fix(security): {issue['identifier']} remediate critical CVEs"
    body = render_body(context, issue, result, files, needs_lock, meta)
    repo.reset_branch(branch, context["head"])
    repo.commit(branch, context["head"], title,
                {p: (Path(work_tree) / p).read_bytes() for p in files})
    return repo.create_pull_request(branch, base_branch, title, body)

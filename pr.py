"""Step 3: check the diff against policy, then commit through the API and open a PR."""
import fnmatch
import os
import re
import subprocess
from difflib import SequenceMatcher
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


def check_diffs(git_dir, work_tree, changed, packages, base_image_entries=()):
    """Only image references and version numbers may change. Enforced, not asked.

    packages: policy.installed_versions(findings). base_image_entries:
    context["base_images"], so a changed FROM must be a registry-verified candidate.
    """
    problems = []
    for path in changed:
        before = git(git_dir, work_tree, "show", f"HEAD:{path}")
        after = (Path(work_tree) / path).read_text(encoding="utf-8")
        problems += [f"{path}: {p}" for p in policy.check_change(
            path, before, after, packages, base_image_entries)]
    if problems:
        raise PolicyError("Diff policy rejected the change: " + "; ".join(problems[:20]))


def _has_token(line, text):
    """text appears in line as a whole value, not inside a longer version."""
    return bool(text) and re.search(
        rf"(?<![\w.-]){re.escape(text)}(?![\w.-])", line) is not None


def _changed_lines(before, after):
    """(old, new) for each replaced line, and ("", new) for each added line."""
    a, b = before.splitlines(), after.splitlines()
    out = []
    for tag, i1, i2, j1, j2 in SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        pairs = min(i2 - i1, j2 - j1)
        out += [(a[i1 + k], b[j1 + k]) for k in range(pairs)]
        out += [("", line) for line in b[j1 + pairs:j2]]
    return out


def _names(line, package, path, kind):
    """Whether a changed line is about this package (or, for a base image, a FROM/ARG)."""
    first = line.strip().upper()
    if kind == "base_image":
        return policy.is_dockerfile(path) and first.startswith(("FROM", "ARG"))
    if PurePosixPath(path).name == "pom.xml":
        return True  # <version> lines sit apart from their <artifactId>
    wanted = re.escape(policy.normalise_name(package))
    return re.search(rf"(?<![a-z0-9-]){wanted}(?![a-z0-9-])",
                     policy.normalise_name(line)) is not None


def _claim_problem(item, changed, diffs, occurrences):
    key = (item["id"], policy.normalise_name(item.get("package", "")))
    if key not in occurrences:
        return "The claimed package is not affected by this advisory"
    if item["file"] not in changed:
        return "The claimed file was not changed"
    to, before = item.get("to", ""), item.get("from", "")
    lines = [new for old, new in diffs[item["file"]]
             if _has_token(new, to) and not _has_token(old, to)
             and (not old or not before or _has_token(old, before))
             and _names(new, item["package"], item["file"], item["kind"])]
    if not lines:
        return "Claimed fix was not found in the diff"
    if item["kind"] != "base_image" and not all(
            policy.satisfies(to, f["fixed"]) for f in occurrences[key]):
        return "The new version does not reach the fixed version"
    return None


def verify_claims(result, changed, git_dir, work_tree, findings):
    """Keep a fix only if the diff proves it, and an advisory only if every
    affected package is fixed.

    A claim must name a package reported for that advisory, match a changed
    line (from on the old line, to on the new one) and, for dependencies and
    OS packages, reach the scanner's fixed version. Base-image claims rely on
    the candidate check in check_diffs and on the rescan.
    """
    occurrences = {}
    for f in findings:
        occurrences.setdefault((f["id"], policy.normalise_name(f["package"])), []).append(f)
    needed = {}
    for advisory, package in occurrences:
        needed.setdefault(advisory, set()).add(package)
    diffs = {path: _changed_lines(git(git_dir, work_tree, "show", f"HEAD:{path}"),
                                  (Path(work_tree) / path).read_text(encoding="utf-8"))
             for path in changed}

    verified, rejected = {}, {}
    for item in result["fixed"]:
        problem = _claim_problem(item, changed, diffs, occurrences)
        if problem:
            rejected.setdefault(item["id"], problem)
        else:
            verified.setdefault(item["id"], []).append(item)

    fixed = []
    outstanding = {o["id"]: o for o in result["outstanding"]}
    for advisory in sorted(set(verified) | set(rejected)):
        claims = verified.get(advisory, [])
        missing = needed.get(advisory, set()) - {
            policy.normalise_name(c["package"]) for c in claims}
        if claims and not missing:
            fixed += claims
            outstanding.pop(advisory, None)
        else:
            reason = rejected.get(advisory) or (
                "Not every affected package was fixed: " + ", ".join(sorted(missing)))
            outstanding[advisory] = {"id": advisory, "category": "other", "reason": reason}
    return {**result, "fixed": fixed,
            "outstanding": [outstanding[k] for k in sorted(outstanding)]}


def advisory_link(finding_id):
    if finding_id.startswith("CVE-"):
        return f"[{finding_id}](https://nvd.nist.gov/vuln/detail/{finding_id})"
    if finding_id.startswith("GHSA-"):
        return f"[{finding_id}](https://github.com/advisories/{finding_id})"
    return finding_id


def bullets(lines):
    return "\n".join(lines) or "- None"


def render_body(context, issue, result, files, needs_lock, meta):
    fixed = {}
    for i in result["fixed"]:
        fixed.setdefault((i["id"], policy.normalise_name(i.get("package", ""))), i)
        fixed.setdefault((i["id"], None), i)
    reasons = {i["id"]: i for i in result["outstanding"]}
    rows = []
    for f in context["findings"]:
        claim = (fixed.get((f["id"], policy.normalise_name(f["package"])))
                 or fixed.get((f["id"], None)))
        if claim:
            state, note = "Fixed (unverified)", claim["change"]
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

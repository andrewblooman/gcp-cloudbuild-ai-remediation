"""Regenerate npm lockfiles in a script, never by the model. Report the rest.

`npm install --package-lock-only --ignore-scripts` resolves versions without
downloading packages or running any package scripts. Every new "resolved" URL
must come from the expected registry, so a repo's .npmrc cannot quietly point
the lockfile somewhere else.
"""
import json
import os
import subprocess
import tempfile
from pathlib import Path, PurePosixPath

import policy


def _resolved(lock_text):
    try:
        data = json.loads(lock_text)
    except ValueError:
        return set()
    return {entry["resolved"] for entry in (data.get("packages") or {}).values()
            if isinstance(entry, dict) and isinstance(entry.get("resolved"), str)}


def _has_project_npmrc(work_tree, directory):
    """Whether this folder, or one above it inside the clone, has a .npmrc."""
    root = Path(work_tree)
    inside = [d for d in (directory, *directory.parents) if d == root or root in d.parents]
    return any(os.path.lexists(d / ".npmrc") for d in inside)


def _npm(work_tree, manifest, lock, registry):
    directory = Path(work_tree) / PurePosixPath(manifest).parent
    lock_path = Path(work_tree) / lock
    before = lock_path.read_text(encoding="utf-8")
    if _has_project_npmrc(work_tree, directory):
        return False  # a repo .npmrc can name programs for npm to run
    with tempfile.TemporaryDirectory() as home:
        # npm refuses to load one file as both the user and the global config
        user, shared = Path(home) / "user-npmrc", Path(home) / "global-npmrc"
        user.touch()
        shared.touch()
        env = {"PATH": policy.SAFE_PATH, "HOME": home,
               "npm_config_ignore_scripts": "true",
               "npm_config_userconfig": str(user),
               "npm_config_globalconfig": str(shared),
               "npm_config_update_notifier": "false"}
        try:
            done = subprocess.run(
                ["npm", "install", "--package-lock-only", "--ignore-scripts",
                 "--no-audit", "--no-fund", f"--registry={registry}",
                 "--git=/usr/bin/git"],
                cwd=directory, env=env, capture_output=True, timeout=300)
            ok = done.returncode == 0
        except subprocess.TimeoutExpired:
            ok = False
    after = lock_path.read_text(encoding="utf-8")
    new_urls = _resolved(after) - _resolved(before)
    if ok and all(url.startswith(registry) for url in new_urls):
        return True
    lock_path.write_text(before, encoding="utf-8")  # leave it as it was
    return False


def refresh(work_tree, changed, registry="https://registry.npmjs.org/"):
    """Return (regenerated lockfiles, lockfiles a human must regenerate)."""
    regenerated, needs = set(), set()
    for manifest in changed:
        for name in policy.lockfiles_for(manifest):
            lock = str(PurePosixPath(manifest).parent / name)
            path = Path(work_tree) / lock
            if not path.is_file() or path.is_symlink():
                continue
            if (name == "package-lock.json" and lock not in regenerated
                    and _npm(work_tree, manifest, lock, registry)):
                regenerated.add(lock)
            else:
                needs.add(lock)
    return sorted(regenerated), sorted(needs - regenerated)

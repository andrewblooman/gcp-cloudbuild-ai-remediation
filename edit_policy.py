"""PreToolUse hook: block an edit outside repo/ manifests before it happens.

Installed through /etc/claude-code/managed-settings.json, so nothing in the
clone or the user's settings can remove it. pr.py checks the final diff too;
this stops a bad edit at the moment it is attempted. Any error blocks (exit 2):
a hook that crashes must fail closed.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def decide(event):
    """None to allow, or the reason to block."""
    import policy

    if event.get("tool_name") not in ("Edit", "MultiEdit", "Write", "NotebookEdit"):
        return None
    path = (event.get("tool_input") or {}).get("file_path", "")
    root = os.path.realpath(os.path.join(event.get("cwd") or "/work/run", "repo"))
    full = os.path.join(event.get("cwd") or "/work/run", path)
    if os.path.islink(full):
        return "Editing a symlink is not allowed."
    real = os.path.realpath(full)
    if not real.startswith(root + os.sep):
        return "Only files inside repo/ may be edited."
    relative = os.path.relpath(real, root)
    if not os.path.isfile(real):
        return "Only existing files may be edited."
    if not policy.is_allowed_manifest(relative):
        return "Only Dockerfiles and dependency manifests may be edited."
    return None


def main():
    try:
        reason = decide(json.load(sys.stdin))
    except Exception as exc:  # fail closed
        reason = f"Edit policy check failed ({type(exc).__name__})."
    if reason:
        print(reason, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

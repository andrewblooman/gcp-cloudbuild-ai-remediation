"""Rules shared by the scripts and the edit hook. Deterministic: no model involved.

Everything the model writes is checked here before it can reach a pull request,
so the skill's instructions are guidance and this module is the boundary.
"""
import fnmatch
import json
import re
from difflib import SequenceMatcher
from pathlib import PurePosixPath

# Files the model may edit
MANIFESTS = ["Dockerfile", "Dockerfile.*", "*.Dockerfile", "Containerfile",
             "package.json", "requirements*.txt", "pyproject.toml", "go.mod",
             "pom.xml", "build.gradle", "build.gradle.kts"]
# Lockfiles that belong to each manifest; only the scripts regenerate these
LOCKFILES_FOR = {
    "package.json": ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
                     "pnpm-lock.yaml"],
    "pyproject.toml": ["poetry.lock", "uv.lock", "pdm.lock"],
    "go.mod": ["go.sum"],
    "build.gradle": ["gradle.lockfile"],
    "build.gradle.kts": ["gradle.lockfile"],
}
LOCKFILES = sorted({name for names in LOCKFILES_FOR.values() for name in names})
BLOCKED_DIRS = {".git", ".github", ".gitlab", ".circleci", ".claude",
                ".buildkite", "node_modules", "vendor"}
MAX_FILES = 5

IMAGE_PATH = re.compile(r"[a-z0-9][a-z0-9._/-]*@sha256:[a-f0-9]{64}")
REVISION = re.compile(r"[0-9a-f]{40}")
FINDING_ID = re.compile(r"[A-Z][A-Z0-9]*-[A-Za-z0-9._:-]{1,64}")
GITHUB_ORG = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
DEPLOYMENTS = re.compile(r"[A-Za-z0-9._:/;-]{0,2000}")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
ZWSP = "\u200b"  # zero-width space
# Child processes get a fixed PATH, never the inherited one
SAFE_PATH = "/usr/local/bin:/usr/bin:/bin"


class PolicyError(Exception):
    """A change or input that breaks policy. The message is written by us."""


# ---------------------------------------------------------------- inputs

def valid_image_ref(ref, prefix):
    """An image from our registry, pinned by digest, with no surprises."""
    if not prefix.endswith("/") or not ref.startswith(prefix):
        return False
    return bool(IMAGE_PATH.fullmatch(ref[len(prefix):]))


def is_allowed_manifest(path):
    parts = PurePosixPath(path).parts
    if (not parts or PurePosixPath(path).is_absolute() or ".." in parts
            or BLOCKED_DIRS.intersection(parts)):
        return False
    return any(fnmatch.fnmatchcase(parts[-1], p) for p in MANIFESTS)


def is_lockfile(path):
    parts = PurePosixPath(path).parts
    return (bool(parts) and not BLOCKED_DIRS.intersection(parts)
            and parts[-1] in LOCKFILES)


def is_dockerfile(path):
    name = PurePosixPath(path).name
    return fnmatch.fnmatchcase(name, "*Dockerfile*") or name == "Containerfile"


def lockfiles_for(manifest):
    name = PurePosixPath(manifest).name
    return LOCKFILES_FOR.get(name, [])


# ---------------------------------------------------------------- outputs

def clean(text, limit=300):
    """Untrusted text to one inert line of Markdown.

    No links, no mentions, no issue references (so "fixes #12" cannot close an
    issue on merge), no HTML, no tables and no Cloud Build comment commands.
    """
    text = " ".join(str(text).split())[:limit]
    text = re.sub(r"(?i)\b[a-z][a-z0-9+.-]*://\S+", "[link removed]", text)
    text = re.sub(r"(?i)\bwww\.\S+", "[link removed]", text)
    text = re.sub(r"(?i)/gcbrun", "gcbrun", text)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"([\\`*_\[\]()!|~])", r"\\\1", text)
    return text.replace("@", "@" + ZWSP).replace("#", "#" + ZWSP)


# ---------------------------------------------------------------- diff policy

def version_skeleton(line):
    """The line with digests and version numbers masked out."""
    line = DIGEST.sub("sha256:D", line)
    return re.sub(r"\d+(?:\.\d+)*", "V", line)


def _split_image(ref):
    name, _, digest = ref.partition("@")
    tag = ""
    if name.rfind(":") > name.rfind("/"):
        name, tag = name.rsplit(":", 1)
    return name, tag, digest


def _check_from(old, new):
    old_words, new_words = old.split(), new.split()
    if len(old_words) != len(new_words):
        return ["FROM line changed shape"]
    index = next((i for i, w in enumerate(old_words[1:], 1)
                  if not w.startswith("--")), None)
    if index is None or any(o != n for i, (o, n) in
                            enumerate(zip(old_words, new_words)) if i != index):
        return ["only the image reference may change on a FROM line"]
    old_ref, new_ref = old_words[index], new_words[index]
    if not re.fullmatch(r"[A-Za-z0-9._/:@${}-]+", new_ref):
        return [f"unexpected image reference {new_ref!r}"]
    old_name, old_tag, old_digest = _split_image(old_ref)
    new_name, new_tag, new_digest = _split_image(new_ref)
    problems = []
    if old_name != new_name:
        problems.append("the base image repository changed")
    if old_digest and not new_digest:
        problems.append("the digest pin was removed")
    if new_digest and not DIGEST.fullmatch(new_digest):
        problems.append("malformed digest")
    if re.sub(r"\d+", "N", old_tag) != re.sub(r"\d+", "N", new_tag):
        problems.append("the tag variant changed (e.g. -slim, -alpine, distro)")
    old_major = re.match(r"\D*(\d+)", old_tag)
    new_major = re.match(r"\D*(\d+)", new_tag)
    if old_major and new_major and old_major[1] != new_major[1]:
        problems.append("major version upgrade")
    return problems


def _dockerfile_instructions(lines):
    """The instruction (FROM, RUN, ...) that each physical line belongs to."""
    kinds, current, continued = [], "#", False
    for line in lines:
        stripped = line.strip()
        if not continued:
            word = stripped.split(None, 1)[0].upper() if stripped else ""
            current = "#" if not word or word.startswith("#") else word
        kinds.append(current)
        continued = stripped.endswith("\\")
    return kinds


def _compare_lines(before, after, insert_ok=None, line_rule=None):
    """Only version numbers may change on existing lines; nothing is deleted.

    insert_ok(line) decides whether a new line is acceptable (default: never).
    line_rule(index, old, new) returns problems for a changed line, or None to
    fall back to the version-skeleton rule.
    """
    a, b = before.splitlines(), after.splitlines()
    problems = []
    for tag, i1, i2, j1, j2 in SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        pairs = min(i2 - i1, j2 - j1)
        for k in range(pairs):
            old, new = a[i1 + k], b[j1 + k]
            rule = line_rule(i1 + k, old, new) if line_rule else None
            if rule is None:
                rule = ([] if version_skeleton(old) == version_skeleton(new)
                        else [f"line {i1 + k + 1}: only version numbers may change"])
            problems += rule
        if i2 - i1 > pairs:
            problems.append(f"line {i1 + pairs + 1}: lines were removed")
        for line in b[j1 + pairs:j2]:
            if not (insert_ok and insert_ok(line)):
                problems.append(f"added line not allowed: {line.strip()[:80]!r}")
    return problems


def check_dockerfile(before, after):
    kinds = _dockerfile_instructions(before.splitlines())

    def rule(index, old, new):
        kind = kinds[index]
        if kind == "FROM" and old.strip().upper().startswith("FROM"):
            return [f"line {index + 1}: {p}" for p in _check_from(old, new)]
        if kind in ("ADD", "COPY"):
            return [f"line {index + 1}: {kind} lines may not change"]
        return None

    return _compare_lines(before, after, line_rule=rule)


def _normalise_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _inserts(pattern, packages):
    wanted = {_normalise_name(p) for p in packages} | set(packages)

    def ok(line):
        match = re.fullmatch(pattern, line)
        return bool(match) and (match["name"] in wanted
                                or _normalise_name(match["name"]) in wanted)
    return ok


REQUIREMENT_LINE = (r"(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(\[[A-Za-z0-9,._-]+\])?"
                    r"\s*(==|>=|~=)\s*[0-9][A-Za-z0-9.+!*-]*\s*")
GO_REQUIRE_LINE = (r"\s*(require\s+)?(?P<name>[a-z0-9.-]+\.[a-z]{2,}/[A-Za-z0-9._~/-]+)"
                   r"\s+v[0-9][A-Za-z0-9.+-]*(\s*//\s*indirect)?\s*")
DEP_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies",
                "peerDependencies")
VERSION_SPEC = re.compile(r"[\^~<>=\s|]*[0-9][0-9A-Za-z.+\-\s|<>=^~*]*")


def _flatten(value, prefix=()):
    if isinstance(value, dict):
        for key, inner in value.items():
            yield from _flatten(inner, prefix + (key,))
    else:
        yield prefix, value


def _override_target(key):
    key = key.removeprefix("**/")
    if key.startswith("@"):
        scope, _, rest = key.partition("/")
        return scope + "/" + rest.split("@", 1)[0].split("/")[0]
    return key.split("@", 1)[0].split("/")[-1]


def check_package_json(before, after, packages):
    try:
        old, new = json.loads(before), json.loads(after)
    except ValueError:
        return ["not valid JSON"]
    if not isinstance(old, dict) or not isinstance(new, dict):
        return ["not a JSON object"]
    problems = []
    skip = set(DEP_SECTIONS) | {"overrides", "resolutions", "pnpm"}
    if ({k: v for k, v in old.items() if k not in skip}
            != {k: v for k, v in new.items() if k not in skip}):
        problems.append("only dependency versions and overrides may change")
    old_pnpm, new_pnpm = old.get("pnpm") or {}, new.get("pnpm") or {}
    if ({k: v for k, v in old_pnpm.items() if k != "overrides"}
            != {k: v for k, v in new_pnpm.items() if k != "overrides"}):
        problems.append("pnpm settings other than overrides changed")

    for section in DEP_SECTIONS:
        old_deps, new_deps = old.get(section) or {}, new.get(section) or {}
        if set(old_deps) != set(new_deps):
            problems.append(f"{section}: packages were added or removed")
        for name in set(old_deps) & set(new_deps):
            if old_deps[name] != new_deps[name] and not (
                    isinstance(new_deps[name], str)
                    and VERSION_SPEC.fullmatch(new_deps[name])):
                problems.append(f"{section}.{name}: not a plain version range")

    for old_section, new_section, label in (
            (old.get("overrides"), new.get("overrides"), "overrides"),
            (old.get("resolutions"), new.get("resolutions"), "resolutions"),
            (old_pnpm.get("overrides"), new_pnpm.get("overrides"), "pnpm.overrides")):
        old_flat = dict(_flatten(old_section or {}))
        new_flat = dict(_flatten(new_section or {}))
        if set(old_flat) - set(new_flat):
            problems.append(f"{label}: entries were removed")
        for path, value in new_flat.items():
            if old_flat.get(path, object()) == value:
                continue
            if not isinstance(value, str) or not (
                    VERSION_SPEC.fullmatch(value) or re.fullmatch(r"\$[\w@/.-]+", value)):
                problems.append(f"{label}: {'.'.join(path)} is not a plain version")
            if path not in old_flat and _override_target(path[-1]) not in packages:
                problems.append(f"{label}: {'.'.join(path)} is not a reported package")
    return problems


def check_change(path, before, after, packages):
    """Problems with one edited file, or an empty list when it is acceptable."""
    name = PurePosixPath(path).name
    packages = set(packages)
    if is_dockerfile(path):
        return check_dockerfile(before, after)
    if name == "package.json":
        return check_package_json(before, after, packages)
    if fnmatch.fnmatchcase(name, "requirements*.txt"):
        return _compare_lines(before, after, _inserts(REQUIREMENT_LINE, packages))
    if name == "go.mod":
        return _compare_lines(before, after, _inserts(GO_REQUIRE_LINE, packages))
    # pyproject.toml, pom.xml, Gradle: version numbers on existing lines only
    return _compare_lines(before, after)

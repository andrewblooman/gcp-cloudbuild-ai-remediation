"""Rules shared by the scripts and the edit hook. Deterministic: no model involved.

Everything the model writes is checked here before it can reach a pull request,
so the skill's instructions are guidance and this module is the boundary.
"""
import fnmatch
import json
import re
from difflib import SequenceMatcher
from pathlib import PurePosixPath

import base_images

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


# ---------------------------------------------------------------- versions

PRERELEASE = re.compile(
    r"(?i)(?:^|[^a-z])(?:alpha|beta|rc|pre|dev|snapshot|canary|nightly|next)")


def version_key(spec):
    """Comparable tuple for the first version in a spec ("^4.21.2" -> (4, 21, 2)).

    None when there is no version, or it is a pre-release.
    """
    text = str(spec).strip().lstrip("^~=<>!v ")
    token = re.split(r"[\s,|]", text, maxsplit=1)[0]
    if not re.match(r"\d", token) or PRERELEASE.search(token):
        return None
    return tuple(int(n) for n in re.findall(r"\d+", token))


def _major(key, zero_minor=True):
    """Semver major. For 0.x the minor is breaking (npm, pip, Maven), except in
    Go, where v0 modules move by minor and a new major changes the module path."""
    return key[:2] if zero_minor and key[0] == 0 else key[:1]


def version_change_problem(old, new, where, zero_minor=True):
    """None if old -> new stays in the same major and does not go backwards."""
    old_key, new_key = version_key(old), version_key(new)
    if old_key is None or new_key is None:
        return f"{where}: {str(new)[:60]!r} is not a comparable release version"
    if _major(old_key, zero_minor) != _major(new_key, zero_minor):
        return f"{where}: major version change ({old} to {new})"
    if new_key < old_key:
        return f"{where}: version downgrade ({old} to {new})"
    return None


def satisfies(version, fixed):
    """Whether version reaches the scanner's fixed version.

    Trivy can list one fixed version per release line ("3.0.15, 3.1.7"); compare
    against the line the new version is on.
    """
    have = version_key(version)
    options = [k for k in (version_key(f) for f in re.split(r"[,|]", str(fixed))) if k]
    if not have or not options:
        return False
    pool = ([o for o in options if o[:2] == have[:2]]
            or [o for o in options if o[:1] == have[:1]] or options)
    return have >= min(pool)


def normalise_name(name):
    return re.sub(r"[-_.]+", "-", str(name)).lower()


def installed_versions(findings):
    """{normalised package name: {installed versions}} from the report."""
    out = {}
    for f in findings:
        out.setdefault(normalise_name(f["package"]), set()).add(f.get("installed", ""))
    return out


def _installed(packages):
    if isinstance(packages, dict):
        return {normalise_name(k): {v for v in vs if v} for k, vs in packages.items()}
    return {normalise_name(p): set() for p in packages}


def _changed_version(name, old, new, installed, where, zero_minor=True):
    """An existing pin or range moved: reported package, same major, not older."""
    if normalise_name(name) not in installed:
        return [f"{where}: {name} is not a reported package"]
    problem = version_change_problem(old, new, where, zero_minor)
    return [problem] if problem else []


def _new_pin(name, version, installed, where, zero_minor=True):
    """A new pin or override: reported package, same major as installed, not older."""
    versions = installed.get(normalise_name(name))
    if versions is None:
        return [f"{where}: {name} is not a reported package"]
    if not versions:
        return [f"{where}: installed version of {name} is unknown"]
    for old in sorted(versions):
        problem = version_change_problem(old, version, where, zero_minor)
        if problem:
            return [problem]
    return []


def _with(line, match, group, value):
    """line with one regex group replaced, to prove nothing else changed."""
    return line[:match.start(group)] + value + line[match.end(group):]


# ---------------------------------------------------------------- diff policy
#
# Each file type says exactly which part of a line may change. Anything not
# covered by a rule (USER, EXPOSE, chmod modes, ports, URLs, comments) is
# rejected, rather than allowed because only a number moved.

def _compare_lines(before, after, line_rule, insert_rule=None):
    """Lines change only as line_rule allows; nothing is removed.

    line_rule(index, old, new) and insert_rule(line) return a list of problems.
    """
    a, b = before.splitlines(), after.splitlines()
    problems = []
    for tag, i1, i2, j1, j2 in SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        pairs = min(i2 - i1, j2 - j1)
        for k in range(pairs):
            problems += line_rule(i1 + k, a[i1 + k], b[j1 + k])
        if i2 - i1 > pairs:
            problems.append(f"line {i1 + pairs + 1}: lines were removed")
        for line in b[j1 + pairs:j2]:
            problems += (insert_rule(line) if insert_rule
                         else [f"added line not allowed: {line.strip()[:80]!r}"])
    return problems


# A dotted version (1.2, 3.0.11); bare integers such as ports, modes or UIDs are not
DOTTED = re.compile(r"(?<![\d.])\d+(?:\.\d+)+(?!\d)")


def _dotted_line(index, old, new):
    """pyproject.toml, pom.xml, Gradle: dotted version numbers only, forwards."""
    where = f"line {index + 1}"
    if DOTTED.sub("V", old) != DOTTED.sub("V", new):
        return [f"{where}: only version numbers may change"]
    if "://" in old:
        return [f"{where}: lines with URLs may not change"]
    problems = []
    for o, n in zip(DOTTED.findall(old), DOTTED.findall(new)):
        if o != n:
            problem = version_change_problem(o, n, where)
            if problem:
                problems.append(problem)
    return problems


# --- Dockerfiles

PIN = re.compile(r"(?P<name>[a-z0-9][a-z0-9+._-]*)(?P<op>==?)(?P<version>[0-9][A-Za-z0-9.+~:-]*)")
IMAGE_CHARS = re.compile(r"[A-Za-z0-9._/:@-]+")
ARG_LINE = re.compile(r"(?P<lead>\s*ARG\s+)(?P<name>\w+)=(?P<q>[\"']?)"
                      r"(?P<value>[^\"'\s]*)(?P=q)\s*", re.IGNORECASE)


def _split_image(ref):
    name, _, digest = ref.partition("@")
    tag = ""
    if name.rfind(":") > name.rfind("/"):
        name, tag = name.rsplit(":", 1)
    return name, tag, digest


def _check_image(old_ref, new_ref, candidates):
    """A base image may move only to a registry-verified newer patch of its tag."""
    if old_ref == new_ref:
        return []
    if "$" in old_ref or not IMAGE_CHARS.fullmatch(old_ref):
        return ["an image built from ARGs changes where the ARG is set"]
    if not IMAGE_CHARS.fullmatch(new_ref):
        return [f"unexpected image reference {new_ref[:120]!r}"]
    old_name, old_tag, old_digest = _split_image(old_ref)
    new_name, new_tag, new_digest = _split_image(new_ref)
    problems = []
    if old_name != new_name:
        problems.append("the base image repository changed")
    if old_digest and not new_digest:
        problems.append("the digest pin was removed")
    if new_digest and not DIGEST.fullmatch(new_digest):
        problems.append("malformed digest")
    if old_tag != new_tag and base_images.newer_patch_tags(old_tag, [new_tag]) != [new_tag]:
        problems.append("not a newer patch in the same tag series "
                        "(major, runtime minor, variant or distro changed)")
    allowed = {(c.get("tag", ""), c.get("digest", "")) for c in candidates.get(old_ref, [])}
    if (new_tag, new_digest) not in allowed:
        problems.append("not a registry-verified candidate tag and digest")
    return problems


def _check_from(old, new, candidates):
    old_words, new_words = old.split(), new.split()
    if len(old_words) != len(new_words):
        return ["FROM line changed shape"]
    index = next((i for i, w in enumerate(old_words[1:], 1)
                  if not w.startswith("--")), None)
    if index is None or any(o != n for i, (o, n) in
                            enumerate(zip(old_words, new_words)) if i != index):
        return ["only the image reference may change on a FROM line"]
    if old.replace(old_words[index], new_words[index], 1) != new:
        return ["only the image reference may change on a FROM line"]
    return _check_image(old_words[index], new_words[index], candidates)


def _check_arg(old, new, candidates):
    mo, mn = ARG_LINE.fullmatch(old), ARG_LINE.fullmatch(new)
    if not (mo and mn) or mo["name"] != mn["name"] or _with(old, mo, "value", mn["value"]) != new:
        return ["only the value of an ARG may change"]
    if not re.search(r"[/:@]", mo["value"]):
        return ["only ARGs that hold an image reference may change"]
    return _check_image(mo["value"], mn["value"], candidates)


def _check_run(old, new, installed, where):
    """On RUN lines, only the version in an existing name=version pin may change."""
    old_parts, new_parts = re.split(r"(\s+)", old), re.split(r"(\s+)", new)
    if len(old_parts) != len(new_parts):
        return [f"{where}: RUN line changed shape"]
    problems = []
    for o, n in zip(old_parts, new_parts):
        if o == n:
            continue
        mo, mn = PIN.fullmatch(o), PIN.fullmatch(n)
        if not (mo and mn) or mo["name"] != mn["name"] or mo["op"] != mn["op"]:
            return [f"{where}: only pinned package versions may change on RUN lines"]
        problems += _changed_version(mo["name"], mo["version"], mn["version"], installed, where)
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


def check_dockerfile(before, after, installed=None, candidates=None):
    installed, candidates = installed or {}, candidates or {}
    kinds = _dockerfile_instructions(before.splitlines())

    def rule(index, old, new):
        where, kind = f"line {index + 1}", kinds[index]
        first = old.strip().upper()
        if kind == "FROM" and first.startswith("FROM"):
            return [f"{where}: {p}" for p in _check_from(old, new, candidates)]
        if kind == "ARG" and first.startswith("ARG"):
            return [f"{where}: {p}" for p in _check_arg(old, new, candidates)]
        if kind == "RUN":
            return _check_run(old, new, installed, where)
        label = "comment or blank" if kind == "#" else kind
        return [f"{where}: {label} lines may not change"]

    return _compare_lines(before, after, rule)


# --- requirements.txt and go.mod

REQUIREMENT = re.compile(r"(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<extras>\[[A-Za-z0-9,._-]+\])?"
                         r"\s*(?P<op>==|>=|~=)\s*(?P<version>[0-9][A-Za-z0-9.+!-]*)"
                         r"\s*(?:#.*)?")
GO_REQUIRE = re.compile(r"\s*(?P<require>require\s+)?"
                        r"(?P<name>[a-z0-9.-]+\.[a-z]{2,}/[A-Za-z0-9._~/-]+)"
                        r"\s+(?P<version>v[0-9][A-Za-z0-9.+-]*)(?:\s*//\s*indirect)?\s*")


def _structured(pattern, installed, insert_ok, zero_minor=True):
    """Line rules for one-entry-per-line manifests: only the version moves."""
    def rule(index, old, new):
        where = f"line {index + 1}"
        mo, mn = pattern.fullmatch(old), pattern.fullmatch(new)
        if not (mo and mn) or _with(old, mo, "version", mn["version"]) != new:
            return [f"{where}: only the version of an existing entry may change"]
        return _changed_version(mo["name"], mo["version"], mn["version"],
                                installed, where, zero_minor)

    def insert(line):
        match = pattern.fullmatch(line)
        if not match or not insert_ok(match):
            return [f"added line not allowed: {line.strip()[:80]!r}"]
        return _new_pin(match["name"], match["version"], installed, "added line", zero_minor)

    return rule, insert


# --- package.json

DEP_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies",
                "peerDependencies")
NPM_VERSION = re.compile(r"(?P<op>[\^~]?)(?P<version>\d+\.\d+\.\d+)")
NPM_REFERENCE = re.compile(r"\$[\w@/.-]+")
_MISSING = object()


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


def _npm_change(where, name, old, new, installed):
    mo = NPM_VERSION.fullmatch(old) if isinstance(old, str) else None
    mn = NPM_VERSION.fullmatch(new) if isinstance(new, str) else None
    if not mn:
        return [f"{where}: not a plain version range"]
    if not mo or mo["op"] != mn["op"]:
        return [f"{where}: the range style must stay the same"]
    return _changed_version(name, mo["version"], mn["version"], installed, where)


def check_package_json(before, after, installed):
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
        for name in sorted(set(old_deps) & set(new_deps)):
            if old_deps[name] != new_deps[name]:
                problems += _npm_change(f"{section}.{name}", name, old_deps[name],
                                        new_deps[name], installed)

    for old_section, new_section, label in (
            (old.get("overrides"), new.get("overrides"), "overrides"),
            (old.get("resolutions"), new.get("resolutions"), "resolutions"),
            (old_pnpm.get("overrides"), new_pnpm.get("overrides"), "pnpm.overrides")):
        old_flat = dict(_flatten(old_section or {}))
        new_flat = dict(_flatten(new_section or {}))
        if set(old_flat) - set(new_flat):
            problems.append(f"{label}: entries were removed")
        for path, value in new_flat.items():
            old_value = old_flat.get(path, _MISSING)
            if old_value == value:
                continue
            where, target = f"{label}: {'.'.join(path)}", _override_target(path[-1])
            if isinstance(value, str) and NPM_REFERENCE.fullmatch(value):
                if normalise_name(target) not in installed:
                    problems.append(f"{where}: {target} is not a reported package")
            elif old_value is _MISSING:
                match = NPM_VERSION.fullmatch(value) if isinstance(value, str) else None
                problems += (_new_pin(target, match["version"], installed, where) if match
                             else [f"{where}: not a plain version"])
            else:
                problems += _npm_change(where, target, old_value, value, installed)
    return problems


def check_change(path, before, after, packages, base_image_entries=()):
    """Problems with one edited file, or an empty list when it is acceptable.

    packages: {name: {installed versions}} from the report (a plain set of
    names is accepted, but then no new pins or overrides can be verified).
    base_image_entries: context["base_images"], the registry-verified candidates.
    """
    name = PurePosixPath(path).name
    installed = _installed(packages)
    if is_dockerfile(path):
        candidates = {e["ref"]: e.get("candidates") or []
                      for e in base_image_entries if e.get("file") == path}
        return check_dockerfile(before, after, installed, candidates)
    if name == "package.json":
        return check_package_json(before, after, installed)
    if fnmatch.fnmatchcase(name, "requirements*.txt"):
        rule, insert = _structured(REQUIREMENT, installed,
                                   lambda m: m["op"] == "==" and not m["extras"])
        return _compare_lines(before, after, rule, insert)
    if name == "go.mod":
        rule, insert = _structured(GO_REQUIRE, installed, lambda m: bool(m["require"]),
                                   zero_minor=False)
        return _compare_lines(before, after, rule, insert)
    # pyproject.toml, pom.xml, Gradle: dotted version numbers on existing lines only
    return _compare_lines(before, after, _dotted_line)

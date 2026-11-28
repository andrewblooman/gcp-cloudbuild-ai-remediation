"""Look up newer patch tags for each base image, so the model never guesses one.

Claude has no network access. Without this, "move to a newer patch of the same
base image" can only end as "outstanding". The script asks the registry instead
and hands the model a short list of real tags (and digests, if the Dockerfile
pins by digest).
"""
import json
import re
import urllib.error
import urllib.parse
import urllib.request

TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
VERSION = re.compile(r"\d+(?:\.\d+)*")
# Registry host[:port] and repository path, per the OCI distribution spec.
# Anything else (#, ?, @, backslash, spaces, uppercase) could change where urllib sends
# the request while a suffix check on the raw string still passes.
_LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
REGISTRY = re.compile(rf"{_LABEL}(?:\.{_LABEL})*(?::\d{{1,5}})?")
_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
REPOSITORY = re.compile(rf"{_COMPONENT}(?:/{_COMPONENT})*")
MANIFEST_TYPES = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json"])
MAX_IMAGES = 10


def _logical_lines(text):
    line = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not line and stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            line += stripped[:-1] + " "
            continue
        yield line + stripped
        line = ""
    if line:
        yield line


def _expand(word, args):
    return re.sub(r"\$\{?(\w+)\}?", lambda m: args.get(m[1], m[0]), word)


def from_images(dockerfiles):
    """[{file, ref}] for every external FROM image (not stages, not scratch)."""
    images = []
    for path, text in dockerfiles.items():
        args, stages = {}, set()
        for line in _logical_lines(text):
            words = line.split()
            if not words:
                continue
            op = words[0].upper()
            if op == "ARG" and len(words) > 1 and "=" in words[1]:
                key, value = words[1].split("=", 1)
                args.setdefault(key, value.strip("\"'"))
            elif op == "FROM":
                rest = [w for w in words[1:] if not w.startswith("--")]
                if not rest:
                    continue
                ref = _expand(rest[0], args)
                if ref.lower() not in stages and ref != "scratch" and "$" not in ref:
                    images.append({"file": path, "ref": ref})
                if len(rest) >= 3 and rest[1].upper() == "AS":
                    stages.add(rest[2].lower())
    return images[:MAX_IMAGES]


def parse_ref(ref):
    name, _, digest = ref.partition("@")
    tag = ""
    if name.rfind(":") > name.rfind("/"):
        name, tag = name.rsplit(":", 1)
    first = name.split("/", 1)[0]
    if "/" in name and ("." in first or ":" in first or first == "localhost"):
        registry, repository = first, name.split("/", 1)[1]
    else:
        registry = "docker.io"
        repository = name if "/" in name else f"library/{name}"
    return registry, repository, tag or "latest", digest


def _split_version(tag):
    match = VERSION.search(tag)
    if not match:
        return None
    return tag[:match.start()], [int(n) for n in match[0].split(".")], tag[match.end():]


def newer_patch_tags(tag, tags):
    """Same prefix and suffix, same version except a higher last component.

    `3.12.1-slim` -> `3.12.4-slim`; a date tag such as `bookworm-20240101` ->
    a later date. A tag without a patch component (`3.12-slim`, `22-slim`,
    `latest`) is floating: a rebuild picks up fixes, so no candidates.
    """
    parts = _split_version(tag)
    if not parts:
        return []
    prefix, numbers, suffix = parts
    is_date = len(numbers) == 1 and numbers[0] >= 19000101
    if len(numbers) < 3 and not is_date:
        return []
    found = []
    for candidate in tags:
        other = _split_version(candidate) if TAG.fullmatch(candidate) else None
        if (other and other[0] == prefix and other[2] == suffix
                and len(other[1]) == len(numbers)
                and other[1][:-1] == numbers[:-1] and other[1] > numbers):
            found.append((other[1], candidate))
    return [t for _, t in sorted(found)][-10:]


def is_floating(tag):
    parts = _split_version(tag)
    if not parts:
        return True
    numbers = parts[1]
    return len(numbers) < 3 and not (len(numbers) == 1 and numbers[0] >= 19000101)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib keeps the Authorization header across redirects, even to another
    host, so a registry could bounce our token elsewhere. Refuse redirects."""

    def redirect_request(self, *args, **kwargs):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def valid_registry(registry, repository):
    return bool(REGISTRY.fullmatch(registry) and REPOSITORY.fullmatch(repository))


def is_google_registry(registry):
    """True only for hosts that get our GCP token: gcr.io, *.gcr.io and
    *-docker.pkg.dev. The host is validated first, then decided on the hostname
    as urllib parses it, so "evil.example#.pkg.dev" cannot pass a suffix check
    while the request goes to evil.example. A port means not Google."""
    if not REGISTRY.fullmatch(registry) or ":" in registry:
        return False
    host = urllib.parse.urlsplit(f"https://{registry}/").hostname
    if host != registry:
        return False
    return host == "gcr.io" or host.endswith(".gcr.io") or host.endswith("-docker.pkg.dev")


def _get(url, headers, method="GET"):
    headers = {"User-Agent": "cve-remediation-bot", **headers}
    request = urllib.request.Request(url, headers=headers, method=method)
    with _OPENER.open(request, timeout=30) as response:
        return response.headers, response.read()


def _anonymous_token(challenge):
    fields = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
    query = urllib.parse.urlencode({k: v for k, v in fields.items()
                                    if k in ("service", "scope")})
    _, body = _get(f"{fields['realm']}?{query}", {})
    data = json.loads(body)
    return data.get("token") or data.get("access_token")


class Registry:
    """Minimal OCI distribution client: tags and digests, read only."""

    def __init__(self, registry, repository, gcp_token):
        if not valid_registry(registry, repository):
            raise ValueError("Unexpected registry or repository")
        self.base = f"https://{registry}/v2/{repository}"
        self.headers = {}
        if is_google_registry(registry):
            self.headers["Authorization"] = f"Bearer {gcp_token()}"

    def _call(self, path, extra=None, method="GET"):
        headers = {**self.headers, **(extra or {})}
        try:
            return _get(self.base + path, headers, method)
        except urllib.error.HTTPError as err:
            challenge = err.headers.get("WWW-Authenticate", "")
            if err.code != 401 or not challenge.startswith("Bearer"):
                raise
            self.headers["Authorization"] = f"Bearer {_anonymous_token(challenge)}"
            return _get(self.base + path, {**self.headers, **(extra or {})}, method)

    def tags(self):
        _, body = self._call("/tags/list?n=10000")
        return json.loads(body).get("tags") or []

    def digest(self, tag):
        if not TAG.fullmatch(tag):
            return ""
        headers, _ = self._call(f"/manifests/{tag}", {"Accept": MANIFEST_TYPES}, "HEAD")
        value = headers.get("Docker-Content-Digest", "")
        return value if re.fullmatch(r"sha256:[a-f0-9]{64}", value) else ""


def _docker_hub_tags(repository, tag):
    """Docker Hub has thousands of tags; its API can filter by name and gives digests."""
    if not REPOSITORY.fullmatch(repository):
        raise ValueError("Unexpected repository")
    namespace, name = repository.split("/", 1)
    parts = _split_version(tag)
    name_filter = ""
    if parts and len(parts[1]) > 1:  # "3.12." narrows python's tags to that series
        name_filter = parts[0] + ".".join(str(n) for n in parts[1][:-1]) + "."
    query = urllib.parse.urlencode({"page_size": 100, "name": name_filter})
    url = f"https://hub.docker.com/v2/namespaces/{namespace}/repositories/{name}/tags?{query}"
    results = {}
    for _ in range(5):
        _, body = _get(url, {})
        data = json.loads(body)
        for item in data.get("results") or []:
            results[item.get("name", "")] = item.get("digest") or ""
        url = data.get("next")
        if not url or not url.startswith("https://hub.docker.com/"):
            break
    return results


def candidates(dockerfiles, gcp_token):
    """What the model may use for each FROM line. Lookup errors are reported, not raised."""
    found = []
    for image in from_images(dockerfiles):
        registry, repository, tag, digest = parse_ref(image["ref"])
        entry = {"file": image["file"], "ref": image["ref"],
                 "pinned_by_digest": bool(digest), "floating_tag": is_floating(tag),
                 "candidates": []}
        if not entry["floating_tag"]:
            try:
                if registry == "docker.io":
                    hub = _docker_hub_tags(repository, tag)
                    newer = newer_patch_tags(tag, hub)
                    entry["candidates"] = [{"tag": t, "digest": hub[t] if digest else ""}
                                           for t in newer]
                else:
                    client = Registry(registry, repository, gcp_token)
                    newer = newer_patch_tags(tag, client.tags())
                    picked = newer[-3:] if digest else newer  # digests cost a call each
                    entry["candidates"] = [
                        {"tag": t, "digest": client.digest(t) if digest else ""}
                        for t in picked]
            except (OSError, ValueError, KeyError) as err:
                entry["lookup_error"] = type(err).__name__
        found.append(entry)
    return found

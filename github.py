"""GitHub App tokens and the few API calls the job makes.

Commits are created through the GraphQL API rather than `git push`, so GitHub
signs them as the App (they show as Verified) and no Git credentials are needed
after the clone.
"""
import base64
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.github.com"
READ = {"contents": "read", "pull_requests": "read"}
WRITE = {"contents": "write", "pull_requests": "write"}
BRANCH = re.compile(r"security/[a-z0-9][a-z0-9-]{0,62}")

COMMIT = """mutation($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) { commit { oid url } } }"""


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=")


def _request(method, url, token, body=None, ok404=False):
    data = None if body is None else json.dumps(body).encode()
    headers = {"Authorization": f"Bearer {token}",
               "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28",
               "User-Agent": "cve-remediation-bot"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            raw = response.read()
    except urllib.error.HTTPError as err:
        if ok404 and err.code == 404:
            return None
        path = urllib.parse.urlsplit(url).path
        raise RuntimeError(f"GitHub {method} {path} failed: HTTP {err.code}") from None
    return json.loads(raw) if raw else {}


def app_jwt(app_id, private_key):
    """Sign a 9-minute App JWT. The key goes to openssl through a pipe, never a file."""
    now = int(time.time())
    claims = {"iat": now - 60, "exp": now + 540, "iss": str(app_id)}
    unsigned = (_b64(b'{"alg":"RS256","typ":"JWT"}') + b"." +
                _b64(json.dumps(claims).encode()))
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, private_key.encode())  # a few KB: fits the pipe buffer
        os.close(write_fd)
        write_fd = -1
        signature = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", f"/dev/fd/{read_fd}"],
            input=unsigned, capture_output=True, check=True,
            pass_fds=(read_fd,)).stdout
    finally:
        os.close(read_fd)
        if write_fd != -1:
            os.close(write_fd)
    return (unsigned + b"." + _b64(signature)).decode()


def installation_token(app_id, installation_id, private_key, repo_name, permissions):
    """A one-hour token for one repository with only the permissions asked for."""
    return _request(
        "POST", f"{API}/app/installations/{installation_id}/access_tokens",
        app_jwt(app_id, private_key),
        {"repositories": [repo_name], "permissions": permissions})["token"]


class Repo:
    def __init__(self, full_name, token):
        self.full_name, self.token = full_name, token

    def call(self, method, path, body=None, ok404=False):
        return _request(method, f"{API}/repos/{self.full_name}{path}",
                        self.token, body, ok404)

    def default_branch(self):
        return self.call("GET", "")["default_branch"]

    def open_pull_request(self, branch):
        owner = self.full_name.split("/")[0]
        head = urllib.parse.quote(f"{owner}:{branch}", safe="")
        pulls = self.call("GET", f"/pulls?state=open&head={head}")
        return pulls[0]["html_url"] if pulls else ""

    def reset_branch(self, branch, sha):
        """Point the bot's branch at the base commit, creating it if needed.

        A branch left behind by a closed PR or a failed run is reused, rather
        than blocking every later run for this ticket.
        """
        if not BRANCH.fullmatch(branch):
            raise ValueError(f"Unexpected branch name {branch!r}")
        if self.call("GET", f"/git/ref/heads/{branch}", ok404=True):
            self.call("PATCH", f"/git/refs/heads/{branch}", {"sha": sha, "force": True})
        else:
            self.call("POST", "/git/refs", {"ref": f"refs/heads/{branch}", "sha": sha})

    def commit(self, branch, parent, headline, files):
        """One signed commit with the given file contents on top of parent."""
        additions = [{"path": path, "contents": base64.b64encode(content).decode()}
                     for path, content in sorted(files.items())]
        response = _request("POST", f"{API}/graphql", self.token, {
            "query": COMMIT,
            "variables": {"input": {
                "branch": {"repositoryNameWithOwner": self.full_name,
                           "branchName": branch},
                "expectedHeadOid": parent,
                "message": {"headline": headline},
                "fileChanges": {"additions": additions}}}})
        if response.get("errors"):
            raise RuntimeError("GitHub createCommitOnBranch failed")
        return response["data"]["createCommitOnBranch"]["commit"]["oid"]

    def create_pull_request(self, branch, base, title, body):
        return self.call("POST", "/pulls", {"title": title, "head": branch,
                                            "base": base, "body": body})["html_url"]

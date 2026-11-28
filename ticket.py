"""Step 1: find or create a Linear ticket from a fixed template."""
import datetime
import hashlib
import json
import urllib.request
from pathlib import Path
from string import Template

from policy import clean

TEMPLATE = Path(__file__).parent / "templates" / "ticket.md"

FIND = """query($filter: IssueFilter) {
  issues(filter: $filter, first: 1) { nodes { id identifier url } } }"""
CREATE = """mutation($input: IssueCreateInput!) {
  issueCreate(input: $input) { success issue { id identifier url } } }"""
UPLOAD = """mutation($contentType: String!, $filename: String!, $size: Int!) {
  fileUpload(contentType: $contentType, filename: $filename, size: $size) {
    success uploadFile { uploadUrl assetUrl headers { key value } } } }"""
COMMENTS = """query($id: String!) {
  issue(id: $id) { comments { nodes { body } } } }"""
COMMENT = """mutation($input: CommentCreateInput!) {
  commentCreate(input: $input) { success } }"""


def title_for(context):
    """Same repo and findings always give the same title."""
    pairs = sorted({f"{f['id']}:{f['package']}" for f in context["findings"]})
    digest = hashlib.sha256("\n".join(pairs).encode()).hexdigest()[:8]
    count = len({f["id"] for f in context["findings"]})
    return f"[CVE] {context['repo']}: {count} critical with a fix ({digest})"


def due_date(enrichment, days, kev_days, today=None):
    today = today or datetime.date.today()
    urgent = any(e["kev"] for e in enrichment.values())
    return (today + datetime.timedelta(days=kev_days if urgent else days)).isoformat()


class Linear:
    def __init__(self, api_key, team_id):
        self.api_key, self.team_id = api_key, team_id

    def query(self, query, variables):
        request = urllib.request.Request(
            "https://api.linear.app/graphql",
            data=json.dumps({"query": query, "variables": variables}).encode(),
            headers={"Content-Type": "application/json",
                     "Authorization": self.api_key})
        with urllib.request.urlopen(request, timeout=60) as response:
            body = json.load(response)
        if body.get("errors"):
            raise RuntimeError("Linear API returned errors")
        return body["data"]

    def upload(self, filename, content):
        data = self.query(UPLOAD, {"contentType": "application/json",
                                   "filename": filename, "size": len(content)})
        target = data["fileUpload"]["uploadFile"]
        headers = {"Content-Type": "application/json",
                   "Cache-Control": "public, max-age=31536000"}
        headers.update({h["key"]: h["value"] for h in target["headers"]})
        request = urllib.request.Request(
            target["uploadUrl"], data=content, headers=headers, method="PUT")
        urllib.request.urlopen(request, timeout=60).close()
        return target["assetUrl"]

    def open_ticket(self, context, report, extra):
        """extra: enrichment, deployments, owners, due_days, kev_due_days."""
        title = title_for(context)
        found = self.query(FIND, {"filter": {
            "team": {"id": {"eq": self.team_id}},
            "title": {"eq": title},
            "state": {"type": {"nin": ["completed", "canceled"]}}}})
        if found["issues"]["nodes"]:
            return found["issues"]["nodes"][0]
        asset = self.upload("trivy.json", json.dumps(report, indent=2).encode())
        enrichment = extra["enrichment"]
        rows = []
        for f in context["findings"]:
            info = enrichment.get(f["id"], {})
            epss = "" if info.get("epss") is None else f"{info['epss']:.1%}"
            rows.append("| " + " | ".join(
                [f["id"], clean(f["package"], 80), clean(f["installed"], 60),
                 clean(f["fixed"], 60), clean(f["target"], 80),
                 "**Yes**" if info.get("kev") else "No", epss]) + " |")
        due = due_date(enrichment, extra["due_days"], extra["kev_due_days"])
        description = Template(TEMPLATE.read_text()).substitute(
            repo=context["repo"],
            revision=clean(context["revision"], 40),
            image=context["image"],
            deployments=", ".join(f"`{d}`" for d in extra["deployments"])
            or "Not known (scanned on push)",
            owners=", ".join(f"`{o}`" for o in extra["owners"]) or "None in CODEOWNERS",
            due=due,
            kev_count=sum(1 for e in enrichment.values() if e["kev"]),
            rows="\n".join(rows),
            report_url=asset)
        data = self.query(CREATE, {"input": {
            "teamId": self.team_id, "title": title, "description": description,
            "priority": 1, "dueDate": due}})
        return data["issueCreate"]["issue"]

    def comment_once(self, issue, body):
        nodes = self.query(COMMENTS, {"id": issue["id"]})["issue"]["comments"]["nodes"]
        if all(n["body"].strip() != body.strip() for n in nodes):
            self.query(COMMENT, {"input": {"issueId": issue["id"], "body": body}})

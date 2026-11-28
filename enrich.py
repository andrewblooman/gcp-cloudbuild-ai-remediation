"""Best-effort context for the ticket: CISA KEV and FIRST EPSS. Never blocks a run."""
import json
import sys
import urllib.parse
import urllib.request

KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
EPSS_URL = "https://api.first.org/data/v1/epss?cve="


def _get_json(url):
    request = urllib.request.Request(url, headers={"User-Agent": "cve-remediation-bot"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def enrich(ids):
    """{id: {"kev": bool, "epss": float | None}} for each finding id."""
    out = {i: {"kev": False, "epss": None} for i in ids}
    cves = sorted(i for i in ids if i.startswith("CVE-"))
    if not cves:
        return out
    try:
        kev = {v.get("cveID") for v in _get_json(KEV_URL).get("vulnerabilities") or []}
        for cve in cves:
            out[cve]["kev"] = cve in kev
    except (OSError, ValueError) as err:
        print(f"KEV lookup skipped: {type(err).__name__}", file=sys.stderr)
    try:
        for start in range(0, len(cves), 50):
            chunk = ",".join(cves[start:start + 50])
            for row in _get_json(EPSS_URL + urllib.parse.quote(chunk, safe=",")).get("data") or []:
                if row.get("cve") in out:
                    out[row["cve"]]["epss"] = float(row["epss"])
    except (OSError, ValueError, KeyError) as err:
        print(f"EPSS lookup skipped: {type(err).__name__}", file=sys.stderr)
    return out

#!/usr/bin/env python3
"""Cloudflare DNS for door, standard library only (plus `dig` for import-compare).

The API token is read from the environment variable CLOUDFLARE_API_TOKEN and never printed.
API reference: https://developers.cloudflare.com/api/

Commands:
  zones                                  zones the token can see
  add-zone NAME --account ID             add a zone (full setup, free plan)
  records ZONE [--json]                  DNS records of a zone
  set-record ZONE TYPE NAME CONTENT      create, or update in place (idempotent)
  delete-record ZONE TYPE NAME [CONTENT] delete matching records
  nameservers ZONE                       Cloudflare's name servers for the zone, and its status
  import-compare ZONE --from-ns NS       compare common records at the old name server with Cloudflare

NAME may be "@" for the apex, a name relative to the zone ("www"), or a full name.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.cloudflare.com/client/v4"
USER_AGENT = "door-ops/1 (+https://github.com/derekbreden/door)"
PROXIABLE = {"A", "AAAA", "CNAME"}
WITH_PRIORITY = {"MX", "URI"}

COMMON_NAMES = [
    "@", "www", "mail", "smtp", "imap", "pop", "webmail", "autodiscover", "autoconfig",
    "ftp", "api", "app", "blog", "shop", "store", "cdn", "status", "docs", "m", "dev", "staging",
    "_dmarc", "_domainkey", "default._domainkey", "google._domainkey", "selector1._domainkey",
    "selector2._domainkey", "k1._domainkey", "k2._domainkey", "s1._domainkey", "s2._domainkey",
    "dkim._domainkey", "mail._domainkey", "protonmail._domainkey", "protonmail2._domainkey",
    "protonmail3._domainkey", "fm1._domainkey", "fm2._domainkey", "fm3._domainkey",
    "_atproto", "_github-pages-challenge", "_acme-challenge", "_mta-sts", "mta-sts", "_smtp._tls",
    "_autodiscover._tcp", "_submission._tcp", "_submissions._tcp", "_imap._tcp", "_imaps._tcp",
    "_caldavs._tcp", "_carddavs._tcp", "_sip._tls", "_sipfederationtls._tcp", "lyncdiscover", "sip",
    "enterpriseregistration", "enterpriseenrollment", "email", "links", "click", "track", "em",
]
COMMON_TYPES = ["CNAME", "A", "AAAA", "MX", "TXT", "CAA", "SRV"]


class ApiError(Exception):
    pass


def token() -> str:
    value = os.environ.get("CLOUDFLARE_API_TOKEN", "").strip()
    if not value:
        raise SystemExit("cloudflare: set CLOUDFLARE_API_TOKEN in the environment")
    return value


def call(method: str, path: str, body=None, query=None):
    url = API + path
    if query:
        url += "?" + urllib.parse.urlencode(query)
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, method=method)
    request.add_header("Authorization", "Bearer " + token())
    request.add_header("User-Agent", USER_AGENT)
    request.add_header("Accept", "application/json")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            reply = json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        raw = error.read()
        try:
            reply = json.loads(raw)
        except ValueError:
            raise ApiError(f"{method} {path} -> HTTP {error.code}") from None
    except urllib.error.URLError as error:
        raise ApiError(f"{method} {path} -> {error.reason}") from None
    if not reply.get("success", False):
        errors = "; ".join(f"{e.get('code')}: {e.get('message')}" for e in reply.get("errors", []))
        raise ApiError(f"{method} {path} -> {errors or 'failed'}")
    return reply


def get_all(path: str, query=None, per_page=100):
    """Every page of a list endpoint; follows a cursor when the endpoint gives one."""
    items, page, cursor = [], 1, None
    while True:
        q = dict(query or {}, per_page=per_page)
        if cursor:
            q["cursor"] = cursor
        else:
            q["page"] = page
        reply = call("GET", path, query=q)
        result = reply.get("result") or []
        items.extend(result)
        info = reply.get("result_info") or {}
        if not result:
            return items
        if info.get("cursor"):
            cursor = info["cursor"]
            continue
        total_pages = info.get("total_pages")
        if cursor or not total_pages or page >= total_pages:
            return items
        page += 1


def zone_by_name(name: str):
    zones = get_all("/zones", {"name": name.rstrip(".").lower()})
    zone = next((z for z in zones if z.get("name") == name.rstrip(".").lower()), None)
    if zone is None:
        raise SystemExit(f"cloudflare: no zone named {name} visible to this token")
    return zone


def full_name(zone: str, name: str) -> str:
    name = name.rstrip(".").lower()
    if name in ("@", "", zone):
        return zone
    if name.endswith("." + zone):
        return name
    return f"{name}.{zone}"


def records_of(zone_id: str, query=None):
    return get_all(f"/zones/{zone_id}/dns_records", query, per_page=1000)


def table(rows, headers):
    widths = [max(len(str(x)) for x in col) for col in zip(headers, *rows)]
    for row in [headers, *rows]:
        print("  ".join(str(x).ljust(w) for x, w in zip(row, widths)).rstrip())


def ttl_text(ttl) -> str:
    return "auto" if ttl == 1 else str(ttl)


def cmd_zones(args):
    rows = [[z["name"], z["id"], z.get("status", ""), (z.get("plan") or {}).get("name", ""),
             (z.get("account") or {}).get("name", "")] for z in get_all("/zones")]
    table(rows, ["zone", "id", "status", "plan", "account"])


def cmd_add_zone(args):
    # New zones start on the Free plan. The current API schema has no jump_start field (record
    # scanning is not done on create), so it is not sent.
    body = {"name": args.name.rstrip(".").lower(), "account": {"id": args.account}, "type": "full"}
    zone = call("POST", "/zones", body)["result"]
    print(f"zone {zone['name']} added (id {zone['id']}, status {zone.get('status')}, "
          f"plan {(zone.get('plan') or {}).get('name', '?')})")
    print("set these name servers at the registrar:")
    for ns in zone.get("name_servers", []):
        print(f"  {ns}")


def simplify(record):
    out = {k: record.get(k) for k in ("id", "type", "name", "content", "ttl", "proxied")}
    if record.get("priority") is not None:
        out["priority"] = record["priority"]
    return out


def cmd_records(args):
    zone = zone_by_name(args.zone)
    records = sorted(records_of(zone["id"]), key=lambda r: (r["name"], r["type"], r.get("content", "")))
    if args.json:
        print(json.dumps([simplify(r) for r in records], indent=2))
        return
    rows = [[r["type"], r["name"], ttl_text(r.get("ttl")), "yes" if r.get("proxied") else "",
             "" if r.get("priority") is None else r["priority"], r.get("content", "")] for r in records]
    table(rows, ["type", "name", "ttl", "proxied", "prio", "content"])


def cmd_set_record(args):
    zone = zone_by_name(args.zone)
    rtype = args.type.upper()
    name = full_name(zone["name"], args.name)
    proxied = args.proxied == "true"
    if proxied and rtype not in PROXIABLE:
        raise SystemExit(f"cloudflare: {rtype} records cannot be proxied")
    if rtype in WITH_PRIORITY and args.priority is None:
        raise SystemExit(f"cloudflare: {rtype} needs --priority")
    body = {"type": rtype, "name": name, "content": args.content, "ttl": args.ttl}
    if rtype in PROXIABLE:
        body["proxied"] = proxied
    if args.priority is not None:
        body["priority"] = args.priority

    existing = records_of(zone["id"], {"type": rtype, "name.exact": name})
    same = [r for r in existing if r.get("content") == args.content]
    if same:
        target = same[0]
    elif len(existing) == 1 and not args.add:
        target = existing[0]
    elif existing and not args.add:
        raise SystemExit(f"cloudflare: {len(existing)} {rtype} records exist for {name}; "
                         "pass --add to add another, or delete-record first")
    else:
        target = None

    if target is None:
        created = call("POST", f"/zones/{zone['id']}/dns_records", body)["result"]
        print(f"created {rtype} {name} -> {created.get('content')} (ttl {ttl_text(created.get('ttl'))})")
        return
    unchanged = (target.get("content") == args.content and target.get("ttl") == args.ttl
                 and (rtype not in PROXIABLE or bool(target.get("proxied")) == proxied)
                 and (args.priority is None or target.get("priority") == args.priority))
    if unchanged:
        print(f"unchanged {rtype} {name} -> {args.content}")
        return
    updated = call("PATCH", f"/zones/{zone['id']}/dns_records/{target['id']}", body)["result"]
    print(f"updated {rtype} {name}: {target.get('content')} -> {updated.get('content')} "
          f"(ttl {ttl_text(updated.get('ttl'))})")


def cmd_delete_record(args):
    zone = zone_by_name(args.zone)
    rtype = args.type.upper()
    name = full_name(zone["name"], args.name)
    existing = records_of(zone["id"], {"type": rtype, "name.exact": name})
    if args.content is not None:
        existing = [r for r in existing if r.get("content") == args.content]
    if not existing:
        print(f"no {rtype} record for {name}" + (f" with content {args.content}" if args.content else ""))
        return
    for r in existing:
        call("DELETE", f"/zones/{zone['id']}/dns_records/{r['id']}")
        print(f"deleted {rtype} {name} -> {r.get('content')}")


def cmd_nameservers(args):
    zone = zone_by_name(args.zone)
    print(f"zone {zone['name']}: status {zone.get('status')}")
    print("cloudflare name servers:")
    for ns in zone.get("name_servers", []):
        print(f"  {ns}")
    if zone.get("original_name_servers"):
        print("name servers before cloudflare:")
        for ns in zone["original_name_servers"]:
            print(f"  {ns}")


def normalize(rtype: str, value: str) -> str:
    """One comparable string for a record's data, from dig output or Cloudflare content."""
    value = value.strip()
    if rtype == "TXT":
        # dig splits long TXT data into quoted chunks; Cloudflare may store it quoted or not.
        if value.startswith('"'):
            parts, current, quoted, escape = [], "", False, False
            for ch in value:
                if escape:
                    current += ch
                    escape = False
                elif ch == "\\":
                    escape = True
                elif ch == '"':
                    if quoted:
                        parts.append(current)
                        current = ""
                    quoted = not quoted
                elif quoted:
                    current += ch
            value = "".join(parts)
        return value
    if rtype == "CAA":
        return " ".join(value.replace('"', "").split()).lower()
    return " ".join(part.rstrip(".") for part in value.split()).strip().lower()


def cloudflare_value(record) -> str:
    rtype = record["type"]
    content = record.get("content", "")
    if rtype == "MX":
        return normalize("MX", f"{record.get('priority', '')} {content}")
    if rtype == "SRV":
        data = record.get("data") or {}
        if data:
            return normalize("SRV", f"{data.get('priority')} {data.get('weight')} {data.get('port')} {data.get('target')}")
        return normalize("SRV", f"{record.get('priority', '')} {content}")
    return normalize(rtype, content)


def dig(ns: str, name: str, rtype: str):
    """Answer records of exactly this name and type at the given server; None if dig failed."""
    result = subprocess.run(
        ["dig", f"@{ns}", name, rtype, "+norecurse", "+noall", "+answer", "+time=3", "+tries=2"],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        return None
    values = []
    for line in result.stdout.splitlines():
        fields = line.split(None, 4)
        if len(fields) == 5 and fields[0].rstrip(".").lower() == name and fields[3] == rtype:
            values.append(normalize(rtype, fields[4]))
    return sorted(values)


def cmd_import_compare(args):
    if not shutil.which("dig"):
        raise SystemExit("cloudflare: import-compare needs `dig` on PATH")
    zone = zone_by_name(args.zone)
    zname = zone["name"]
    cf = {}
    for r in records_of(zone["id"]):
        cf.setdefault((r["name"].lower(), r["type"]), []).append(cloudflare_value(r))
    names = [full_name(zname, n) for n in COMMON_NAMES + args.name]
    names = list(dict.fromkeys(names))

    report = {"missing": [], "different": [], "same": [], "failed": []}
    for name in names:
        for rtype in COMMON_TYPES:
            old = dig(args.from_ns, name, rtype)
            if old is None:
                report["failed"].append((rtype, name, "dig failed", ""))
                continue
            if not old:
                continue
            new = sorted(cf.get((name, rtype), []))
            if not new:
                report["missing"].append((rtype, name, " | ".join(old), ""))
            elif new != old:
                report["different"].append((rtype, name, " | ".join(old), " | ".join(new)))
            else:
                report["same"].append((rtype, name, " | ".join(old), ""))
            if rtype == "CNAME":
                break  # a CNAME name has no other data

    if args.json:
        print(json.dumps({k: [dict(zip(("type", "name", "old", "cloudflare"), row)) for row in v]
                          for k, v in report.items()}, indent=2))
    else:
        print(f"{zname}: {len(names)} names x {len(COMMON_TYPES)} types checked at {args.from_ns}")
        for kind, headers in (("missing", ["type", "name", "at old server"]),
                              ("different", ["type", "name", "at old server", "in cloudflare"]),
                              ("same", ["type", "name", "value"]),
                              ("failed", ["type", "name", "error"])):
            rows = report[kind]
            print(f"\n{kind}: {len(rows)}")
            if rows:
                table([list(row[: len(headers)]) for row in rows], headers)
    return 1 if report["missing"] or report["different"] else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("zones", help="list zones")
    p.set_defaults(func=cmd_zones)

    p = sub.add_parser("add-zone", help="add a zone on the free plan")
    p.add_argument("name")
    p.add_argument("--account", required=True, help="Cloudflare account id")
    p.set_defaults(func=cmd_add_zone)

    p = sub.add_parser("records", help="list DNS records")
    p.add_argument("zone")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_records)

    p = sub.add_parser("set-record", help="create or update a record in place")
    p.add_argument("zone")
    p.add_argument("type")
    p.add_argument("name")
    p.add_argument("content")
    p.add_argument("--ttl", type=int, default=1, help="seconds, or 1 for automatic (default)")
    p.add_argument("--proxied", choices=["true", "false"], default="false")
    p.add_argument("--priority", type=int, help="required for MX")
    p.add_argument("--add", action="store_true",
                   help="add alongside existing records of this type and name instead of replacing")
    p.set_defaults(func=cmd_set_record)

    p = sub.add_parser("delete-record", help="delete records of a type and name (optionally content)")
    p.add_argument("zone")
    p.add_argument("type")
    p.add_argument("name")
    p.add_argument("content", nargs="?")
    p.set_defaults(func=cmd_delete_record)

    p = sub.add_parser("nameservers", help="show the zone's name servers")
    p.add_argument("zone")
    p.set_defaults(func=cmd_nameservers)

    p = sub.add_parser("import-compare", help="compare the old name server's records with Cloudflare")
    p.add_argument("zone")
    p.add_argument("--from-ns", required=True, help="old authoritative name server, e.g. ns1.example.net")
    p.add_argument("--name", action="append", default=[], help="extra name to check (repeatable)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_import_compare)

    args = parser.parse_args()
    try:
        return args.func(args) or 0
    except ApiError as error:
        print(f"cloudflare: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

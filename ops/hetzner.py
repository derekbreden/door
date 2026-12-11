#!/usr/bin/env python3
"""Hetzner Cloud for door machines, standard library only.

The API token is read from the environment variable HCLOUD_TOKEN and never printed.
API reference: https://docs.hetzner.cloud/

Commands:
  server-types [--location ash]     type, cores, memory, disk, monthly price, architecture
  locations                         location names and cities
  ensure-ssh-key NAME PUBKEY_FILE   upload a public key unless one with that name exists
  ensure-firewall NAME              TCP 22/80/443 and UDP 443 in from anywhere (IPv4 and IPv6)
  create-server NAME --type T --location L --ssh-key K [--ssh-key K2] --firewall F --user-data FILE
  list                              servers with status and addresses
  delete-server NAME --yes          delete a server
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.hetzner.cloud/v1"
USER_AGENT = "door-ops/1 (+https://github.com/derekbreden/door)"
ANYWHERE = ["0.0.0.0/0", "::/0"]
FIREWALL_RULES = [
    {"description": "ssh", "direction": "in", "protocol": "tcp", "port": "22", "source_ips": ANYWHERE},
    {"description": "http", "direction": "in", "protocol": "tcp", "port": "80", "source_ips": ANYWHERE},
    {"description": "https", "direction": "in", "protocol": "tcp", "port": "443", "source_ips": ANYWHERE},
    {"description": "http3", "direction": "in", "protocol": "udp", "port": "443", "source_ips": ANYWHERE},
]


class ApiError(Exception):
    pass


def token() -> str:
    value = os.environ.get("HCLOUD_TOKEN", "").strip()
    if not value:
        raise SystemExit("hetzner: set HCLOUD_TOKEN in the environment")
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
            raw = response.read()
    except urllib.error.HTTPError as error:
        raw = error.read()
        try:
            detail = json.loads(raw).get("error", {})
            message = f"{detail.get('code')}: {detail.get('message')}"
        except (ValueError, AttributeError):
            message = raw[:200].decode("utf-8", "replace")
        raise ApiError(f"{method} {path} -> HTTP {error.code} {message}") from None
    except urllib.error.URLError as error:
        raise ApiError(f"{method} {path} -> {error.reason}") from None
    return json.loads(raw) if raw else {}


def get_all(path: str, key: str, query=None):
    """Every page of a list endpoint."""
    items, page = [], 1
    while True:
        q = dict(query or {}, page=page, per_page=50)
        reply = call("GET", path, query=q)
        items.extend(reply.get(key, []))
        next_page = reply.get("meta", {}).get("pagination", {}).get("next_page")
        if not next_page:
            return items
        page = next_page


def find_one(path: str, key: str, name: str):
    found = get_all(path, key, {"name": name})
    return next((item for item in found if item.get("name") == name), None)


def wait_for_action(action, timeout=300):
    if not action:
        return
    deadline = time.monotonic() + timeout
    while action.get("status") == "running" and time.monotonic() < deadline:
        time.sleep(2)
        action = call("GET", f"/actions/{action['id']}")["action"]
    if action.get("status") == "error":
        error = action.get("error") or {}
        raise ApiError(f"action {action.get('command')} failed: {error.get('message')}")


def table(rows, headers):
    widths = [max(len(str(x)) for x in col) for col in zip(headers, *rows)]
    for row in [headers, *rows]:
        print("  ".join(str(x).ljust(w) for x, w in zip(row, widths)).rstrip())


def money(value) -> str:
    try:
        return f"{float(value):.2f}"
    except (TypeError, ValueError):
        return "?"


def cmd_server_types(args):
    rows = []
    for t in get_all("/server_types", "server_types"):
        price = None
        if args.location:
            price = next((p for p in t.get("prices", []) if p.get("location") == args.location), None)
            if price is None:
                continue
            here = next((loc for loc in t.get("locations", []) if loc.get("name") == args.location), {})
            if here.get("available") is False or here.get("deprecation"):
                continue
        else:
            if t.get("deprecation") or not t.get("prices"):
                continue
            price = min(t["prices"], key=lambda p: float(p["price_monthly"]["gross"]))
        monthly = price.get("price_monthly", {}) if price else {}
        rows.append([
            t["name"],
            int(t["cores"]),
            f"{t['memory']:g} GB",
            f"{t['disk']:g} GB",
            money(monthly.get("net")),
            money(monthly.get("gross")),
            price.get("location", "") if price else "",
            t.get("architecture", ""),
            t.get("cpu_type", ""),
        ])
    rows.sort(key=lambda r: (float(r[5]) if r[5] != "?" else 1e9, r[0]))
    table(rows, ["type", "cores", "memory", "disk", "EUR/mo net", "EUR/mo gross", "location", "arch", "cpu"])


def cmd_locations(args):
    rows = [
        [loc["name"], loc.get("city", ""), loc.get("country", ""), loc.get("network_zone", ""), loc.get("description", "")]
        for loc in get_all("/locations", "locations")
    ]
    table(rows, ["name", "city", "country", "zone", "description"])


def cmd_ensure_ssh_key(args):
    with open(args.pubkey_file, encoding="utf-8") as f:
        public_key = f.read().strip()
    if not public_key.startswith(("ssh-", "ecdsa-", "sk-")):
        raise SystemExit(f"hetzner: {args.pubkey_file} does not look like an SSH public key")
    existing = find_one("/ssh_keys", "ssh_keys", args.name)
    if existing:
        same = existing.get("public_key", "").split()[:2] == public_key.split()[:2]
        print(f"ssh key {args.name} exists (id {existing['id']}, {existing.get('fingerprint')})"
              + ("" if same else "; WARNING: it holds a different key"))
        return
    created = call("POST", "/ssh_keys", {"name": args.name, "public_key": public_key})["ssh_key"]
    print(f"ssh key {args.name} created (id {created['id']}, {created.get('fingerprint')})")


def cmd_ensure_firewall(args):
    existing = find_one("/firewalls", "firewalls", args.name)
    if existing is None:
        reply = call("POST", "/firewalls", {"name": args.name, "rules": FIREWALL_RULES})
        for action in reply.get("actions", []):
            wait_for_action(action)
        print(f"firewall {args.name} created (id {reply['firewall']['id']})")
        return
    reply = call("POST", f"/firewalls/{existing['id']}/actions/set_rules", {"rules": FIREWALL_RULES})
    for action in reply.get("actions", []):
        wait_for_action(action)
    print(f"firewall {args.name} exists (id {existing['id']}); rules set")


def addresses(server):
    net = server.get("public_net") or {}
    ipv4 = (net.get("ipv4") or {}).get("ip", "-")
    ipv6 = (net.get("ipv6") or {}).get("ip", "-")
    return ipv4, ipv6


def cmd_create_server(args):
    if find_one("/servers", "servers", args.name):
        raise SystemExit(f"hetzner: a server named {args.name} already exists; not creating another")
    with open(args.user_data, encoding="utf-8") as f:
        user_data = f.read()
    if len(user_data.encode()) > 32 * 1024:
        raise SystemExit("hetzner: user data is over the 32 KiB limit")
    firewall = find_one("/firewalls", "firewalls", args.firewall)
    if firewall is None:
        raise SystemExit(f"hetzner: no firewall named {args.firewall}; run ensure-firewall first")
    for key in args.ssh_key:
        if find_one("/ssh_keys", "ssh_keys", key) is None:
            raise SystemExit(f"hetzner: no ssh key named {key}; run ensure-ssh-key first")
    body = {
        "name": args.name,
        "server_type": args.type,
        "location": args.location,
        "image": args.image,
        "ssh_keys": args.ssh_key,
        "firewalls": [{"firewall": firewall["id"]}],
        "user_data": user_data,
        "public_net": {"enable_ipv4": True, "enable_ipv6": True},
        "labels": {"role": "door"},
        "start_after_create": True,
    }
    reply = call("POST", "/servers", body)
    server = reply["server"]
    ipv4, ipv6 = addresses(server)
    # The reply may carry root_password; with an SSH key it is null, and it is never printed.
    print(f"id    {server['id']}")
    print(f"name  {server['name']}")
    print(f"ipv4  {ipv4}")
    print(f"ipv6  {ipv6}")
    wait_for_action(reply.get("action"))
    print("status: created; cloud-init continues on the machine for a few minutes")


def cmd_list(args):
    rows = []
    for s in get_all("/servers", "servers"):
        ipv4, ipv6 = addresses(s)
        rows.append([s["name"], s["id"], s.get("status", ""), (s.get("server_type") or {}).get("name", ""),
                     ((s.get("datacenter") or {}).get("location") or {}).get("name", "")
                     or (s.get("location") or {}).get("name", ""),
                     ipv4, ipv6, s.get("created", "")])
    table(rows, ["name", "id", "status", "type", "location", "ipv4", "ipv6", "created"])


def cmd_delete_server(args):
    if not args.yes:
        raise SystemExit("hetzner: deleting a server cannot be undone; add --yes to confirm")
    server = find_one("/servers", "servers", args.name)
    if server is None:
        raise SystemExit(f"hetzner: no server named {args.name}")
    reply = call("DELETE", f"/servers/{server['id']}")
    wait_for_action(reply.get("action"))
    print(f"deleted server {args.name} (id {server['id']})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("server-types", help="list server types with prices")
    p.add_argument("--location", help="only types sold there, priced there (e.g. ash)")
    p.set_defaults(func=cmd_server_types)

    p = sub.add_parser("locations", help="list locations")
    p.set_defaults(func=cmd_locations)

    p = sub.add_parser("ensure-ssh-key", help="upload an SSH public key if missing")
    p.add_argument("name")
    p.add_argument("pubkey_file")
    p.set_defaults(func=cmd_ensure_ssh_key)

    p = sub.add_parser("ensure-firewall", help="create or reset the door firewall")
    p.add_argument("name")
    p.set_defaults(func=cmd_ensure_firewall)

    p = sub.add_parser("create-server", help="create a server (refuses if the name exists)")
    p.add_argument("name")
    p.add_argument("--type", required=True, help="server type, e.g. cpx11")
    p.add_argument("--location", required=True, help="location name, e.g. ash")
    p.add_argument("--image", default="ubuntu-24.04")
    p.add_argument(
        "--ssh-key",
        required=True,
        action="append",
        help="name of an SSH key in the project; repeat for several",
    )
    p.add_argument("--firewall", required=True, help="name of a firewall in the project")
    p.add_argument("--user-data", required=True, help="cloud-init file from render-cloud-init.py")
    p.set_defaults(func=cmd_create_server)

    p = sub.add_parser("list", help="list servers")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("delete-server", help="delete a server")
    p.add_argument("name")
    p.add_argument("--yes", action="store_true", help="confirm the deletion")
    p.set_defaults(func=cmd_delete_server)

    args = parser.parse_args()
    try:
        args.func(args)
    except ApiError as error:
        print(f"hetzner: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Fill deploy/cloud-init.yaml for one machine and write it with mode 0600.

Plain values come from the command line. Secret values come only from the environment: each
--secret NAME copies the environment variable NAME into /etc/door/secrets.env. Nothing secret
is printed; the summary shows secret names and lengths only.

Example:
  DOOR_SECRET=... DOOR_R2_TOKEN=... ops/render-cloud-init.py \\
      --hostname ash --reboot-time 03:30 --door-toml ash.toml \\
      --secret DOOR_SECRET --secret DOOR_R2_TOKEN --out /tmp/ash-user-data.yaml
"""

import argparse
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEPLOY = ROOT / "deploy"

# Hetzner refuses user data over 32 KiB.
USER_DATA_LIMIT = 32 * 1024

PLACEHOLDER = re.compile(r"\{\{([A-Z0-9_]+)\}\}")
HOSTNAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
ASSET = re.compile(r"^[A-Za-z0-9_.-]+$")
TIME = re.compile(r"^([01][0-9]|2[0-3]):[0-5][0-9]$")
ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def env_line(name: str, value: str) -> str:
    """One systemd EnvironmentFile line. Inside single quotes systemd takes every character
    literally (no escapes, no $ expansion), so the only value that cannot be written is one
    holding a single quote; main() refuses those."""
    return f"{name}='{value}'"


def fill(template: str, values: dict) -> str:
    """Replace placeholders. A placeholder alone on its line takes a multi-line value, every
    line indented like the placeholder (how YAML block scalars need it)."""
    out = []
    for line in template.splitlines():
        stripped = line.strip()
        match = PLACEHOLDER.fullmatch(stripped)
        if match and "\n" in values.get(match.group(1), ""):
            indent = line[: len(line) - len(line.lstrip())]
            for body_line in values[match.group(1)].rstrip("\n").split("\n"):
                out.append(indent + body_line if body_line else "")
            continue

        def single(m):
            key = m.group(1)
            if key not in values:
                raise SystemExit(f"render-cloud-init: no value for {{{{{key}}}}}")
            value = values[key]
            if "\n" in value.rstrip("\n"):
                raise SystemExit(f"render-cloud-init: {{{{{key}}}}} must stand alone on its line")
            return value.rstrip("\n")

        out.append(PLACEHOLDER.sub(single, line))
    return "\n".join(out) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--hostname", required=True, help="machine name, e.g. ash")
    parser.add_argument(
        "--reboot-time",
        required=True,
        help="HH:MM (UTC) for unattended-upgrades reboots; give each machine a different hour",
    )
    parser.add_argument(
        "--door-toml", required=True, type=Path, help="file to install as /etc/door/door.toml"
    )
    parser.add_argument(
        "--secret",
        action="append",
        default=[],
        metavar="NAME",
        help="environment variable to copy into /etc/door/secrets.env (repeatable)",
    )
    parser.add_argument("--repo", default="derekbreden/door")
    parser.add_argument("--asset", default="door-x86_64-unknown-linux-gnu")
    parser.add_argument("--template", type=Path, default=DEPLOY / "cloud-init.yaml")
    parser.add_argument("--out", required=True, type=Path, help="where to write the user data")
    args = parser.parse_args()

    checks = [
        (HOSTNAME, args.hostname, "--hostname"),
        (TIME, args.reboot_time, "--reboot-time"),
        (REPO, args.repo, "--repo"),
        (ASSET, args.asset, "--asset"),
    ]
    for pattern, value, flag in checks:
        if not pattern.match(value):
            parser.error(f"{flag} {value!r} is not valid")

    secret_lines = []
    lengths = []
    for name in args.secret:
        if not ENV_NAME.match(name):
            parser.error(f"--secret {name!r} is not an environment variable name")
        value = os.environ.get(name)
        if not value:
            parser.error(f"environment variable {name} is not set or empty")
        if any(c in value for c in "\r\n\0'"):
            parser.error(f"environment variable {name} contains a line break, NUL or single quote")
        secret_lines.append(env_line(name, value))
        lengths.append(f"{name} ({len(value)} chars)")

    def read(path: Path) -> str:
        return path.read_text(encoding="utf-8")

    values = {
        "HOSTNAME": args.hostname,
        "REBOOT_TIME": args.reboot_time,
        "REPO": args.repo,
        "ASSET": args.asset,
        "DOOR_TOML": read(args.door_toml),
        "SECRETS_ENV": "# Written at first boot from the operator's environment.\n"
        + "".join(line + "\n" for line in secret_lines),
        "DOOR_SERVICE": read(DEPLOY / "door.service"),
        "DOOR_UPDATE_SERVICE": read(DEPLOY / "door-update.service"),
        "DOOR_UPDATE_TIMER": read(DEPLOY / "door-update.timer"),
        "DOOR_BOOTSTRAP": read(DEPLOY / "door-bootstrap.sh"),
    }
    rendered = fill(read(args.template), values)
    leftover = PLACEHOLDER.findall(rendered)
    if leftover:
        raise SystemExit(f"render-cloud-init: unfilled placeholders: {sorted(set(leftover))}")
    size = len(rendered.encode("utf-8"))
    if size > USER_DATA_LIMIT:
        raise SystemExit(f"render-cloud-init: {size} bytes is over Hetzner's 32 KiB user data limit")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(rendered)

    print(f"wrote {args.out} ({size} bytes, mode 0600)")
    print(f"hostname {args.hostname}, reboots at {args.reboot_time}, release from {args.repo}")
    print("secrets: " + (", ".join(lengths) if lengths else "none"))
    return 0


if __name__ == "__main__":
    sys.exit(main())

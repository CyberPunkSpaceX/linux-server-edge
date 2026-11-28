#!/usr/bin/env python3
"""Runs the Salt master and keeps it in line with the portal.

* Starts ``salt-master`` and exits if it dies (Swarm restarts the container).
* Accepts exactly the minion keys the portal lists in ``<data>/salt/minions.json``
  (one per enrolled server, id ``usm-<server id>``) and removes any others,
  so there is no open auto-accept for strangers.
* When a server's settings change (its pillar hash), pushes ``state.apply usm``
  to that box right away. The boxes also run a highstate at start and every
  30 minutes, so an offline box catches up later.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

DATA = Path(os.environ.get("USM_DATA_DIR", "/usm"))
PKI = Path("/etc/salt/pki/master")
ID_RE = re.compile(r"^usm-\d+$")
KEY_DIRS = ("minions", "minions_pre", "minions_rejected", "minions_denied")


def log(msg: str) -> None:
    print(f"[saltloop] {msg}", flush=True)


def wanted() -> dict:
    try:
        data = json.loads((DATA / "salt" / "minions.json").read_text())
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in (data.get("minions") or {}).items() if ID_RE.match(k)}


def sync_keys(minions: dict) -> list[str]:
    """Make the accepted keys match; returns the ids whose key is new or changed."""
    changed = []
    accepted = PKI / "minions"
    for d in KEY_DIRS:
        (PKI / d).mkdir(parents=True, exist_ok=True)
    for mid, info in minions.items():
        path = accepted / mid
        if not path.exists() or path.read_text() != info["pub"]:
            path.write_text(info["pub"])
            os.chmod(path, 0o644)
            changed.append(mid)
            log(f"accepted key for {mid}")
        for d in KEY_DIRS[1:]:
            (PKI / d / mid).unlink(missing_ok=True)
    for d in KEY_DIRS:
        for path in (PKI / d).iterdir():
            if d == "minions" and path.name in minions:
                continue
            path.unlink(missing_ok=True)
            log(f"removed {d}/{path.name}")
    return changed


def push(ids: list[str]) -> None:
    if ids:
        subprocess.run(["salt", "--async", "-L", ",".join(ids), "state.apply", "usm"], capture_output=True)
        log(f"pushed state to {', '.join(ids)}")


def main() -> int:
    master = subprocess.Popen(["salt-master", "-l", os.environ.get("SALT_LOG_LEVEL", "warning")])
    pushed: dict[str, str] = {}
    time.sleep(5)
    while master.poll() is None:
        minions = wanted()
        new = sync_keys(minions)
        due = [m for m, info in minions.items() if pushed.get(m) != info["hash"] and m not in new]
        push(due)
        pushed = {m: info["hash"] for m, info in minions.items()}
        time.sleep(5)
    log(f"salt-master exited with {master.returncode}")
    return 1


if __name__ == "__main__":
    sys.exit(main())

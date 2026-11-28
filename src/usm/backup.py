"""Nightly backup: the database and the hub key, to ``USM_BACKUP_DIR``.

Runs as its own small service (``usm-backup``) next to the portal. Each night at
``USM_BACKUP_AT`` (default 02:30, container time zone ``TZ``) it writes
``usm-<date>.db`` (a consistent SQLite copy, made with SQLite's backup API, so
the portal can keep running) and ``hub-<date>.tar`` (the hub's private key and
status), both mode 600, and keeps the newest ``USM_BACKUP_KEEP`` (default 14) of each.
Losing the hub key means re-enrolling every box, so it is backed up too.
"""

from __future__ import annotations

import logging
import os
import sqlite3
import sys
import tarfile
import time
from datetime import datetime, timedelta
from pathlib import Path

log = logging.getLogger("usm.backup")


def backup_once(data: Path, hub: Path, out: Path, keep: int, stamp: str | None = None) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    stamp = stamp or datetime.now().strftime("%Y-%m-%d")
    db_out = out / f"usm-{stamp}.db"
    src = sqlite3.connect(f"file:{data / 'usm.db'}?mode=ro", uri=True)
    dst = sqlite3.connect(db_out)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    os.chmod(db_out, 0o600)
    made = [db_out]
    if hub.exists():
        tar_out = out / f"hub-{stamp}.tar"
        with tarfile.open(tar_out, "w") as tar:
            for name in ("private_key", "public_key"):
                if (hub / name).exists():
                    tar.add(hub / name, arcname=name)
        os.chmod(tar_out, 0o600)
        made.append(tar_out)
    for prefix in ("usm-", "hub-"):
        old = sorted(out.glob(f"{prefix}*"))[:-keep] if keep > 0 else []
        for path in old:
            path.unlink()
    return made


def _next_run(at: str) -> float:
    hour, minute = (int(x) for x in at.split(":"))
    now = datetime.now()
    when = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if when <= now:
        when += timedelta(days=1)
    return when.timestamp()


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stdout)
    data = Path(os.environ.get("USM_DATA_DIR", "/data"))
    hub = Path(os.environ.get("USM_HUB_DIR", "/hub"))
    out = Path(os.environ.get("USM_BACKUP_DIR", "/backups"))
    keep = int(os.environ.get("USM_BACKUP_KEEP", "14"))
    at = os.environ.get("USM_BACKUP_AT", "02:30")
    if "--now" in sys.argv:
        log.info("backed up: %s", ", ".join(str(p) for p in backup_once(data, hub, out, keep)))
        return 0
    while True:
        time.sleep(max(1, _next_run(at) - time.time()))
        try:
            log.info("backed up: %s", ", ".join(str(p) for p in backup_once(data, hub, out, keep)))
        except (OSError, sqlite3.Error) as exc:
            log.error("backup failed: %s", exc)


if __name__ == "__main__":
    sys.exit(main())

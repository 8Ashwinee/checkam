"""Back up everything CheckAm keeps: the case database, the compressed archive of old checks, the signing key and the analyst memory.

    python api/scripts/backup_data.py                 writes backups/checkam-YYYYMMDD-HHMM.zip
    python api/scripts/backup_data.py D:\\safe\\place 14   writes there and keeps the 14 newest backups

The data is the project's long-term asset, so a copy lives somewhere other than the server. With PostgreSQL (CHECKAM_DATABASE_URL), the
database itself is backed up by the cloud service (for example RDS automatic backups); this script then saves the files around it.
Copy the zip to a second place: another disk, object storage (Huawei Cloud OBS) or a private cloud drive."""
import os
import sqlite3
import sys
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path

sys.path.insert(0, "api")
from checkam import config  # noqa: E402

target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("backups")
keep = int(sys.argv[2]) if len(sys.argv) > 2 else 30
target.mkdir(parents=True, exist_ok=True)
name = target / f"checkam-{datetime.now().strftime('%Y%m%d-%H%M')}.zip"

with zipfile.ZipFile(name, "w", zipfile.ZIP_DEFLATED) as z:
    if not config.DATABASE_URL and config.DB_PATH.exists():
        # the SQLite backup call copies a consistent snapshot even while the service is writing
        with tempfile.TemporaryDirectory() as tmp:
            snap = Path(tmp) / "checkam.db"
            src, dst = sqlite3.connect(config.DB_PATH), sqlite3.connect(snap)
            src.backup(dst)
            src.close()
            dst.close()
            z.write(snap, "checkam.db")
    for folder, label in ((config.ARCHIVE_DIR, "archive"), (config.DATA_DIR / "hmem", "hmem")):
        if folder.exists():
            for f in folder.rglob("*"):
                if f.is_file():
                    z.write(f, f"{label}/{f.relative_to(folder)}")
    for key in ("signing_key", "world.json"):  # the key that signs answers, and the campaign graph
        f = config.DATA_DIR / key
        if f.exists():
            z.write(f, key)

from checkam import storage  # noqa: E402

cloud = storage.cloud_store()
if cloud:
    cloud.put_file(f"backups/{name.name}", name)  # a second place that is not this machine: for example Huawei Cloud OBS
    print(f"copied to {cloud.where}")
backups = sorted(target.glob("checkam-*.zip"))
for old in backups[:-keep]:
    old.unlink()
print(f"wrote {name} ({name.stat().st_size / 1024:.0f} KB); {min(len(backups), keep)} backups kept")

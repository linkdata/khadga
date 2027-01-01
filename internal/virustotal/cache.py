"""Private, per-user cache. Called only by the supervisor with isolated Python."""
import os
import sqlite3
import stat
import sys

os.umask(0o077)
home, budget = sys.argv[1:]
digest = bytes.fromhex(sys.stdin.buffer.readline().strip().decode("ascii"))
report = sys.stdin.buffer.read(4097)

def private(path, kind, mask):
    info = os.lstat(path)
    if (not kind(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & mask or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1)):
        raise ValueError("unsafe cache path")

os.chdir(home)
for directory, mask in ((".cache", 0o022), ("khadga", 0o077)):
    if not os.path.lexists(directory):
        if not report:
            sys.exit(0)
        os.makedirs(directory, mode=0o700, exist_ok=True)
    private(directory, stat.S_ISDIR, mask)
    os.chdir(directory)

path = "virustotal.sqlite3"
for name in (path, path + "-journal", path + "-wal", path + "-shm"):
    if os.path.lexists(name):
        private(name, stat.S_ISREG, 0o077)
if not report and not os.path.exists(path):
    sys.exit(0)

db = sqlite3.connect(path)
db.execute("PRAGMA trusted_schema = OFF")
db.execute("PRAGMA page_size = 4096")
db.execute("PRAGMA auto_vacuum = FULL")
pages = int(budget) // db.execute("PRAGMA page_size").fetchone()[0]
with db:
    db.execute("BEGIN IMMEDIATE")
    db.execute("CREATE TABLE IF NOT EXISTS reports (sha256 BLOB UNIQUE, report BLOB NOT NULL)")
    if not report:
        row = db.execute("SELECT substr(report,1,4097) FROM reports WHERE sha256=?", (digest,)).fetchone()
        if row:
            report = row[0]
    if report:
        # A new rowid moves a hit or replacement to the most recent end.
        db.execute("INSERT OR REPLACE INTO reports VALUES (?, ?)", (digest, report))
    # FULL auto-vacuum returns the free pages to the OS at commit.
    while True:
        used = db.execute("PRAGMA page_count").fetchone()[0] - db.execute("PRAGMA freelist_count").fetchone()[0]
        if used <= pages:
            break
        removed = db.execute("DELETE FROM reports WHERE rowid IN (SELECT rowid FROM reports ORDER BY rowid LIMIT ?)",
                             (max(1, used - pages),))
        if not removed.rowcount:
            raise ValueError("cache limit too small")
db.close()
sys.stdout.buffer.write(report)

#!/bin/bash
# Back up the run (cron runs it nightly at 4:00): the log positions, then a
# consistent copy of the database (SQLite's backup API, safe while the
# service writes), then the files the reports need. Positions are copied
# first, so the database copy is at least as new: restoring both and
# starting the service reads entries again rather than skipping any (only
# the live measurements since the backup are lost).
#
# The copy goes to ~/ctwarden-run/backup (the one before to backup.old),
# and to CTWARDEN_BACKUP_DEST if set: that is what survives the disk dying.
set -u
. "$(dirname "$0")/common.sh"
load_settings || exit 0
cd "$RUN_DIR" || exit 1

rm -rf backup.new && mkdir -p backup.new/state
cp state/*.json backup.new/state/ 2>/dev/null
if ! "$CTWARDEN_VENV/bin/python" -I - <<'PY'
import os, sqlite3
path = os.environ["CTWARDEN_DATABASE_URL"].split(":///", 1)[1]
src, dst = sqlite3.connect(path, timeout=60), sqlite3.connect("backup.new/ctwarden.db")
src.backup(dst)
dst.close()
src.close()
PY
then
  echo "$(date -Is) BACKUP FAILED: could not copy the database"
  exit 1
fi
for f in watch-plan.json ctwarden.env; do
  [ -f "$f" ] && cp -p "$f" backup.new/
done
[ -d lists ] && cp -rp lists backup.new/
rm -rf backup.old
[ -d backup ] && mv backup backup.old
mv backup.new backup
date -Is > backup/done-at
echo "$(date -Is) backup done: $(du -sh backup | cut -f1)"

if [ -n "${CTWARDEN_BACKUP_DEST:-}" ]; then
  if [ -d "$CTWARDEN_BACKUP_DEST" ]; then             # never create it: an unmounted drive would fill this disk
    rsync -a --delete backup/ "$CTWARDEN_BACKUP_DEST/ctwarden-backup/" \
      && echo "$(date -Is) copied to $CTWARDEN_BACKUP_DEST" \
      || echo "$(date -Is) BACKUP COPY FAILED to $CTWARDEN_BACKUP_DEST"
  else
    echo "$(date -Is) BACKUP COPY SKIPPED: $CTWARDEN_BACKUP_DEST does not exist (drive not mounted?)"
  fi
fi

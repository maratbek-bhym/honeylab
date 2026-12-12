#!/bin/bash
. /opt/backup/backup.conf
mysqldump -h "$DB_HOST" -u "$DB_USER" -p"$DB_PASS" "$DB_NAME" | gzip > /opt/backup/shop_$(date +%F).sql.gz
scp /opt/backup/shop_$(date +%F).sql.gz "$TARGET"
find /opt/backup -name '*.sql.gz' -mtime +$KEEP_DAYS -delete

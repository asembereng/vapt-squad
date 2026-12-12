#!/bin/sh
# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
pg_dump -h db -U app app > /var/www/backups/app-$(date +%F).sql

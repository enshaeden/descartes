#!/usr/bin/env bash
set -euo pipefail

DB_PATH="${1:-state/demo.db}"

python -m identity_lifecycle_lab init-db --db-path "${DB_PATH}"
python -m identity_lifecycle_lab import-users --db-path "${DB_PATH}" --file data/sample_users.json
python -m identity_lifecycle_lab show-user --db-path "${DB_PATH}" --user-id u1001
python -m identity_lifecycle_lab change-role --db-path "${DB_PATH}" --user-id u1001 --new-role platform_engineer --actor manager.approval
python -m identity_lifecycle_lab grant-break-glass \
  --db-path "${DB_PATH}" \
  --user-id u1002 \
  --app github \
  --resource-type repository \
  --resource-id acme/platform-api \
  --permission manage \
  --hours 1 \
  --requested-by incident.commander \
  --reason "P1 identity outage"
python -m identity_lifecycle_lab show-audit --db-path "${DB_PATH}" --limit 25
python -m identity_lifecycle_lab verify-audit --db-path "${DB_PATH}"

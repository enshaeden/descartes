#!/usr/bin/env bash
set -euo pipefail

DB_PATH="${1:-state/review.db}"

python3 -m descartes init-db --db-path "${DB_PATH}"

python3 -m descartes create-user \
  --db-path "${DB_PATH}" \
  --user-id u2001 \
  --name "Morgan Lee" \
  --email "morgan.lee@example.com" \
  --department Identity \
  --role iam_analyst \
  --manager "Taylor Morgan" \
  --actor hr.workflow

python3 -m descartes show-user --db-path "${DB_PATH}" --user-id u2001

python3 -m descartes grant-break-glass \
  --db-path "${DB_PATH}" \
  --user-id u2001 \
  --app github \
  --resource-type repository \
  --resource-id acme/platform-api \
  --permission manage \
  --hours 2 \
  --requested-by incident.commander \
  --reason "P1 identity outage" \
  --actor incident.commander

python3 -m descartes show-user --db-path "${DB_PATH}" --user-id u2001

python3 -m descartes sync-provider \
  --db-path "${DB_PATH}" \
  --provider okta \
  --direction outbound \
  --actor sync.operator

python3 -m descartes.worker \
  --db-path "${DB_PATH}" \
  --provider okta \
  --once \
  --actor worker.runtime

python3 -m descartes show-sync-status --db-path "${DB_PATH}"
python3 -m descartes show-user --db-path "${DB_PATH}" --user-id u2001

python3 -m descartes.scheduler \
  --db-path "${DB_PATH}" \
  --once \
  --actor scheduler.runtime

python3 -m descartes terminate-user \
  --db-path "${DB_PATH}" \
  --user-id u2001 \
  --actor hr.workflow \
  --reason "employment ended"

python3 -m descartes show-user --db-path "${DB_PATH}" --user-id u2001

python3 -m descartes reactivate-user \
  --db-path "${DB_PATH}" \
  --user-id u2001 \
  --actor hr.workflow \
  --reason "rehire approved"

python3 -m descartes show-audit --db-path "${DB_PATH}" --limit 20
python3 -m descartes verify-audit --db-path "${DB_PATH}"

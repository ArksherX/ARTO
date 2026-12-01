#!/usr/bin/env bash
set -euo pipefail

# Apply ARTO database schema to RDS
# Run after RDS is available: bash infra/init-db.sh

echo "Getting RDS endpoint..."
DB_HOST=$(aws rds describe-db-instances \
  --db-instance-identifier arto-db \
  --query 'DBInstances[0].Endpoint.Address' --output text)

if [ "$DB_HOST" = "None" ] || [ -z "$DB_HOST" ]; then
  echo "ERROR: RDS not ready yet. Run:"
  echo "  aws rds wait db-instance-available --db-instance-identifier arto-db"
  exit 1
fi

echo "RDS endpoint: $DB_HOST"

read -sp "Enter DB password: " DB_PASS
echo ""

export PGPASSWORD="$DB_PASS"
DSN="postgresql://arto:${DB_PASS}@${DB_HOST}:5432/arto"

echo "Applying Vestigia schema..."
psql "$DSN" -f vestigia/sql/schema.sql 2>&1 | tail -3
psql "$DSN" -f vestigia/sql/phase8-session-id.sql 2>&1 | tail -3

echo ""
echo "Schema applied. Your DSN for all services:"
echo "  $DSN"
echo ""
echo "Set in env or .env:"
echo "  TESSERA_DB_DSN=$DSN"
echo "  VESTIGIA_DB_DSN=$DSN"
echo "  VERITYFLUX_DB_DSN=$DSN"

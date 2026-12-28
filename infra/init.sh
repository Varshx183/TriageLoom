set -eu
psql -v ON_ERROR_STOP=1 --username postgres --dbname postgres --set=pwd="$APP_PASSWORD" <<'SQL'
CREATE ROLE triageloom LOGIN PASSWORD :'pwd';
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SQL

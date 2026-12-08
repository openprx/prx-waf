#!/bin/sh
# Creates the unprivileged application role the WAF connects as.
#
# The official postgres image runs this once, when it initialises an EMPTY data
# directory (it never runs against an existing volume; see .env.example for the
# upgrade steps). It runs as the bootstrap superuser (POSTGRES_USER) and needs
# PRXWAF_DB_PASSWORD in the postgres container's environment.
#
# The role is not a superuser and cannot create databases or roles, so a
# compromised WAF process or SQL injection in it cannot read server files or
# run programs, and it owns nothing outside its own database. (By default
# PostgreSQL still lets every role CONNECT to, and create temporary tables in,
# the maintenance databases `postgres` and `template1`; that grants no write
# access to any persistent object there.) It owns the application database and
# the public schema, which is all the migrations need (they create tables,
# indexes and functions; none creates an extension).
set -eu

if [ -z "${PRXWAF_DB_PASSWORD:-}" ]; then
    echo "01-app-role.sh: PRXWAF_DB_PASSWORD is not set; refusing to create the application role" >&2
    exit 1
fi

psql -v ON_ERROR_STOP=1 \
     -v app_pw="$PRXWAF_DB_PASSWORD" \
     -v dbname="$POSTGRES_DB" \
     --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
CREATE ROLE prx_waf_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD :'app_pw';
ALTER DATABASE :"dbname" OWNER TO prx_waf_app;
ALTER SCHEMA public OWNER TO prx_waf_app;
REVOKE ALL ON DATABASE :"dbname" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"dbname" TO prx_waf_app;
SQL

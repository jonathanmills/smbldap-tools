#!/bin/sh
# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.
#
# Start a throw-away OpenLDAP server for the integration tests.
#
#   run-slapd.sh WORKDIR [--background]
#
# Writes WORKDIR/slapd.conf (core, cosine, nis, inetorgperson, misc and the
# Samba schema; an empty mdb database for dc=example,dc=com; ACLs like a
# typical Samba/LDAP setup), a self-signed certificate for STARTTLS in
# WORKDIR/tls/cert.pem, and runs slapd in the foreground (container) or
# in the background (--background, for running the tests without a
# container).
#
# Environment (defaults in brackets):
#   LDAP_PORT [389]            port to listen on
#   LDAP_ADMIN_PASSWORD [secret]  password of cn=Manager,dc=example,dc=com
#   LDAP_SCHEMA_DIR [/etc/ldap/schema, else /etc/openldap/schema]
#   SAMBA_SCHEMA [$LDAP_SCHEMA_DIR/samba.schema]
set -eu

WORK=${1:?usage: run-slapd.sh WORKDIR [--background]}
MODE=${2:-}
PORT=${LDAP_PORT:-389}
PASSWORD=${LDAP_ADMIN_PASSWORD:-secret}
SUFFIX="dc=example,dc=com"
if [ -z "${LDAP_SCHEMA_DIR:-}" ]; then
    if [ -d /etc/ldap/schema ]; then LDAP_SCHEMA_DIR=/etc/ldap/schema
    else LDAP_SCHEMA_DIR=/etc/openldap/schema; fi
fi
SAMBA_SCHEMA=${SAMBA_SCHEMA:-$LDAP_SCHEMA_DIR/samba.schema}

for f in core cosine nis inetorgperson misc; do
    [ -f "$LDAP_SCHEMA_DIR/$f.schema" ] || { echo "missing $LDAP_SCHEMA_DIR/$f.schema" >&2; exit 1; }
done
[ -f "$SAMBA_SCHEMA" ] || { echo "missing Samba schema: $SAMBA_SCHEMA" >&2; exit 1; }

mkdir -p "$WORK/db" "$WORK/tls"
if [ ! -f "$WORK/tls/cert.pem" ]; then
    SAN="subjectAltName=DNS:localhost,IP:127.0.0.1"
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=localhost" -addext "$SAN" -keyout "$WORK/tls/key.pem" -out "$WORK/tls/cert.pem" 2>/dev/null
fi

# back_mdb is a loadable module on Debian/Ubuntu and RHEL-likes
MODULES=""
for dir in /usr/lib/ldap /usr/lib64/openldap /usr/lib/openldap /usr/libexec/openldap; do
    if [ -f "$dir/back_mdb.so" ] || [ -f "$dir/back_mdb.la" ]; then
        MODULES="modulepath $dir
moduleload back_mdb"
        break
    fi
done

HASH=$(slappasswd -s "$PASSWORD")

cat > "$WORK/slapd.conf" <<EOF
include $LDAP_SCHEMA_DIR/core.schema
include $LDAP_SCHEMA_DIR/cosine.schema
include $LDAP_SCHEMA_DIR/nis.schema
include $LDAP_SCHEMA_DIR/inetorgperson.schema
include $LDAP_SCHEMA_DIR/misc.schema
include $SAMBA_SCHEMA

pidfile $WORK/slapd.pid
argsfile $WORK/slapd.args
$MODULES

TLSCertificateFile $WORK/tls/cert.pem
TLSCertificateKeyFile $WORK/tls/key.pem

database mdb
maxsize 104857600
suffix "$SUFFIX"
rootdn "cn=Manager,$SUFFIX"
rootpw $HASH
directory $WORK/db

index objectClass eq
index uid,cn,memberUid,sambaDomainName eq
index uidNumber,gidNumber eq
index sambaSID eq

# Self-service as smbldap passwd / user info need it.
access to attrs=userPassword,sambaNTPassword,sambaLMPassword
    by self write
    by anonymous auth
    by * none
access to attrs=sambaPwdLastSet,sambaPwdMustChange,sambaAcctFlags,shadowLastChange,gecos,loginShell,cn,sn,givenName,roomNumber,telephoneNumber,homePhone
    by self write
    by * read
access to *
    by * read
EOF

slaptest -f "$WORK/slapd.conf" -u >/dev/null

if [ "$MODE" = "--background" ]; then
    slapd -f "$WORK/slapd.conf" -h "ldap://127.0.0.1:$PORT/"
    echo "slapd started on ldap://127.0.0.1:$PORT/ (pid file $WORK/slapd.pid)"
else
    # -d keeps slapd in the foreground (as a container's main process)
    exec slapd -f "$WORK/slapd.conf" -h "ldap://0.0.0.0:$PORT/" -d 0
fi

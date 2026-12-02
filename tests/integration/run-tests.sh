#!/bin/sh
# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.
#
# Run the integration tests against a throw-away slapd container:
# build the image, start it on 127.0.0.1:$LDAP_TEST_PORT, copy its TLS
# certificate out, run pytest, and always remove the container.
#
#   tests/integration/run-tests.sh [pytest arguments]
#
# Environment:
#   CONTAINER_ENGINE  podman or docker (default: whichever is installed, podman first)
#   LDAP_TEST_PORT    host port (default: 3890)
#   PYTHON            interpreter with smbldap-tools and pytest installed (default: python3)
#   LDAP_GROUP_SCHEMA rfc2307 (default), rfc2307bis or ad: the server, used as
#                     ldapSchema by the tests. rfc2307/rfc2307bis: slapd (2307bis:
#                     groupOfNames groups, memberof + refint overlays); ad: a
#                     Samba AD DC (tests/integration/ad, needs --privileged), LDAPS
#   RUNNER_IMAGE      run pytest in a container of this image (with python3 and
#                     pip, e.g. docker.io/library/python:3.12-slim) instead of
#                     with PYTHON on the host; needed on macOS for the CRYPT test
set -eu

cd "$(dirname "$0")/../.."

ENGINE=${CONTAINER_ENGINE:-}
if [ -z "$ENGINE" ]; then
    if command -v podman >/dev/null 2>&1; then
        ENGINE=podman
    elif command -v docker >/dev/null 2>&1; then
        ENGINE=docker
    else
        echo "run-tests.sh: neither podman nor docker found" >&2
        exit 2
    fi
fi
PORT=${LDAP_TEST_PORT:-3890}
GROUP_SCHEMA=${LDAP_GROUP_SCHEMA:-rfc2307}
PYTHON=${PYTHON:-python3}
if [ "$GROUP_SCHEMA" = ad ]; then
    IMAGE=localhost/smbldap-tools-test-addc
    CONTEXT=tests/integration/ad
    SCHEME=ldaps INNER_PORT=636
    AD_PASSWORD=Admin-Pass-1!
    RUN_ARGS="--privileged -e AD_ADMIN_PASSWORD=$AD_PASSWORD"
    CERT=/var/lib/samba/private/tls/ca.pem
    # Samba starts LDAPS a little after the certificate exists
    READY="python3 -c \"import socket; socket.create_connection(('127.0.0.1', 636), 2)\""
else
    IMAGE=localhost/smbldap-tools-test-slapd
    CONTEXT=tests/integration
    SCHEME=ldap INNER_PORT=389
    AD_PASSWORD=
    RUN_ARGS="-e LDAP_GROUP_SCHEMA=$GROUP_SCHEMA"
    CERT=/var/lib/smbldap-test/tls/cert.pem
    READY=true   # slapd is up once run-slapd.sh wrote the certificate
fi
NAME=smbldap-tools-test-server-$$

TMP=$(mktemp -d)
cleanup() {
    "$ENGINE" rm -f "$NAME" >/dev/null 2>&1 || true
    rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

echo "== building $IMAGE with $ENGINE"
"$ENGINE" build -t "$IMAGE" -f "$CONTEXT/Containerfile" "$CONTEXT"

echo "== starting the $GROUP_SCHEMA server on 127.0.0.1:$PORT"
# shellcheck disable=SC2086
"$ENGINE" run -d --name "$NAME" -p "127.0.0.1:$PORT:$INNER_PORT" $RUN_ARGS "$IMAGE" >/dev/null

# Ready when the certificate exists and the port accepts connections
# (provisioning a Samba AD DC takes a minute).
tries=0
until "$ENGINE" cp "$NAME:$CERT" "$TMP/ca.pem" >/dev/null 2>&1 &&
      "$ENGINE" exec "$NAME" sh -c "$READY" >/dev/null 2>&1; do
    tries=$((tries + 1))
    if [ "$tries" -gt 180 ]; then
        echo "run-tests.sh: the server did not come up; container log:" >&2
        "$ENGINE" logs "$NAME" >&2 || true
        exit 1
    fi
    sleep 1
done

if [ -z "${RUNNER_IMAGE:-}" ]; then
    echo "== running the integration tests"
    TEST_LDAP_URI="$SCHEME://127.0.0.1:$PORT" TEST_LDAP_CAFILE="$TMP/ca.pem" \
        TEST_LDAP_GROUP_SCHEMA="$GROUP_SCHEMA" TEST_LDAP_PASSWORD="${AD_PASSWORD:-secret}" \
        "$PYTHON" -m pytest tests/integration "$@"
    exit
fi

# Run pytest in a Linux container instead (for macOS: CRYPT needs libcrypt).
# It shares slapd's network namespace, so the server is at 127.0.0.1:389;
# the source and the certificate are copied in, the host tree stays clean.
echo "== running the integration tests in $RUNNER_IMAGE"
INNER='set -eu
mkdir -p /src && cd /src && tar -xf -
python3 -m pip install -q --disable-pip-version-check --root-user-action=ignore -e ".[dev]"
TEST_LDAP_URI=$TEST_SCHEME://127.0.0.1:$TEST_PORT TEST_LDAP_CAFILE=/src/ca.pem python3 -m pytest -p no:cacheprovider tests/integration "$@"'
COPYFILE_DISABLE=1 tar --no-xattrs --exclude=./.venv --exclude=./build --exclude=./dist --exclude=./.git \
    --exclude='*/__pycache__' --exclude='*.egg-info' --exclude=./.pytest_cache \
    -cf - . -C "$TMP" ca.pem |
    "$ENGINE" run --rm -i ${CONTAINER_RUN_ARGS:-} --network "container:$NAME" \
        -e TEST_LDAP_GROUP_SCHEMA="$GROUP_SCHEMA" -e TEST_SCHEME="$SCHEME" -e TEST_PORT="$INNER_PORT" \
        -e TEST_LDAP_PASSWORD="${AD_PASSWORD:-secret}" "$RUNNER_IMAGE" \
        sh -c "$INNER" sh "$@"

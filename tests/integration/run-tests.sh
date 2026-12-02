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
#   LDAP_GROUP_SCHEMA rfc2307 (default) or rfc2307bis: the server's group schema
#                     (2307bis: groupOfNames groups, memberof + refint overlays);
#                     the tests use the matching groupSchema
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
IMAGE=localhost/smbldap-tools-test-slapd
NAME=smbldap-tools-test-slapd-$$

TMP=$(mktemp -d)
cleanup() {
    "$ENGINE" rm -f "$NAME" >/dev/null 2>&1 || true
    rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

echo "== building $IMAGE with $ENGINE"
"$ENGINE" build -t "$IMAGE" -f tests/integration/Containerfile tests/integration

echo "== starting slapd ($GROUP_SCHEMA) on 127.0.0.1:$PORT"
"$ENGINE" run -d --name "$NAME" -p "127.0.0.1:$PORT:389" -e LDAP_GROUP_SCHEMA="$GROUP_SCHEMA" \
    "$IMAGE" >/dev/null

# The certificate exists once the container's setup has run.
tries=0
until "$ENGINE" cp "$NAME:/var/lib/smbldap-test/tls/cert.pem" "$TMP/ca.pem" >/dev/null 2>&1; do
    tries=$((tries + 1))
    if [ "$tries" -gt 30 ]; then
        echo "run-tests.sh: slapd did not come up; container log:" >&2
        "$ENGINE" logs "$NAME" >&2 || true
        exit 1
    fi
    sleep 1
done

if [ -z "${RUNNER_IMAGE:-}" ]; then
    echo "== running the integration tests"
    TEST_LDAP_URI="ldap://127.0.0.1:$PORT" TEST_LDAP_CAFILE="$TMP/ca.pem" \
        TEST_LDAP_GROUP_SCHEMA="$GROUP_SCHEMA" "$PYTHON" -m pytest tests/integration "$@"
    exit
fi

# Run pytest in a Linux container instead (for macOS: CRYPT needs libcrypt).
# It shares slapd's network namespace, so the server is at 127.0.0.1:389;
# the source and the certificate are copied in, the host tree stays clean.
echo "== running the integration tests in $RUNNER_IMAGE"
INNER='set -eu
mkdir -p /src && cd /src && tar -xf -
python3 -m pip install -q --disable-pip-version-check --root-user-action=ignore -e ".[dev]"
TEST_LDAP_URI=ldap://127.0.0.1:389 TEST_LDAP_CAFILE=/src/ca.pem python3 -m pytest -p no:cacheprovider tests/integration "$@"'
COPYFILE_DISABLE=1 tar --no-xattrs --exclude=./.venv --exclude=./build --exclude=./dist --exclude=./.git \
    --exclude='*/__pycache__' --exclude='*.egg-info' --exclude=./.pytest_cache \
    -cf - . -C "$TMP" ca.pem |
    "$ENGINE" run --rm -i ${CONTAINER_RUN_ARGS:-} --network "container:$NAME" \
        -e TEST_LDAP_GROUP_SCHEMA="$GROUP_SCHEMA" "$RUNNER_IMAGE" \
        sh -c "$INNER" sh "$@"

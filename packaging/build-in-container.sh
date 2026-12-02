#!/bin/sh
# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.
#
# Build the RPM or DEB packages inside a container of the target distribution
# (works from macOS with Podman Desktop, or any Linux with podman/docker).
#
#   packaging/build-in-container.sh rpm [IMAGE]   default rockylinux/rockylinux:9
#   packaging/build-in-container.sh deb [IMAGE]   default ubuntu:24.04
#
# Packages land in dist/<image name>/. Tested images:
#   rpm: docker.io/rockylinux/rockylinux:9, docker.io/rockylinux/rockylinux:10,
#        registry.fedoraproject.org/fedora:latest (AlmaLinux/Oracle/RHEL UBI
#        images of the same major version work the same way)
#   deb: docker.io/library/ubuntu:24.04, docker.io/library/debian:12/13
#
# Environment: CONTAINER_ENGINE (podman or docker; default: podman if
# installed), PACKAGER (name <email> for the package changelog).
set -eu

KIND=${1:?usage: build-in-container.sh rpm|deb [IMAGE]}
case "$KIND" in
    rpm) IMAGE=${2:-docker.io/rockylinux/rockylinux:9} ;;
    deb) IMAGE=${2:-docker.io/library/ubuntu:24.04} ;;
    *) echo "first argument must be rpm or deb" >&2; exit 2 ;;
esac

cd "$(dirname "$0")/.."
ENGINE=${CONTAINER_ENGINE:-}
if [ -z "$ENGINE" ]; then
    if command -v podman >/dev/null 2>&1; then ENGINE=podman
    elif command -v docker >/dev/null 2>&1; then ENGINE=docker
    else echo "build-in-container.sh: neither podman nor docker found" >&2; exit 2; fi
fi

TAG=$(echo "$IMAGE" | sed -e 's|.*/||' -e 's|:|-|')
OUT="$(pwd)/dist/$TAG"
mkdir -p "$OUT"
PACKAGER=${PACKAGER:-smbldap-tools build <build@localhost>}

# Commands run inside the container (as root, in a copy of the source).
INNER_RPM='
set -eu
. /etc/os-release
dnf -y -q install rpm-build make dnf-plugins-core tar gzip findutils /usr/bin/curl
# (ID, not ID_LIKE: Rocky/Alma/Oracle list "fedora" in ID_LIKE)
if [ "$ID" != fedora ]; then
    # EL: pyproject-rpm-macros and pytest are in CRB; ldap3 is in EPEL (EL10+)
    dnf config-manager --set-enabled crb || dnf config-manager --set-enabled codeready-builder-for-rhel-"${VERSION_ID%%.*}"-"$(uname -m)"-rpms || true
    case "${VERSION_ID%%.*}" in 9) ;; *) dnf -y -q install epel-release ;; esac
fi
make srpm
dnf -y -q builddep build/rpm/SRPMS/*.src.rpm
# %generate_buildrequires: rpmbuild lists the dynamic build dependencies in
# rounds (installing setuptools makes it ask for more), so repeat until done
for round in 1 2 3 4 5; do
    rm -f build/rpm/SRPMS/*.buildreqs.nosrc.rpm
    if rpmbuild -br --define "_topdir $(pwd)/build/rpm" build/rpm/SPECS/smbldap-tools.spec >/dev/null 2>&1; then break; fi
    dnf -y -q builddep build/rpm/SRPMS/*.buildreqs.nosrc.rpm
done
make rpm
cp dist/*.rpm /out/
'
INNER_DEB='
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends make tar gzip ca-certificates dpkg-dev
make deb-source-tree
apt-get build-dep -y -q ./build/deb/smbldap-tools-*/
make deb
cp dist/*.deb /out/
'
if [ "$KIND" = rpm ]; then INNER=$INNER_RPM; else INNER=$INNER_DEB; fi

echo "== building $KIND packages in $IMAGE with $ENGINE"
# The source is copied (not built in place) so the host tree stays clean.
COPYFILE_DISABLE=1 tar --no-xattrs --exclude=./.venv --exclude=./build --exclude=./dist --exclude=./.git -cf - . |
    "$ENGINE" run --rm -i ${CONTAINER_RUN_ARGS:-} -e PACKAGER="$PACKAGER" -v "$OUT:/out" "$IMAGE" \
        sh -c "mkdir -p /build && cd /build && tar -xf - && $INNER"
echo "== packages in $OUT:"
ls -1 "$OUT"

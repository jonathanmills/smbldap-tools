# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.
#
# Run `make` (or `make help`) for the list of targets.
#
# The version comes from src/smbldap_tools/__init__.py (__version__) only.
# Use the Python environment that has smbldap-tools installed for the test
# targets, e.g. python3 -m venv .venv && . .venv/bin/activate &&
# pip install -e '.[dev]', or pass PYTHON=/path/to/python.

PYTHON ?= python3
PACKAGER ?= smbldap-tools build <build@localhost>
IMAGE ?=
#: integration tests run once per server group schema
GROUP_SCHEMAS ?= rfc2307 rfc2307bis ad
RUNNER_IMAGE ?= docker.io/library/python:3.12-slim

NAME := smbldap-tools
VERSION := $(shell grep '^__version__' src/smbldap_tools/__init__.py | cut -d'"' -f2)
# Package version: a Python pre-release 2.0.0rc1 becomes 2.0.0~rc1, which RPM and
# dpkg sort before 2.0.0 (only the rc form is used for pre-releases).
PKG_VERSION := $(subst rc,~rc,$(VERSION))
BUILD := build
DIST := dist
TARBALL := $(BUILD)/$(NAME)-$(VERSION).tar.gz
RPMTOP := $(CURDIR)/$(BUILD)/rpm
DEBTREE := $(BUILD)/deb/$(NAME)-$(VERSION)
DATE_RPM := $(shell LC_ALL=C date -u '+%a %b %d %Y')
DATE_DEB := $(shell LC_ALL=C date -u -R 2>/dev/null)
# Bundled into the EL9 RPM only (see packaging/rpm/smbldap-tools.spec.in)
LDAP3_WHL := ldap3-2.9.1-py2.py3-none-any.whl
PYASN1_WHL := pyasn1-0.6.5-py3-none-any.whl
LDAP3_URL := https://files.pythonhosted.org/packages/py2.py3/l/ldap3/$(LDAP3_WHL)
PYASN1_URL := https://files.pythonhosted.org/packages/py3/p/pyasn1/$(PYASN1_WHL)

.PHONY: help test test-unit test-integration test-integration-in-container docs dist tarball spec rpm-sources srpm rpm
.PHONY: deb-source-tree deb rpm-in-container deb-in-container clean

help:
	@echo 'smbldap-tools $(VERSION) (packages: $(PKG_VERSION))'
	@echo '  make test                unit tests'
	@echo '  make test-integration    integration tests against a slapd container (podman/docker)'
	@echo '  make test-integration-in-container [RUNNER_IMAGE=...]   the same, pytest in a Linux container'
	@echo '  make docs                regenerate doc/man and doc/completion from the CLI'
	@echo '  make dist                source tarball in dist/'
	@echo '  make srpm                source RPM in dist/ (needs rpmbuild, curl)'
	@echo '  make rpm                 binary RPM in dist/ (on Fedora/EL with the build deps)'
	@echo '  make deb                 .deb in dist/ (on Debian/Ubuntu with the build deps)'
	@echo '  make rpm-in-container [IMAGE=...]   RPMs built in a container (default Rocky 9)'
	@echo '  make deb-in-container [IMAGE=...]   .debs built in a container (default Ubuntu 24.04)'
	@echo '  make clean'
	@echo 'Variables: PYTHON, PACKAGER ("Name <email>" for package changelogs), IMAGE, RUNNER_IMAGE'

test: test-unit

test-unit:
	$(PYTHON) -m pytest -q tests/unit

test-integration:
	for s in $(GROUP_SCHEMAS); do LDAP_GROUP_SCHEMA=$$s PYTHON=$(PYTHON) sh tests/integration/run-tests.sh -q || exit 1; done

# The same tests with pytest in a Linux container too (macOS has no libcrypt,
# so the CRYPT test is skipped by test-integration there).
test-integration-in-container:
	for s in $(GROUP_SCHEMAS); do LDAP_GROUP_SCHEMA=$$s RUNNER_IMAGE=$(RUNNER_IMAGE) sh tests/integration/run-tests.sh -q || exit 1; done

# Man pages and bash completion are generated from the argparse tree and
# committed; tests/unit/test_docs.py fails when they are out of date.
docs:
	PYTHONPATH=src $(PYTHON) -m smbldap_tools.cli.docs doc/man doc/completion/smbldap

# ---------------------------------------------------------------- tarball

dist: tarball
	mkdir -p $(DIST) && cp $(TARBALL) $(DIST)/

# Files: git-tracked and untracked-but-not-ignored ones in a checkout,
# everything except build output otherwise (e.g. inside a container).
tarball:
	rm -rf $(BUILD)/stage && mkdir -p $(BUILD)/stage/$(NAME)-$(VERSION)
	if [ -d .git ] && command -v git >/dev/null 2>&1; then git ls-files -co --exclude-standard; else find . -type f ! -path './.git/*' ! -path './.venv/*' ! -path './$(BUILD)/*' ! -path './$(DIST)/*' ! -path '*/__pycache__/*' ! -path '*.egg-info/*' ! -name '*.pyc'; fi | while read -r f; do if [ -f "$$f" ]; then echo "$$f"; fi; done > $(BUILD)/filelist
	tar -cf - -T $(BUILD)/filelist | tar -xf - -C $(BUILD)/stage/$(NAME)-$(VERSION)
	tar -czf $(TARBALL) -C $(BUILD)/stage $(NAME)-$(VERSION)
	@echo 'created $(TARBALL)'

# -------------------------------------------------------------------- RPM

spec:
	mkdir -p $(RPMTOP)/SPECS $(RPMTOP)/SOURCES
	sed -e 's|@VERSION@|$(VERSION)|g' -e 's|@PKG_VERSION@|$(PKG_VERSION)|g' -e 's|@DATE@|$(DATE_RPM)|g' -e 's|@PACKAGER@|$(PACKAGER)|g' packaging/rpm/smbldap-tools.spec.in > $(RPMTOP)/SPECS/smbldap-tools.spec

rpm-sources: tarball spec
	cp $(TARBALL) $(RPMTOP)/SOURCES/
	test -f $(RPMTOP)/SOURCES/$(LDAP3_WHL) || curl -fsSL -o $(RPMTOP)/SOURCES/$(LDAP3_WHL) $(LDAP3_URL)
	test -f $(RPMTOP)/SOURCES/$(PYASN1_WHL) || curl -fsSL -o $(RPMTOP)/SOURCES/$(PYASN1_WHL) $(PYASN1_URL)

srpm: rpm-sources
	rm -f $(RPMTOP)/SRPMS/*.src.rpm
	rpmbuild -bs --define '_topdir $(RPMTOP)' $(RPMTOP)/SPECS/smbldap-tools.spec
	mkdir -p $(DIST) && cp $(RPMTOP)/SRPMS/$(NAME)-$(PKG_VERSION)-*.src.rpm $(DIST)/

rpm: srpm
	rm -rf $(RPMTOP)/RPMS
	rpmbuild --rebuild --define '_topdir $(RPMTOP)' $(RPMTOP)/SRPMS/$(NAME)-$(PKG_VERSION)-*.src.rpm
	cp $(RPMTOP)/RPMS/noarch/$(NAME)-$(PKG_VERSION)-*.rpm $(DIST)/

# -------------------------------------------------------------------- DEB

deb-source-tree: tarball
	rm -rf $(BUILD)/deb && mkdir -p $(BUILD)/deb
	tar -xzf $(TARBALL) -C $(BUILD)/deb
	cp -R packaging/debian $(DEBTREE)/debian
	rm -f $(DEBTREE)/debian/changelog.in
	sed -e 's|@VERSION@|$(PKG_VERSION)|g' -e 's|@DATE@|$(DATE_DEB)|g' -e 's|@PACKAGER@|$(PACKAGER)|g' packaging/debian/changelog.in > $(DEBTREE)/debian/changelog
	sed -e 's|@PACKAGER@|$(PACKAGER)|g' packaging/debian/control > $(DEBTREE)/debian/control

deb: deb-source-tree
	cd $(DEBTREE) && dpkg-buildpackage -us -uc -b
	mkdir -p $(DIST) && cp $(BUILD)/deb/*.deb $(DIST)/

# ---------------------------------------------------- builds in containers

rpm-in-container:
	sh packaging/build-in-container.sh rpm $(IMAGE)

deb-in-container:
	sh packaging/build-in-container.sh deb $(IMAGE)

clean:
	rm -rf $(BUILD) $(DIST)

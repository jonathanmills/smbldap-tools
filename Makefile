# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.
#
#   make test               unit tests (no server needed)
#   make test-integration   integration tests against a slapd container
#                           (podman or docker; see tests/integration/run-tests.sh)
#
# Use the Python environment that has smbldap-tools installed, e.g.
#   python3 -m venv .venv && . .venv/bin/activate && pip install -e '.[dev]'
# or pass PYTHON=/path/to/python.

PYTHON ?= python3

.PHONY: test test-unit test-integration

test: test-unit

test-unit:
	$(PYTHON) -m pytest -q tests/unit

test-integration:
	PYTHON=$(PYTHON) sh tests/integration/run-tests.sh -q

# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.

import os as _os
import sys as _sys

__version__ = "2.0.0rc1"

# Packages built for a distribution that lacks ldap3/pyasn1 for this Python
# (the EL9 RPM, built for python3.12) ship them in _vendor/. It is appended
# to sys.path, so copies installed by the system always take precedence.
_VENDOR = _os.path.join(_os.path.dirname(__file__), "_vendor")
if _os.path.isdir(_VENDOR) and _VENDOR not in _sys.path:
    _sys.path.append(_VENDOR)

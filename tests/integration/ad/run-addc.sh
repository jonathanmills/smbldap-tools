#!/bin/sh
# smbldap-tools — Python port of the IDEALX smbldap-tools.
# Copyright (C) 2001-2002 IDEALX and contributors.
# Licensed under GPL-2.0-or-later; see COPYING.
#
# Provision a test AD domain (realm EXAMPLE.COM, NetBIOS EXAMPLE, base DN
# DC=example,DC=com, RFC 2307 attributes) and run the Samba AD DC in the
# foreground. LDAPS on 636 with Samba's self-signed certificate.
#   AD_ADMIN_PASSWORD [Admin-Pass-1!]  password of Administrator
set -eu
PASSWORD=${AD_ADMIN_PASSWORD:-Admin-Pass-1!}
if [ ! -f /var/lib/samba/private/sam.ldb ]; then
    rm -f /etc/samba/smb.conf
    samba-tool domain provision --use-rfc2307 --realm=EXAMPLE.COM --domain=EXAMPLE \
        --server-role=dc --dns-backend=SAMBA_INTERNAL --host-name=dc1 \
        --adminpass="$PASSWORD" >/var/log/provision.log 2>&1
    # let users change their own password right after an admin set it
    samba-tool domain passwordsettings set --min-pwd-age=0 --history-length=0 >/dev/null
fi
touch /provisioned
exec samba -i

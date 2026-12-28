# Copyright 2026 Gentoo Authors
# Distributed under the terms of the GNU General Public License v2

EAPI=8

inherit acct-user

DESCRIPTION="System user of the Patronus HA identity and WAN gate services (not the web UI's account)"

ACCT_USER_ID=-1
ACCT_USER_GROUPS=( patronus-ha )
ACCT_USER_HOME="/var/lib/patronus-ha"
ACCT_USER_HOME_OWNER="patronus-ha:patronus-ha"
ACCT_USER_HOME_PERMS="0750"
ACCT_USER_SHELL="/sbin/nologin"

acct-user_add_deps

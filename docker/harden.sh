#!/bin/sh
# Last root step of the api and worker images (Dockerfile, ADR-0078): removes what
# the application never runs, so that it is neither a tool for an intruder nor a
# line in the vulnerability scan.  apt is gone after it: a new system package goes
# into the Dockerfile, above this step.
#
#   perl            git's own dependency, for commands CTIParsor never calls (add -i,
#                   send-email, svn); clone, pull, rev-parse and ls-remote are C
#   apt and gpgv    the images are rebuilt, never patched in place
#   login, passwd   su, chsh, passwd, useradd: the container has one fixed user
#   mount, e2fsprogs, util-linux
#                   file systems, namespaces, hardware (and Debian 12's su): no
#                   capability allows them anyway
#
# openssl stays: Debian ships in it the /usr/lib/ssl/certs link through which
# Python finds the CA certificates, and every outgoing HTTPS call fails without it.
#
# Several of these are marked essential to a Debian system one administers, hence
# --force: dpkg's list stays exact, which is what the scan and the SBOM read.
set -eu

installed() {   # installed <pattern>... -> the names of the installed packages that match
    dpkg-query -W -f '${db:Status-Status} ${Package}\n' "$@" 2>/dev/null | sed -n 's/^installed //p'
}

# shellcheck disable=SC2046  # one argument per package
dpkg --purge --force-depends --force-remove-essential --force-remove-protected \
    $(installed 'apt' 'libapt-pkg*' 'gpgv' 'debian-archive-keyring' 'adduser' \
                'perl' 'perl-modules-*' 'libperl5*' 'liberror-perl' \
                'login' 'login.defs' 'passwd' 'mount' 'e2fsprogs' 'logsave' 'libext2fs2*' 'libss2' \
                'util-linux' 'util-linux-extra')
# perl-base last: the removal scripts above may call it
dpkg --purge --force-depends --force-remove-essential $(installed 'debconf' 'perl-base')
rm -rf /var/lib/apt /var/cache/apt /var/cache/debconf /var/log/apt /var/log/dpkg.log /etc/apt

# No program may raise its privileges: what is left runs as the caller.
find / -xdev -type f -perm /6000 -exec chmod a-s {} +

# A package renamed by Debian would slip through the list above without a word:
# the build fails instead.
for left in apt-get perl su mount passwd useradd; do
    if command -v "$left"; then echo "harden.sh: $left is still there" >&2; exit 1; fi
done
if [ -n "$(find / -xdev -type f -perm /6000)" ]; then echo "harden.sh: a setuid program is left" >&2; exit 1; fi

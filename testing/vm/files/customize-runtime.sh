#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Grow and provision the test VM's root disk. virt-customize runs this
# as root inside the offline image with inputs from prepare-runtime.sh.

set -eu

inputs=/root/shirudo-runtime-setup
{
	IFS= read -r apt_http_proxy
	IFS= read -r apt_https_proxy
} <"$inputs/proxies"

growpart /dev/sda 1
resize2fs /dev/sda1

# The arm64 appliance starts in 1970 until its RTC module loads.
# Set the host's time before apt checks the dates on its Release files.
date -u -s "@$(cat "$inputs/time")" >/dev/null
export DEBIAN_FRONTEND=noninteractive

# The appliance rebuilds resolv.conf for each virt-customize command.
# Add the host resolvers in the same script that runs apt and setup.sh.
if ! grep -q '^nameserver' /etc/resolv.conf; then
	cat "$inputs/nameservers" >>/etc/resolv.conf
fi

set -- -q -y -o Dpkg::Options::=--force-confnew
[ -z "$apt_http_proxy" ] ||
	set -- "$@" -o "Acquire::http::Proxy=$apt_http_proxy"
[ -z "$apt_https_proxy" ] ||
	set -- "$@" -o "Acquire::https::Proxy=$apt_https_proxy"
# Split the manifest into package names without expanding globs.
set -f
packages=$(cat "$inputs/packages")
# While an archive publishes, some of its addresses serve an index their
# pool does not match yet. update then fails on the size of an index
# file, or install on a 404 for a package the index names. Fetch the
# index again. Packages already downloaded stay in apt's cache.
for attempt in 1 2 3 4 5; do
	# shellcheck disable=SC2086
	apt-get "$@" update && apt-get "$@" install $packages && break
	[ "$attempt" -lt 5 ] || exit 1
	printf 'apt-get failed; retrying in %ss\n' $((attempt * 15)) >&2
	sleep $((attempt * 15))
done
set +f

if [ -f "$inputs/setup.sh" ]; then
	[ -z "$apt_http_proxy" ] || export http_proxy="$apt_http_proxy"
	[ -z "$apt_https_proxy" ] || export https_proxy="$apt_https_proxy"
	sh "$inputs/setup.sh"
fi

systemctl --root=/ mask multipathd.service multipathd.socket
apt-get clean
rm -rf /var/lib/apt/lists/*
cloud-init clean --logs --seed

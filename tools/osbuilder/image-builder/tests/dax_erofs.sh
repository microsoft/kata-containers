#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

builder=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/image_builder.sh
work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT
rootfs="${work}/rootfs"
mkdir -p "${rootfs}/usr/bin" "${rootfs}/usr/sbin"
ln -s usr/sbin "${rootfs}/sbin"
printf '#!/bin/sh\nexit 0\n' > "${rootfs}/usr/bin/kata-agent"
chmod +x "${rootfs}/usr/bin/kata-agent"
ln -s ../bin/kata-agent "${rootfs}/usr/sbin/init"
# Nonempty, compressible data with a partial last block.
printf '%65537s' x > "${rootfs}/payload"

export AGENT_INIT=yes BUILD_VARIANT=test EROFS_DAX=yes MEASURED_ROOTFS=no
export SELINUX=no SKIP_DAX_HEADER=no SKIP_ROOTFS_CHECK=no
unset USE_DOCKER USE_PODMAN
image="${work}/image.img"
bash "${builder}" -f erofs -o "${image}" "${rootfs}"

[[ $(( $(stat -c %s "${image}") % 2097152 )) == 0 ]]
partitions=$(sfdisk --json "${image}")
jq -e '.partitiontable.partitions | length == 1 and .[0].start == 4096' \
	<<< "${partitions}" > /dev/null
dd if="${image}" of="${work}/part.erofs" bs=1M skip=2 status=none
fsck.erofs "${work}/part.erofs"
dump.erofs --path=/payload "${work}/part.erofs" > "${work}/layout"
grep -Eq 'Layout: 0([[:space:]]|$)' "${work}/layout"

if MEASURED_ROOTFS=yes bash "${builder}" -f erofs -o "${work}/measured.img" \
	"${rootfs}" > "${work}/rejected.log" 2>&1; then
	echo 'Measured rootfs must be rejected for EROFS DAX' >&2
	exit 1
fi
grep -q 'EROFS_DAX=yes is incompatible with measured rootfs images' "${work}/rejected.log"
echo 'DAX-compatible EROFS image checks passed'

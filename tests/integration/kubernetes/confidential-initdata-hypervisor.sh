#!/usr/bin/env bash
#
# Copyright (c) 2026 Microsoft Corporation
#
# SPDX-License-Identifier: Apache-2.0
#
# Hypervisor stand-in for k8s-confidential-initdata.bats. The test installs it
# on the node and points the RuntimeClass at it with a drop-in. When it launches
# a VM, it first changes what the guest gets, the way a host could, and then
# runs the real hypervisor:
#
#   change-initdata     append a comment to the initdata TOML on the initdata
#                       disk, after the runtime hashed it for the launch field
#   withhold-initdata   overwrite the initdata disk's magic, so the guest
#                       doesn't find the disk
#   unset-launch-field  drop host-data (SEV-SNP) or mrconfigid (TDX) from the
#                       arguments, so the launch field stays all zeros
#
# The test fills in REAL_HYPERVISOR and LAUNCH_CHANGE with envsubst.

set -o errexit
set -o nounset
set -o pipefail
shopt -s extglob

# shellcheck disable=SC2154 # filled in by envsubst
hypervisor="${REAL_HYPERVISOR}"
# shellcheck disable=SC2154 # filled in by envsubst
change="${LAUNCH_CHANGE}"

# Where both runtimes write the initdata disk image, one directory per sandbox.
initdata_dir="/run/kata-containers/shared/initdata"

die() {
	echo "$0: $*" >&2
	exit 1
}

# Print the initdata disk image of sandbox $1. The Go runtime and runtime-rs
# name the file differently, so find it by its magic.
initdata_image() {
	local file

	for file in "${initdata_dir}/$1"/*; do
		if [[ -f "${file}" ]] && [[ "$(head -c 8 "${file}")" == "initdata" ]]; then
			echo "${file}"
			return 0
		fi
	done
	return 1
}

# Write $1 as 8 little-endian bytes.
le64() {
	local shift

	for shift in 0 8 16 24 32 40 48 56; do
		printf '%b' "\\0$(printf '%03o' $(( ($1 >> shift) & 0xff )))"
	done
}

# Append a comment to the initdata TOML in image $1, so the TOML stays valid
# but its digest changes. The image layout is the "initdata" magic, the gzip
# length as a little-endian u64, the gzip data, then zeros up to a whole
# 512-byte sector. The image is rewritten in place, because runtime-rs passes
# it to QEMU as an open file.
change_initdata() {
	local image="$1"
	local gz="${image}.gz"
	local length

	length="$(od --endian=little -An -t u8 -j 8 -N 8 "${image}" | tr -d ' ')"
	head -c "$(( 16 + length ))" "${image}" | tail -c "${length}" | gzip -dc | \
		{ cat; printf '\n# changed after launch\n'; } | gzip -c > "${gz}"
	{
		printf 'initdata'
		le64 "$(stat -c %s "${gz}")"
		cat "${gz}"
	} > "${image}"
	truncate -s %512 "${image}"
	rm -f "${gz}"
}

# Drop the launch field's value from the SEV-SNP or TDX object argument.
unset_launch_field() {
	local i
	local unset=false

	for i in "${!args[@]}"; do
		case "${args[i]}" in
		sev-snp-guest,*host-data=*)
			args[i]="${args[i]/,host-data=*([^,])/}"
			unset=true
			;;
		*'"qom-type":"tdx-guest"'*'"mrconfigid":'*)
			args[i]="${args[i]/,\"mrconfigid\":\"*([^\"])\"/}"
			unset=true
			;;
		esac
	done
	[[ "${unset}" == "true" ]] || die "no host-data or mrconfigid argument to drop"
}

args=("$@")

# Both runtimes name the VM "sandbox-<id>", and the Go runtime may add options
# after a comma.
sandbox_id=""
for (( i = 0; i + 1 < ${#args[@]}; i++ )); do
	if [[ "${args[i]}" == "-name" ]]; then
		sandbox_id="${args[i + 1]#sandbox-}"
		sandbox_id="${sandbox_id%%,*}"
	fi
done

# Change only VM launches. Pass anything else, such as the Go runtime's
# --version query, through unchanged.
if [[ -n "${sandbox_id}" ]]; then
	case "${change}" in
	change-initdata)
		image="$(initdata_image "${sandbox_id}")" || die "no initdata image for sandbox ${sandbox_id}"
		change_initdata "${image}"
		;;
	withhold-initdata)
		image="$(initdata_image "${sandbox_id}")" || die "no initdata image for sandbox ${sandbox_id}"
		printf 'withheld' | dd of="${image}" bs=8 count=1 conv=notrunc status=none
		;;
	unset-launch-field)
		unset_launch_field
		;;
	*)
		die "unknown launch change: ${change}"
		;;
	esac
fi

exec "${hypervisor}" "${args[@]}"

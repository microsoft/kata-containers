#!/usr/bin/env bats
#
# Copyright (c) 2026 Microsoft Corporation
#
# SPDX-License-Identifier: Apache-2.0
#
# On SEV-SNP and TDX the Kata agent compares the digest of the initdata it was
# given with the launch field in the hardware report (HOST_DATA or MRCONFIGID),
# and refuses to start if they differ. With no initdata the field must be all
# zeros.
#
# The first tests start pods normally and check that the agent made the
# comparison. The others change the launch the way a host could and check that
# the agent refuses for the expected reason: three put
# confidential-initdata-hypervisor.sh in front of the hypervisor, and one keeps
# the guest driver that reads the field from loading.
#
# The agent's messages reach the node journal only on the -debug RuntimeClass,
# so k8s_bats_runner.sh runs this file there.

load "${BATS_TEST_DIRNAME}/lib.sh"
load "${BATS_TEST_DIRNAME}/../../common.bash"
load "${BATS_TEST_DIRNAME}/confidential_common.sh"
load "${BATS_TEST_DIRNAME}/tests_common.sh"

check_and_skip() {
	is_snp_hypervisor || is_tdx_hypervisor || skip "Test not supported for ${KATA_HYPERVISOR}."
}

setup() {
	check_and_skip
	setup_common || die "setup_common failed"
	test_runtime_class_has_guest_debug || \
		die "The agent's messages reach the node journal only on the -debug RuntimeClass"

	image="quay.io/prometheus/busybox:latest"

	# platform and launch_field are spelled as in the agent's messages.
	if is_snp_hypervisor; then
		platform="Snp"
		launch_field="HOST_DATA"
		launch_field_size=32
	else
		platform="Tdx"
		launch_field="MRCONFIGID"
		launch_field_size=48
	fi

	config_dir="$(get_kata_runtime_config_dir "${node}")" || \
		die "No Kata runtime config found for ${KATA_HYPERVISOR}"
	dropin="${config_dir}/config.d/99-k8s-confidential-initdata.toml"
	wrapper="${config_dir}/confidential-initdata-hypervisor.sh"
	# A run killed before its teardown leaves them behind, and they change
	# every launch of the RuntimeClass.
	remove_launch_change
}

# Print an initdata TOML document with no data, for the hash algorithm $1.
initdata_toml() {
	cat <<EOF
version = "0.1.0"
algorithm = "$1"

[data]
EOF
}

# Print the launch field for initdata for the hash algorithm $1, or for no
# initdata if there is no $1, as the agent prints it: the digest, zero-padded
# or truncated to the field's size, in base64.
launch_field_for() {
	local digits=$(( 2 * launch_field_size ))
	local hex=""

	if [[ -n "${1:-}" ]]; then
		hex="$(initdata_toml "$1" | "${1}sum" | cut -d' ' -f1)"
	fi
	hex="${hex}$(printf '%0*d' "${digits}" 0)"
	hex="${hex:0:digits}"
	printf '%s' "${hex^^}" | basenc --base16 -d | base64 -w0
}

# Write a pod spec with initdata for the hash algorithm $1, or without initdata
# if $1 is empty, and with the kernel parameters $2. Sets kata_pod to its path.
#
# This doesn't call auto_generate_policy: genpolicy rewrites the initdata
# annotation, and these tests need to control its content.
create_initdata_pod() {
	local annotation=""

	if [[ -n "$1" ]]; then
		annotation="$(initdata_toml "$1" | gzip -c | base64 -w0)"
	fi
	create_coco_pod_yaml_with_annotations "${image}" "${2:-}" "${annotation}" "${node}"
}

# Start a pod with initdata for the hash algorithm $1, and check that the
# agent found its digest in the launch field. HOST_DATA is 32 bytes and
# MRCONFIGID 48, so the digest is zero-padded, truncated or used as it is.
start_pod_with_initdata() {
	create_initdata_pod "$1"
	k8s_create_pod "${kata_pod}"
	assert_logs_contain "${node}" kata "${node_start_time}" "${platform} launch field matches the initdata"
}

# Make every launch of the RuntimeClass go through
# confidential-initdata-hypervisor.sh, which applies the change $1 and then
# runs the hypervisor the class was using.
change_launch() {
	local hypervisor
	local local_dropin="${BATS_TEST_TMPDIR}/${dropin##*/}"
	local local_wrapper="${BATS_TEST_TMPDIR}/${wrapper##*/}"

	# The last path in [hypervisor.qemu], in the configuration file and then
	# its drop-ins: kata-deploy sets it in a drop-in for a non-default prefix.
	# The section has to match exactly, because runtime-rs configurations also
	# have a path in [[hypervisor.qemu.guest_extension_images]].
	hypervisor="$(exec_host "${node}" "cat ${config_dir}/configuration-${KATA_HYPERVISOR}.toml ${config_dir}/config.d/*.toml 2>/dev/null || true" | \
		awk '/^[[:space:]]*\[/ { qemu = ($0 ~ /^[[:space:]]*\[hypervisor\.qemu\][[:space:]]*$/) }
			qemu && /^[[:space:]]*path[[:space:]]*=/ { split($0, quoted, "\""); path = quoted[2] }
			END { print path }')"
	[[ -n "${hypervisor}" ]] || die "No [hypervisor.qemu] path in the ${KATA_HYPERVISOR} configuration"

	# shellcheck disable=SC2016 # envsubst takes the variable names literally
	REAL_HYPERVISOR="${hypervisor}" LAUNCH_CHANGE="$1" \
		envsubst '${REAL_HYPERVISOR} ${LAUNCH_CHANGE}' \
		< "${BATS_TEST_DIRNAME}/confidential-initdata-hypervisor.sh" > "${local_wrapper}"
	copy_file_to_host "${local_wrapper}" "${node}" "${wrapper}"
	exec_host "${node}" "chmod 0755 ${wrapper}"

	printf '[hypervisor.qemu]\npath = "%s"\n' "${wrapper}" > "${local_dropin}"
	set_kata_runtime_config_dropin_file "${node}" "${local_dropin}" > /dev/null || \
		die "Failed to install the ${local_dropin} drop-in"
}

remove_launch_change() {
	exec_host "${node}" "rm -f ${dropin:-} ${wrapper:-}"
}

# Create the pod in kata_pod, check that it stays in ContainerCreating, and
# that the agent exited with an error matching $1. Only an error that ends the
# agent is printed with the "Error: " prefix.
assert_agent_refused() {
	assert_pod_container_creating "${kata_pod}"
	assert_logs_contain "${node}" kata "${node_start_time}" "Error: $1"
}

@test "Pod without initdata starts when the launch field is unset" {
	create_initdata_pod ""
	k8s_create_pod "${kata_pod}"
	assert_logs_contain "${node}" kata "${node_start_time}" "${platform} launch field is unset, as expected without initdata"
}

@test "Pod with sha256 initdata starts when the launch field holds its digest" {
	start_pod_with_initdata sha256
}

@test "Pod with sha384 initdata starts when the launch field holds its digest" {
	start_pod_with_initdata sha384
}

@test "Pod with sha512 initdata starts when the launch field holds its digest" {
	start_pod_with_initdata sha512
}

# Each of these uses a different hash algorithm, so the launch field values in
# the expected messages also check how the runtimes pad or truncate each digest.

@test "Pod doesn't start when the guest gets initdata that differs from the launch field" {
	change_launch change-initdata
	create_initdata_pod sha256
	assert_agent_refused "${launch_field} is $(launch_field_for sha256), expected "
}

@test "Pod doesn't start when the launch field has a digest but the guest gets no initdata" {
	change_launch withhold-initdata
	create_initdata_pod sha384
	assert_agent_refused "${launch_field} is $(launch_field_for sha384), but no initdata was provided"
}

@test "Pod doesn't start when it has initdata but the launch field is unset" {
	change_launch unset-launch-field
	create_initdata_pod sha512
	assert_agent_refused "${launch_field} is $(launch_field_for), expected $(launch_field_for sha512)"
}

@test "Pod doesn't start when the guest can't read the launch field" {
	# Keep the guest driver that reads the field from loading. The agent still
	# detects SEV-SNP from its platform device, or TDX from the CPU flag. No
	# initdata, so the agent can't skip the read as having nothing to check.
	if is_snp_hypervisor; then
		create_initdata_pod "" "initcall_blacklist=sev_guest_driver_init"
		assert_agent_refused "create /sys/kernel/config/tsm/report/kata-agent-initdata: configfs-TSM is needed to read HOST_DATA"
	else
		create_initdata_pod "" "initcall_blacklist=tdx_guest_init"
		assert_agent_refused "read TDX MRCONFIGID"
	fi
}

teardown() {
	check_and_skip

	remove_launch_change
	teardown_common "${node}" "${node_start_time:-}"
}

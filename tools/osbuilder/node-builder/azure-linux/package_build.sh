#!/usr/bin/env bash
#
# Copyright (c) 2024 Microsoft Corporation
#
# SPDX-License-Identifier: Apache-2.0

set -o errexit
set -o pipefail
set -o errtrace

[[ -n "${DEBUG:-}" ]] && set -x

AGENT_BUILD_TYPE=${AGENT_BUILD_TYPE:-release}
CONF_PODS=${CONF_PODS:-no}
PACKAGE_VERSION=${PACKAGE_VERSION:-}
SHIM_REDEPLOY_CONFIG=${SHIM_REDEPLOY_CONFIG:-yes}

if [[ -z "${PACKAGE_VERSION}" ]]; then
	echo "PACKAGE_VERSION must identify the distro package release (e.g. \`3.32.0.kata0-6\`, or \`dev\`)" >&2
	exit 1
fi

script_dir="$(dirname "$(readlink -f "$0")")"
repo_dir="${script_dir}/../../../../"

common_file="${script_dir}/common.sh"
# shellcheck source=tools/osbuilder/node-builder/azure-linux/common.sh
source "${common_file}"

# Fast debug builds relink runtime-rs faster and skip kata-ctl. The Makefile sets BUILD_TYPE := release and only passes
# BUILD_TYPE=debug to its recipes, with AGENT_BUILD_TYPE=debug, when it builds its debug branch, so a BUILD_TYPE
# environment variable can't select them on its own. Kata-CC builds keep the release settings.
fast_debug_build=no
if [[ "${BUILD_TYPE:-}" == "debug" && "${AGENT_BUILD_TYPE}" == "debug" ]]; then
	case "${FAST_DEBUG_BUILD-yes}" in
	yes) [[ "${CONF_PODS}" == "yes" ]] || fast_debug_build=yes ;;
	no) ;;
	*) die "FAST_DEBUG_BUILD must be yes (default) or no, not '${FAST_DEBUG_BUILD}'" ;;
	esac
fi

# Other builds always build kata-ctl, whatever BUILD_KATA_CTL they inherit
build_kata_ctl=yes
if [[ "${fast_debug_build}" == "yes" ]]; then
	case "${BUILD_KATA_CTL:-no}" in
	yes | no) build_kata_ctl="${BUILD_KATA_CTL:-no}" ;;
	*) die "BUILD_KATA_CTL must be yes or no (default), not '${BUILD_KATA_CTL}'" ;;
	esac
fi

runtime_go_make_flags=(
	"SKIP_GO_VERSION_CHECK=1"
	# Upstream defaults src/runtime to STATIC=yes on x86_64, which exports
	# CGO_ENABLED=0. The Azure Linux Go toolchain (microsoft/go) defaults to
	# GOEXPERIMENT=systemcrypto for OpenSSL-backed, FIPS-capable crypto, and that
	# requires CGO_ENABLED=1
	"STATIC=no"
	"QEMUCMD="
	"FCCMD="
	"ACRNCMD="
	"STRATOVIRTCMD="
	"DEFAULT_HYPERVISOR=cloud-hypervisor"
	"DEFMEMSZ=0"
	"DEFSTATICSANDBOXWORKLOADMEM=512"
	"DEFVCPUS=0"
	"DEFSTATICSANDBOXWORKLOADVCPUS=1"
	"DEFVIRTIOFSDAEMON=${VIRTIOFSD_BINARY_LOCATION}"
	"PREFIX=${INSTALL_PATH_PREFIX}"
	# uvm_build.sh builds ext4 guest images; upstream now defaults to EROFS.
	'DEFROOTFSTYPE=\"ext4\"'
)

runtime_rs_make_flags=(
	"BUILD_TYPE=release"
	"LIBC=gnu"
	"HYPERVISOR=cloud-hypervisor"
	"OPENSSL_NO_VENDOR=Y"
	"PACKAGE_VERSION=${PACKAGE_VERSION}"
	"USE_BUILTIN_DB=false"
	"QEMUCMD="
	"FCCMD="
	"DEFVIRTIOFSDAEMON=${VIRTIOFSD_BINARY_LOCATION}"
	"PREFIX=${INSTALL_PATH_PREFIX}"
	"IMAGEPATH_CLH_AZURE=${UVM_PATH_DEFAULT}/${IMG_FILE_NAME}"
	"DEFMEMSZ=0"
	"DEFOVERHEADMEMSZ_CLH=0"
	"DEFSTATICSANDBOXWORKLOADMEM=512"
	"DEFVCPUS=0"
	"DEFOVERHEADVCPUS_CLH=0"
	"DEFSTATICSANDBOXWORKLOADVCPUS=1"
	'DEFROOTFSTYPE=\"ext4\"'
)

# Full LTO with a single codegen unit makes relinking runtime-rs take minutes after any change
if [[ "${fast_debug_build}" == "yes" ]]; then
	runtime_rs_make_flags+=("RELEASE_LTO=false" "RELEASE_CODEGEN_UNITS=16")
fi

# - for vanilla Kata we use the kernel binary and explicitly set DEFSTATICRESOURCEMGMT_CLH.
# - for ConfPods the OpenVMM SNP config boots an IGVM (kernel and dm-verity cmdline inside)
#   and already enables static resource management. The openvmm binary comes from its own
#   package, so its path is independent of the PREFIX variable.
if [[ "${CONF_PODS}" == "no" ]]; then
	runtime_go_make_flags+=("DEFSTATICRESOURCEMGMT_CLH=true" "KERNELPATH_CLH=${KERNEL_BINARY_LOCATION}")
	runtime_rs_make_flags+=("DEFSTATICRESOURCEMGMT_CLH=true" "KERNELPATH_CLH=${KERNEL_BINARY_LOCATION}")
else
	runtime_rs_make_flags+=(
		"OPENVMMPATH=${OPENVMM_LOCATION}"
		"IGVMPATH_OPENVMM_SNP=${UVM_PATH_DEFAULT}/${IGVM_FILE_NAME}"
		"IMAGEPATH_OPENVMM_AZURE=${UVM_PATH_DEFAULT}/${IMG_FILE_NAME}"
	)
fi

# On Mariner 3.0 we use cgroupsv2 with a single sandbox cgroup
if [[ "${OS_VERSION}" == "3.0" ]]; then
	runtime_go_make_flags+=("DEFSANDBOXCGROUPONLY=true")
	runtime_rs_make_flags+=("DEFSANDBOXCGROUPONLY_CLH=true")
fi

agent_make_flags=(
	"LIBC=gnu"
	"OPENSSL_NO_VENDOR=Y"
	"DESTDIR=${AGENT_INSTALL_DIR}"
	"BUILD_TYPE=${AGENT_BUILD_TYPE}"
)

# ConfPods guests enforce the policy and verify EROFS image layers with dm-verity
if [[ "${CONF_PODS}" == "yes" ]]; then
	agent_make_flags+=("AGENT_POLICY=yes" "USE_DEVMAPPER=yes")
fi

pushd "${repo_dir}" || exit

# Tells deploy-package that this build skipped kata-ctl on purpose, cleared before any build
kata_ctl_skipped="target/$(uname -m)-unknown-linux-gnu/release/kata-ctl.skipped"
rm -f "${kata_ctl_skipped}"

echo "Building runtime-go shim binary"
pushd src/runtime/ || exit
if [[ "${CONF_PODS}" == "yes" ]] || [[ "${OS_VERSION}" == "3.0" ]]; then
	make "${runtime_go_make_flags[@]}"
else
	# Mariner 2 pod sandboxing uses cgroupsv1 - note: cannot add the kernelparams in above assignments,
	# leads to quotation issue. Hence, implementing the conditional check right here at the time of the make command
	make "${runtime_go_make_flags[@]}" "KERNELPARAMS=systemd.legacy_systemd_cgroup_controller=yes systemd.unified_cgroup_hierarchy=0"
fi
popd || exit

echo "Building runtime-rs shim binary"
pushd src/runtime-rs/ || exit
if [[ "${SHIM_REDEPLOY_CONFIG}" == "yes" ]]; then
	rm -f "config/${SHIM_CONFIG_FILE_NAME_RUNTIME_RS}" "config/${SHIM_CONFIG_FILE_NAME_RUNTIME_RS_V2}" "config/${SHIM_CONFIG_FILE_NAME_OPENVMM_SNP}"
fi
make "${runtime_rs_make_flags[@]}"
popd || exit

if [[ "${build_kata_ctl}" == "yes" ]]; then
	echo "Building kata-ctl binary"
	pushd src/tools/kata-ctl/ || exit
	make "${runtime_rs_make_flags[@]}"
	popd || exit
else
	echo "Skipping kata-ctl binary in a fast debug build (BUILD_KATA_CTL=no)"
	# So that deploy-package doesn't install an older one
	rm -f "target/$(uname -m)-unknown-linux-gnu/release/kata-ctl"
	touch "${kata_ctl_skipped}"
fi

create_debug_shim_config() {
	local config_dir="$1"
	local release_cfg="$2"
	local debug_cfg="$3"

	pushd "${config_dir}" || exit
	echo "Creating shim debug configuration: ${debug_cfg}"
	cp "${release_cfg}" "${debug_cfg}"
	# Ensure debug is enabled in the shim config, regardless of whether the
	# template uses commented or uncommented keys.
	sed -i -E 's|^#?[[:space:]]*enable_debug[[:space:]]*=.*$|enable_debug = true|' "${debug_cfg}"
	sed -i -E 's|^#?[[:space:]]*debug_console_enabled[[:space:]]*=.*$|debug_console_enabled = true|' "${debug_cfg}"

	if [[ "${CONF_PODS}" == "yes" ]]; then
		echo "Adding debug igvm to SNP shim debug configuration"
		sed -i "s|${IGVM_FILE_NAME}|${IGVM_DBG_FILE_NAME}|g" "${debug_cfg}"
	fi
	popd || exit
}

create_preview_shim_config() {
	local config_dir="$1"
	local base_cfg="$2"
	local preview_cfg="$3"

	pushd "${config_dir}" || exit
	echo "Creating shim preview configuration: ${preview_cfg}"
	cp "${base_cfg}" "${preview_cfg}"
	# Enable VM templating and the settings it requires.
	sed -i 's|^\[hypervisor\.clh\]$|[factory]\nenable_template = true\ntemplate_path = "/run/vc/vm/template"\n\n[hypervisor.clh]|' "${preview_cfg}"
	sed -i 's|^shared_fs = "virtio-fs"$|shared_fs = "none"|' "${preview_cfg}"
	sed -i 's|^default_maxmemory = .*$|default_maxmemory = 2048|' "${preview_cfg}"
	popd || exit
}

create_debug_shim_config  "${CONFIG_DIR_RUNTIME_GO}" "${SHIM_CONFIG_FILE_NAME_RUNTIME_GO}" "${SHIM_DBG_CONFIG_FILE_NAME_RUNTIME_GO}"
create_debug_shim_config "${CONFIG_DIR_RUNTIME_RS}" "${SHIM_CONFIG_FILE_NAME_RUNTIME_RS}" "${SHIM_DBG_CONFIG_FILE_NAME_RUNTIME_RS}"

create_debug_shim_config "${CONFIG_DIR_RUNTIME_RS}" "${SHIM_CONFIG_FILE_NAME_RUNTIME_RS_V2}" "${SHIM_DBG_CONFIG_FILE_NAME_RUNTIME_RS_V2}"

if [[ "${CONF_PODS}" == "yes" ]]; then
	create_debug_shim_config "${CONFIG_DIR_RUNTIME_RS}" "${SHIM_CONFIG_FILE_NAME_OPENVMM_SNP}" "${SHIM_DBG_CONFIG_FILE_NAME_OPENVMM_SNP}"
fi

# Must run after create_debug_shim_config, the preview debug config derives from it.
create_preview_shim_config "${CONFIG_DIR_RUNTIME_GO}" "${SHIM_CONFIG_FILE_NAME_RUNTIME_GO}" "${SHIM_PREVIEW_CONFIG_FILE_NAME_RUNTIME_GO}"
create_preview_shim_config "${CONFIG_DIR_RUNTIME_GO}" "${SHIM_DBG_CONFIG_FILE_NAME_RUNTIME_GO}" "${SHIM_PREVIEW_DBG_CONFIG_FILE_NAME_RUNTIME_GO}"

echo "Building agent binary and generating service files"
pushd src/agent/ || exit
make "${agent_make_flags[@]}"
make install "${agent_make_flags[@]}"
popd || exit

popd || exit

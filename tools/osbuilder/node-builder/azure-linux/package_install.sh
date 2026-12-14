#!/usr/bin/env bash
#
# Copyright (c) 2024 Microsoft Corporation
#
# SPDX-License-Identifier: Apache-2.0

set -o errexit
set -o pipefail
set -o errtrace

[[ -n "${DEBUG:-}" ]] && set -x

CONF_PODS=${CONF_PODS:-no}
PREFIX=${PREFIX:-}
SHIM_REDEPLOY_CONFIG=${SHIM_REDEPLOY_CONFIG:-yes}
SHIM_USE_DEBUG_CONFIG=${SHIM_USE_DEBUG_CONFIG:-no}

script_dir="$(dirname "$(readlink -f "$0")")"
repo_dir="${script_dir}/../../../../"

common_file="${script_dir}/common.sh"
# shellcheck source=tools/osbuilder/node-builder/azure-linux/common.sh
source "${common_file}"

pushd "${repo_dir}" || exit

echo "Creating target directories"
mkdir -p "${PREFIX}/${SHIM_CONFIG_PATH}"
mkdir -p "${PREFIX}/${DEBUGGING_BINARIES_PATH}"
mkdir -p "${PREFIX}/${SHIM_BINARIES_PATH}"

RUNTIME_GO_SHIM="src/runtime/containerd-shim-kata-v2"
RUNTIME_RS_TARGET="target/$(uname -m)-unknown-linux-gnu/release"
RUNTIME_RS_SHIM="${RUNTIME_RS_TARGET}/containerd-shim-kata-v2"
KATA_CTL_BINARY="${RUNTIME_RS_TARGET}/kata-ctl"
SHIM_BINARY_RUNTIME_GO="${SHIM_BINARY_NAME}-go"
SHIM_BINARY_RUNTIME_RS="${SHIM_BINARY_NAME}-rs"

echo "Installing diagnosability binaries (monitor, runtime, collect-data script)"
cp -a --backup=numbered src/runtime/kata-monitor "${PREFIX}/${DEBUGGING_BINARIES_PATH}"
cp -a --backup=numbered src/runtime/kata-runtime "${PREFIX}/${DEBUGGING_BINARIES_PATH}"
chmod +x src/runtime/data/kata-collect-data.sh
cp -a --backup=numbered src/runtime/data/kata-collect-data.sh "${PREFIX}/${DEBUGGING_BINARIES_PATH}"
# Fast debug builds skip kata-ctl by default. Otherwise a missing kata-ctl fails the copy.
if [[ -f "${KATA_CTL_BINARY}" || ! -f "${KATA_CTL_BINARY}.skipped" ]]; then
	cp -a --backup=numbered "${KATA_CTL_BINARY}" "${PREFIX}/${DEBUGGING_BINARIES_PATH}"
else
	echo "Skipping kata-ctl binary: the package build didn't build it"
fi

if [[ "${CONF_PODS}" == "yes" ]]; then
	# ConfPods (OpenVMM SNP) is runtime-rs only
	echo "Installing shim binary: ${SHIM_BINARY_NAME}"
	cp -a --backup=numbered "${RUNTIME_RS_SHIM}" "${PREFIX}/${SHIM_BINARIES_PATH}/${SHIM_BINARY_NAME}"
	shim_config_src_dir="${CONFIG_DIR_RUNTIME_RS}"
else
	echo "Installing shim binaries side by side"
	cp -a --backup=numbered "${RUNTIME_GO_SHIM}" "${PREFIX}/${SHIM_BINARIES_PATH}/${SHIM_BINARY_RUNTIME_GO}"
	cp -a --backup=numbered "${RUNTIME_RS_SHIM}" "${PREFIX}/${SHIM_BINARIES_PATH}/${SHIM_BINARY_RUNTIME_RS}"

	default_shim_binary="${SHIM_BINARY_RUNTIME_GO}"
	shim_config_src_dir="${CONFIG_DIR_RUNTIME_GO}"

	if [[ "${USE_RUNTIME_RS}" == "yes" ]]; then
		default_shim_binary="${SHIM_BINARY_RUNTIME_RS}"
		shim_config_src_dir="${CONFIG_DIR_RUNTIME_RS}"
	fi

	echo "Installing default shim binary: ${default_shim_binary}"
	ln -sf --backup=numbered "${default_shim_binary}" "${PREFIX}/${SHIM_BINARIES_PATH}/${SHIM_BINARY_NAME}"
fi

if [[ "${SHIM_REDEPLOY_CONFIG}" == "yes" ]]; then

	if [[ "${CONF_PODS}" == "yes" ]]; then
		echo "Installing debug shim configuration: ${SHIM_DBG_CONFIG_FILE_NAME}"
		cp -a --backup=numbered "${shim_config_src_dir}/${SHIM_DBG_CONFIG_FILE_NAME}" "${PREFIX}/${SHIM_CONFIG_PATH}/${SHIM_DBG_CONFIG_INST_FILE_NAME}"
	else
		echo "Installing configurations side by side"
		cp -a --backup=numbered "${CONFIG_DIR_RUNTIME_GO}/${SHIM_CONFIG_FILE_NAME_RUNTIME_GO}" "${PREFIX}/${SHIM_CONFIG_PATH}/${SHIM_CONFIG_FILE_NAME_RUNTIME_GO}"
		cp -a --backup=numbered "${CONFIG_DIR_RUNTIME_RS}/${SHIM_CONFIG_FILE_NAME_RUNTIME_RS}" "${PREFIX}/${SHIM_CONFIG_PATH}/${SHIM_CONFIG_FILE_NAME_RUNTIME_RS}"
		cp -a --backup=numbered "${CONFIG_DIR_RUNTIME_GO}/${SHIM_DBG_CONFIG_FILE_NAME_RUNTIME_GO}" "${PREFIX}/${SHIM_CONFIG_PATH}/${SHIM_DBG_CONFIG_FILE_NAME_RUNTIME_GO}"
		cp -a --backup=numbered "${CONFIG_DIR_RUNTIME_RS}/${SHIM_DBG_CONFIG_FILE_NAME_RUNTIME_RS}" "${PREFIX}/${SHIM_CONFIG_PATH}/${SHIM_DBG_CONFIG_FILE_NAME_RUNTIME_RS}"

		echo "Installing preview (VM templating) configurations"
		cp -a --backup=numbered "${CONFIG_DIR_RUNTIME_GO}/${SHIM_PREVIEW_CONFIG_FILE_NAME_RUNTIME_GO}" "${PREFIX}/${SHIM_CONFIG_PATH}/${SHIM_PREVIEW_CONFIG_FILE_NAME_RUNTIME_GO}"
		cp -a --backup=numbered "${CONFIG_DIR_RUNTIME_GO}/${SHIM_PREVIEW_DBG_CONFIG_FILE_NAME_RUNTIME_GO}" "${PREFIX}/${SHIM_CONFIG_PATH}/${SHIM_PREVIEW_DBG_CONFIG_FILE_NAME_RUNTIME_GO}"

		echo "Installing runtime-rs kata-v2 configuration"
		cp -a --backup=numbered "${CONFIG_DIR_RUNTIME_RS}/${SHIM_CONFIG_FILE_NAME_RUNTIME_RS_V2}" "${PREFIX}/${SHIM_CONFIG_PATH}/${SHIM_CONFIG_FILE_NAME_RUNTIME_RS_V2}"
		cp -a --backup=numbered "${CONFIG_DIR_RUNTIME_RS}/${SHIM_DBG_CONFIG_FILE_NAME_RUNTIME_RS_V2}" "${PREFIX}/${SHIM_CONFIG_PATH}/${SHIM_DBG_CONFIG_FILE_NAME_RUNTIME_RS_V2}"
	fi

	echo "Installing default shim configuration: ${SHIM_CONFIG_FILE_NAME}"
	cp -a --backup=numbered "${shim_config_src_dir}/${SHIM_CONFIG_FILE_NAME}" "${PREFIX}/${SHIM_CONFIG_PATH}/${SHIM_CONFIG_INST_FILE_NAME}"

	if [[ "${SHIM_USE_DEBUG_CONFIG}" == "yes" ]]; then
		# We simply override the release config with the debug config,
		# which is probably fine when debugging. Not symlinking as that
		# would create cycles the next time this script is called.
		echo "Overriding shim configuration with debug configuration: ${SHIM_DBG_CONFIG_FILE_NAME}"
		cp -a --backup=numbered "${shim_config_src_dir}/${SHIM_DBG_CONFIG_FILE_NAME}" "${PREFIX}/${SHIM_CONFIG_PATH}/${SHIM_CONFIG_INST_FILE_NAME}"
	fi
else
	echo "Skipping installation of shim configuration"
fi

popd || exit

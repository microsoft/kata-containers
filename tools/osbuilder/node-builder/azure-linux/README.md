# Overview

This guide serves as a reference on how to build and install the underlying software stack for *Pod Sandboxing with AKS* and for *Confidential Containers on AKS* using Azure Linux.
This enables running Kata (Confidential) Containers via the OCI interface, or via a local kubelet, or leveraging AKS' Kubernetes solution.

In the following, the terms *Kata* and *Kata-CC* refer to *Pod Sandboxing with AKS* and *Confidential Containers on AKS*, respectively.
The term *building* refers to build the components from source, whereas the term *installing* refers to utilizing components released by the Azure Linux team for straightforward evaluation.

The guide provides the steps for two different environments:
- Azure Linux 3 based systems, such as Azure VMs
  - Variant I: Utilize released components
  - Variant II: Build components from source
- AKS nodes (based on Azure Linux 2 as of today)

# Steps for Azure Linux 3 based environments

## Set up AzL3 environment

While build can happen in any Azure Linux 3 based environment, the stack can only be evaluated on environments with proper virtualization support and, for Kata-CC, on top of AMD SEV-SNP. An example of such environment are Azure Linux 3 based Azure VMs using a proper SKU:
- Deploy an Azure Linux 3 VM via `az vm create` using a confidential child capable `_cc_v6` VM size
  - Example: `az vm create --resource-group <rg_name> --name <vm_name> --os-disk-size-gb <e.g. 60> --public-ip-sku Standard --size <e.g. Standard_DC8as_cc_v6> --admin-username azureuser --ssh-key-values <ssh_pubkey> --image <MicrosoftCBLMariner:azure-linux-3:azure-linux-3-gen2:latest>`
- SSH onto the VM

Not validated for evaluation: Install [Azure Linux 3](https://github.com/microsoft/azurelinux) on a bare metal machine supporting AMD SEV-SNP.

To merely build the stack, we refer to the official [Azure Linux GitHub page](https://github.com/microsoft/azurelinux) to set up an Azure Linux 3 environment.

## Deploy required host packages (incl. VMM, SEV-SNP capable kernel and Microsoft Hypervisor) and extend containerd configuration

Install relevant packages and extend `/etc/containerd/config.toml` to register the Kata(-CC) handlers and to unpack Kata-CC image layers as dm-verity protected EROFS layers, then reboot the system:
```
sudo dnf -y makecache
sudo dnf -y install kata-packages-host

# containerd's EROFS snapshotter (dmverity_mode) fails to load without dm_verity, taking the CRI plugin with it
echo dm_verity | sudo tee /etc/modules-load.d/kata-cc.conf

sudo tee -a /etc/containerd/config.toml 2&>1 <<EOF

[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.kata]
  runtime_type = "io.containerd.kata.v2"
  privileged_without_host_devices = true
  [plugins."io.containerd.grpc.v1.cri".containerd.runtimes.kata.options]
    ConfigPath = "/usr/share/defaults/kata-containers/configuration.toml"
[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.kata-cc]
  snapshotter = "erofs"
  runtime_type = "io.containerd.kata-cc.v2"
  privileged_without_host_devices = true
  [plugins."io.containerd.grpc.v1.cri".containerd.runtimes.kata-cc.options]
    ConfigPath = "/opt/confidential-containers/share/defaults/kata-containers/configuration-openvmm-azure-snp-runtime-rs.toml"

[plugins."io.containerd.service.v1.diff-service"]
  default = ["erofs", "walking"]
[plugins."io.containerd.snapshotter.v1.erofs"]
  dmverity_mode = "on"
  default_size = "0"
[plugins."io.containerd.differ.v1.erofs"]
  enable_dmverity = true
  mkfs_options = ["-T0", "--mkfs-time", "--sort=none"]
  enable_tar_index = false
[[plugins."io.containerd.transfer.v1.local".unpack_config]]
  platform = "linux/amd64"
  snapshotter = "erofs"
  differ = "erofs"
[[plugins."io.containerd.transfer.v1.local".unpack_config]]
  platform = "linux/amd64"
  snapshotter = "overlayfs"
  differ = "walking"
EOF

sudo reboot
```

Notes on the Kata-CC EROFS settings:
- Selecting `snapshotter = "erofs"` alone does not protect the layers. The EROFS differ creates the dm-verity metadata (`enable_dmverity`) that the snapshotter passes to the shim (`dmverity_mode`). runtime-rs then gives the guest each layer as a dm-verity protected block device. Without this metadata, single-layer images fail to start on OpenVMM, and multi-layer images run without layer verification.
- Keep the layers unmerged: do not set `max_unmerged_layers`. OpenVMM does not support fsmerged EROFS layers.
- `unpack_config` replaces containerd's defaults, so it also lists `overlayfs` for regular (runc) pods.
- If `/etc/containerd/config.toml` already defines any of these tables, add the keys to the existing tables instead of appending; duplicate tables are a TOML error. Check the result with `sudo containerd config dump | grep -E 'dmverity|unpack_config' -A3`.
- Configure this before pulling images. Layers pulled before have no dm-verity metadata: remove them (`sudo ctr -n k8s.io snapshots --snapshotter erofs rm <key>`) and pull again.

## Variant I: Utilize released components to assemble the UVM

While the priorly installed `kata-packages-host` package delivers all host-side components, the tools required to assemble the UVM components are delivered through the `kata-packages-uvm-build` package.
Using this package, it is straightforward to assemble the UVM and then to run pods.

For Kata:
```
sudo dnf -y install kata-packages-uvm-build
pushd /opt/kata-containers/uvm/tools/osbuilder/node-builder/azure-linux
sudo make uvm
sudo make deploy-uvm
popd
```

For Kata-CC (see *IGVM tooling for ConfPods* for `IGVMFILEGEN` and `SNP_BOOTSHIM`):
```
sudo dnf -y install kata-packages-uvm-build
pushd /opt/confidential-containers/uvm/tools/osbuilder/node-builder/azure-linux
# Note: see explanation on AGENT_POLICY_FILE below. We build with a permissive agent policy
# as security policy annotations part of the pod metadata field are not passed to the shim.
# This setup SHOULD NOT BE USED for Confidential Containers in production.
sudo IGVMFILEGEN=<path> SNP_BOOTSHIM=<path> make AGENT_POLICY_FILE=allow-all.rego uvm-confpods
sudo make deploy-confpods-uvm
popd
```

You environment is ready. Continue with section *Run Kata (Confidential) Containers*

## Variant II: Build components from source

### Install AzL3 build dependencies

```
sudo dnf -y install git golang rust cargo build-essential protobuf-compiler protobuf-devel expect openssl-devel clang-devel libseccomp-devel btrfs-progs-devel device-mapper-devel cmake fuse-devel kata-packages-uvm-build
```

Continue with the section *Build the Kata(-CC) host and guest components from source and install*.

# Steps for AKS nodes

## Set up AKS environment

- Deploy a [Confidential Containers for AKS cluster](https://learn.microsoft.com/en-us/azure/aks/deploy-confidential-containers-default-policy) via `az aks create` (using `AzureLinux` as `os-sku`). Note, this way the bits built in this guide will already be present on the cluster's Azure Linux based nodes.
- Deploy a debugging pod onto one of the nodes
- From the debugging pod, SSH onto the node you intend to use to build on.

As released components are already pre-installed onto AKS nodes, the remainder of this section focuses on how to (re-)build the components from source.

## Install AKS build dependencies

```
sudo dnf -y makecache
sudo dnf -y install git golang rust cargo build-essential protobuf-compiler protobuf-devel expect openssl-devel clang-devel libseccomp-devel btrfs-progs-devel device-mapper-devel cmake fuse-devel kata-packages-uvm-build parted qemu-img
```

From here on, continue with the following section to build.

# Build the Kata(-CC) host and guest components from source and install

Clone the Microsoft's fork of the kata-containers repository:

```git clone https://github.com/microsoft/kata-containers.git```

## IGVM tooling for ConfPods

The ConfPods UVM is booted by OpenVMM from AMD SEV-SNP IGVM files, generated by `make uvm-confpods` (through `tools/osbuilder/igvm-builder`) with OpenVMM's `igvmfilegen` and `snp_bootshim`, built with the Kata launch-sizing support. The build does not fetch or build these tools: pass prebuilt binaries with `IGVMFILEGEN=<path>` and `SNP_BOOTSHIM=<path>`. Both must come from the same build. They are planned to be shipped by `kata-packages-uvm-build`.

The measured guest kernel is the `kernel-uvm` package's `bzImage` (`/usr/share/cloud-hypervisor/bzImage`).

## Build and deploy

To build and install Kata components, run:
```
pushd kata-containers/tools/osbuilder/node-builder/azure-linux
make PACKAGE_VERSION=<distro-package-release> all
sudo make deploy
popd
```

To build and install Kata-CC components, use the `all-confpods` and `deploy-confpods` targets:
```
pushd kata-containers/tools/osbuilder/node-builder/azure-linux
make PACKAGE_VERSION=<distro-package-release> all-confpods
sudo make deploy-confpods
popd
```

The `all[-confpods]` target runs the targets `package[-confpods]` and `uvm[-confpods]` in a single step (the `uvm[-confpods]` target depends on the `package[-confpods]` target). The `deploy[-confpods]` target moves the build artifacts to proper places (and calls into `deploy[-confpods]-package`, `deploy[-confpods]-uvm`).

Notes:
  - `PACKAGE_VERSION` is required when building packages and must identify the
    distro package release, for example `3.32.0.kata0-6`. Runtime-rs uses it as
    the snapshot compatibility version so package security revisions cannot
    restore incompatible snapshots silently. This is the Kata package version,
    not the host OS version. Direct runtime-rs builds use the repository's
    `VERSION` unless this value is overridden.
  - To retrieve more detailed build output, prefix the make commands with `DEBUG=1`.
  - To build an IGVM file for CondPods with a non-default SVN of 0, prefix the `make uvm-confpods` command with `IGVM_SVN=<number>`
  - For build and deployment of both Kata and Kata-CC artifacts, first run the `make all` and `make deploy` commands to build and install the Kata Containers for AKS components followed by `make clean`, and then run `make all-confpods` and `make deploy-confpods` to build and install the Confidential Containers for AKS components - or vice versa (using `make clean-confpods`).

## Debug builds

This section describes how to build and deploy in debug mode.

`make all-confpods` takes the following variables:

 * `AGENT_BUILD_TYPE`: Specify `release` (default) to build the agent in
   release mode, or `debug` to build it in debug mode.
 * `AGENT_POLICY_FILE`: Specify `allow-set-policy.rego` (default) to use
   a restrictive policy, or `allow-all.rego` to use a permissive policy.

`make deploy-confpods` takes the following variable:

 * `SHIM_USE_DEBUG_CONFIG`: Specify `no` (default) to use the production
   configuration, or `yes` to use the debug configuration (all debug
   logging enabled). In this case you'll want to enable debug logging
   in containerd as well. Note that this variable has no effect if
   `SHIM_REDEPLOY_CONFIG=no`.

In general, you can specify the debug configuration for all the above
variables by using `BUILD_TYPE=debug` as such:

```shell
sudo make PACKAGE_VERSION=<distro-package-release> BUILD_TYPE=debug all-confpods deploy-confpods
```

Also note that make still lets you override the other variables even
after setting `BUILD_TYPE`. For example, you can use the production shim
config with `BUILD_TYPE=debug`:

```shell
sudo make PACKAGE_VERSION=<distro-package-release> BUILD_TYPE=debug SHIM_USE_DEBUG_CONFIG=no all-confpods deploy-confpods
```

### Faster debug builds

Release builds link the runtime-rs shim with full link-time optimization
(LTO) and a single codegen unit, which takes minutes after any change.
With `BUILD_TYPE=debug`, the `package` target links it without full LTO
and with 16 codegen units instead. The shim is less optimized but still
built with the Cargo release profile. Kata-CC builds (`package-confpods`)
keep the release settings. To keep them in a debug build too, set
`FAST_DEBUG_BUILD=no` (default `yes`).

Fast debug builds also skip building `kata-ctl`, a diagnostic tool that
pods don't need, unless `BUILD_KATA_CTL=yes` (default `no`). When the
build skips it, `deploy-package` doesn't install `kata-ctl` either, so any
`kata-ctl` already installed on the node stays in place. Other builds
always build `kata-ctl`.

Pass these settings as make variables, not environment variables, since
`sudo` drops environment variables:

```shell
make PACKAGE_VERSION=<distro-package-release> BUILD_TYPE=debug package
sudo make PACKAGE_VERSION=<distro-package-release> BUILD_TYPE=debug deploy-package
```

### Prevent redeploying the shim configuration

If you're manually modifying the shim configuration directly on the host
during development and you don't want to redeploy and overwrite that
file each time you redeploy binaries, you can separately specify the
`SHIM_REDEPLOY_CONFIG` (default `yes`):

```shell
sudo make PACKAGE_VERSION=<distro-package-release> SHIM_REDEPLOY_CONFIG=no all-confpods deploy-confpods
```

Note that this variable is independent from the other variables
mentioned above. So if you want to avoid redeploying the shim
configuration AND build in debug mode, you have to use the following
command:

```shell
sudo make PACKAGE_VERSION=<distro-package-release> BUILD_TYPE=debug SHIM_REDEPLOY_CONFIG=no all-confpods deploy-confpods
```

# Run Kata (Confidential) Containers

## Run via CRI or via containerd API

Use e.g. `crictl` (or `ctr`) to schedule Kata (Confidential) containers, referencing either the Kata or Kata-CC handlers.

Note: On Kubernetes nodes, pods created via `crictl` will be deleted by the control plane.

The following instructions serve as a general reference:
- Install `crictl`, `cni` binaries, and set runtime endpoint in `crictl` configuration:

  ```
  sudo dnf -y install cri-tools cni
  sudo crictl config --set runtime-endpoint=unix:///run/containerd/containerd.sock
  ```

- Set a proper CNI configuration and create a sample pod manifest: This step is omitted as it depends on the individual needs.

- Run pods with `crictl`, for example:

  `sudo crictl runp -T 30s -r <handler-name> <sample-pod.yaml>`

- Run containers with `ctr`, for example a confidential container:

  `sudo ctr -n=k8s.io image pull --snapshotter=erofs docker.io/library/busybox:latest`

  `sudo ctr -n=k8s.io run --cni --runtime io.containerd.run.kata-cc.v2 --runtime-config-path /opt/confidential-containers/share/defaults/kata-containers/configuration-openvmm-azure-snp-runtime-rs.toml --snapshotter erofs -t --rm docker.io/library/busybox:latest hello sh`

For further usage we refer to the upstream `crictl` (or `ctr`) and CNI documentation.

## Run via Kubernetes

If your environment was set up through `az aks create` the respective node is ready to run Kata (Confidential) Containers as AKS Kubernetes pods.
Other types of Kubernetes clusters should work as well. While this document doesn't cover how to set-up those clusters, you can
apply the kata and kata-cc runtime classes to your cluster from the machine that holds your kubeconfig file, for example:
```
cat << EOF > runtimeClass-kata-cc.yaml
kind: RuntimeClass
apiVersion: node.k8s.io/v1
metadata:
    name: kata-cc
handler: kata-cc
overhead:
    podFixed:
        memory: "600Mi"
scheduling:
  nodeSelector:
    katacontainers.io/kata-runtime: "true"
EOF

cat << EOF > runtimeClass-kata.yaml
kind: RuntimeClass
apiVersion: node.k8s.io/v1
metadata:
    name: kata
handler: kata
overhead:
    podFixed:
        memory: "600Mi"
scheduling:
  nodeSelector:
    katacontainers.io/kata-runtime: "true"
EOF

kubectl apply -f runtimeClass-kata-cc.yaml -f runtimeClass-kata.yaml
```

And label your node appropriately:
```
kubectl label node <nodename> katacontainers.io/kata-runtime=true
```

# Build attestation scenarios
The build artifacts for the UVM ConfPods target include the release and debug IGVM files (`kata-containers-igvm[-debug].img`), their unsigned reference measurements as emitted by `igvmfilegen` (`kata-containers-igvm[-debug]-snp.{json,cbor,idblock}`), and a `SHA256SUMS` file covering the UVM artifacts. The IGVM file is being loaded into memory measured by the AMD SEV-SNP PSP (when a Confidential Container is started). With this and with the Kata security policy feature, attestation scenarios can be built: the reference measurement (often referred to as 'endorsement') can, for example, be signed by a trusted party (such as Microsoft in Confidential Containers on AKS) and be compared with the actual measurement part of the attestation report. The latter can be retrieved through respective system calls inside the Kata Confidential Containers Guest VM.

An example for an attestation scenario through Microsoft Azure Attestation is presented in [Attestation in Confidential containers on Azure Container Instances](https://learn.microsoft.com/en-us/azure/container-instances/confidential-containers-attestation-concepts).
Documentation for leveraging the Kata security policy feature can be found in [Security policy for Confidential Containers on Azure Kubernetes Service](https://learn.microsoft.com/en-us/azure/confidential-computing/confidential-containers-aks-security-policy).

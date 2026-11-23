#!/bin/sh
# Shared by Containerlab startup and the installer for already running nodes.
#
# This script only installs inspection tools. It must run AFTER the node's
# network configuration in the topology exec list, so a missing internet
# connection can never leave routing or SRv6 policy unconfigured.
set -eu

# Seconds allowed for the package download before giving up.
INSTALL_TIMEOUT="${INSTALL_TIMEOUT:-180}"

if command -v tshark >/dev/null 2>&1 && ip -j link show >/dev/null 2>&1; then
    tshark --version
    exit 0
fi

if [ "$(id -u)" != 0 ]; then
    echo 'TShark installation requires root inside the container.' >&2
    exit 1
fi

# Hosts behind a VPN (e.g. a WireGuard tunnel with MTU 1280) silently drop
# full-size 1500-byte TCP packets coming back to containers, so downloads
# hang forever. 1280 is the IPv6 minimum MTU and fits every tunnel; it is
# applied to the management interface (eth0) only during the download and
# restored afterwards. Lab data interfaces are never touched.
MGMT_MTU=''
if [ -e /sys/class/net/eth0/mtu ]; then
    MGMT_MTU="$(cat /sys/class/net/eth0/mtu)"
    if [ "$MGMT_MTU" -gt 1280 ]; then
        ip link set dev eth0 mtu 1280 || MGMT_MTU=''
    else
        MGMT_MTU=''
    fi
fi
restore_mtu() {
    if [ -n "$MGMT_MTU" ]; then
        ip link set dev eth0 mtu "$MGMT_MTU" || true
    fi
}
trap restore_mtu EXIT

# Bound each download when the image provides `timeout` (BusyBox and coreutils do).
limited() {
    if command -v timeout >/dev/null 2>&1; then
        timeout "$INSTALL_TIMEOUT" "$@"
    else
        "$@"
    fi
}

status=0
if command -v apk >/dev/null 2>&1; then
    # All current lab images are Alpine; use their configured release repositories.
    limited apk add --no-cache tshark iproute2 || status=$?
elif command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    { limited apt-get update &&
      limited apt-get install -y --no-install-recommends tshark iproute2; } || status=$?
else
    echo 'Unsupported image: expected apk or apt-get for TShark installation.' >&2
    exit 1
fi

if [ "$status" != 0 ]; then
    echo "Tool installation failed or timed out after ${INSTALL_TIMEOUT}s (exit $status)." >&2
    echo 'Check internet access from the management network; the lab network configuration is unaffected.' >&2
    exit "$status"
fi

# Phase 1 and Phase 2 require JSON-capable iproute2, not BusyBox ip.
ip -j link show >/dev/null
tshark --version

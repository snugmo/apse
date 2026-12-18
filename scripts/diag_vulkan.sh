#!/bin/sh
# Diagnose why RADV (libvulkan_radeon.so) finds no physical device
# inside the apse sandbox. Run with:
#   apse run --gpu --vulkan --debug -- /bin/sh scripts/diag_vulkan.sh
#
# RADV enumerates by: (1) opening the DRM card node, (2) driving it
# through DRM ioctls, (3) correlating the card to a PCI device via
# /sys. This probe tests each leg in order.
#
# NOTE: this tests the *device-access* legs only. A pass on all three
# means the sandbox's GPU device layer is healthy; a RADV "no physical
# devices" after that points at RADV's device *initialization* (the
# amdgpu IP-discovery ioctl / queue+memory queries), which the raw
# probes here do not exercise — strace the enumeration to see it.

CARD=""
for n in /dev/dri/card*; do
    [ -e "$n" ] || continue
    CARD="$n"
    break
done
if [ -z "$CARD" ]; then
    echo "FAIL: no /dev/dri/card* node visible in the sandbox"
    exit 1
fi
echo "card node: $CARD"

# Leg 1: can the app open the card node rw? (the ACL + Landlock /dev
# grant). os.open(O_RDWR) is the correct probe for a device node —
# Python's open(...,'rb+') builds a BufferedRandom that seeks, and a
# character device is not seekable, so it raises UnsupportedOperation
# even when the open itself would succeed.
if python3 -c "
import os, sys
fd = os.open(sys.argv[1], os.O_RDWR)
os.close(fd)
" "$CARD" 2>/dev/null; then
    echo "leg1 open-rw: OK"
else
    echo "leg1 open-rw: FAIL — the card node is not openable rw (ACL or Landlock)"
    exit 1
fi

# Leg 2: does the card node answer a DRM ioctl? (DRM_IOCTL_VERSION =
# 0xC0186400). A successful reply means the kernel's DRM subsystem is
# driving this node for this process — the seccomp/ioctl path is open
# (nono's filter traps only openat/openat2; ioctl passes through).
if python3 -c "
import fcntl, os, sys
fd = os.open(sys.argv[1], os.O_RDWR)
buf = bytearray(64)
fcntl.ioctl(fd, 0xC0186400, buf)
os.close(fd)
print('leg2 drm-ioctl: OK (version major=%d)' % buf[0])
" "$CARD" 2>/dev/null; then
    :
else
    echo "leg2 drm-ioctl: FAIL — the card node does not answer DRM_IOCTL_VERSION"
    echo "  (the seccomp/ioctl path is blocked, or the node is not DRM-driven)"
    exit 1
fi

# Leg 3: can the app correlate the card to a PCI device via /sys?
# Only the *card* node's `device` symlink is the PCI device; the
# connector entries (card1-DP-1, card1-HDMI-A-1, …) are children of
# the card and their `device` points back at the card, not at a PCI
# device — so they are skipped (their vendor/device "failure" is
# expected, not a fault).
echo "leg3 sysfs:"
for c in /sys/class/drm/card*; do
    [ -e "$c" ] || continue
    base=$(basename "$c")
    case "$base" in
        *-*) continue ;;  # output connector, not a card/PCI device
    esac
    dev="$c/device"
    if [ -e "$dev" ]; then
        echo "  $base -> device: OK ($(readlink "$dev" 2>/dev/null || echo dir))"
        if [ -r "$dev/vendor" ] && [ -r "$dev/device" ]; then
            echo "    vendor=$(cat "$dev/vendor") device=$(cat "$dev/device")"
        else
            echo "    FAIL: vendor/device unreadable"
        fi
    else
        echo "  $base -> device: DANGLING (the symlink target is not in the sandbox)"
    fi
done

echo "diag done"

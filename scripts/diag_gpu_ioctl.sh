#!/bin/sh
# Isolate the GPU failure: is it the device's ioctl path (Landlock
# IoctlDev / seccomp / SELinux) or RADV's device initialization?
#
# Run: apse run --gpu --vulkan --debug -- /bin/sh scripts/diag_gpu_ioctl.sh
#
# The test: open the card node and issue a sequence of DRM ioctls of
# increasing specificity. leg2 (VERSION) is answered by the DRM core
# for any node; the amdgpu-specific ioctls (AMDGPUINFO = 0xC03064A0,
# the GEM/BO domain queries) are what RADV's init actually needs. If
# VERSION passes but AMDGPUINFO fails, the blocker is the device's
# ioctl path beyond the core, not RADV.

CARD=""
for n in /dev/dri/card*; do [ -e "$n" ] || continue; CARD="$n"; break; done
[ -z "$CARD" ] && { echo "FAIL: no card node"; exit 1; }
echo "card: $CARD"

python3 - "$CARD" <<'PY'
import os, sys, fcntl, struct, errno
card = sys.argv[1]
fd = os.open(card, os.O_RDWR)
print("open O_RDWR: OK (fd=%d)" % fd)

def ioctl(name, nr, arg=0):
    try:
        r = fcntl.ioctl(fd, nr, arg if isinstance(arg, bytearray) else struct.pack("Q", arg))
        print("%-28s OK  -> %r" % (name, r[:16] if isinstance(r, (bytes, bytearray)) else r))
        return True
    except OSError as e:
        print("%-28s FAIL errno=%d (%s)" % (name, e.errno, errno.errorcode.get(e.errno, "?")))
        return False

# DRM_IOCTL_VERSION = _IOWR('d', 0x00, struct drm_version) = 0xC0186400
buf = bytearray(64)
ioctl("DRM_IOCTL_VERSION", 0xC0186400, buf)

# DRM_IOCTL_GET_UNIQUE = _IOR('d', 0x01, struct drm_unique) = 0x80186401
# (returns the unique name; a core ioctl, should work on any DRM node)
ioctl("DRM_IOCTL_GET_UNIQUE", 0x80186401, bytearray(24))

# DRM_IOCTL_GEM_OPEN = _IOWR('d', 0xb3, struct drm_gem_open) — needs a
# real arg struct; skip (needs libdrm). Instead the amdgpu-specific:
# DRM_IOCTL_AMDGPU_INFO = _IOWR('d', 0xa0, struct drm_amdgpu_info) = 0xC03064A0
# This is THE ioctl RADV's init depends on; if it fails, RADV drops
# the device with "no physical devices".
info = bytearray(0x30)
ioctl("DRM_IOCTL_AMDGPU_INFO", 0xC03064A0, info)

# DRM_IOCTL_MODE_GETRESOURCES = _IOWR('d', 0xa0, struct drm_mode_card_res)
# = 0xC05064A0 — the KMS resource query RADV also uses.
res = bytearray(0x50)
ioctl("DRM_IOCTL_MODE_GETRESOURCES", 0xC05064A0, res)

os.close(fd)
print("done")
PY

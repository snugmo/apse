#!/bin/sh
# Isolate the GPU failure: is it the device's ioctl path (Landlock
# IoctlDev / seccomp / SELinux) or RADV's device initialization?
#
# Run: apse run --gpu --vulkan --debug -- /bin/sh scripts/diag_gpu_ioctl.sh
#
# The test: open the card node and issue a sequence of DRM ioctls of
# increasing specificity. leg2 (VERSION) is answered by the DRM core
# for any node; the amdgpu-specific ioctls (AMDGPU_INFO = 0x40206445,
# the GEM/BO domain queries) are what RADV's init actually needs. If
# VERSION passes but AMDGPU_INFO fails, the blocker is the device's
# ioctl path beyond the core, not RADV.
#
# The constants below are derived from the uapi headers with the real
# macros (cc on <drm/drm.h>, <drm/amdgpu_drm.h>, <drm/drm_mode.h>):
#   DRM_IOCTL_VERSION           = _IOWR('d', 0x00, drm_version)       0xC0406400
#   DRM_IOCTL_GET_UNIQUE        = _IOWR('d', 0x01, drm_unique)        0xC0106401
#   DRM_IOCTL_MODE_GETRESOURCES = _IOWR('d', 0xa0, drm_mode_card_res) 0xC04064A0
#   DRM_IOCTL_AMDGPU_INFO       = _IOW ('d', 0x45, drm_amdgpu_info)   0x40206445
# (DRM_COMMAND_BASE=0x40 + DRM_AMDGPU_INFO=0x05 = nr 0x45; note it's
# DRM_IOW, not IOWR — amdgpu reads the query id, writes nothing.)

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

# DRM_IOCTL_VERSION = _IOWR('d', 0x00, struct drm_version) = 0xC0406400
# (sizeof drm_version = 64)
buf = bytearray(64)
ioctl("DRM_IOCTL_VERSION", 0xC0406400, buf)

# DRM_IOCTL_GET_UNIQUE = _IOWR('d', 0x01, struct drm_unique) = 0xC0106401
# (returns the unique name; a core ioctl, should work on any DRM node;
# sizeof drm_unique = 16)
ioctl("DRM_IOCTL_GET_UNIQUE", 0xC0106401, bytearray(16))

# DRM_IOCTL_GEM_OPEN = _IOWR('d', 0x0b, struct drm_gem_open) — needs a
# real arg struct; skip (needs libdrm). Instead the amdgpu-specific:
# DRM_IOCTL_AMDGPU_INFO = _IOW('d', 0x45, struct drm_amdgpu_info) = 0x40206445
# (nr = DRM_COMMAND_BASE 0x40 + DRM_AMDGPU_INFO 0x05 = 0x45; IOW not
# IOWR, sizeof drm_amdgpu_info = 32). The previous 0xC03064A0 was
# _IOWR('d', 0xa0, size 0x30) — i.e. GEM_OPEN's nr with GETRESOURCES'
# size and IOWR direction — which ENOTTYs on real amdgpu and can
# false-pass on virtio-gpu's capset ioctl space. This is THE ioctl
# RADV's init depends on; if it fails, RADV drops the device with
# "no physical devices".
#
# The struct must carry a *real* query, not a zeroed one: a zeroed
# `query` is AMDGPU_INFO_ACCEL_WORKING (0x00), whose return is a u32
# the kernel writes to `return_pointer` — address 0 here, so the
# kernel's copy_to_user fails and the ioctl errors with EFAULT. Use
# AMDGPU_INFO_MEMORY (0x19): the kernel fills a userspace buffer
# (allocated below) and writes its size + pointer back into the arg
# struct, so a success proves the whole ioctl path works.
import ctypes
AMDGPU_INFO_MEMORY = 0x19
# A real userspace buffer for the kernel to write into (ctypes gives a
# real address; a bytearray's data does not live at the object's address).
mem_buf = (ctypes.c_ubyte * 64)()
mem_addr = ctypes.addressof(mem_buf)
# drm_amdgpu_memory: avail_vram, total_vram, avail_gtt, total_gtt,
# vis_vram_usage, gtt_usage — six u64s. We advertise 48 bytes.
mem_size = 6 * 8
info = struct.pack(
    "=QII",
    mem_addr,             # return_pointer: a real userspace address
    mem_size,             # return_size: bytes the kernel may write
    AMDGPU_INFO_MEMORY,
) + bytes(16)             # the union, zeroed (unused by this query)
ok = ioctl("DRM_IOCTL_AMDGPU_INFO", 0x40206445, bytearray(info))
if ok:
    avail_vram, total_vram, avail_gtt, total_gtt, vis_usage, gtt_usage = struct.unpack(
        "=QQQQQQ", bytes(mem_buf)[: 6 * 8]
    )
    print(
        "    memory: avail_vram=%d total_vram=%d avail_gtt=%d total_gtt=%d"
        % (avail_vram, total_vram, avail_gtt, total_gtt)
    )

# DRM_IOCTL_MODE_GETRESOURCES = _IOWR('d', 0xa0, struct drm_mode_card_res)
# = 0xC04064A0 (sizeof drm_mode_card_res = 64) — the KMS resource query
# RADV also uses.
res = bytearray(64)
ioctl("DRM_IOCTL_MODE_GETRESOURCES", 0xC04064A0, res)

os.close(fd)
print("done")
PY

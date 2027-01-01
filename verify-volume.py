#!/usr/bin/env python3
"""Destructively verify the addressable capacity of one USB disk on Linux."""
import argparse
import array
import fcntl
import hashlib
import json
import mmap
import os
import re
import stat
import struct
import sys
from pathlib import Path

CHUNK_BYTES = 1024 * 1024
BLKGETSIZE64 = (2 << 30) | (struct.calcsize("P") << 16) | (0x12 << 8) | 114


def text_at(path):
    return path.read_text(encoding="ascii").strip()


def select_disk(port, usb_id, device, expected_bytes):
    if not re.fullmatch(r"[0-9]+-[0-9]+(?:\.[0-9]+)*", port):
        raise ValueError(f"Invalid USB topology address: {port!r}")
    if not re.fullmatch(r"sd[a-z]+", device.name) or device.parent != Path("/dev"):
        raise ValueError("Select the entire USB SCSI disk using its /dev/sdX path")

    usb = (Path("/sys/bus/usb/devices") / port).resolve(strict=True)
    observed_id = f"{text_at(usb / 'idVendor')}:{text_at(usb / 'idProduct')}"
    if observed_id != usb_id:
        raise ValueError(f"Port {port} contains {observed_id}, expected {usb_id}")
    disk = (Path("/sys/class/block") / device.name).resolve(strict=True)
    if usb not in disk.parents or (disk / "partition").exists():
        raise ValueError(f"{device} is not the whole disk on USB port {port}")

    actual_bytes = int(text_at(disk / "size")) * 512
    if actual_bytes == 0:
        raise ValueError("The controller currently exposes zero addressable bytes")
    if actual_bytes != expected_bytes:
        raise ValueError(f"Capacity changed from {expected_bytes} to {actual_bytes} bytes")
    sector = int(text_at(disk / "queue" / "logical_block_size"))
    if CHUNK_BYTES % sector or os.sysconf("SC_PAGE_SIZE") % sector or actual_bytes % sector:
        raise ValueError(f"Unsupported direct I/O alignment: {sector} bytes")

    partitions = [path for path in disk.iterdir() if (path / "partition").is_file()]
    devices = [disk, *partitions]
    busy = {line.split()[2] for line in Path("/proc/self/mountinfo").read_text().splitlines()}
    for target in devices:
        if text_at(target / "dev") in busy or next((target / "holders").iterdir(), None):
            raise OSError(f"{target.name} is mounted or held by another device")

    device_number = text_at(disk / "dev")
    generation = text_at(usb / "devnum")

    def confirm():
        if text_at(usb / "devnum") != generation or text_at(disk / "dev") != device_number:
            raise OSError("USB device changed during verification")

    return device_number, confirm


def open_disk(device, device_number, expected_bytes):
    flags = os.O_RDWR | os.O_EXCL | os.O_DIRECT | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open(device, flags)
    try:
        info = os.fstat(fd)
        observed = f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
        if not stat.S_ISBLK(info.st_mode) or observed != device_number:
            raise OSError("Opened device does not match the selected block device")
        capacity = array.array("Q", [0])
        fcntl.ioctl(fd, BLKGETSIZE64, capacity, True)
        if capacity[0] != expected_bytes:
            raise OSError("Opened block-device capacity does not match the expected size")
        return fd
    except BaseException:
        os.close(fd)
        raise


def io_pass(fd, size, seed, confirm, write):
    phase = "write" if write else "read"
    next_report = max(CHUNK_BYTES, size // 10)
    with mmap.mmap(-1, CHUNK_BYTES) as window:
        for offset in range(0, size, CHUNK_BYTES):
            confirm()
            length = min(CHUNK_BYTES, size - offset)
            expected = hashlib.shake_256(seed + offset.to_bytes(8, "little")).digest(length)
            with memoryview(window)[:length] as chunk:
                if write:
                    chunk[:] = expected
                    count = os.pwritev(fd, [chunk], offset)
                else:
                    count = os.preadv(fd, [chunk], offset)
                if count != length:
                    raise OSError(f"Short {phase} at byte {offset}: {count} of {length}")
                if not write and chunk != expected:
                    difference = next(i for i, (actual, wanted) in enumerate(zip(chunk, expected))
                                      if actual != wanted)
                    raise OSError(f"Readback differs at byte {offset + difference}")
            if offset + length >= next_report or offset + length == size:
                print(f"{phase} {offset + length}/{size} bytes", file=sys.stderr, flush=True)
                next_report += max(CHUNK_BYTES, size // 10)
    if write:
        os.fsync(fd)
    confirm()
    return size


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", required=True, help="USB topology address")
    parser.add_argument("--usb-id", required=True, help="live VID:PID")
    parser.add_argument("--device", type=Path, required=True, help="whole USB disk path")
    parser.add_argument("--bytes", type=int, required=True, help="expected live capacity in bytes")
    parser.add_argument("--erase-all", action="store_true", required=True,
                        help="authorize overwrite of every addressable byte")
    args = parser.parse_args()
    if args.bytes <= 0 or not re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{4}", args.usb_id.lower()):
        parser.error("Provide a positive capacity and the exact USB VID:PID")
    try:
        device_number, confirm = select_disk(args.port, args.usb_id.lower(), args.device, args.bytes)
        fd = open_disk(args.device, device_number, args.bytes)
        try:
            seed = os.urandom(16)
            written = io_pass(fd, args.bytes, seed, confirm, write=True)
            verified = io_pass(fd, args.bytes, seed, confirm, write=False)
        finally:
            os.close(fd)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print(json.dumps({"device": str(args.device), "written_bytes": written,
                      "verified_bytes": verified, "result": "pass"}, indent=2))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Verify a USB disk or an explicit byte range on Linux."""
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

    return device_number, sector, confirm


def open_disk(device, device_number, expected_bytes, write=True):
    access = os.O_RDWR if write else os.O_RDONLY
    flags = access | os.O_EXCL | os.O_DIRECT | os.O_CLOEXEC | os.O_NOFOLLOW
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


def io_pass(fd, size, seed, confirm, write, *, start=0, mismatches=None):
    phase = "write" if write else "read"
    mismatching_chunk_bytes = 0
    next_report = max(CHUNK_BYTES, size // 10)
    with mmap.mmap(-1, CHUNK_BYTES) as window:
        for progress in range(0, size, CHUNK_BYTES):
            confirm()
            offset = start + progress
            length = min(CHUNK_BYTES, size - progress)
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
                    message = f"Readback differs at byte {offset + difference}"
                    if mismatches is None:
                        raise OSError(message)
                    print(f"{message} in chunk [{offset}, {offset + length})",
                          file=sys.stderr, flush=True)
                    mismatching_chunk_bytes += length
                    if mismatches and mismatches[-1]["end_byte"] == offset:
                        mismatches[-1]["end_byte"] = offset + length
                    else:
                        mismatches.append({"start_byte": offset, "end_byte": offset + length,
                                           "first_difference_byte": offset + difference})
            if progress + length >= next_report or progress + length == size:
                print(f"{phase} {progress + length}/{size} bytes", file=sys.stderr, flush=True)
                next_report += max(CHUNK_BYTES, size // 10)
    if write:
        os.fsync(fd)
    confirm()
    return size - mismatching_chunk_bytes


def verified_ranges(start, length, mismatches):
    verified = []
    cursor = start
    for mismatch in mismatches:
        end = mismatch["start_byte"]
        if cursor < end:
            verified.append({"start_byte": cursor, "end_byte": end})
        cursor = mismatch["end_byte"]
    end = start + length
    if cursor < end:
        verified.append({"start_byte": cursor, "end_byte": end})
    return verified


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", required=True, help="USB topology address")
    parser.add_argument("--usb-id", required=True, help="live VID:PID")
    parser.add_argument("--device", type=Path, required=True, help="whole USB disk path")
    parser.add_argument("--bytes", type=int, required=True, help="expected live capacity in bytes")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--erase-all", action="store_true", help="overwrite and verify the whole disk")
    mode.add_argument("--erase-range", type=int, nargs=2, metavar=("START", "LENGTH"),
                      help="overwrite and verify only this range in bytes")
    mode.add_argument("--read-only", action="store_true", help="verify a previously written pattern")
    parser.add_argument("--range", type=int, nargs=2, metavar=("START", "LENGTH"),
                        help="read-only range in bytes")
    parser.add_argument("--seed", help="32 hexadecimal digits for a reproducible test pattern")
    parser.add_argument("--continue-on-mismatch", action="store_true",
                        help="report verified and mismatching byte ranges before returning status")
    args = parser.parse_args()
    if args.bytes <= 0 or not re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{4}", args.usb_id.lower()):
        parser.error("Provide a positive capacity and the exact USB VID:PID")
    if args.range and not args.read_only:
        parser.error("--range is only valid with --read-only")
    if args.seed is not None and not re.fullmatch(r"[0-9a-fA-F]{32}", args.seed):
        parser.error("Provide a 16-byte seed as 32 hexadecimal digits")
    if args.read_only and args.seed is None:
        parser.error("--read-only requires the seed from the write pass")
    start, size = args.erase_range or args.range or (0, args.bytes)
    if start < 0 or size <= 0 or start + size > args.bytes:
        parser.error("The requested range must fit inside the expected disk capacity")
    seed = bytes.fromhex(args.seed) if args.seed is not None else os.urandom(16)
    try:
        device_number, sector, confirm = select_disk(args.port, args.usb_id.lower(), args.device, args.bytes)
        if start % sector or size % sector:
            raise ValueError(f"The range must align to {sector}-byte logical blocks")
        fd = open_disk(args.device, device_number, args.bytes, write=not args.read_only)
        print(f"seed {seed.hex()}, start {start}, length {size}", file=sys.stderr, flush=True)
        mismatches = [] if args.continue_on_mismatch else None
        try:
            written = 0
            if not args.read_only:
                written = io_pass(fd, size, seed, confirm, write=True, start=start)
            verified = io_pass(fd, size, seed, confirm, write=False, start=start,
                               mismatches=mismatches)
        finally:
            os.close(fd)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    passed = verified == size
    report = {"device": str(args.device), "written_bytes": written,
              "verified_bytes": verified, "result": "pass" if passed else "mismatch",
              "start_byte": start, "seed": seed.hex()}
    if not passed:
        report["mismatching_chunk_bytes"] = size - verified
    if mismatches is not None:
        report["mismatching_ranges"] = mismatches
        report["verified_ranges"] = verified_ranges(start, size, mismatches)
    print(json.dumps(report, indent=2))
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())

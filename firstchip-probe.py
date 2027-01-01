#!/usr/bin/env python3
"""Probe a USB drive using FirstChip ROM-mode identifiers on Linux."""
import argparse
import ctypes
import fcntl
import hashlib
import json
import os
import re
import stat
import struct
import time
from contextlib import contextmanager
from pathlib import Path

SG_IO = 0x2285
SG_DXFER_NONE = -1
SG_DXFER_FROM_DEV = -3
EXPECTED_USB_ID = ("ffff", "1201")
EXPECTED_MODEL = "USB2DISK"

# MpTools 20200430 EntryAppIte.dll sends this data-in request and uses
# the 1024-byte reply to select the controller type.
CONTROLLER_QUERY = "f1 00 00 00 02 00 00 00 00 00 00 00 00 00 00 a0"


class ScsiIo(ctypes.Structure):
    """Linux sg_io_hdr_t ABI from <scsi/sg.h>."""

    _fields_ = [
        ("interface_id", ctypes.c_int),
        ("dxfer_direction", ctypes.c_int),
        ("cmd_len", ctypes.c_ubyte),
        ("mx_sb_len", ctypes.c_ubyte),
        ("iovec_count", ctypes.c_ushort),
        ("dxfer_len", ctypes.c_uint),
        ("dxferp", ctypes.c_void_p),
        ("cmdp", ctypes.c_void_p),
        ("sbp", ctypes.c_void_p),
        ("timeout", ctypes.c_uint),
        ("flags", ctypes.c_uint),
        ("pack_id", ctypes.c_int),
        ("usr_ptr", ctypes.c_void_p),
        ("status", ctypes.c_ubyte),
        ("masked_status", ctypes.c_ubyte),
        ("msg_status", ctypes.c_ubyte),
        ("sb_len_wr", ctypes.c_ubyte),
        ("host_status", ctypes.c_ushort),
        ("driver_status", ctypes.c_ushort),
        ("resid", ctypes.c_int),
        ("duration", ctypes.c_uint),
        ("info", ctypes.c_uint),
    ]


def sysfs_text(path):
    return path.read_text(encoding="ascii").strip()


def identify_port(port):
    if not re.fullmatch(r"[0-9]+-[0-9]+(?:\.[0-9]+)*", port):
        raise ValueError(f"Invalid USB topology address: {port!r}")
    usb_path = (Path("/sys/bus/usb/devices") / port).resolve(strict=True)
    usb_id = tuple(sysfs_text(usb_path / field) for field in ("idVendor", "idProduct"))
    if usb_id != EXPECTED_USB_ID:
        raise ValueError(f"Port {port} contains {':'.join(usb_id)}")
    instances = []
    for entry in Path("/sys/class/scsi_generic").glob("sg[0-9]*"):
        underlying = (entry / "device").resolve(strict=True)
        if usb_path in underlying.parents and sysfs_text(underlying / "model") == EXPECTED_MODEL:
            instances.append(entry)
    if len(instances) != 1:
        raise ValueError(f"Expected one {EXPECTED_MODEL} SCSI device on USB port {port}")
    return usb_path, usb_id, instances[0]


@contextmanager
def open_target(port):
    usb, usb_id, sg = identify_port(port)
    device_number = sysfs_text(sg / "dev")
    enumeration = sysfs_text(usb / "devnum")
    device = Path("/dev") / sg.name
    fd = os.open(device, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        mode = os.fstat(fd)
        expected = f"{os.major(mode.st_rdev)}:{os.minor(mode.st_rdev)}"
        if not stat.S_ISCHR(mode.st_mode) or device_number != expected:
            raise OSError(f"{device} does not match the selected SCSI generic device")

        def confirm():
            current_usb, _, current_sg = identify_port(port)
            if (current_sg != sg or sysfs_text(current_sg / "dev") != device_number
                    or current_usb != usb or sysfs_text(current_usb / "devnum") != enumeration):
                raise OSError("USB device changed during the probe")

        yield fd, confirm, {"port": port, "usb_id": ":".join(usb_id), "device": str(device)}
    finally:
        os.close(fd)


def scsi_query(fd, confirm, cdb_hex, size, timeout_ms=4000):
    confirm()
    cdb = bytes.fromhex(cdb_hex)
    cdb_buf = ctypes.create_string_buffer(cdb, len(cdb))
    sense_buf = ctypes.create_string_buffer(64)
    data_buf = ctypes.create_string_buffer(max(1, size))
    cmd = ScsiIo()
    cmd.interface_id = ord("S")
    cmd.dxfer_direction = SG_DXFER_FROM_DEV if size else SG_DXFER_NONE
    cmd.cmd_len = len(cdb)
    cmd.mx_sb_len = len(sense_buf)
    cmd.dxfer_len = size
    cmd.dxferp = ctypes.addressof(data_buf)
    cmd.cmdp = ctypes.addressof(cdb_buf)
    cmd.sbp = ctypes.addressof(sense_buf)
    cmd.timeout = timeout_ms
    fcntl.ioctl(fd, SG_IO, cmd)
    confirm()
    result = {
        "status": cmd.status,
        "host_status": cmd.host_status,
        "driver_status": cmd.driver_status,
        "sense_hex": sense_buf.raw[:cmd.sb_len_wr].hex(" "),
    }
    if cmd.status == 0 and cmd.host_status == 0 and cmd.driver_status == 0:
        if not 0 <= cmd.resid <= size:
            raise OSError(f"Unexpected transfer residue: {cmd.resid}")
        result["data_hex"] = data_buf.raw[:size - cmd.resid].hex(" ")
    return result


def probe(port):
    with open_target(port) as (fd, confirm, device):
        queries = {
            "inquiry": ("12 00 00 00 24 00", 36),
            "test_unit_ready": ("00 00 00 00 00 00", 0),
            "read_capacity": ("25 00 00 00 00 00 00 00 00 00", 8),
            "firstchip_controller": (CONTROLLER_QUERY, 1024),
        }
        device["scsi"] = {
            name: scsi_query(fd, confirm, cdb, size)
            for name, (cdb, size) in queries.items()
        }
        return device


def usb_library():
    lib = ctypes.CDLL("libusb-1.0.so.0")
    pointer = ctypes.c_void_p
    functions = {
        "init": (ctypes.c_int, ctypes.POINTER(pointer)),
        "exit": (None, pointer),
        "open_device_with_vid_pid": (pointer, pointer, ctypes.c_uint16, ctypes.c_uint16),
        "close": (None, pointer),
        "get_device": (pointer, pointer),
        "get_bus_number": (ctypes.c_uint8, pointer),
        "get_device_address": (ctypes.c_uint8, pointer),
        "get_port_numbers": (ctypes.c_int, pointer, ctypes.POINTER(ctypes.c_ubyte), ctypes.c_int),
        "set_auto_detach_kernel_driver": (ctypes.c_int, pointer, ctypes.c_int),
        "claim_interface": (ctypes.c_int, pointer, ctypes.c_int),
        "release_interface": (ctypes.c_int, pointer, ctypes.c_int),
        "attach_kernel_driver": (ctypes.c_int, pointer, ctypes.c_int),
        "clear_halt": (ctypes.c_int, pointer, ctypes.c_ubyte),
        "bulk_transfer": (ctypes.c_int, pointer, ctypes.c_ubyte, pointer, ctypes.c_int,
                          ctypes.POINTER(ctypes.c_int), ctypes.c_uint),
        "error_name": (ctypes.c_char_p, ctypes.c_int),
    }
    for name, (result_type, *arguments) in functions.items():
        function = getattr(lib, f"libusb_{name}")
        function.restype = result_type
        function.argtypes = arguments
    return lib


def usb_check(libusb, result, operation):
    if result < 0:
        details = libusb.libusb_error_name(result).decode("ascii", "replace")
        raise OSError(f"{operation}: {details}")


def bulk(libusb, handle, endpoint, data):
    buffer = ctypes.create_string_buffer(data)
    length = len(data) if isinstance(data, bytes) else data
    transferred = ctypes.c_int()
    status = libusb.libusb_bulk_transfer(
        handle, endpoint, buffer, length, ctypes.byref(transferred), 2500
    )
    return status, buffer.raw[:transferred.value]


def read_csw(data, tag):
    if len(data) == 13 and data.startswith(b"USBS"):
        _, reply_tag, residue, status = struct.unpack("<4sIIB", data)
        if reply_tag == tag:
            return {"status": status, "residue": residue}
    return None

def bot_read(libusb, handle, endpoints, tag, cdb_hex, size):
    endpoint_in, endpoint_out = endpoints
    cdb = bytes.fromhex(cdb_hex)
    cbw = struct.pack("<4sIIBBB16s", b"USBC", tag, size, 0x80, 0, len(cdb), cdb)
    status, sent = bulk(libusb, handle, endpoint_out, cbw)
    usb_check(libusb, status, "send USB mass-storage command")
    if len(sent) != len(cbw):
        raise OSError("USB mass-storage command was truncated")
    status, data = bulk(libusb, handle, endpoint_in, size)
    if status == -9:  # LIBUSB_ERROR_PIPE, a stalled data endpoint.
        usb_check(libusb, libusb.libusb_clear_halt(handle, endpoint_in), "clear data stall")
    else:
        usb_check(libusb, status, "read USB mass-storage data")
    csw = read_csw(data, tag)
    if csw:
        data = b""
    else:
        status, reply = bulk(libusb, handle, endpoint_in, 13)
        usb_check(libusb, status, "read USB mass-storage status")
        csw = read_csw(reply, tag)
        if csw is None:
            raise OSError("Invalid USB mass-storage status")
    return {"csw": csw, "data_hex": data.hex(" ")}


NAND_MODULES = {
    # FirstChip MpTools 2022-06-01 for chipYC2019 / 3532AB.
    "40c024e8d86555e1bf3c3439b6baa8a43e71bd0184a252f83afefcc30ea3bb6e":
        ("DieSor", bytes.fromhex("10 00 01 fe 01")),
    "6f239dabb901cfdb220cf7921e3e9632d1c6f2727ea23cf5c5ce5feaee3097fa":
        ("Read ID", bytes.fromhex("01 16 02 a5 d2")),
}
ROM_SIGNATURE = b"chipYC2019\x00"


def load_nand_module(path):
    with path.open("rb") as source:
        payload = source.read(8191)
    if len(payload) != 8190:
        raise ValueError("The vendor module must be exactly 8190 bytes")
    module = NAND_MODULES.get(hashlib.sha256(payload).hexdigest())
    if module is None:
        raise ValueError("Use the FirstChip MpTools 2022-06-01 3532AB DieSor or Read ID module")
    return module, payload


def diagnostic_message(module, rom):
    if len(rom) != 64 or not rom.startswith(ROM_SIGNATURE):
        raise ValueError("Missing or unexpected chipYC2019 ROM parameters")
    seed = int.from_bytes(rom[16:18], "little") ^ 0x5678
    state = seed
    padded = bytearray()
    for value in module:
        mask = (state ^ (state >> 1)) & 0x3fff
        state = (state >> 8) | (mask << 7)
        padded.append(value ^ (mask & 0xff))
    padded.extend(b"\xcc" * (-len(padded) % 512))
    cdb = struct.pack(">BBxHHIHBxB", 0xf1, 2, 0, len(module), 0, seed, 0, 0xa2)
    return cdb, bytes(padded)


def upload_diagnostic(libusb, handle, endpoints, tag, cdb, payload):
    endpoint_in, endpoint_out = endpoints
    cbw = struct.pack("<4sIIBBB16s", b"USBC", tag, len(payload), 0, 0, len(cdb), cdb)
    for data in (cbw, payload):
        status, sent = bulk(libusb, handle, endpoint_out, data)
        usb_check(libusb, status, "send the FirstChip RAM diagnostic")
        if len(sent) != len(data):
            raise OSError("Incomplete FirstChip diagnostic upload")
    status, reply = bulk(libusb, handle, endpoint_in, 13)
    usb_check(libusb, status, "read the FirstChip diagnostic upload status")
    csw = read_csw(reply, tag)
    if csw is None:
        raise OSError("Unrecognized diagnostic status")
    return csw


def nand_slots(report):
    if len(report) != 2048:
        raise ValueError(f"Expected 2048 bytes of NAND information, got {len(report)}")
    slots = []
    for slot in range(4):
        offset = 16 + 16 * slot
        field = report[offset:offset + 8]
        prefix = field[:6]
        if len(set(prefix)) > 1:
            state = "reported"
        elif prefix[0] in (0x00, 0xff):
            state = "empty"
        else:
            state = "uniform"
        slots.append({"slot": slot, "state": state, "id_bytes": field.hex(" "),
                      "id_prefix": prefix.hex(" ")})
    return slots


def read_nand(libusb, handle, endpoints, rom_info, module):
    (profile, expected_prefix), payload = module
    if rom_info["csw"]["status"] != 0:
        raise OSError("Unable to read chipYC2019 ROM parameters")
    cdb, data = diagnostic_message(payload, bytes.fromhex(rom_info["data_hex"]))
    upload = upload_diagnostic(libusb, handle, endpoints, 4, cdb, data)
    result = {"module": profile, "upload_csw": upload}
    if upload["status"] == 1:
        result["sense"] = bot_read(libusb, handle, endpoints, 5, "03 00 00 00 12 00", 18)
        return result
    if upload["status"] != 0:
        return result

    status_query = "f1 00 00 00 00 00 00 00 00 00 00 00 00 00 02 ab"
    status = bot_read(libusb, handle, endpoints, 5, status_query, 64)
    status_data = bytes.fromhex(status["data_hex"])
    result["diagnostic_status"] = {
        "csw": status["csw"],
        "response_prefix": status_data[:8].hex(" "),
    }
    if status["csw"]["status"] != 0 or not status_data.startswith(expected_prefix):
        return result

    info_query = "f1 00 00 00 00 00 00 00 00 00 00 00 00 00 00 a1"
    info = bot_read(libusb, handle, endpoints, 6, info_query, 2048)
    report = bytes.fromhex(info["data_hex"])
    result["flash_info"] = {"csw": info["csw"], "transferred_bytes": len(report)}
    if info["csw"]["status"] == 0:
        result["slots"] = nand_slots(report)
    return result


B47R_ID = "2c c3 08 32 ea 30"
B47R_MODULE_SHA256 = "2c950cd8295d7946e2738b20eee1a172a87e7630d866862ae3cd2dd063ffae8c"
B47R_CANDIDATE_BLOCKS = 2224
B47R_ROW_STRIDE = 4096
B47R_SPARE_COLUMN = 16384
B47R_SPARE_PAGES = (0, 1)


def load_b47r_module(path):
    with path.open("rb") as source:
        payload = source.read(8191)
    if len(payload) != 8190 or hashlib.sha256(payload).hexdigest() != B47R_MODULE_SHA256:
        raise ValueError("Use the FirstChip MpTools 2022-06-01 code/3532AB/extmp_b47r.bin module")
    return payload


def b47r_spare_command(block, page):
    row = block * B47R_ROW_STRIDE + page
    # MpTools raw NAND read, chip 0, x8 bus, B47R SLC opcode, 512-byte data phase.
    return (bytes([0xf1]) + B47R_SPARE_COLUMN.to_bytes(2, "big") + bytes([0, 0x3b])
            + (4).to_bytes(4, "big") + row.to_bytes(3, "big") + (512).to_bytes(2, "big")
            + bytes([4, 0xa6])).hex(" ")


def b47r_spare_survey(libusb, handle, endpoints):
    non_ff_records = []
    spare_bytes = bytearray()
    result = {"candidate_blocks": B47R_CANDIDATE_BLOCKS,
              "pages_per_block": list(B47R_SPARE_PAGES), "column": B47R_SPARE_COLUMN}
    for block in range(B47R_CANDIDATE_BLOCKS):
        block_bytes = []
        for offset, page in enumerate(B47R_SPARE_PAGES):
            tag = 0x100 + block * len(B47R_SPARE_PAGES) + offset
            try:
                reply = bot_read(libusb, handle, endpoints, tag, b47r_spare_command(block, page), 512)
            except OSError as exc:
                result["error"] = {"block": block, "page": page, "message": str(exc)}
                break
            data = bytes.fromhex(reply["data_hex"])
            if reply["csw"]["status"] != 0 or len(data) != 512:
                result["error"] = {"block": block, "page": page, "csw": reply["csw"],
                                   "transferred_bytes": len(data)}
                break
            block_bytes.append(data[0])
        if len(block_bytes) != len(B47R_SPARE_PAGES):
            break
        spare_bytes.extend(block_bytes)
        if any(value != 0xff for value in block_bytes):
            non_ff_records.append({"block": block, "spare_bytes": bytes(block_bytes).hex(" ")})
    result["blocks_read"] = len(spare_bytes) // len(B47R_SPARE_PAGES)
    result["non_ff_blocks"] = len(non_ff_records)
    result["non_ff_records"] = non_ff_records
    result["spare_byte_sha256"] = hashlib.sha256(spare_bytes).hexdigest()
    return result


def b47r_ram_geometry(libusb, handle, endpoints):
    query = "f1 3b 20 00 00 00 40 00 00 00 00 00 00 00 00 b1"
    reply = bot_read(libusb, handle, endpoints, 11, query, 64)
    data = bytes.fromhex(reply["data_hex"])
    result = {"csw": reply["csw"], "transferred_bytes": len(data)}
    if reply["csw"]["status"] == 0 and len(data) == 64:
        result["fields"] = b47r_geometry_fields(data)
    return result


def b47r_geometry_fields(data):
    page_bytes = int.from_bytes(data[2:4], "big")
    candidate_blocks = int.from_bytes(data[8:10], "big")
    valid_pages = int.from_bytes(data[12:14], "big")
    return {"page_bytes": page_bytes, "candidate_blocks": candidate_blocks,
            "valid_pages_per_block": valid_pages,
            "matches_profile": (page_bytes, candidate_blocks, valid_pages) == (18352, 2224, 2112)}


def probe_b47r(libusb, handle, endpoints, nand, module, ram_profile):
    if not any(slot["state"] == "reported" and slot["id_prefix"] == B47R_ID
               for slot in nand.get("slots", [])):
        raise OSError("The live NAND did not match the B47R profile")
    query = "f1 00 00 00 40 00 00 00 00 00 00 00 00 00 00 a0"
    rom = bot_read(libusb, handle, endpoints, 8, query, 64)
    if rom["csw"]["status"] != 0:
        raise OSError("Cannot read the controller state before B47R initialization")
    cdb, payload = diagnostic_message(module, bytes.fromhex(rom["data_hex"]))
    upload = upload_diagnostic(libusb, handle, endpoints, 9, cdb, payload)
    result = {"upload_csw": upload}
    if upload["status"] != 0:
        return result

    query = "f1 00 00 00 00 00 00 00 00 00 00 00 00 00 02 ab"
    status = bot_read(libusb, handle, endpoints, 10, query, 64)
    ram = bytes.fromhex(status["data_hex"])
    result["ram_status"] = {"csw": status["csw"], "response_prefix": ram[:8].hex(" ")}
    if status["csw"]["status"] == 0 and ram.startswith(bytes.fromhex("01 16 02 a5 d2")):
        if ram_profile:
            result["ram_geometry"] = b47r_ram_geometry(libusb, handle, endpoints)
        else:
            result["survey"] = b47r_spare_survey(libusb, handle, endpoints)
    return result


def wait_for_scsi_probe(port):
    deadline = time.monotonic() + 4
    while True:
        try:
            identify_port(port)
            return
        except (FileNotFoundError, ValueError) as exc:
            if time.monotonic() >= deadline:
                raise OSError(f"usb-storage did not recreate the SCSI device on port {port}") from exc
            time.sleep(0.1)


def raw_usb_probe(port, module=None, b47r_module=None, b47r_ram_profile=False):
    usb, usb_id, sg = identify_port(port)
    scsi = (sg / "device").resolve(strict=True)
    disks = list(scsi.glob("block/*"))
    if (len(disks) != 1 or sysfs_text(disks[0] / "size") != "0"
            or list((disks[0] / "holders").iterdir())):
        raise OSError("The selected USB device must expose a zero-capacity disk")
    interface = usb / f"{port}:1.0"
    descriptor = tuple(sysfs_text(interface / field) for field in (
        "bInterfaceNumber", "bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol"
    ))
    if descriptor != ("00", "08", "06", "50"):
        raise OSError(f"Unexpected mass-storage interface: {descriptor}")
    endpoints = sorted(
        (int(sysfs_text(ep / "bEndpointAddress"), 16)
         for ep in interface.glob("ep_*") if sysfs_text(ep / "type") == "Bulk"),
        reverse=True,
    )
    if len(endpoints) != 2 or not (endpoints[0] & 0x80) or endpoints[1] & 0x80:
        raise OSError("Expected exactly one bulk endpoint in each direction")
    if (interface / "driver").resolve().name != "usb-storage":
        raise OSError("The selected USB interface must be bound to usb-storage")

    libusb = usb_library()
    context = ctypes.c_void_p()
    usb_check(libusb, libusb.libusb_init(ctypes.byref(context)), "initialize libusb")
    try:
        handle = libusb.libusb_open_device_with_vid_pid(
            context, int(usb_id[0], 16), int(usb_id[1], 16)
        )
        if not handle:
            raise OSError("Cannot open the selected USB VID/PID through libusb")
        try:
            device = libusb.libusb_get_device(handle)
            ports = (ctypes.c_ubyte * 7)()
            count = libusb.libusb_get_port_numbers(device, ports, len(ports))
            usb_check(libusb, count, "read USB topology")
            location = f"{libusb.libusb_get_bus_number(device)}-" + ".".join(map(str, ports[:count]))
            if location != port or int(sysfs_text(usb / "devnum")) != libusb.libusb_get_device_address(device):
                raise OSError(f"libusb opened another device at {location}")
            usb_check(libusb, libusb.libusb_set_auto_detach_kernel_driver(handle, 1),
                      "enable scoped driver detach and reattach")
            usb_check(libusb, libusb.libusb_claim_interface(handle, 0), "claim USB interface 0")
            try:
                inquiry = bot_read(libusb, handle, endpoints, 1, "12 00 00 00 24 00", 36)
                data = bytes.fromhex(inquiry["data_hex"])
                if inquiry["csw"]["status"] != 0 or data[16:32].rstrip(b"\x00 ") != EXPECTED_MODEL.encode():
                    raise OSError("Direct USB inquiry did not identify NAND USB2DISK")
                controller = bot_read(libusb, handle, endpoints, 2, CONTROLLER_QUERY, 1024)
                result = {
                    "port": port,
                    "usb_id": ":".join(usb_id),
                    "inquiry": inquiry,
                    "firstchip_controller": {
                        "csw": controller["csw"],
                        "transferred_bytes": len(bytes.fromhex(controller["data_hex"])),
                    },
                }
                controller_data = bytes.fromhex(controller["data_hex"])
                if controller["csw"]["status"] == 0 and controller_data.startswith(ROM_SIGNATURE):
                    query = "f1 00 00 00 40 00 00 00 00 00 00 00 00 00 00 a0"
                    result["controller_signature"] = "chipYC2019"
                    result["mptools_code_family"] = "3532AB"
                    rom_info = bot_read(libusb, handle, endpoints, 3, query, 64)
                    result["rom_info"] = {
                        "csw": rom_info["csw"],
                        "transferred_bytes": len(bytes.fromhex(rom_info["data_hex"])),
                    }
                    if module is not None:
                        result["nand"] = read_nand(libusb, handle, endpoints, rom_info, module)
                        if b47r_module is not None:
                            key = "b47r_profile" if b47r_ram_profile else "b47r_spare"
                            result[key] = probe_b47r(
                                libusb, handle, endpoints, result["nand"], b47r_module, b47r_ram_profile
                            )
                elif module is not None:
                    raise OSError("The USB device did not return the chipYC2019 ROM signature")
            finally:
                usb_check(libusb, libusb.libusb_release_interface(handle, 0), "release USB interface 0")
                if not (interface / "driver").is_symlink():
                    usb_check(libusb, libusb.libusb_attach_kernel_driver(handle, 0), "reattach usb-storage")
            wait_for_scsi_probe(port)
            return result
        finally:
            libusb.libusb_close(handle)
    finally:
        libusb.libusb_exit(context)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", required=True, help="USB topology address, for example 3-2")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--scsi-only", action="store_true", help="use the kernel SCSI driver")
    mode.add_argument("--nand-module", type=Path, help="read NAND IDs using a verified vendor RAM module")
    b47r_modes = parser.add_mutually_exclusive_group()
    b47r_modes.add_argument("--b47r-spare-survey", type=Path,
                            help="sample raw B47R spare bytes with a verified RAM module")
    b47r_modes.add_argument("--b47r-ram-profile", type=Path,
                            help="read geometry from a verified B47R RAM module")
    args = parser.parse_args()
    b47r_path = args.b47r_spare_survey or args.b47r_ram_profile
    if b47r_path and not args.nand_module:
        name = "--b47r-ram-profile" if args.b47r_ram_profile else "--b47r-spare-survey"
        parser.error(f"{name} requires --nand-module")
    try:
        if args.scsi_only:
            result = probe(args.port)
        else:
            module = load_nand_module(args.nand_module) if args.nand_module else None
            b47r_module = load_b47r_module(b47r_path) if b47r_path else None
            result = raw_usb_probe(args.port, module, b47r_module,
                                   b47r_ram_profile=args.b47r_ram_profile is not None)
        print(json.dumps(result, indent=2))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()

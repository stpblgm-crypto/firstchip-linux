#!/usr/bin/env python3
"""Describe FirstChip operations in a Linux usbmon pcap."""
import argparse
import hashlib
import json
import struct
from dataclasses import dataclass, field
from pathlib import Path

B47R_PAGES_PER_ERASE_ROW_GROUP = 4096
B47R_FULL_SCAN_PAGES = 2112
B47R_SCAN_REPLY_BYTES = 5120


@dataclass
class Command:
    time_us: int
    address: int
    tag: int
    cdb: str
    direction: str
    expected: int
    length: int = 0
    digest: object = field(default_factory=hashlib.sha256)
    stalls: list = field(default_factory=list)
    detail: bytearray = field(default_factory=bytearray)
    detail_size: int = 0

    def json(self, time_us, result=None):
        value = {'start_us': self.time_us, 'elapsed_us': time_us - self.time_us,
                 'device_address': self.address, 'tag': self.tag, 'cdb': self.cdb,
                 'direction': self.direction, 'expected': self.expected,
                 'observed': self.length, 'data_sha256': self.digest.hexdigest()}
        if self.stalls:
            value['urb_errors'] = self.stalls
        if result is not None:
            value.update(result)
        else:
            value['missing_status'] = True
        return value


def packets(stream):
    header = stream.read(24)
    if len(header) != 24 or header[:4] != bytes.fromhex('d4 c3 b2 a1'):
        raise ValueError('Expected a little-endian pcap')
    max_packet, link_type = struct.unpack_from('<II', header, 16)
    if link_type != 220 or not 64 <= max_packet <= 16 * 1024 * 1024:
        raise ValueError('Expected a usbmon LINKTYPE 220 pcap with a valid snapshot size')
    while record := stream.read(16):
        if len(record) != 16:
            raise ValueError('Truncated pcap record header')
        packet_size = struct.unpack('<IIII', record)[2]
        if not 64 <= packet_size <= max_packet:
            raise ValueError('Invalid usbmon packet size')
        packet = stream.read(packet_size)
        if len(packet) != packet_size:
            raise ValueError('Truncated usbmon packet')
        yield packet


def commands(stream, bus, addresses, *, b47r_details=False):
    ongoing = {}
    time_us = 0
    for packet in packets(stream):
        if (packet[9] != 3 or packet[11] not in addresses
                or struct.unpack_from('<H', packet, 12)[0] != bus):
            continue
        endpoint, address = packet[10:12]
        event = packet[8:9]
        sec, usec, error, payload_len, captured = struct.unpack_from('<qIiII', packet, 16)
        time_us = sec * 1000000 + usec
        payload = packet[64:]
        if len(payload) != captured:
            raise ValueError('Inconsistent capture length')
        incoming = bool(endpoint & 128)
        cmd = ongoing.get(address)
        if event == b'C' and error and cmd:
            cmd.stalls.append(error)
        if event != (b'C' if incoming else b'S') or not payload:
            continue
        if len(payload) == 31 and not incoming and payload.startswith(b'USBC'):
            _, tag, length, flags, lun, cdb_size, cdb = struct.unpack('<4sIIBBB16s', payload)
            if flags in (0, 0x80) and 1 <= cdb_size <= 16 and lun < 16:
                if cmd:
                    yield cmd.json(time_us)
                command_cdb = cdb[:cdb_size]
                ongoing[address] = Command(
                    time_us, address, tag, command_cdb.hex(' '),
                    'in' if flags & 0x80 else 'out', length,
                    detail_size=b47r_detail_size(command_cdb, flags, length) if b47r_details else 0,
                )
                continue
        if cmd is None:
            continue
        if len(payload) == 13 and incoming and payload.startswith(b'USBS'):
            _, tag, residue, status = struct.unpack('<4sIIB', payload)
            if tag == cmd.tag and status <= 2:
                record = cmd.json(time_us, {'csw_status': status, 'csw_residue': residue})
                if status == 0 and not cmd.stalls and cmd.length == cmd.expected and cmd.detail:
                    record.update(b47r_reply_fields(bytes.fromhex(cmd.cdb), cmd.detail))
                yield record
                del ongoing[address]
                continue
        if incoming == (cmd.direction == 'in'):
            cmd.length += len(payload)
            cmd.digest.update(payload)
            if len(cmd.detail) < cmd.detail_size:
                cmd.detail.extend(payload[:cmd.detail_size - len(cmd.detail)])
            if captured < payload_len:
                cmd.stalls.append('capture clipped data')
    for cmd in ongoing.values():
        yield cmd.json(time_us)


def b47r_detail_size(cdb, flags, length):
    if len(cdb) != 16 or cdb[0] != 0xf1:
        return 0
    if cdb[15] == 0xa7 and flags == 0 and cdb[9] in (1, 2) and length >= 512:
        return 16
    if (cdb[15] == 0xa8 and flags == 0x80 and cdb[4] == 1
            and cdb[7:9] in (b'\x32\x46', b'\x32\x56')
            and cdb[9:11] == b'\x00\x00'
            and int.from_bytes(cdb[11:13], 'big') == B47R_FULL_SCAN_PAGES
            and length == B47R_SCAN_REPLY_BYTES):
        return B47R_SCAN_REPLY_BYTES
    return 0


def b47r_reply_fields(cdb, payload):
    if cdb[15] == 0xa7:
        if len(payload) != 16 or payload[:8] != bytes.fromhex('0000008000000000'):
            return {}
        kind = payload[8]
        result = {'header_kind': kind}
        if kind == 2:
            result['header_row_reference'] = int.from_bytes(payload[9:12], 'big')
        return {'b47r_table_header': result}

    if len(payload) != B47R_SCAN_REPLY_BYTES:
        return {}
    # Only the first 512 bytes of each 1024-byte frame carry scan values.
    values = bytearray()
    for start in range(0, B47R_SCAN_REPLY_BYTES, 1024):
        remaining = B47R_FULL_SCAN_PAGES - len(values)
        value_count = min(512, remaining)
        padding = payload[start + value_count:start + 1024]
        if padding != b'\xdd' * len(padding):
            return {'b47r_scan_reply': {'layout': 'unrecognized_padding'}}
        values.extend(payload[start:start + value_count])
    return {'b47r_scan_reply': {'page_value_bytes': len(values), 'page_values_hex': values.hex()}}


def firstchip_fields(cdb):
    sub = cdb[-1]
    fields = {'subcommand': f'{sub:02x}'}
    if sub == 0xA2:
        fields.update(
            operation='ram_upload', data_type=cdb[1],
            address=int.from_bytes(cdb[3:5], 'big'),
            declared_length=int.from_bytes(cdb[5:7], 'big'),
        )
    elif sub == 0xA8:
        fields.update(
            operation='scan', block_offset=int.from_bytes(cdb[1:3], 'big'),
            bind_count=cdb[3], result_type=cdb[4],
            block_count=int.from_bytes(cdb[5:7], 'big'),
            flags=f'{int.from_bytes(cdb[7:9], "big"):04x}',
            start_page=int.from_bytes(cdb[9:11], 'big'),
            page_count=int.from_bytes(cdb[11:13], 'big'),
        )
    elif sub == 0xA7:
        fields.update(
            operation='nand_page_write', row=int.from_bytes(cdb[1:5], 'big'),
            slc_command=cdb[7], chip=cdb[8], selector=cdb[9], mode_byte=cdb[10],
        )
    return fields


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', nargs='+', type=Path)
    parser.add_argument('--bus', required=True, type=int, help='captured USB bus number')
    parser.add_argument('--address', required=True, action='append', type=int,
                        help='target USB address; repeat after re-enumeration')
    parser.add_argument('--b47r-details', action='store_true',
                        help='decode confirmed B47R scan replies and table-write headers')
    args = parser.parse_args()
    if not 1 <= args.bus <= 65535 or not all(1 <= addr <= 127 for addr in args.address):
        parser.error('Provide valid USB bus and device addresses from the capture')
    digest_operations = {0xa2, 0xa7, 0xa8}
    if args.b47r_details:
        digest_operations.update((0xa3, 0xa4))
    try:
        for path in args.capture:
            with path.open('rb') as stream:
                for record in commands(stream, args.bus, set(args.address),
                                       b47r_details=args.b47r_details):
                    cdb = bytes.fromhex(record.pop('cdb'))
                    if len(cdb) == 16 and cdb[0] == 0xf1:
                        if cdb[-1] not in digest_operations:
                            record.pop('data_sha256')
                        fields = firstchip_fields(cdb)
                        if args.b47r_details and cdb[-1] in (0xa3, 0xa4, 0xa7):
                            row = int.from_bytes(cdb[1:5], 'big')
                            group, page = divmod(row, B47R_PAGES_PER_ERASE_ROW_GROUP)
                            fields.update(row=row, erase_row_group=group, page_in_group=page)
                            if cdb[-1] in (0xa3, 0xa4):
                                fields.update(lun=cdb[7], chip=cdb[8],
                                              operation='nand_read' if cdb[-1] == 0xa3 else 'nand_write')
                        print(json.dumps({'capture': path.name, **record, **fields}))
    except (OSError, ValueError) as exc:
        parser.exit(1, f'{exc}\n')


if __name__ == '__main__':
    main()

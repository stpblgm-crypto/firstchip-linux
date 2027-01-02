#!/usr/bin/env python3
"""Describe FirstChip operations in a Linux usbmon pcap."""
import argparse
import hashlib
import json
import os
import struct
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path

B47R_PAGES_PER_ERASE_ROW_GROUP = 4096
B47R_FULL_SCAN_PAGES = 2112
B47R_SCAN_REPLY_BYTES = 5120
B47R_TABLE_RESPONSE_BYTES = 16384
B47R_TABLE_TYPES = (0x24, 0x2c)
B47R_TABLE_FRAME_BYTES = 512
B47R_INLINE_BYTES = 128
B47R_INLINE_OFFSET = 20
B47R_PACKED_WRITE_SIZES = (29696, 40448)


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


def commands(stream, bus, addresses, *, b47r_details=False, b47r_tables=False, b47r_inline=False):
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
                detail_size = b47r_detail_size(command_cdb, flags, length) if b47r_details else 0
                if (b47r_tables and flags == 0x80 and length == B47R_TABLE_RESPONSE_BYTES
                        and b47r_table_read(command_cdb)):
                    detail_size = length
                if b47r_inline and b47r_packed_write(command_cdb, flags, length):
                    detail_size = length
                ongoing[address] = Command(
                    time_us, address, tag, command_cdb.hex(' '),
                    'in' if flags & 0x80 else 'out', length, detail_size=detail_size,
                )
                continue
        if cmd is None:
            continue
        if len(payload) == 13 and incoming and payload.startswith(b'USBS'):
            _, tag, residue, status = struct.unpack('<4sIIB', payload)
            if tag == cmd.tag and status <= 2:
                record = cmd.json(time_us, {'csw_status': status, 'csw_residue': residue})
                if status == 0 and not cmd.stalls and cmd.length == cmd.expected and cmd.detail:
                    complete_cdb = bytes.fromhex(cmd.cdb)
                    flags = 0x80 if cmd.direction == 'in' else 0
                    if b47r_tables and b47r_table_read(complete_cdb):
                        record['b47r_table_payload'] = bytes(cmd.detail)
                    elif b47r_inline and b47r_packed_write(complete_cdb, flags, cmd.expected):
                        inline = b47r_inline_payload(cmd.detail)
                        if inline:
                            record['b47r_a7_inline'] = inline
                    elif b47r_details:
                        record.update(b47r_reply_fields(complete_cdb, cmd.detail))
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


def b47r_table_read(cdb):
    return (len(cdb) == 16 and cdb[0] == 0xf1 and cdb[1] in B47R_TABLE_TYPES
            and not any(cdb[2:15]) and cdb[15] == 0xaa)


def b47r_packed_write(cdb, flags, length):
    return (len(cdb) == 16 and cdb[0] == 0xf1 and cdb[9] == 2 and cdb[15] == 0xa7
            and flags == 0 and length in B47R_PACKED_WRITE_SIZES)


def b47r_inline_payload(payload):
    if (len(payload) not in B47R_PACKED_WRITE_SIZES
            or payload[:9] != bytes.fromhex('000000800000000001')):
        return b''
    inline = bytearray()
    for start in range(0, len(payload), B47R_TABLE_FRAME_BYTES):
        frame = payload[start:start + B47R_TABLE_FRAME_BYTES]
        if frame[2:4] == b'\x00\x80' and frame[8] == 1:
            inline.extend(frame[B47R_INLINE_OFFSET:B47R_INLINE_OFFSET + B47R_INLINE_BYTES])
    return bytes(inline)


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


def acknowledged(record):
    return (record.get('csw_status') == 0 and not record.get('urb_errors')
            and record['observed'] == record['expected'])


def export_b47r_scans(records):
    found = False
    for capture, record in records:
        reply = record.get('b47r_scan_reply', {})
        if reply.get('page_value_bytes') != B47R_FULL_SCAN_PAGES or not acknowledged(record):
            continue
        cdb = bytes.fromhex(record['cdb'])
        print(json.dumps({
            'capture': capture, 'device_address': record['device_address'],
            **firstchip_fields(cdb), **reply,
        }))
        found = True
    if not found:
        raise ValueError('No complete B47R A8 full-page scan replies were present in the capture')


def b47r_audit(records):
    setup = deque(maxlen=32)
    first_scan = None
    groups = defaultdict(dict)
    repeated_rows = 0
    incomplete_writes = 0
    skipped_selector_zero = 0
    for capture, record in records:
        cdb = bytes.fromhex(record['cdb'])
        if len(cdb) != 16 or cdb[0] != 0xf1:
            continue
        op = cdb[15]
        if first_scan is None and acknowledged(record):
            if op == 0xa2:
                if record['observed'] == 8192:
                    setup.clear()
                setup.append({**firstchip_fields(cdb), 'transfer_bytes': record['observed']})
            elif op == 0xa8:
                first_scan = {
                    'capture': capture, **firstchip_fields(cdb),
                    'transfer_bytes': record['observed'], 'direction': record['direction'],
                    'preceding_ram_uploads': list(setup),
                }
        if op != 0xa7:
            continue
        if not acknowledged(record):
            incomplete_writes += 1
            continue
        if cdb[9] == 0:
            skipped_selector_zero += 1
        if cdb[9] not in (1, 2):
            continue
        row = int.from_bytes(cdb[1:5], 'big')
        group, page = divmod(row, B47R_PAGES_PER_ERASE_ROW_GROUP)
        pages = groups[cdb[8], group]
        if page in pages:
            repeated_rows += 1
        header = record.get('b47r_table_header', {})
        pages[page] = {
            'selector': cdb[9], 'bytes': record['observed'],
            'header_kind': header.get('header_kind'),
            'row_reference': header.get('header_row_reference'),
            'digest': record['data_sha256'],
        }

    layout_groups = defaultdict(list)
    summaries = []
    for (chip, group), pages in sorted(groups.items()):
        base_row = group * B47R_PAGES_PER_ERASE_ROW_GROUP
        layout = []
        next_rows = 0
        other_references = 0
        for page, entry in sorted(pages.items()):
            layout.append((page, entry['selector'], entry['bytes'], entry['header_kind']))
            reference = entry['row_reference']
            if reference is not None:
                if page + 1 in pages and reference == base_row + page + 1:
                    next_rows += 1
                else:
                    other_references += 1
        summaries.append({
            'chip': chip, 'erase_row_group': group,
            'first_page': min(pages), 'last_page': max(pages), 'unique_pages': len(pages),
            'selector_counts': dict(Counter(entry['selector'] for entry in pages.values())),
            'payload_bytes': sum(entry['bytes'] for entry in pages.values()),
            'next_page_references': next_rows, 'other_row_references': other_references,
            'unrecognized_headers': sum(entry['header_kind'] is None for entry in pages.values()),
        })
        layout_groups[chip, tuple(layout)].append(group)

    matching_layouts = []
    for (chip, layout), row_groups in layout_groups.items():
        if len(row_groups) < 2:
            continue
        equal_payloads = 0
        for page, _, _, _ in layout:
            hashes = {groups[chip, group][page]['digest'] for group in row_groups}
            equal_payloads += len(hashes) == 1
        matching_layouts.append({
            'chip': chip, 'erase_row_groups': row_groups,
            'layout_pages': len(layout), 'same_payload_pages': equal_payloads,
            'different_payload_pages': len(layout) - equal_payloads,
        })
    return {
        'first_acknowledged_scan': first_scan, 'table_row_groups': summaries,
        'matching_table_layouts': matching_layouts,
        'repeated_rows': repeated_rows, 'incomplete_a7_writes': incomplete_writes,
        'selector_zero_writes': skipped_selector_zero,
    }


def export_b47r_tables(records, directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    by_table = {}
    for capture, record in records:
        payload = record.get('b47r_table_payload')
        if payload is None or len(payload) != B47R_TABLE_RESPONSE_BYTES:
            continue
        table_type = bytes.fromhex(record['cdb'])[1]
        digest = hashlib.sha256(payload).hexdigest()
        key = (table_type, digest)
        if key in by_table:
            by_table[key]['reads'] += 1
            continue
        name = f'aa-{table_type:02x}-{digest}.bin'
        path = directory / name
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            if path.is_symlink() or not path.is_file() or path.stat().st_size != len(payload):
                raise ValueError(f'Cannot verify existing export {path}')
            if path.read_bytes() != payload:
                raise ValueError(f'Existing export differs from the capture: {path}')
        else:
            try:
                with os.fdopen(fd, 'wb') as stream:
                    stream.write(payload)
            except OSError:
                path.unlink(missing_ok=True)
                raise
        by_table[key] = {
            'table_type': f'{table_type:02x}', 'file': name, 'bytes': len(payload),
            'sha256': digest, 'capture': capture, 'reads': 1,
        }
    if not by_table:
        raise ValueError('No complete B47R AAh table reads were present in the capture')
    return list(by_table.values())


def compare_b47r_table(records, path):
    with path.open('rb') as stream:
        table = stream.read(B47R_TABLE_RESPONSE_BYTES + 1)
    if len(table) != B47R_TABLE_RESPONSE_BYTES:
        raise ValueError('Provide a 16384-byte B47R AA read payload')
    matches = []
    transport = Counter()
    for capture, record in records:
        inline = record.get('b47r_a7_inline')
        if not inline:
            continue
        transport[(record['expected'], record['observed'], record['csw_residue'])] += 1
        if table.startswith(inline):
            cdb = bytes.fromhex(record['cdb'])
            matches.append({
                'capture': capture, 'row': int.from_bytes(cdb[1:5], 'big'),
                'chip': cdb[8], 'packed_bytes': record['observed'],
                'inline_records': len(inline) // B47R_INLINE_BYTES,
                'matched_prefix_bytes': len(inline),
                'csw_residue': record['csw_residue'],
            })
    return {
        'table_sha256': hashlib.sha256(table).hexdigest(),
        'compared_a7_payloads': sum(transport.values()),
        'complete_inline_matches': matches,
        'a7_transport': [
            {'expected_bytes': expected, 'observed_bytes': observed,
             'csw_residue': residue, 'writes': count}
            for (expected, observed, residue), count in sorted(transport.items())
        ],
    }


def capture_records(paths, bus, addresses, *, b47r_details, b47r_tables=False, b47r_inline=False):
    for path in paths:
        with path.open('rb') as stream:
            for record in commands(stream, bus, addresses, b47r_details=b47r_details,
                                   b47r_tables=b47r_tables, b47r_inline=b47r_inline):
                yield path.name, record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', nargs='+', type=Path)
    parser.add_argument('--bus', required=True, type=int, help='captured USB bus number')
    parser.add_argument('--address', required=True, action='append', type=int,
                        help='target USB address; repeat after re-enumeration')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--b47r-details', action='store_true',
                      help='decode confirmed B47R scan replies and table-write headers')
    mode.add_argument('--b47r-audit', action='store_true',
                      help='summarize the observed scan prelude and compare B47R table layouts')
    mode.add_argument('--b47r-scan-export', action='store_true',
                      help='write one JSON line per complete captured B47R A8 scan reply')
    mode.add_argument('--b47r-table-reads', type=Path, metavar='DIRECTORY',
                      help='export complete captured B47R AAh type 24/2c reads')
    mode.add_argument('--b47r-compare-table', type=Path, metavar='AA_PAYLOAD',
                      help='compare a captured table read to inline data in stock A7 writes')
    args = parser.parse_args()
    if not 1 <= args.bus <= 65535 or not all(1 <= addr <= 127 for addr in args.address):
        parser.error('Provide valid USB bus and device addresses from the capture')
    digest_operations = {0xa2, 0xa7, 0xa8}
    if args.b47r_details:
        digest_operations.update((0xa3, 0xa4))
    try:
        records = capture_records(args.capture, args.bus, set(args.address),
                                  b47r_details=(args.b47r_details or args.b47r_audit
                                                or args.b47r_scan_export),
                                  b47r_tables=args.b47r_table_reads is not None,
                                  b47r_inline=args.b47r_compare_table is not None)
        if args.b47r_scan_export:
            export_b47r_scans(records)
            return
        if args.b47r_compare_table is not None:
            print(json.dumps(compare_b47r_table(records, args.b47r_compare_table), indent=2))
            return
        if args.b47r_table_reads is not None:
            print(json.dumps(export_b47r_tables(records, args.b47r_table_reads), indent=2))
            return
        if args.b47r_audit:
            print(json.dumps(b47r_audit(records), indent=2))
            return
        for capture, record in records:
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
                print(json.dumps({'capture': capture, **record, **fields}))
    except (OSError, ValueError) as exc:
        parser.exit(1, f'{exc}\n')


if __name__ == '__main__':
    main()

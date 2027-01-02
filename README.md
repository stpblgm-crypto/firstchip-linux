# FirstChip Linux Probe

A native Linux diagnostic for USB flash drives that enumerate as `ffff:1201` and report `NAND USB2DISK`. It reads the controller signature over USB Bulk-Only Transport. The tested device reported `chipYC2019`, which maps to the `3532AB` family in FirstChip MpTools.

## Run the probe

Use Python 3.9 or newer, `libusb-1.0`, and an account with permission to open the selected USB device. Use `lsusb -t` or `/sys/bus/usb/devices` to find the USB topology address.

```sh
sudo python3 firstchip-probe.py --port 3-2
```

The direct probe verifies the port, USB ID, SCSI model and zero reported capacity before it temporarily claims the mass-storage interface. It releases the interface and restores `usb-storage` after the probe. The JSON result includes both the USB status residue and the number of bytes actually received.

Add `--scsi-only` to run inquiries through the Linux SCSI generic driver. This mode reports SCSI readiness, capacity and sense bytes without claiming the USB interface.

## Tested case

The device reported SCSI sense `02/3A/00` and zero capacity. Its ROM query sent 1024 bytes while its status packet reported a residue of 1024 bytes. Reading the USB data phase directly exposed the controller signature.

## Read NAND IDs

Supply an extracted RAM module from the [FirstChip MpTools 2022-06-01 package](https://flashboot.ru/files/file/711/).

| Mode | Path inside the vendor package |
| --- | --- |
| DieSor | `DieSor/code/3532AB/extmp.bin` |
| Read ID | `code/3532AB/extmp_readid.bin` |

```sh
sudo python3 firstchip-probe.py --port 3-2 --nand-module path/to/extmp_readid.bin
```

The probe verifies the module hash and the live `chipYC2019` signature, loads the module into controller RAM and reads the four NAND ID records. Empty and uniformly repeated records are flagged separately. Use the same USB port throughout the probe.

Both modes reported `2c c3 08 32 ea 30` in the first record on the tested drive. This is diagnostic information. Usable capacity requires a working controller mapping and a separate read/write test.

## Sample raw B47R spare bytes

For NAND ID `2c c3 08 32 ea 30`, use the matching
`code/3532AB/extmp_b47r.bin` from the same package:

```sh
sudo python3 firstchip-probe.py --port 3-2 \
  --nand-module path/to/extmp_readid.bin \
  --b47r-spare-survey path/to/extmp_b47r.bin
```

The probe verifies the NAND ID and module hash before loading the B47R module
into RAM. It reads the first byte at column 16384 of pages 0 and 1 in the first
2224 block addresses for this profile on chip 0. Check `blocks_read` against
`candidate_blocks`. Non-FF pairs are listed for inspection and cannot alone
classify bad blocks. This command does not erase NAND, run the factory scan,
write translation tables or initialize the drive.

## Read the B47R RAM geometry

Use the same two modules to verify the geometry returned by the controller.

```sh
sudo python3 firstchip-probe.py --port 3-2 \
  --nand-module path/to/extmp_readid.bin \
  --b47r-ram-profile path/to/extmp_b47r.bin
```

This reads the physical parameters at controller RAM address `0x3B20`.
The tested B47R returned a page size of 18352 bytes, 2224 candidate blocks
and 2112 valid pages per block. These values describe physical NAND geometry.
The usable disk capacity requires a working translation table.

## Verify usable capacity after recovery

`verify-volume.py` **overwrites every addressable byte** on the selected USB
block device. Identify the whole disk, its USB port and VID:PID, and its current
size in bytes. Unmount its partitions before running the verifier.

```sh
sudo python3 verify-volume.py --port "$port" --usb-id "$vid_pid" \
  --device "$disk" --bytes "$capacity_bytes" --erase-all
```

The verifier refuses zero capacity or a target that differs from the specified
identity and size. It uses exclusive direct I/O, writes a different pattern at
each offset, flushes the writes and reads every byte back. On success it reports
the sizes written and verified. A readback mismatch identifies the first
mismatching byte. Partition and format the disk again after this test.

## Inspect a factory USB trace

`firstchip-trace.py` reads little-endian Linux usbmon captures (pcap link type
220), including host captures during USB pass-through to a Windows VM. Supply the
bus and address seen in the capture. Repeat `--address` for the same device if
it re-enumerated.

```sh
python3 firstchip-trace.py --bus 3 --address 18 mptools-b47r-usb.pcap
```

The output is one JSON record per FirstChip Bulk-Only Transport command. It
lists the requested and observed transfer lengths, the device status and the
residue independently. It describes the addresses and lengths of `A2` RAM
uploads, the block and page ranges of `A8` scan requests, and the target rows
of `A7` NAND writes. These fields help distinguish test writes during scanning
from writes after table allocation. The analyzer reads capture files only.

In an observed FirstChip MpTools 2022-06-01 B47R session the software loaded
`extmp_b47r.bin`, prepared three RAM locations, and then loaded
`extscan_b47r.bin`. It made eight further RAM uploads before the first
`A8` scan request. That request used flags `054c`, one block and 704 pages
with no USB data phase. The B47R profile alone does not specify the contents
of the RAM uploads or how the production tool builds the final NAND tables.

With MpTools 2024-02-21 in Clear + Factory Scan mode, the same controller
also completed USB transfers for 820 `A7` writes. The capture then shows
`A6` reads and `A5`/`B1` exchanges. MpTools reported error 6 and the
device still exposed zero addressable bytes before the next attempt.
This capture does not establish a successful table installation.

## Successful factory run on the same device

FirstChip MpTools 2024-02-21 (1.0.7.2) completed with Low-Level Format,
Stability Priority and ECC 12. It reported Bin 3 and configured 30000 MiB.
Linux identified the reinitialized device as `346d:5678` and reported
31457280000 bytes after USB rebind and a device reset.

The successful capture shows these operations in order.

1. MpTools alternates the B47R `extmp` and `extscan` RAM modules with `A2`
   parameter uploads and `A8` scan requests.
2. It issues `A7` page writes and `A6` reads. The final capture segment
   contains 1118 acknowledged `A7` operations with selector bytes 0, 1
   and 2.
3. It proceeds through `A4` and `A3` operations, loads
   `code/3532AB/extcode_b47r.bin01`, then issues `AC` transfers and final
   `A9` requests before the USB identity changes.

The probe and trace analyzer cover read-only Linux operations. A native
factory writer still needs the configuration generated for the device
and a reproducible mapping-table construction step.

## Verify an explicit range

To test a smaller usable area, pass a sector-aligned byte offset and length
with `--erase-range START LENGTH`. The `--bytes` argument still checks the
capacity of the entire live disk. After a USB reset, pass the same range and
the seed printed by the write pass to verify that the pattern persisted.

```sh
sudo python3 verify-volume.py --port "$port" --usb-id "$vid_pid" \
  --device "$disk" --bytes "$capacity_bytes" --erase-range "$start" "$length"
sudo python3 verify-volume.py --port "$port" --usb-id "$vid_pid" \
  --device "$disk" --bytes "$capacity_bytes" --read-only \
  --range "$start" "$length" --seed "$test_seed"
```

On the B47R device above, full-disk write and readback first differed at
byte 10051756041. The 9 GiB range starting at byte 1048576 passed write and
readback, followed by a second successful full read of that range after
a USB reset. A FAT32 partition was created for that tested range.

## Inspect B47R scan data and table writes

```sh
python3 firstchip-trace.py --bus 3 --address 18 --address 19 \
  --b47r-details mptools-b47r-usb.pcap
```

For complete B47R `A8` replies with flags `3246` or `3256`, the parser extracts
2112 raw page values from five 1024-byte frames and checks the `DD` padding.
These values retain their on-wire representation. The command's block offset
is relative to the current scan window, whose configuration changes during
the run.

For `A7`, the parser reports the row group and page using the B47R profile's
4096-row erase stride. It recognizes the observed selector 1 and 2 page header
and reports the row reference in kind 2 headers. In the successful ScanLevel2
capture, 1661 scan replies used the recognized layout. The 1114 selector 1 and
2 writes occupied two row groups, 564 and 1588, with 557 pages each. Sixteen
later `A4` writes matched `A3` readbacks by chip, LUN, row, length and
payload digest. These are counts from this device's trace. The native
factory workflow still needs a supported way to initialize the scan module
and a verified encoder for the device's mapping tables.

For capacity diagnostics, add `--continue-on-mismatch` to complete the
read pass even after a content mismatch. It reports the first differing
byte of each mismatching chunk and exits with failure if any chunk differs.
Transport errors still end the run immediately.

## Audit the factory scan prelude and table placement

Pass the captures of a single run in chronological order. The audit reports
only command metadata and table layout comparisons.

```sh
python3 firstchip-trace.py --bus 3 --address 18 --address 19 \
  --b47r-audit scan-start.pcap scan-continuation.pcap
```

The first acknowledged `A8` in the successful 2024-02-21 ScanLevel2 capture
used flags `45cd`, two blocks, 704 pages starting at page 0, and a 4096-byte
data-in transfer. The preceding `A2` sequence shows an 8192-byte transfer
with an 8190-byte declared length, followed by eight 512-byte parameter
transfers. The audit includes each declared RAM address and length.

Each of the two final table row groups had eight selector-1 pages and 549
selector-2 pages. There were 177 explicit next-page references in each group.
The groups shared the same page layout and transfer sizes. The payloads
differed at all 557 corresponding pages, so the layout alone is insufficient
to generate the second placement. This audit describes captured operations.
A compatible factory initialization path and an encoder for the device's
table data are needed for native provisioning.

### Live Linux follow-up

With the controller still in its normal USB storage mode (`346d:5678`), a
single read-only `A3` request for a row observed in the stock verification
phase returned Linux host status 3 and zero data bytes. The live test does
not validate access to the factory programming state from Linux.

The same drive passed a full write and readback of a 12 GiB window at byte
offset 10737418240, followed by another full read after a USB reset. A
12 GiB FAT32 partition was created for that verified window above the
mismatch found in the earlier tests.

### Factory artifacts supplied with MpTools

The retained stock installation's `Log.txt` records the successful ScanLevel2
run and a 30000 MiB capacity with a runtime of 03:13:12. The 2022 package's
`script/flowDefault.xml` orders pre-scan, scan, bitmap processing and table
writing. Its `script/command.txt` describes `MPInfo` as production-data
serialization. The 2024 x64 `EntryAppIte.dll` exposes a Windows command
interface and binary archive serializers for `CFlashInfo4Serialize`. These
artifacts identify the vendor workflow and serialization components. The
B47R scan-parameter and table-data schemas, plus a supported factory
initialization interface, are still needed for a native writer.

### Use the readback range report

With `--continue-on-mismatch`, a completed read pass reports
`verified_ranges` and `mismatching_ranges` in JSON. Each interval includes its
starting byte and excludes its ending byte. Adjacent mismatching read chunks
are combined and the first differing byte is preserved. A mismatching chunk
is excluded from the verified ranges in full. Any data mismatch still
returns a nonzero exit status. Use a second read after a device reset to
qualify a candidate partition.

### Factory export search and 16 GiB qualification

The 2024 executable names `MPInfo.dat`, `Read_MPInfo_0.bin`, and the two
`scanresult_*.txt` outputs. A read-only scan of the retained guest's NTFS file
records found none of those files, including entries marked deleted. The
existing production log records the capacity and result of the run.

Linux passed a complete write and readback of the range from byte 10737418240
through byte 27917287423. A second full read after a USB reset also passed.
The 16 GiB FAT32 partition spans those exact bytes. A file write and remount
read verified the resulting filesystem.

### Export captured B47R table reads

```sh
python3 firstchip-trace.py --bus 3 --address 19 \
  --b47r-table-reads captured-tables mptools-normal-info.pcap
```

This reads the capture file and writes only complete, acknowledged 16384-byte
B47R `AA` data-in replies of types `24` and `2c`. Repeated identical reads
share a file named by type and SHA-256. The JSON manifest lists the length,
digest and occurrence count for each payload.

Refreshing the live B47R drive in MpTools 2024-02-21 produced two identical
reads of each type. The type `2c` data contains the device's six-byte NAND ID.
The capture shows `A2` initialization transfers before these reads. The
captured payloads are table-read replies and have no verified equivalence to
the vendor's serialized `MPInfo.dat` file. No `MPInfo.dat` or
`scanresult_*.txt` export was found in the filesystem of the stopped tooling
guest after this session. Native initialization and table construction
remain unverified.

### Compare a table read to stock A7 payloads

```sh
python3 firstchip-trace.py --bus 3 --address 18 --address 19 \
  --b47r-compare-table captured-tables/aa-2c-*.bin stock-scan-continuation.pcap
```

For the verified selector-2 A7 page layout, 512-byte transport records with
length field `0080` and kind 1 carry 128 inline bytes starting at byte 20.
The comparison concatenates those inline bytes and checks them against the
beginning of the supplied AA read. In the successful stock capture, row
`0x23401e` contained 61 inline records that exactly matched the first 7808
bytes of the captured type-`2c` table. This verifies the packing of that
data portion. The other records and the factory initialization still need
independent validation before native programming.

The comparison report separates the captured OUT byte count from the command
status wrapper's residue. In the successful stock scan, all 740 compared
packed writes reported status 0 and a residue equal to the advertised length,
even though the same number of OUT bytes was present on the bus. The two
lengths were 29696 bytes (2 writes) and 40448 bytes (738 writes). The four
table reads similarly reported status 0 and a residue of 16384 with a complete
16384 bytes of IN data. For these captured commands, the residue did not
describe the observed byte count.

In row `0x23401e`, table `24` also shared the inline data at offsets
768 through 4095 and 4224 through 7807. Table `2c` uniquely matched the
whole 7808-byte prefix among the two captured table types.

### 19 GiB qualification on B47R

The same drive passed a complete write and readback of 20401094656 bytes
starting at byte 10737418240, with no mismatching ranges. After a USB reset,
a second full read of the same pattern passed. The FAT32 partition spans
those exact bytes. Its first sector is 20971520 and it covers 39845888
512-byte sectors. A test file was written and read after remounting. The
qualification used normal USB storage mode on this drive. Native B47R
factory initialization and table programming remain unverified.

### Inspect the 2023 Beta Debug package and export captured scans

The 2023-10-26 Beta Debug archive contains `extscan_b47r.bin`,
`extmp_b47r.bin`, `extcode_b47r.bin`, and `extcode_b47r.bin01` under
`code/3532AB/`. The diagnostic library references `MPInfo.dat` and
`Debug/<port>/scanresult_{Normal,Reliable}.txt`. The archive itself contains
no examples of those data files. In an isolated Windows guest,
`FCMpTools_Log.exe` reached the Test Rack password prompt before any USB
device was attached. No factory output files were generated.

```sh
python3 firstchip-trace.py --bus 3 --address 18 --address 19 \
  --b47r-scan-export stock-scan-continuation.pcap > b47r-scans.ndjson
```

The exporter emits one JSON line per complete, acknowledged A8 full-page
scan response that uses a recognized B47R layout. Each line contains its
block offset, scan parameters and 2112 page values in hexadecimal. This
is the Linux tool's capture format. The Windows diagnostic files use their
own serialization.

### 19.297 GiB qualification on B47R

The same drive passed a full write and readback from byte 10737418240 to
the end of the disk at byte 31457280000 (exclusive). The tested range was
20719861760 bytes. The first 8 MiB and the last 304 MiB matched the same
pattern again after a USB reset. A FAT32 partition named `FIRSTCHIP` spans
the tested range, starting at sector 20971520 and covering 40468480 sectors
of 512 bytes each. A file write and remount read verified the filesystem.

A separate probe at 9.5 GiB returned data mismatches. The larger partition
starts at the previously qualified 10 GiB boundary.

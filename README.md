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

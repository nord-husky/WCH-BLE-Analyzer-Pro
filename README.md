# WCH BLE Analyzer Pro

A cross-platform libusb capture tool for the WCH BLE Analyzer Pro. It supports Linux, macOS, and Windows and writes standard `LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR` PCAP files that Wireshark can open without an additional plugin.

This project is based on the reverse-engineered Linux implementation by [xecaz](https://github.com/xecaz).

## Hardware

The analyzer contains three CH582F MCUs behind a CH334 hub. The MCUs enumerate as three independent USB devices with VID `1A86` and PID `8009`. By default the tool assigns them to BLE advertising channels 37, 38, and 39.

## Build

CMake 3.20 or newer is the supported build system on every platform.

### Linux

Debian/Ubuntu:

```sh
sudo apt update
sudo apt install build-essential cmake ninja-build pkg-config libusb-1.0-0-dev
cmake --preset default
cmake --build --preset default
ctest --preset default
```

Install the executable and udev rule:

```sh
sudo cmake --install build
sudo udevadm control --reload-rules
sudo udevadm trigger
```

Unplug and reconnect the analyzer after installing the rule.

### macOS

```sh
brew install cmake ninja libusb
cmake --preset default
cmake --build --preset default
ctest --preset default
```

No kernel extension or udev rule is needed.

If Homebrew was upgraded while a build directory already existed, reconfigure it with:

```sh
cmake --fresh --preset default
```

### Windows

Install Visual Studio or Visual Studio Build Tools with the **Desktop development with C++** workload, plus CMake and vcpkg. Set `VCPKG_ROOT` to the vcpkg directory, then run from PowerShell:

```powershell
cmake --preset windows-vcpkg
cmake --build --preset windows-vcpkg
ctest --preset windows-vcpkg
```

The executable is generated at `build\Release\wch_capture.exe`.

libusb needs a WinUSB-compatible driver. In [Zadig](https://zadig.akeo.ie/), enable **Options > List All Devices**, select each `1A86:8009` analyzer interface, and install the **WinUSB** driver. There are three identical MCU devices, so repeat this for all three. Replacing the vendor driver can prevent the WCH Windows application from using the analyzer until its original driver is restored.

## Usage

Capture all three BLE advertising channels to a PCAP and print packets:

```sh
# Pin every MCU to advertising channel 37
wch_capture -w capture.pcap -c 37

# Select the 2M PHY
wch_capture -w capture.pcap -p 2
```

Options:

```text
  -v, --verbose   Print packets to stdout
  -w, --write     Write PCAP (DLT 256, BLE LL + pseudo-header)
  -p, --phy       PHY: 1=1M, 2=2M, 3=Coded S8, 4=Coded S2
  -c, --channel   Channel 0-39; 0 auto-assigns 37/38/39 in BLE mode
  -i ADDR         Initiator MAC filter
  -a ADDR         Advertiser MAC filter
  -k KEY          LTK, 32 hexadecimal characters
  -K PASSKEY      Six-digit BLE passkey
  -2              Custom 2.4 GHz mode
  -A AADDR        Custom 2.4 GHz access address
  -C CRCINIT      Custom 2.4 GHz CRC init
  -W WHITEN       Custom 2.4 GHz whitening byte
  -h, --help      Show help
```

Press Ctrl+C to stop cleanly. Open the resulting file in Wireshark.

## Releases

Push an annotated version tag to build and publish a GitHub Release:

```sh
git tag -a v1.0.0 -m "WCH BLE Analyzer Pro v1.0.0"
git push origin v1.0.0
```

The workflow first builds and tests Linux, macOS, and Windows. If every job
succeeds, it publishes platform archives and `SHA256SUMS.txt` to the tagged
GitHub Release. Ordinary branch pushes and pull requests only build and test.

## How it works

Each MCU exposes vendor-specific bulk endpoints. The host sends the confirmed identify, configure, and scan sequence:

```text
Host   -> AA 84 ...          identify / check firmware
Device -> 33 32              firmware is present
Host   -> AA 81 ...          configure PHY and channel
Host   -> AA A1              start scan
Device -> 55 10 ...          BLE packet frames
```

The decoder reconstructs the BLE link-layer PDU and writes a 10-byte BLE pseudo-header, access address, PDU, and placeholder CRC to PCAP. The CH582F validates and strips the on-air CRC; the file therefore contains `00 00 00` with the inspected/valid flags set so Wireshark still decodes everything correctly.

Protocol research can be found in initial [RE_PROCESS.md](https://github.com/xecaz/BLE-Analyzer-pro-linux-capture/blob/main/RE_PROCESS.md).

## License

The original author said “Do whatever you want, I am happy if anyone gets any use from it”. Well, I'll second that.

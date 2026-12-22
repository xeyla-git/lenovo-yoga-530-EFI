# Lenovo Yoga 530 Hackintosh EFI + AtherosWifi (QCA9377 Wi-Fi for macOS)

A custom macOS kernel extension (kext) for the Qualcomm Atheros QCA9377 Wi-Fi card
(PCI 168c:0042, subsystem 17aa:0901), ported stage by stage from the Linux ath10k driver,
plus a menu-bar app for scanning and joining networks. This repository also holds the
OpenCore EFI, so the laptop can be rebuilt after a reformat.

## The machine

- Lenovo Yoga 530 (IdeaPad family, ACPI VPC2004): i7-8550U (Kaby Lake R), UHD 620, hidden NVIDIA dGPU, Hynix NVMe SSD
- macOS 15 Sequoia, OpenCore 1.0.8, SMBIOS MacBookPro15,2, SIP on
- Dual boots Windows. The EFI partition is `disk0s1` (mounts as `/Volumes/SYSTEM_DRV`)

## What is in here

| Path | What |
|---|---|
| `src/` | Kext source (copy engines, BMI firmware upload, HTC/WMI/HTT, scan, WPA2, network interface, power) |
| `firmware/` | QCA9377 firmware and board data from linux-firmware, built into the kext |
| `tools/atherosctl.c` | Command-line control: `scan`, `status`, `connect <ssid>`, `disconnect`, `pause`, `resume` |
| `app/` | Menu-bar app (AtherosWifiMenu.swift): scan, join, auto-join; passwords in the login Keychain |
| `macos/` | LaunchAgent that starts the menu-bar app at login |
| `release/` | Tested binaries: `AtherosWifi.kext` (stage 8m), `atherosctl`, `bright` |
| `efi/` | OpenCore EFI snapshots (see "Restoring after a reformat") |
| `reference/` | Linux ath10k sources used for the port |

## Restoring after a reformat

1. Take `efi/current/EFI` and put your serial numbers back into `EFI/OC/config.plist` →
   PlatformInfo → Generic (MLB, SystemSerialNumber, SystemUUID, ROM). They are stripped here;
   the full copy with serials is on the NAS. Then copy `EFI/` to the EFI partition.
   It already contains AtherosWifi.kext, the graphics, battery, USB and Bluetooth fixes.
2. Mount the EFI partition when you need to change it: `sudo diskutil mount disk0s1`.
3. Install the menu-bar app:
   ```
   xcode-select --install          # command line tools
   app/build.sh                    # builds build/AtherosWifi.app
   cp -R build/AtherosWifi.app ~/Applications/
   cp macos/local.atheroswifi.menu.plist ~/Library/LaunchAgents/
   ```
   (Replace YOUR_USERNAME inside the plist with your macOS username.)
4. Join Wi-Fi from the menu-bar icon. To make the Wi-Fi `en0` (needed for Apple Account
   sign-in) on a fresh install it already is; on an upgraded one, move
   `/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist` aside and restart.

## Building the kext

```
git clone https://github.com/acidanthera/MacKernelSDK vendor/MacKernelSDK-master
make                                  # output: build/AtherosWifi.kext
kmutil libraries -p build/AtherosWifi.kext --undef-symbols   # should list nothing unresolved
```
Then copy `build/AtherosWifi.kext` to `EFI/OC/Kexts/` (it is already listed in `config.plist`).

## OpenCore settings that matter (all already in `efi/current`)

- **Graphics:** native Kaby Lake framebuffer: `AAPL,ig-platform-id 00001b59`, `device-id 16590000`,
  SSDT-PNLF. Fixes brightness and the display-off freeze. Never use
  `enable-backlight-registers-alternative-fix` (`-igfxblt`) on this laptop: it kills the backlight.
- **Battery:** SSDT-dGPU-Off (powers off the hidden NVIDIA card), CPUFriend, UTBMap USB map.
- **Bluetooth:** BlueToolFixup plus `-btlfxboardid -btlfxallowanyaddr`. Note: Bluetooth on keeps
  the CPU out of deep idle (C8), so turn it off when not in use to save battery.
- **Wi-Fi:** `built-in = 01` on `PciRoot(0x0)/Pci(0x1C,0x4)/Pci(0x0,0x0)`.
- **Keyboard light:** Fn + Space (handled by the keyboard itself).

## Known issues and ideas

- External HDMI monitor shows wrong colours (purple/green) in macOS; fine in Windows. Not fixed yet.
- Keyboard occasionally unresponsive after a long sleep; candidate fix: boot-arg `ps2rst=2`
  instead of `ps2rst=0` (not applied yet).
- Wi-Fi driver polls the card (30 ms when idle) instead of using interrupts.
- No direct device-to-device Wi-Fi (AWDL), so no AirDrop and no iPhone Mirroring.

## Security

No Wi-Fi passwords or keys are stored in this repository. The menu-bar app keeps passwords
in the macOS login Keychain and gives the kernel only the derived key at connect time.
Serial numbers (MLB, SystemSerialNumber, SystemUUID, ROM) are replaced with placeholders in
every plist under `efi/`. The real values live only in the NAS backup.

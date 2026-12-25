# Changelog

Write the changes for the next release under "Unreleased", in English. The release workflow uses
that section as release notes, then moves it under the new version number.

## Unreleased

## 0.2.0 - 2026-12-25

### Added

- Installers for Windows (`.exe`), macOS (`.pkg`) and Linux (`.deb`, `.rpm`) that set up the desktop
  app and the command-line tool together.
- The update button downloads and installs the new version. Releases are signed, and an update whose
  signature is not valid is refused.
- Devices that leave the network are kept, grayed out at the bottom of the list, with the time they
  were last seen.
- A button to forget every device and scan again, after confirmation.
- The network scan can be stopped, and the SSH port of a device can be chosen, in the desktop app.

### Fixed

- Devices that share a MAC address (behind a Wi-Fi repeater, or with several IP addresses) no longer
  replace each other in the inventory.
- A device left without any address can be removed again, and a new device no longer takes the name
  of an older one that had the same IP address.
- The desktop app and the command line can no longer overwrite each other's inventory changes.
- The SSH password is no longer sent to a jump host (`ProxyJump` or `ProxyCommand`).
- On Windows, scanning all ports of a device that refuses connections takes seconds, not minutes.
- The programs start on Windows PCs without the Visual C++ Redistributable.
- An iPhone or iPad recognized only by its port is listed as a mobile device.
- Invalid settings are no longer partly applied, and an unreadable settings file is kept aside.
- The SNMP community and HTTP body are cleared when another device is selected.

## 0.1.1 - 2026-12-24

### Changed

- The version number is now part of every file name: the downloads, the desktop app and the
  command-line tool (for example `netutil-0.1.1-windows-x64.zip` and `netutil-gui-0.1.1.exe`).

## 0.1.0 - 2026-12-24

First release of NetworkUtility, a desktop app and command-line tool to discover, identify and
manage the devices on your network.

### Features

- **Network scan** of a subnet or an IP range, without administrator rights, using TCP, the ARP
  table, ping, reverse DNS, mDNS, NetBIOS, SMB, UPnP and WS-Discovery. Routed subnets and VLANs
  can be scanned too.
- **Device identification**: phones, tablets, Windows and Mac computers, TVs, internet routers,
  Proxmox, Raspberry Pi, NAS, firewalls, smart home devices and more, with the clue each result is
  based on.
- **Real device names**: asks the DNS of the local router for the name each device gave it, even when
  the computer uses another DNS server, and reads the exact model in it, such as "Google Pixel 9".
- **Homelab and AI services**: checks more than 270 common ports and lists every service of a device,
  such as Jellyfin, Home Assistant, Ollama, Open WebUI, Paperclip, OpenClaw and Hermes Agent.
- **Exact hardware over SSH**: reads the model of boards such as Radxa, Orange Pi or Raspberry Pi.
- **Copy** any value of a device, its full record or a command result with one click.
- **Port scan** of a single device across all 65,535 TCP ports, with progress and a stop button.
- **Persistent inventory** that follows a device by MAC address when its IP changes.
- **Device control**: SSH commands (key or password, with host fingerprint approval), SNMP v2c,
  Wake-on-LAN and HTTP APIs. SNMP and HTTP writes ask for confirmation.
- **Settings** for appearance, scan timeout, extra ports and default SSH user.
- **Update check** against GitHub releases, on demand or at startup.
- **Configuration backup** over SSH for Cisco, MikroTik, Junos and OpenWrt (command line).

### Known limitations

- SNMP v3 is not supported.
- The interface is in French only.

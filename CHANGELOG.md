# Changelog

Write the changes for the next release under "Unreleased", in English. The release workflow uses
that section as release notes, then moves it under the new version number.

## Unreleased

First release of NetworkUtility, a desktop app and command-line tool to discover, identify and
manage the devices on your network.

### Features

- **Network scan** without administrator rights, using TCP, the ARP table, reverse DNS and UPnP.
- **Device identification**: internet routers, Proxmox, Raspberry Pi, NAS, firewalls, smart home
  devices and more, with the clue each result is based on.
- **Port scan** of a single device across all 65,535 TCP ports, with progress and a stop button.
- **Persistent inventory** that follows a device by MAC address when its IP changes.
- **Device control**: SSH commands, SNMP v2c, Wake-on-LAN and HTTP APIs. SNMP and HTTP writes ask
  for confirmation.
- **Configuration backup** over SSH for Cisco, MikroTik, Junos and OpenWrt (command line).

### Known limitations

- SNMP v3 is not supported.
- The desktop app cannot ask for an SSH password: use an SSH key or agent.
- The interface is in French only.

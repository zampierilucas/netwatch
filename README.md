# netwatch

A fast, continuous network monitor for the terminal.

![netwatch demo](assets/demo.gif)

I love [Angry IP Scanner](https://angryip.org/) and [nmap](https://nmap.org/) is incredibly powerful. But sometimes I just booted a Raspberry Pi or plugged in a new device and I just want to know its IP. I don't want to open a GUI for Angry IP, and I don't want to remember a dozen nmap flags. I just want to type one command and see what's on my network.

That's netwatch. It runs continuously, shows new devices the moment they appear, and tells you what ports are open -- all in a single terminal command.

## Features

- **Active + passive ARP scanning** -- active probes every 10s, passive tcpdump listener catches devices instantly between scans
- **11-method parallel hostname resolution** -- /etc/hosts, DHCP leases, reverse DNS, dig @gateway, NetBIOS, mDNS, avahi-browse, UPnP/SSDP, SNMP, getent, MAC vendor fallback
- **Port scanning** via nmap for every discovered device
- **OS detection** via nmap fingerprinting with scrolling marquee for long results
- **Latency monitoring** -- parallel ping updates for all devices
- **Online/offline tracking** with time-based debouncing (30s offline threshold, 2-hit back confirmation)
- **Multi-subnet scanning** -- scan multiple networks concurrently
- **Port filtering** (`-p 22 -p 80`) -- only show devices with specific ports open
- **Live terminal UI** with color-coded status indicators (`+` new, `-` offline)
- Interactive controls: `r` to reset, `q` to quit

## Install

```bash
pip install .
```

Dependencies (Fedora):

```bash
sudo dnf install nmap arp-scan
```

Optional (for better hostname resolution):

```bash
sudo dnf install samba-client avahi-tools net-snmp-utils bind-utils
```

## Download

Prebuilt binary for x86_64 Linux (glibc 2.17+, covers RHEL 7+, Ubuntu 14.04+, Debian 8+, modern Fedora):

```bash
wget https://github.com/zampierilucas/netwatch/releases/latest/download/netwatch-x86_64-linux
chmod +x netwatch-x86_64-linux
sudo ./netwatch-x86_64-linux
```

The binary bundles Python and `rich` only. The system tools listed under [Install](#install) (`nmap`, `arp-scan`, etc.) still need to be present on the target host.

## Usage

```bash
# scan local network
sudo netwatch

# scan specific subnet
sudo netwatch 192.168.0.0/24

# scan multiple subnets
sudo netwatch 192.168.0.0/24 10.0.0.0/24

# only show devices with SSH open
sudo netwatch -p 22

# multiple port filters (shows devices with ANY of these ports)
sudo netwatch -p 22 -p 80 -p 443

# see a scripted demo without root or real network (what the GIF above shows)
netwatch --demo
```

## Why not just use nmap?

```bash
# this is what netwatch replaces
sudo nmap -sn -n --min-rate 1000 192.168.0.0/24
sudo nmap -F -T4 --open -n 192.168.0.42
nmblookup -A 192.168.0.42
avahi-resolve -a 192.168.0.42
# ... and then you do it again in 60 seconds
```

vs:

```bash
sudo netwatch
```

## License

MIT

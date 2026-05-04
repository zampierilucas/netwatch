#!/usr/bin/env python3
"""netwatch - Continuously monitor local network for new devices and scan their ports."""

import argparse
import os
import shutil
import subprocess
import ipaddress
import threading
import socket
import time
import sys
import select
import signal
import termios
import tty
import random
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

from rich.console import Console, Group
from rich.table import Table
from rich.live import Live
from rich.text import Text

console = Console()

# All discovered devices: ip -> {mac, vendor, hostname, ports, port_list, scanning, new, latency_ms, online, misses}
devices = {}
lock = threading.Lock()
messages = []
SCAN_INTERVAL = 10  # seconds between arp-scan cycles
OFFLINE_SECONDS = 30  # must be unseen for this long before declaring offline
BACK_HITS = 2  # consecutive sightings required before declaring BACK
active_port_filter = set()  # set of ints, empty = no filter
first_scan_done = threading.Event()  # set after first active scan completes


def _sudo_prefix():
    """Return ['sudo'] if we need it and it exists, [] if already root, None if needed but missing."""
    if os.geteuid() == 0:
        return []
    if shutil.which("sudo"):
        return ["sudo"]
    return None


def detect_subnet():
    out = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True).stdout
    iface = out.split()[4]
    out = subprocess.run(["ip", "-4", "addr", "show", iface], capture_output=True, text=True).stdout
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("inet "):
            cidr = line.split()[1]
            return str(ipaddress.ip_network(cidr, strict=False))
    return None


def arp_scan(subnet=None):
    sudo = _sudo_prefix()
    if sudo is None or not shutil.which("arp-scan"):
        return []
    cmd = sudo + ["arp-scan", "--bandwidth=100M", "--retry=1"]
    if subnet:
        cmd += [subnet]
    else:
        cmd += ["--localnet"]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return []

    results = []
    seen = set()
    for line in out.splitlines():
        if "(DUP:" in line:
            continue
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0][0].isdigit():
            ip = parts[0]
            if ip in seen:
                continue
            seen.add(ip)
            mac = parts[1]
            vendor = parts[2] if len(parts) > 2 else ""
            results.append((ip, mac, vendor))
    return results


def _check_etc_hosts(ip):
    """Check /etc/hosts for a static mapping."""
    try:
        with open("/etc/hosts") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if parts[0] == ip and len(parts) > 1:
                    return parts[1]
    except (OSError, IndexError):
        pass
    return ""


def _check_getent(ip):
    """Use getent which queries NSS (files, mDNS, WINS, LDAP, etc)."""
    try:
        out = subprocess.run(
            ["getent", "hosts", ip],
            capture_output=True, text=True, timeout=5,
        )
        if out.returncode == 0 and out.stdout.strip():
            parts = out.stdout.strip().split()
            if len(parts) > 1:
                return parts[1].rstrip(".")
    except (subprocess.TimeoutExpired, IndexError, FileNotFoundError):
        pass
    return ""


def _check_reverse_dns(ip):
    """Standard reverse DNS via socket."""
    try:
        name = socket.gethostbyaddr(ip)[0]
        if name:
            return name
    except (socket.herror, socket.gaierror, OSError):
        pass
    return ""


def _check_dig_local_dns(ip):
    """PTR lookup via dig against the gateway (local DNS server)."""
    try:
        gw = subprocess.run(
            ["ip", "route", "show", "default"],
            capture_output=True, text=True, timeout=3,
        ).stdout.split()
        if len(gw) >= 3:
            gateway = gw[2]
            octets = ip.split(".")
            ptr = ".".join(reversed(octets)) + ".in-addr.arpa"
            out = subprocess.run(
                ["dig", f"@{gateway}", ptr, "PTR", "+short", "+time=2", "+tries=1"],
                capture_output=True, text=True, timeout=5,
            )
            name = out.stdout.strip().rstrip(".")
            if name and not name.startswith(";;"):
                return name
    except (subprocess.TimeoutExpired, IndexError, FileNotFoundError):
        pass
    return ""


def _check_netbios(ip):
    """NetBIOS name lookup (finds Windows machines like MAC-27B5AE)."""
    try:
        out = subprocess.run(
            ["nmblookup", "-A", ip],
            capture_output=True, text=True, timeout=5,
        ).stdout
        for line in out.splitlines():
            line = line.strip()
            if "<00>" in line and "GROUP" not in line:
                return line.split()[0]
    except (subprocess.TimeoutExpired, IndexError, FileNotFoundError):
        pass
    return ""


def _check_mdns_avahi(ip):
    """mDNS reverse lookup via avahi-resolve."""
    try:
        out = subprocess.run(
            ["avahi-resolve", "-a", ip],
            capture_output=True, text=True, timeout=3,
        ).stdout.strip()
        if out:
            return out.split()[-1].rstrip(".")
    except (subprocess.TimeoutExpired, IndexError, FileNotFoundError):
        pass
    return ""


def _check_dhcp_leases(ip):
    """Parse DHCP lease files for hostname."""
    import glob as globmod
    import re

    # dnsmasq lease format: timestamp mac ip hostname client-id
    dnsmasq_paths = [
        "/var/lib/misc/dnsmasq.leases",
        "/var/lib/dnsmasq/dnsmasq.leases",
        "/tmp/dnsmasq.leases",
        "/var/lib/NetworkManager/dnsmasq-*.leases",
    ]
    for pattern in dnsmasq_paths:
        for path in globmod.glob(pattern):
            try:
                with open(path) as f:
                    for line in f:
                        parts = line.strip().split()
                        if len(parts) >= 4 and parts[2] == ip:
                            name = parts[3]
                            if name != "*":
                                return name
            except OSError:
                continue

    # ISC dhcpd lease format
    dhcpd_paths = [
        "/var/lib/dhcpd/dhcpd.leases",
        "/var/lib/dhcp/dhcpd.leases",
    ]
    for path in dhcpd_paths:
        try:
            with open(path) as f:
                content = f.read()
            for match in re.finditer(
                r'lease\s+' + re.escape(ip) + r'\s*\{([^}]+)\}', content
            ):
                block = match.group(1)
                for line in block.splitlines():
                    line = line.strip()
                    if line.startswith("client-hostname"):
                        name = line.split('"')[1] if '"' in line else ""
                        if name:
                            return name
        except (OSError, IndexError):
            continue

    return ""


def _check_snmp(ip):
    """Query SNMP sysName (OID 1.3.6.1.2.1.1.5.0) with public community."""
    try:
        out = subprocess.run(
            ["snmpget", "-v2c", "-c", "public", "-t", "2", "-r", "1", ip, "1.3.6.1.2.1.1.5.0"],
            capture_output=True, text=True, timeout=5,
        )
        if out.returncode == 0 and "STRING:" in out.stdout:
            name = out.stdout.split("STRING:")[1].strip().strip('"')
            if name:
                return name
    except (subprocess.TimeoutExpired, IndexError, FileNotFoundError):
        pass
    return ""


def _check_upnp_ssdp(ip):
    """Discover friendly name via UPnP/SSDP (smart TVs, Chromecasts, IoT)."""
    import http.client
    import xml.etree.ElementTree as ET

    ssdp_request = (
        "M-SEARCH * HTTP/1.1\r\n"
        f"HOST: {ip}:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        "ST: upnp:rootdevice\r\n"
        "\r\n"
    )
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.settimeout(3)
        sock.sendto(ssdp_request.encode(), (ip, 1900))
        location = None
        while True:
            try:
                data, addr = sock.recvfrom(4096)
                if addr[0] != ip:
                    continue
                for line in data.decode(errors="ignore").splitlines():
                    if line.upper().startswith("LOCATION:"):
                        location = line.split(":", 1)[1].strip()
                        break
                if location:
                    break
            except socket.timeout:
                break
        sock.close()

        if not location:
            return ""

        # parse location URL to get host:port and path
        from urllib.parse import urlparse
        parsed = urlparse(location)
        port = parsed.port or 80
        path = parsed.path or "/"
        conn = http.client.HTTPConnection(ip, port, timeout=3)
        conn.request("GET", path)
        resp = conn.getresponse()
        xml_data = resp.read(8192).decode(errors="ignore")
        conn.close()

        root = ET.fromstring(xml_data)
        ns = {"upnp": "urn:schemas-upnp-org:device-1-0"}
        friendly = root.find(".//upnp:friendlyName", ns)
        if friendly is not None and friendly.text:
            return friendly.text.strip()
        # try without namespace prefix (some devices omit it)
        for elem in root.iter():
            if elem.tag.endswith("}friendlyName") and elem.text:
                return elem.text.strip()
    except Exception:
        pass
    return ""


def _check_avahi_browse(ip):
    """Discover mDNS service names via avahi-browse (catches advertised friendly names)."""
    try:
        out = subprocess.run(
            ["avahi-browse", "-a", "-t", "-r", "-p"],
            capture_output=True, text=True, timeout=5,
        )
        for line in out.stdout.splitlines():
            if not line.startswith("="):
                continue
            # parseable format: =;iface;protocol;name;type;domain;hostname;address;port;txt
            parts = line.split(";")
            if len(parts) >= 8 and parts[7] == ip:
                hostname = parts[6].rstrip(".")
                if hostname:
                    return hostname
                name = parts[3]
                if name:
                    return name
    except (subprocess.TimeoutExpired, IndexError, FileNotFoundError):
        pass
    return ""


def _make_mac_fallback(mac, vendor):
    """Generate a synthetic name from vendor + MAC suffix as last resort."""
    if not mac:
        return ""
    suffix = mac.replace(":", "")[-6:].upper()
    if vendor:
        tag = vendor.split()[0].split(",")[0]
        return f"{tag}-{suffix}"
    return f"device-{suffix}"


def resolve_hostname(ip, mac="", vendor=""):
    """Fire all resolution methods in parallel, return the first successful result.

    Methods are prioritized — if a higher-priority method returns a result,
    it wins even if a lower-priority one finished first. As a last resort,
    generates a synthetic name from the MAC/vendor.
    """
    # ordered by name quality / trustworthiness (best first)
    methods = [
        _check_etc_hosts,      #  0 - user explicitly set this, always trust
        _check_dhcp_leases,    #  1 - device self-reported to DHCP server
        _check_reverse_dns,    #  2 - admin-configured DNS, authoritative
        _check_dig_local_dns,  #  3 - PTR via gateway (catches local-only records)
        _check_netbios,        #  4 - self-reported by Windows machines
        _check_mdns_avahi,     #  5 - self-reported by Apple/Linux (.local)
        _check_avahi_browse,   #  6 - mDNS service friendly name
        _check_upnp_ssdp,      #  7 - IoT/media device friendly name
        _check_snmp,           #  8 - network gear sysName
        _check_getent,         #  9 - NSS grab-bag (last: avoids masking better sources)
    ]

    # fire all methods concurrently — wall time = slowest method, not sum
    with ThreadPoolExecutor(max_workers=len(methods)) as pool:
        futures = [pool.submit(method, ip) for method in methods]

    # collect results in priority order, return first non-empty
    for future in futures:
        try:
            name = future.result()
        except Exception:
            continue
        if name:
            return name

    # last resort: synthetic name from MAC/vendor
    return _make_mac_fallback(mac, vendor)


def ping_latency(ip):
    try:
        out = subprocess.run(
            ["ping", "-c", "1", "-W", "0.2", ip],
            capture_output=True, text=True, timeout=2,
        ).stdout
        for line in out.splitlines():
            if "time=" in line:
                ms = line.split("time=")[1].split()[0]
                return float(ms)
    except (subprocess.TimeoutExpired, ValueError, IndexError):
        pass
    return None


def _matches_port_filter(port_list):
    """Check if device has any of the filtered ports open."""
    if not active_port_filter:
        return True
    return bool(active_port_filter & set(port_list))


def port_scan(ip):
    try:
        out = subprocess.run(
            ["nmap", "-F", "-T5", "--open", "-n", "--min-rate", "1000", "--max-retries", "1", ip],
            capture_output=True, text=True, timeout=30,
        ).stdout
    except subprocess.TimeoutExpired:
        with lock:
            if ip in devices:
                devices[ip]["ports"] = "timeout"
                devices[ip]["port_list"] = []
                devices[ip]["scanning"] = False
        return

    ports = []
    port_nums = []
    for line in out.splitlines():
        if "/tcp" in line and "open" in line:
            parts = line.split()
            port_num = parts[0].split("/")[0]
            port_nums.append(int(port_num))
            ports.append(f"{parts[0]} {parts[2]}" if len(parts) >= 3 else parts[0])

    with lock:
        if ip not in devices:
            return
        devices[ip]["ports"] = ", ".join(ports) if ports else "none"
        devices[ip]["port_list"] = port_nums
        devices[ip]["scanning"] = False
        if devices[ip].get("new") and active_port_filter:
            if _matches_port_filter(port_nums):
                ts = datetime.now().strftime("%H:%M:%S")
                d = devices[ip]
                messages.append(f"[bold green][{ts}] {'NEW:':<9}{ip:<16} {d['mac']:<18} {d['vendor']}[/]")


def os_detect(ip):
    """Run nmap OS detection and store the result."""
    sudo = _sudo_prefix()
    if sudo is None or not shutil.which("nmap"):
        with lock:
            if ip in devices:
                devices[ip]["os"] = ""
        return
    try:
        out = subprocess.run(
            sudo + ["nmap", "-O", "--osscan-guess", "-T4", "-n", ip],
            capture_output=True, text=True, timeout=60,
        ).stdout
    except (subprocess.TimeoutExpired, FileNotFoundError):
        with lock:
            if ip in devices:
                devices[ip]["os"] = "timeout"
        return

    os_name = ""
    for line in out.splitlines():
        if line.startswith("OS details:"):
            os_name = line.split(":", 1)[1].strip().split(",")[0].strip()
            break
        if line.startswith("Aggressive OS guesses:"):
            os_name = line.split(":", 1)[1].strip().split(",")[0].strip()
            if "(" in os_name:
                os_name = os_name[:os_name.rfind("(")].strip()
            break
        if "Running:" in line:
            os_name = line.split(":", 1)[1].strip()

    with lock:
        if ip in devices:
            devices[ip]["os"] = os_name or "unknown"


def _resolve(ip, mac="", vendor=""):
    hostname = resolve_hostname(ip, mac=mac, vendor=vendor)
    with lock:
        if ip in devices:
            devices[ip]["hostname"] = hostname


def _ping(ip):
    ms = ping_latency(ip)
    with lock:
        if ip in devices and ms is not None:
            devices[ip]["latency_ms"] = ms


def latency_loop():
    """Continuously update latency for all known devices in parallel."""
    while True:
        with lock:
            ips = list(devices.keys())
        if ips:
            threads = [threading.Thread(target=_ping, args=(ip,), daemon=True) for ip in ips]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        time.sleep(5)


def _register_device(ip, mac, vendor, is_new=True):
    """Register a new device or update last_seen for an existing one. Must be called with lock held."""
    now = time.time()
    if ip in devices:
        d = devices[ip]
        d["last_seen"] = now
        # always merge in richer data from any source
        if vendor:
            d["vendor"] = vendor
        if mac:
            d["mac"] = mac
        d["hits"] = d.get("hits", 0) + 1
        if not d.get("online", True) and d["hits"] >= BACK_HITS:
            d["online"] = True
            if not active_port_filter or _matches_port_filter(d.get("port_list", [])):
                ts = datetime.now().strftime("%H:%M:%S")
                messages.append(f"[green][{ts}] {'BACK:':<9}{ip:<16} {d['mac']:<18} {d['vendor']}[/]")
        elif d.get("online", True):
            d["hits"] = 0
        return False  # not new

    devices[ip] = {
        "mac": mac,
        "vendor": vendor,
        "hostname": None,
        "ports": "",
        "port_list": [],
        "scanning": True,
        "new": is_new,
        "online": True,
        "hits": 0,
        "last_seen": now,
        "latency_ms": None,
        "os": "",
    }
    threading.Thread(target=_resolve, args=(ip, mac, vendor), daemon=True).start()
    threading.Thread(target=_ping, args=(ip,), daemon=True).start()
    if is_new and not active_port_filter:
        ts = datetime.now().strftime("%H:%M:%S")
        messages.append(f"[bold green][{ts}] {'NEW:':<9}{ip:<16} {mac:<18} {vendor}[/]")
    threading.Thread(target=port_scan, args=(ip,), daemon=True).start()
    threading.Thread(target=os_detect, args=(ip,), daemon=True).start()
    return True  # newly added


def scan_subnet_loop(subnet):
    """Continuously scan a single subnet and feed results into the shared devices dict."""
    while True:
        found = arp_scan(subnet)
        now = time.time()
        is_baseline = not first_scan_done.is_set()

        if not found:
            time.sleep(SCAN_INTERVAL)
            continue

        found_ips = {ip for ip, _, _ in found}

        with lock:
            for ip, d in devices.items():
                try:
                    if ipaddress.ip_address(ip) not in ipaddress.ip_network(subnet):
                        continue
                except ValueError:
                    continue

                if ip not in found_ips:
                    d["hits"] = 0
                    last_seen = d.get("last_seen", now)
                    gone_for = now - last_seen
                    if gone_for >= OFFLINE_SECONDS and d.get("online", True):
                        d["online"] = False
                        if not active_port_filter or _matches_port_filter(d.get("port_list", [])):
                            ts = datetime.now().strftime("%H:%M:%S")
                            messages.append(f"[red][{ts}] {'OFFLINE:':<9}{ip:<16} {d['mac']:<18} {d['vendor']}[/]")

        for ip, mac, vendor in found:
            with lock:
                _register_device(ip, mac, vendor, is_new=not is_baseline)

        if is_baseline:
            first_scan_done.set()
        time.sleep(SCAN_INTERVAL)


def _detect_iface():
    """Detect the default network interface."""
    try:
        out = subprocess.run(
            ["ip", "route", "show", "default"],
            capture_output=True, text=True, timeout=3,
        ).stdout
        parts = out.split()
        if len(parts) >= 5:
            return parts[4]
    except (subprocess.TimeoutExpired, IndexError):
        pass
    return None


def passive_arp_loop():
    """Passively sniff ARP traffic via tcpdump to catch devices between active scans."""
    iface = _detect_iface()
    if not iface:
        return

    sudo = _sudo_prefix()
    if sudo is None or not shutil.which("tcpdump"):
        return
    try:
        proc = subprocess.Popen(
            sudo + ["tcpdump", "-l", "-n", "-e", "-i", iface, "arp"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except (FileNotFoundError, OSError):
        return

    for line in proc.stdout:
        # tcpdump -e ARP lines look like:
        # 12:34:56.789 aa:bb:cc:dd:ee:ff > ff:ff:ff:ff:ff:ff, ..., Request who-has 192.168.0.1 tell 192.168.0.100, ...
        # 12:34:56.789 11:22:33:44:55:66 > aa:bb:cc:dd:ee:ff, ..., Reply 192.168.0.1 is-at 11:22:33:44:55:66, ...
        try:
            parts = line.split()
            if "Request" in line and "tell" in line:
                # sender is the "tell" IP with the source MAC
                tell_idx = parts.index("tell")
                sender_ip = parts[tell_idx + 1].rstrip(",")
                sender_mac = parts[1]
            elif "Reply" in line and "is-at" in line:
                is_at_idx = parts.index("is-at")
                sender_ip = parts[is_at_idx - 1]
                sender_mac = parts[is_at_idx + 1].rstrip(",")
            else:
                continue

            # skip broadcast/zero IPs
            if sender_ip.startswith("0.") or sender_ip == "0.0.0.0":
                continue

            with lock:
                if sender_ip in devices:
                    # just update last_seen and hits
                    devices[sender_ip]["last_seen"] = time.time()
                    d = devices[sender_ip]
                    d["hits"] = d.get("hits", 0) + 1
                    if not d.get("online", True) and d["hits"] >= BACK_HITS:
                        d["online"] = True
                        if not active_port_filter or _matches_port_filter(d.get("port_list", [])):
                            ts = datetime.now().strftime("%H:%M:%S")
                            messages.append(f"[green][{ts}] {'BACK:':<9}{sender_ip:<16} {d['mac']:<18} {d['vendor']}[/]")
                    elif d.get("online", True):
                        d["hits"] = 0
                else:
                    _register_device(sender_ip, sender_mac, "", is_new=first_scan_done.is_set())
        except (ValueError, IndexError):
            continue


def _hue_to_rgb(h):
    """Convert hue (0.0-1.0) to RGB hex string via HSV with full saturation/value."""
    import colorsys
    r, g, b = colorsys.hsv_to_rgb(h % 1.0, 0.9, 1.0)
    return f"#{int(r*255):02x}{int(g*255):02x}{int(b*255):02x}"


def _mac_to_color(mac):
    """Derive a unique bright RGB color from a MAC address."""
    mac_int = int(mac.replace(":", ""), 16)
    hue = (mac_int % 360) / 360.0
    import colorsys
    r, g, b = colorsys.hsv_to_rgb(hue, 0.7, 1.0)
    return f"#{int(r*255):02x}{int(g*255):02x}{int(b*255):02x}"


OS_COL_WIDTH = 20


def _marquee(text, width=OS_COL_WIDTH, speed=4, pause=5):
    """Scroll text horizontally if it exceeds width, pausing at the start."""
    if len(text) <= width:
        return text
    gap = 3
    scroll_len = len(text) + gap
    cycle_time = pause + scroll_len / speed
    t = time.monotonic() % cycle_time
    if t < pause:
        return text[:width]
    offset = int((t - pause) * speed) % scroll_len
    padded = text + " " * gap + text
    return padded[offset:offset + width]


def _rainbow_title(text):
    """Smooth RGB gradient flowing behind 'netwatch', shifting over time."""
    t = time.monotonic() * 0.3  # speed of the flow
    styled = Text()
    n = len(text)
    for i, ch in enumerate(text):
        if ch == " ":
            styled.append(ch)
        else:
            hue = (i / max(n, 1)) * 0.8 + t  # spread across 80% of spectrum + drift
            styled.append(ch, style=f"bold {_hue_to_rgb(hue)}")
    return styled


def build_display(subnets, port_filter=None):
    title = _rainbow_title("netwatch") + Text(" — " + ", ".join(subnets), style="bold cyan")
    table = Table(title=title, title_style="bold cyan", border_style="dim")
    table.add_column("", width=1, justify="center")
    table.add_column("IP", style="white", width=13)
    table.add_column("Hostname", style="bright_magenta", width=26)
    table.add_column("MAC", style="dim", width=17, justify="center")
    table.add_column("Vendor", style="yellow", width=32)
    table.add_column("OS", style="bright_cyan", width=20, no_wrap=True)
    table.add_column("Latency", justify="right", width=8)
    table.add_column("Ports", style="green", min_width=50, no_wrap=True)

    with lock:
        sorted_ips = sorted(devices.keys(), key=lambda x: tuple(int(p) for p in x.split(".")))
        for ip in sorted_ips:
            d = devices[ip]

            if port_filter and not d["scanning"]:
                if not (port_filter & set(d.get("port_list", []))):
                    continue

            if d["scanning"]:
                port_text = "[dim italic]scanning...[/]"
            elif d["ports"] == "none":
                port_text = "[dim]none[/]"
            elif d["ports"] == "timeout":
                port_text = "[red]timeout[/]"
            else:
                port_text = d["ports"]

            ms = d.get("latency_ms")
            if ms is None:
                lat_text = Text("-", style="dim")
            elif ms < 5:
                lat_text = Text(f"{ms:.1f}ms", style="green")
            elif ms < 50:
                lat_text = Text(f"{ms:.1f}ms", style="yellow")
            else:
                lat_text = Text(f"{ms:.1f}ms", style="red")

            online = d.get("online", True)
            is_new = d.get("new", False)

            if not online:
                row_style = "dim red"
                status = Text("-", style="red")
            elif is_new:
                row_style = "green"
                status = Text("+", style="bold green")
            else:
                row_style = ""
                status = Text(" ")

            raw_hostname = d.get("hostname")
            if raw_hostname is None:
                hostname = "[dim italic]scanning...[/]"
            else:
                hostname = raw_hostname
            os_raw = d.get("os", "")
            if not os_raw:
                os_text = "[dim italic]scanning...[/]"
            elif os_raw == "unknown":
                os_text = "[dim]unknown[/]"
            elif os_raw == "timeout":
                os_text = "[red]timeout[/]"
            else:
                os_text = _marquee(os_raw)

            mac_text = Text(d["mac"], style=_mac_to_color(d["mac"]))

            table.add_row(status, Text(ip), hostname, mac_text, d["vendor"], os_text, lat_text, port_text, style=row_style)

        msg_lines = list(messages[-5:])

    parts = [table]
    if msg_lines:
        parts.append(Text(""))
        for m in msg_lines:
            parts.append(Text.from_markup(m))

    filter_text = ""
    if port_filter:
        filter_text = f"  [dim]filtering: port {', '.join(str(p) for p in sorted(port_filter))}[/]\n"
    parts.append(Text.from_markup(f"\n{filter_text}  [dim]r[/] reset  [dim]q[/] quit"))
    return Group(*parts)


def main():
    parser = argparse.ArgumentParser(description="Monitor local network for new devices")
    parser.add_argument("subnet", nargs="*", help="Subnet(s) to scan (auto-detected if omitted)")
    parser.add_argument("-p", "--port", type=int, action="append", help="Filter by port (can specify multiple: -p 22 -p 80)")
    parser.add_argument("--demo", action="store_true", help="Run with scripted fake devices (no root, no network)")
    args = parser.parse_args()

    global active_port_filter
    # default to /24 if user passes a bare IP like 192.168.0.0
    raw_subnets = args.subnet or [detect_subnet()]
    subnets = []
    for s in raw_subnets:
        if s and "/" not in s:
            s = f"{s}/24"
        subnets.append(s)
    port_filter = set(args.port) if args.port else set()
    active_port_filter = port_filter

    if args.demo:
        subnets = ["192.168.42.0/24 (demo)"]
    else:
        required = ["arp-scan", "nmap"]
        optional = {
            "tcpdump": "passive ARP sniffing disabled",
            "dig": "local-DNS hostname lookups disabled",
            "nmblookup": "NetBIOS hostname lookups disabled (samba-client)",
            "avahi-resolve": "mDNS hostname lookups disabled (avahi-utils)",
        }
        missing_required = [t for t in required if not shutil.which(t)]
        missing_optional = [(t, why) for t, why in optional.items() if not shutil.which(t)]

        if os.geteuid() != 0 and not shutil.which("sudo"):
            console.print("[red]ERROR:[/] Not running as root and 'sudo' is not installed — arp-scan/nmap need root. Run as root or install sudo.")
            sys.exit(1)
        if missing_required:
            console.print(f"[red]ERROR:[/] Missing required tools: {', '.join(missing_required)}. Install them and retry.")
            sys.exit(1)
        if os.geteuid() != 0:
            console.print("[yellow]WARNING:[/] Not running as root — arp-scan and nmap may return incomplete results. Run with sudo.")
        for t, why in missing_optional:
            console.print(f"[dim yellow]NOTE:[/] '{t}' not found — {why}.")

        if not subnets or None in subnets:
            console.print("[red]ERROR:[/] Could not detect subnet. Pass it manually: netwatch 192.168.0.0/24")
            sys.exit(1)

    interactive = sys.stdin.isatty()
    old_settings = None

    def restore_term():
        if old_settings:
            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_settings)

    signal.signal(signal.SIGINT, lambda *_: (restore_term(), console.print("\n[dim]Stopped.[/]"), sys.exit(0)))

    if args.demo:
        threading.Thread(target=demo_loop, daemon=True).start()
    else:
        # start latency updater
        threading.Thread(target=latency_loop, daemon=True).start()

        # start passive ARP listener (catches devices between active scans)
        threading.Thread(target=passive_arp_loop, daemon=True).start()

        # start a scan thread per subnet
        for subnet in subnets:
            threading.Thread(target=scan_subnet_loop, args=(subnet,), daemon=True).start()

    try:
        if interactive:
            old_settings = termios.tcgetattr(sys.stdin)
            tty.setcbreak(sys.stdin.fileno())

        poll_interval = 1 / 120  # check keys + update rainbow at 120fps

        with Live(build_display(subnets, port_filter), console=console, refresh_per_second=120, screen=False) as live:
            while True:
                if interactive and select.select([sys.stdin], [], [], poll_interval)[0]:
                    key = sys.stdin.read(1)
                    if key == "q":
                        break
                    elif key == "r":
                        first_scan_done.clear()
                        with lock:
                            devices.clear()
                            messages.clear()
                            messages.append("[yellow]Reset — rescanning...[/]")

                live.update(build_display(subnets, port_filter))

    finally:
        restore_term()
        console.print("[dim]Stopped.[/]")


# --- demo mode ---

def demo_loop():
    """Scripted timeline of fake devices for recording demo GIFs.

    Writes into the shared `devices` dict and `messages` list, same shape
    the real discovery threads produce, so `build_display` renders it
    unchanged.
    """
    latency_bases = {}  # ip -> base latency (ms) for jitter

    def _add(ip, mac, vendor, latency_base):
        with lock:
            devices[ip] = {
                "mac": mac,
                "vendor": vendor,
                "hostname": None,
                "ports": "",
                "port_list": [],
                "scanning": True,
                "new": True,
                "online": True,
                "hits": 0,
                "last_seen": time.time(),
                "latency_ms": None,
                "os": "",
            }
            latency_bases[ip] = latency_base
            ts = datetime.now().strftime("%H:%M:%S")
            messages.append(f"[bold green][{ts}] {'NEW:':<9}{ip:<16} {mac:<18} {vendor}[/]")

    def _resolve_after(ip, delay_s, hostname, os_name, ports_str, port_list):
        time.sleep(delay_s)
        with lock:
            if ip not in devices:
                return
            d = devices[ip]
            d["hostname"] = hostname
            d["os"] = os_name
            d["ports"] = ports_str
            d["port_list"] = port_list
            d["scanning"] = False

    # Scripted timeline of fake devices (wall-clock seconds from start).
    # Each device is registered with scanning=True, then a background
    # thread fills in hostname/OS/ports after a realistic delay.

    def _offline_after(ip, delay_s):
        time.sleep(delay_s)
        with lock:
            if ip in devices:
                devices[ip]["online"] = False
                d = devices[ip]
                ts = datetime.now().strftime("%H:%M:%S")
                messages.append(
                    f"[red][{ts}] {'OFFLINE:':<9}{ip:<16} {d['mac']:<18} {d['vendor']}[/]"
                )

    def _back_after(ip, delay_s):
        time.sleep(delay_s)
        with lock:
            if ip in devices:
                devices[ip]["online"] = True
                devices[ip]["hits"] = BACK_HITS
                d = devices[ip]
                ts = datetime.now().strftime("%H:%M:%S")
                messages.append(
                    f"[green][{ts}] {'BACK:':<9}{ip:<16} {d['mac']:<18} {d['vendor']}[/]"
                )

    def _schedule_resolve(ip, delay_s, hostname, os_name, ports_str, port_list):
        threading.Thread(
            target=_resolve_after,
            args=(ip, delay_s, hostname, os_name, ports_str, port_list),
            daemon=True,
        ).start()

    # t=2: router appears
    time.sleep(2)
    _add("192.168.42.1", "02:42:ac:11:00:01", "Demo Router Co", 1.2)
    _schedule_resolve("192.168.42.1", 1.0, "router", "Linux 5.x",
                      "80/tcp http, 443/tcp https, 53/tcp domain", [80, 443, 53])

    # t=4: raspberry pi
    time.sleep(2)
    _add("192.168.42.23", "02:b8:27:eb:12:34", "Raspberry Pi Foundation", 0.9)
    _schedule_resolve("192.168.42.23", 2.0, "raspberrypi", "Linux 5.x (Raspbian)",
                      "22/tcp ssh", [22])

    # t=7: pixel phone
    time.sleep(3)
    _add("192.168.42.87", "02:1a:11:f0:55:66", "Google Inc.", 15.4)
    _schedule_resolve("192.168.42.87", 1.5, "pixel-phone", "Android", "none", [])

    # t=9: nas
    time.sleep(2)
    _add("192.168.42.10", "02:00:af:aa:10:10", "Synology Inc.", 0.7)
    _schedule_resolve("192.168.42.10", 2.0, "nas", "DSM 7.x (Linux)",
                      "22/tcp ssh, 80/tcp http, 139/tcp netbios-ssn, 445/tcp microsoft-ds",
                      [22, 80, 139, 445])

    # t=11: printer
    time.sleep(2)
    _add("192.168.42.55", "02:00:85:11:bb:22", "Brother Industries", 2.8)
    _schedule_resolve("192.168.42.55", 1.8, "printer", "Linux (embedded)",
                      "631/tcp ipp, 9100/tcp jetdirect", [631, 9100])

    # t=13: desktop
    time.sleep(2)
    _add("192.168.42.42", "02:00:de:ad:be:ef", "ASUSTek Computer", 0.4)
    _schedule_resolve("192.168.42.42", 1.5, "desktop", "Linux 6.x (Fedora)",
                      "22/tcp ssh, 5900/tcp vnc", [22, 5900])

    # pixel phone goes offline at ~t=15 and comes BACK at ~t=19
    # (delays are relative to here — the last cumulative sleep left us at ~t=13)
    threading.Thread(target=_offline_after, args=("192.168.42.87", 2), daemon=True).start()
    threading.Thread(target=_back_after, args=("192.168.42.87", 6), daemon=True).start()

    # After 8s, clear the "new" flag on initial devices so the green "+" fades
    # and the display settles — matches real scan behavior.
    def _clear_new_flags():
        time.sleep(8)
        with lock:
            for d in devices.values():
                d["new"] = False
    threading.Thread(target=_clear_new_flags, daemon=True).start()

    # latency jitter updater for every registered demo device
    while True:
        with lock:
            for ip, d in devices.items():
                base = latency_bases.get(ip)
                if base is None or not d.get("online", True):
                    continue
                d["latency_ms"] = max(0.1, random.gauss(base, base * 0.25))
        time.sleep(1)


if __name__ == "__main__":
    main()

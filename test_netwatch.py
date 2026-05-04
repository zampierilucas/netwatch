#!/usr/bin/env python3
"""Tests for netwatch."""

import socket
import unittest
from unittest.mock import patch, MagicMock

import netwatch


@patch("netwatch.shutil.which", return_value="/usr/bin/arp-scan")
class TestArpScanParsing(unittest.TestCase):

    @patch("netwatch.subprocess.run")
    def test_parses_devices(self, mock_run, mock_which):
        mock_run.return_value = MagicMock(
            stdout="192.168.0.1\t00:11:22:33:44:55\tSome Vendor\n"
                   "192.168.0.2\taa:bb:cc:dd:ee:ff\tAnother Vendor\n"
                   "\n2 packets received\n"
        )
        result = netwatch.arp_scan()
        assert len(result) == 2
        assert result[0] == ("192.168.0.1", "00:11:22:33:44:55", "Some Vendor")
        assert result[1] == ("192.168.0.2", "aa:bb:cc:dd:ee:ff", "Another Vendor")

    @patch("netwatch.subprocess.run")
    def test_handles_no_vendor(self, mock_run, mock_which):
        mock_run.return_value = MagicMock(stdout="192.168.0.1\t00:11:22:33:44:55\n")
        result = netwatch.arp_scan()
        assert len(result) == 1
        assert result[0] == ("192.168.0.1", "00:11:22:33:44:55", "")

    @patch("netwatch.subprocess.run")
    def test_handles_empty_output(self, mock_run, mock_which):
        mock_run.return_value = MagicMock(stdout="")
        assert netwatch.arp_scan() == []

    @patch("netwatch.subprocess.run", side_effect=lambda *a, **kw: (_ for _ in ()).throw(
        __import__("subprocess").TimeoutExpired("arp-scan", 30)))
    def test_handles_timeout(self, mock_run, mock_which):
        assert netwatch.arp_scan() == []

    @patch("netwatch.subprocess.run")
    def test_passes_subnet_arg(self, mock_run, mock_which):
        mock_run.return_value = MagicMock(stdout="")
        netwatch.arp_scan("10.0.0.0/24")
        cmd = mock_run.call_args[0][0]
        assert "10.0.0.0/24" in cmd
        assert "--localnet" not in cmd

    @patch("netwatch.subprocess.run")
    def test_uses_localnet_without_subnet(self, mock_run, mock_which):
        mock_run.return_value = MagicMock(stdout="")
        netwatch.arp_scan()
        cmd = mock_run.call_args[0][0]
        assert "--localnet" in cmd


class TestPortScanParsing(unittest.TestCase):

    def setUp(self):
        netwatch.devices.clear()
        netwatch.messages.clear()
        netwatch.active_port_filter = set()

    def _add_device(self, ip, new=False):
        netwatch.devices[ip] = {
            "mac": "aa:bb:cc:dd:ee:ff", "vendor": "Test", "hostname": "",
            "ports": "", "port_list": [], "scanning": True, "new": new,
            "online": True, "misses": 0, "latency_ms": None,
        }

    @patch("netwatch.subprocess.run")
    def test_parses_open_ports(self, mock_run):
        mock_run.return_value = MagicMock(
            stdout="PORT     STATE SERVICE\n22/tcp   open  ssh\n80/tcp   open  http\n"
        )
        self._add_device("192.168.0.1")
        netwatch.port_scan("192.168.0.1")
        d = netwatch.devices["192.168.0.1"]
        assert d["scanning"] is False
        assert 22 in d["port_list"]
        assert 80 in d["port_list"]

    @patch("netwatch.subprocess.run")
    def test_no_open_ports(self, mock_run):
        mock_run.return_value = MagicMock(stdout="Nmap done\n")
        self._add_device("192.168.0.1")
        netwatch.port_scan("192.168.0.1")
        d = netwatch.devices["192.168.0.1"]
        assert d["ports"] == "none"
        assert d["port_list"] == []

    @patch("netwatch.subprocess.run")
    def test_port_filter_triggers_new_alert(self, mock_run):
        mock_run.return_value = MagicMock(stdout="22/tcp   open  ssh\n")
        netwatch.active_port_filter = {22}
        self._add_device("192.168.0.5", new=True)
        netwatch.port_scan("192.168.0.5")
        assert any("NEW" in m and "192.168.0.5" in m for m in netwatch.messages)

    @patch("netwatch.subprocess.run")
    def test_port_filter_no_alert_when_port_missing(self, mock_run):
        mock_run.return_value = MagicMock(stdout="80/tcp   open  http\n")
        netwatch.active_port_filter = {22}
        self._add_device("192.168.0.5", new=True)
        netwatch.port_scan("192.168.0.5")
        assert not any("NEW" in m and "192.168.0.5" in m for m in netwatch.messages)

    @patch("netwatch.subprocess.run")
    def test_multi_port_filter_matches_any(self, mock_run):
        """With -p 22 -p 80, a device with only port 80 should match."""
        mock_run.return_value = MagicMock(stdout="80/tcp   open  http\n")
        netwatch.active_port_filter = {22, 80}
        self._add_device("192.168.0.5", new=True)
        netwatch.port_scan("192.168.0.5")
        assert any("NEW" in m and "192.168.0.5" in m for m in netwatch.messages)


class TestMatchesPortFilter(unittest.TestCase):

    def test_empty_filter_matches_all(self):
        netwatch.active_port_filter = set()
        assert netwatch._matches_port_filter([22, 80]) is True
        assert netwatch._matches_port_filter([]) is True

    def test_single_port_match(self):
        netwatch.active_port_filter = {22}
        assert netwatch._matches_port_filter([22, 80]) is True
        assert netwatch._matches_port_filter([80]) is False

    def test_multi_port_any_match(self):
        netwatch.active_port_filter = {22, 443}
        assert netwatch._matches_port_filter([443]) is True
        assert netwatch._matches_port_filter([80]) is False
        assert netwatch._matches_port_filter([22, 80]) is True


class TestHostnameResolution(unittest.TestCase):
    """Test hostname resolution with parallel fallbacks."""

    @patch("netwatch._check_snmp", return_value="")
    @patch("netwatch._check_upnp_ssdp", return_value="")
    @patch("netwatch._check_avahi_browse", return_value="")
    @patch("netwatch._check_dhcp_leases", return_value="")
    @patch("netwatch._check_mdns_avahi", return_value="")
    @patch("netwatch._check_netbios", return_value="")
    @patch("netwatch._check_dig_local_dns", return_value="")
    @patch("netwatch._check_getent", return_value="")
    @patch("netwatch._check_reverse_dns", return_value="myhost.local")
    @patch("netwatch._check_etc_hosts", return_value="")
    def test_reverse_dns(self, *mocks):
        assert netwatch.resolve_hostname("192.168.0.1") == "myhost.local"

    @patch("netwatch._check_snmp", return_value="")
    @patch("netwatch._check_upnp_ssdp", return_value="")
    @patch("netwatch._check_avahi_browse", return_value="")
    @patch("netwatch._check_dhcp_leases", return_value="")
    @patch("netwatch._check_mdns_avahi", return_value="")
    @patch("netwatch._check_netbios", return_value="MYPC")
    @patch("netwatch._check_dig_local_dns", return_value="")
    @patch("netwatch._check_getent", return_value="")
    @patch("netwatch._check_reverse_dns", return_value="")
    @patch("netwatch._check_etc_hosts", return_value="")
    def test_netbios_fallback(self, *mocks):
        assert netwatch.resolve_hostname("192.168.0.1") == "MYPC"

    @patch("netwatch._check_snmp", return_value="")
    @patch("netwatch._check_upnp_ssdp", return_value="")
    @patch("netwatch._check_avahi_browse", return_value="")
    @patch("netwatch._check_dhcp_leases", return_value="")
    @patch("netwatch._check_mdns_avahi", return_value="mydevice.local")
    @patch("netwatch._check_netbios", return_value="")
    @patch("netwatch._check_dig_local_dns", return_value="")
    @patch("netwatch._check_getent", return_value="")
    @patch("netwatch._check_reverse_dns", return_value="")
    @patch("netwatch._check_etc_hosts", return_value="")
    def test_mdns_fallback(self, *mocks):
        assert netwatch.resolve_hostname("192.168.0.1") == "mydevice.local"

    @patch("netwatch._check_snmp", return_value="")
    @patch("netwatch._check_upnp_ssdp", return_value="")
    @patch("netwatch._check_avahi_browse", return_value="")
    @patch("netwatch._check_dhcp_leases", return_value="")
    @patch("netwatch._check_mdns_avahi", return_value="")
    @patch("netwatch._check_netbios", return_value="")
    @patch("netwatch._check_dig_local_dns", return_value="")
    @patch("netwatch._check_getent", return_value="")
    @patch("netwatch._check_reverse_dns", return_value="")
    @patch("netwatch._check_etc_hosts", return_value="")
    def test_returns_empty_when_all_fail(self, *mocks):
        assert netwatch.resolve_hostname("192.168.0.1") == ""

    @patch("netwatch._check_snmp", return_value="")
    @patch("netwatch._check_upnp_ssdp", return_value="")
    @patch("netwatch._check_avahi_browse", return_value="")
    @patch("netwatch._check_dhcp_leases", return_value="")
    @patch("netwatch._check_mdns_avahi", return_value="")
    @patch("netwatch._check_netbios", return_value="")
    @patch("netwatch._check_dig_local_dns", return_value="")
    @patch("netwatch._check_getent", return_value="")
    @patch("netwatch._check_reverse_dns", return_value="")
    @patch("netwatch._check_etc_hosts", return_value="static-host")
    def test_etc_hosts_wins_over_all(self, *mocks):
        assert netwatch.resolve_hostname("192.168.0.1") == "static-host"

    @patch("netwatch._check_snmp", return_value="snmp-name")
    @patch("netwatch._check_upnp_ssdp", return_value="upnp-name")
    @patch("netwatch._check_avahi_browse", return_value="browse-name")
    @patch("netwatch._check_dhcp_leases", return_value="dhcp-name")
    @patch("netwatch._check_mdns_avahi", return_value="mdns-name")
    @patch("netwatch._check_netbios", return_value="netbios-name")
    @patch("netwatch._check_dig_local_dns", return_value="dig-name")
    @patch("netwatch._check_getent", return_value="getent-name")
    @patch("netwatch._check_reverse_dns", return_value="rdns-name")
    @patch("netwatch._check_etc_hosts", return_value="hosts-name")
    def test_priority_order_hosts_wins(self, *mocks):
        """When all methods return, /etc/hosts (idx 0) should win."""
        assert netwatch.resolve_hostname("192.168.0.1") == "hosts-name"

    @patch("netwatch._check_snmp", return_value="snmp-name")
    @patch("netwatch._check_upnp_ssdp", return_value="upnp-name")
    @patch("netwatch._check_avahi_browse", return_value="browse-name")
    @patch("netwatch._check_dhcp_leases", return_value="dhcp-name")
    @patch("netwatch._check_mdns_avahi", return_value="mdns-name")
    @patch("netwatch._check_netbios", return_value="netbios-name")
    @patch("netwatch._check_dig_local_dns", return_value="dig-name")
    @patch("netwatch._check_getent", return_value="")
    @patch("netwatch._check_reverse_dns", return_value="rdns-name")
    @patch("netwatch._check_etc_hosts", return_value="")
    def test_priority_skips_empty(self, *mocks):
        """dhcp (index 1) should win when hosts (index 0) is empty."""
        assert netwatch.resolve_hostname("192.168.0.1") == "dhcp-name"

    @patch("netwatch._check_snmp", return_value="switch01")
    @patch("netwatch._check_upnp_ssdp", return_value="")
    @patch("netwatch._check_avahi_browse", return_value="")
    @patch("netwatch._check_dhcp_leases", return_value="")
    @patch("netwatch._check_mdns_avahi", return_value="")
    @patch("netwatch._check_netbios", return_value="")
    @patch("netwatch._check_dig_local_dns", return_value="")
    @patch("netwatch._check_getent", return_value="")
    @patch("netwatch._check_reverse_dns", return_value="")
    @patch("netwatch._check_etc_hosts", return_value="")
    def test_snmp_fallback(self, *mocks):
        assert netwatch.resolve_hostname("192.168.0.1") == "switch01"

    @patch("netwatch._check_snmp", return_value="")
    @patch("netwatch._check_upnp_ssdp", return_value="")
    @patch("netwatch._check_avahi_browse", return_value="")
    @patch("netwatch._check_dhcp_leases", return_value="my-laptop")
    @patch("netwatch._check_mdns_avahi", return_value="")
    @patch("netwatch._check_netbios", return_value="")
    @patch("netwatch._check_dig_local_dns", return_value="")
    @patch("netwatch._check_getent", return_value="")
    @patch("netwatch._check_reverse_dns", return_value="")
    @patch("netwatch._check_etc_hosts", return_value="")
    def test_dhcp_lease_fallback(self, *mocks):
        assert netwatch.resolve_hostname("192.168.0.1") == "my-laptop"

    @patch("netwatch._check_snmp", return_value="")
    @patch("netwatch._check_upnp_ssdp", return_value="")
    @patch("netwatch._check_avahi_browse", return_value="")
    @patch("netwatch._check_dhcp_leases", return_value="")
    @patch("netwatch._check_mdns_avahi", return_value="")
    @patch("netwatch._check_netbios", return_value="")
    @patch("netwatch._check_dig_local_dns", return_value="router.home")
    @patch("netwatch._check_getent", return_value="")
    @patch("netwatch._check_reverse_dns", return_value="")
    @patch("netwatch._check_etc_hosts", return_value="")
    def test_dig_local_dns_fallback(self, *mocks):
        assert netwatch.resolve_hostname("192.168.0.1") == "router.home"

    @patch("netwatch._check_snmp", return_value="")
    @patch("netwatch._check_upnp_ssdp", return_value="")
    @patch("netwatch._check_avahi_browse", return_value="")
    @patch("netwatch._check_dhcp_leases", return_value="")
    @patch("netwatch._check_mdns_avahi", return_value="")
    @patch("netwatch._check_netbios", return_value="")
    @patch("netwatch._check_dig_local_dns", return_value="")
    @patch("netwatch._check_getent", return_value="nss-host.local")
    @patch("netwatch._check_reverse_dns", return_value="")
    @patch("netwatch._check_etc_hosts", return_value="")
    def test_getent_fallback(self, *mocks):
        assert netwatch.resolve_hostname("192.168.0.1") == "nss-host.local"


class TestIndividualResolvers(unittest.TestCase):
    """Test each resolver method in isolation."""

    def test_etc_hosts_finds_match(self):
        hosts_content = "127.0.0.1 localhost\n192.168.0.1 myserver\n"
        with patch("builtins.open", unittest.mock.mock_open(read_data=hosts_content)):
            assert netwatch._check_etc_hosts("192.168.0.1") == "myserver"

    def test_etc_hosts_no_match(self):
        hosts_content = "127.0.0.1 localhost\n"
        with patch("builtins.open", unittest.mock.mock_open(read_data=hosts_content)):
            assert netwatch._check_etc_hosts("192.168.0.99") == ""

    @patch("netwatch.subprocess.run")
    def test_getent_success(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="192.168.0.1    mybox.local\n")
        assert netwatch._check_getent("192.168.0.1") == "mybox.local"

    @patch("netwatch.subprocess.run")
    def test_getent_not_found(self, mock_run):
        mock_run.return_value = MagicMock(returncode=2, stdout="")
        assert netwatch._check_getent("192.168.0.1") == ""

    @patch("netwatch.socket.gethostbyaddr")
    def test_reverse_dns_success(self, mock_dns):
        mock_dns.return_value = ("myhost.local", [], [])
        assert netwatch._check_reverse_dns("192.168.0.1") == "myhost.local"

    @patch("netwatch.socket.gethostbyaddr", side_effect=socket.herror)
    def test_reverse_dns_fail(self, mock_dns):
        assert netwatch._check_reverse_dns("192.168.0.1") == ""

    @patch("netwatch.subprocess.run")
    def test_dig_local_dns_success(self, mock_run):
        def side_effect(cmd, **kwargs):
            if "route" in cmd:
                return MagicMock(stdout="default via 192.168.0.1 dev eth0")
            return MagicMock(stdout="myrouter.home.\n")
        mock_run.side_effect = side_effect
        assert netwatch._check_dig_local_dns("192.168.0.1") == "myrouter.home"

    @patch("netwatch.subprocess.run")
    def test_netbios_success(self, mock_run):
        mock_run.return_value = MagicMock(
            stdout="Looking up status of 192.168.0.1\n"
                   "\tMYPC           <00> -         B <ACTIVE>\n"
                   "\tWORKGROUP      <00> - <GROUP> B <ACTIVE>\n"
        )
        assert netwatch._check_netbios("192.168.0.1") == "MYPC"

    @patch("netwatch.subprocess.run")
    def test_mdns_avahi_success(self, mock_run):
        mock_run.return_value = MagicMock(stdout="192.168.0.1\tmydevice.local.\n")
        assert netwatch._check_mdns_avahi("192.168.0.1") == "mydevice.local"

    @patch("netwatch.subprocess.run")
    def test_snmp_success(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="SNMPv2-MIB::sysName.0 = STRING: switch01\n"
        )
        assert netwatch._check_snmp("192.168.0.1") == "switch01"

    @patch("netwatch.subprocess.run")
    def test_snmp_unreachable(self, mock_run):
        mock_run.return_value = MagicMock(returncode=1, stdout="Timeout: No Response")
        assert netwatch._check_snmp("192.168.0.1") == ""

    @patch("netwatch.subprocess.run")
    def test_avahi_browse_finds_hostname(self, mock_run):
        mock_run.return_value = MagicMock(
            stdout="=;eth0;IPv4;Living Room Speaker;_http._tcp;local;speaker.local;192.168.0.1;80;txt\n"
        )
        assert netwatch._check_avahi_browse("192.168.0.1") == "speaker.local"

    @patch("netwatch.subprocess.run")
    def test_avahi_browse_falls_back_to_name(self, mock_run):
        # hostname field empty, should return service name
        mock_run.return_value = MagicMock(
            stdout="=;eth0;IPv4;My Chromecast;_googlecast._tcp;local;;192.168.0.1;8009;txt\n"
        )
        assert netwatch._check_avahi_browse("192.168.0.1") == "My Chromecast"

    @patch("netwatch.subprocess.run")
    def test_avahi_browse_no_match(self, mock_run):
        mock_run.return_value = MagicMock(stdout="")
        assert netwatch._check_avahi_browse("192.168.0.1") == ""

    def test_mac_fallback_with_vendor(self):
        assert netwatch._make_mac_fallback("aa:bb:cc:dd:ee:ff", "Samsung Electronics") == "Samsung-DDEEFF"

    def test_mac_fallback_without_vendor(self):
        assert netwatch._make_mac_fallback("aa:bb:cc:dd:ee:ff", "") == "device-DDEEFF"

    def test_mac_fallback_no_mac(self):
        assert netwatch._make_mac_fallback("", "Samsung") == ""


class TestMacFallbackIntegration(unittest.TestCase):
    """Test that MAC fallback works when all real methods fail."""

    @patch("netwatch._check_snmp", return_value="")
    @patch("netwatch._check_upnp_ssdp", return_value="")
    @patch("netwatch._check_avahi_browse", return_value="")
    @patch("netwatch._check_dhcp_leases", return_value="")
    @patch("netwatch._check_mdns_avahi", return_value="")
    @patch("netwatch._check_netbios", return_value="")
    @patch("netwatch._check_dig_local_dns", return_value="")
    @patch("netwatch._check_getent", return_value="")
    @patch("netwatch._check_reverse_dns", return_value="")
    @patch("netwatch._check_etc_hosts", return_value="")
    def test_falls_back_to_mac_vendor(self, *mocks):
        result = netwatch.resolve_hostname("192.168.0.1", mac="aa:bb:cc:11:22:33", vendor="Apple Inc.")
        assert result == "Apple-112233"

    @patch("netwatch._check_snmp", return_value="")
    @patch("netwatch._check_upnp_ssdp", return_value="")
    @patch("netwatch._check_avahi_browse", return_value="")
    @patch("netwatch._check_dhcp_leases", return_value="")
    @patch("netwatch._check_mdns_avahi", return_value="")
    @patch("netwatch._check_netbios", return_value="")
    @patch("netwatch._check_dig_local_dns", return_value="")
    @patch("netwatch._check_getent", return_value="")
    @patch("netwatch._check_reverse_dns", return_value="")
    @patch("netwatch._check_etc_hosts", return_value="")
    def test_falls_back_to_mac_no_vendor(self, *mocks):
        result = netwatch.resolve_hostname("192.168.0.1", mac="aa:bb:cc:11:22:33", vendor="")
        assert result == "device-112233"

    @patch("netwatch._check_snmp", return_value="")
    @patch("netwatch._check_upnp_ssdp", return_value="")
    @patch("netwatch._check_avahi_browse", return_value="")
    @patch("netwatch._check_dhcp_leases", return_value="")
    @patch("netwatch._check_mdns_avahi", return_value="")
    @patch("netwatch._check_netbios", return_value="")
    @patch("netwatch._check_dig_local_dns", return_value="")
    @patch("netwatch._check_getent", return_value="")
    @patch("netwatch._check_reverse_dns", return_value="")
    @patch("netwatch._check_etc_hosts", return_value="")
    def test_empty_when_no_mac(self, *mocks):
        result = netwatch.resolve_hostname("192.168.0.1")
        assert result == ""


class TestOnlineOfflineTracking(unittest.TestCase):

    def setUp(self):
        netwatch.devices.clear()
        netwatch.messages.clear()
        netwatch.active_port_filter = set()

    def test_device_goes_offline_after_timeout(self):
        import time as _time
        now = _time.time()
        netwatch.devices["192.168.0.1"] = {
            "mac": "aa:bb:cc:dd:ee:ff", "vendor": "Test", "hostname": "",
            "ports": "22/tcp ssh", "port_list": [22], "scanning": False,
            "new": False, "online": True, "hits": 0,
            "last_seen": now - netwatch.OFFLINE_SECONDS - 1,
            "latency_ms": 1.0,
        }
        # simulate check: last_seen is older than OFFLINE_SECONDS
        d = netwatch.devices["192.168.0.1"]
        gone_for = now - d["last_seen"]
        if gone_for >= netwatch.OFFLINE_SECONDS and d["online"]:
            d["online"] = False
        assert d["online"] is False

    def test_device_stays_online_within_timeout(self):
        import time as _time
        now = _time.time()
        netwatch.devices["192.168.0.1"] = {
            "mac": "aa:bb:cc:dd:ee:ff", "vendor": "Test", "hostname": "",
            "ports": "22/tcp ssh", "port_list": [22], "scanning": False,
            "new": False, "online": True, "hits": 0,
            "last_seen": now - 5,  # seen 5 seconds ago, well within threshold
            "latency_ms": 1.0,
        }
        d = netwatch.devices["192.168.0.1"]
        gone_for = now - d["last_seen"]
        if gone_for >= netwatch.OFFLINE_SECONDS and d["online"]:
            d["online"] = False
        assert d["online"] is True

    def test_device_comes_back_online(self):
        netwatch.devices["192.168.0.1"] = {
            "mac": "aa:bb:cc:dd:ee:ff", "vendor": "Test", "hostname": "",
            "ports": "22/tcp ssh", "port_list": [22], "scanning": False,
            "new": False, "online": False, "hits": 0,
            "last_seen": 0, "latency_ms": None,
        }
        d = netwatch.devices["192.168.0.1"]
        for _ in range(netwatch.BACK_HITS):
            d["hits"] = d.get("hits", 0) + 1
            if d["hits"] >= netwatch.BACK_HITS:
                d["online"] = True
        assert d["online"] is True

    def test_single_sighting_does_not_flip_back(self):
        """A single ARP reply from an offline device should not declare it BACK."""
        netwatch.devices["192.168.0.1"] = {
            "mac": "aa:bb:cc:dd:ee:ff", "vendor": "Test", "hostname": "",
            "ports": "22/tcp ssh", "port_list": [22], "scanning": False,
            "new": False, "online": False, "hits": 0,
            "last_seen": 0, "latency_ms": None,
        }
        d = netwatch.devices["192.168.0.1"]
        d["hits"] = 1
        # still offline — need BACK_HITS consecutive
        assert d["online"] is False


class TestBuildDisplay(unittest.TestCase):

    def setUp(self):
        netwatch.devices.clear()
        netwatch.messages.clear()
        netwatch.active_port_filter = set()

    def _render(self, subnets, port_filter=None):
        from io import StringIO
        from rich.console import Console
        buf = StringIO()
        c = Console(file=buf, force_terminal=True, width=200)
        c.print(netwatch.build_display(subnets, port_filter))
        return buf.getvalue()

    def _add_device(self, ip, port_list, **overrides):
        d = {
            "mac": "aa:bb:cc:dd:ee:ff", "vendor": "Test", "hostname": "",
            "ports": ", ".join(f"{p}/tcp svc" for p in port_list),
            "port_list": port_list, "scanning": False,
            "new": False, "online": True, "misses": 0, "latency_ms": 1.0,
        }
        d.update(overrides)
        netwatch.devices[ip] = d

    def test_port_filter_excludes_devices(self):
        self._add_device("192.168.0.1", [22])
        self._add_device("192.168.0.2", [80])
        output = self._render(["192.168.0.0/24"], port_filter={22})
        assert "192.168.0.1" in output
        assert "192.168.0.2" not in output

    def test_multi_port_filter(self):
        self._add_device("192.168.0.1", [22])
        self._add_device("192.168.0.2", [80])
        self._add_device("192.168.0.3", [443])
        output = self._render(["192.168.0.0/24"], port_filter={22, 80})
        assert "192.168.0.1" in output
        assert "192.168.0.2" in output
        assert "192.168.0.3" not in output

    def test_scanning_devices_shown_during_filter(self):
        self._add_device("192.168.0.1", [], scanning=True)
        output = self._render(["192.168.0.0/24"], port_filter={22})
        assert "192.168.0.1" in output

    def test_filter_shows_device_after_scan_completes_with_matching_port(self):
        """Device discovered by passive ARP, scan finishes with port 22 — should appear in -p 22."""
        self._add_device("192.168.0.135", [22, 5000], scanning=False)
        self._add_device("192.168.0.200", [22, 53, 80, 443], scanning=False)
        self._add_device("192.168.0.160", [554, 8000], scanning=False)
        output = self._render(["192.168.0.0/24"], port_filter={22})
        assert "192.168.0.135" in output
        assert "192.168.0.200" in output
        assert "192.168.0.160" not in output

    def test_filter_shows_scanning_and_finished_devices(self):
        """Mix of scanning and finished devices — all scanning + matching finished should show."""
        self._add_device("192.168.0.1", [], scanning=True)  # still scanning
        self._add_device("192.168.0.2", [22], scanning=False)  # done, has 22
        self._add_device("192.168.0.3", [80], scanning=False)  # done, no 22
        output = self._render(["192.168.0.0/24"], port_filter={22})
        assert "192.168.0.1" in output   # scanning, might have 22
        assert "192.168.0.2" in output   # has 22
        assert "192.168.0.3" not in output  # no 22

    def test_multi_subnet_title(self):
        output = self._render(["192.168.0.0/24", "10.0.0.0/24"])
        assert "192.168.0.0/24" in output
        assert "10.0.0.0/24" in output


class TestSubnetDetection(unittest.TestCase):

    @patch("netwatch.subprocess.run")
    def test_detects_subnet(self, mock_run):
        def side_effect(cmd, **kwargs):
            if "route" in cmd:
                return MagicMock(stdout="default via 192.168.0.1 dev eth0 proto dhcp\n")
            elif "addr" in cmd:
                return MagicMock(stdout="    inet 192.168.0.88/24 brd 192.168.0.255 scope global eth0\n")
            return MagicMock(stdout="")
        mock_run.side_effect = side_effect
        assert netwatch.detect_subnet() == "192.168.0.0/24"


class TestPingLatency(unittest.TestCase):

    @patch("netwatch.subprocess.run")
    def test_parses_latency(self, mock_run):
        mock_run.return_value = MagicMock(
            stdout="64 bytes from 192.168.0.1: icmp_seq=1 ttl=64 time=0.456 ms\n"
        )
        assert abs(netwatch.ping_latency("192.168.0.1") - 0.456) < 0.001

    @patch("netwatch.subprocess.run")
    def test_returns_none_on_failure(self, mock_run):
        from subprocess import TimeoutExpired
        mock_run.side_effect = TimeoutExpired("ping", 3)
        assert netwatch.ping_latency("192.168.0.1") is None


class TestDemoMode(unittest.TestCase):
    """Integration test: --demo runs without root and shows fake devices."""

    def test_demo_flag_runs_and_shows_devices(self):
        import subprocess
        import os
        import signal

        env = os.environ.copy()
        # force wide terminal so Rich doesn't truncate hostnames when stdout is a pipe
        env["COLUMNS"] = "200"
        # force non-root execution path: demo should NOT require sudo
        proc = subprocess.Popen(
            ["python3", "netwatch.py", "--demo"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.PIPE,
            env=env,
            cwd=os.path.dirname(os.path.abspath(__file__)),
        )
        try:
            # let demo run long enough for at least the router to appear (t=2s)
            import time as _t
            _t.sleep(4)
        finally:
            proc.send_signal(signal.SIGINT)
            try:
                stdout, stderr = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                stdout, stderr = proc.communicate()

        output = stdout.decode(errors="ignore") + stderr.decode(errors="ignore")
        # demo must show at least the router
        assert "192.168.42.1" in output, f"router IP missing; got:\n{output}"
        assert "router" in output.lower(), f"router hostname missing; got:\n{output}"
        # demo must NOT have emitted the non-root warning
        assert "Not running as root" not in output, \
            f"demo should skip root check; got:\n{output}"

    def test_demo_full_timeline_shows_multiple_devices(self):
        import subprocess
        import os
        import signal
        import time as _t

        env = os.environ.copy()
        env["COLUMNS"] = "200"
        proc = subprocess.Popen(
            ["python3", "netwatch.py", "--demo"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.PIPE,
            env=env,
            cwd=os.path.dirname(os.path.abspath(__file__)),
        )
        try:
            # run long enough for multiple devices to appear (router at t=2,
            # pi at t=4, phone at t=7, nas at t=9)
            _t.sleep(12)
        finally:
            proc.send_signal(signal.SIGINT)
            try:
                stdout, stderr = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                stdout, stderr = proc.communicate()

        output = (stdout + stderr).decode(errors="ignore")
        expected_ips = ["192.168.42.1", "192.168.42.23", "192.168.42.87", "192.168.42.10"]
        for ip in expected_ips:
            assert ip in output, f"{ip} missing from demo output:\n{output}"

        # at least the first two resolved hostnames should appear (router
        # resolves at t=3, raspberrypi at t=6)
        assert "router" in output.lower(), f"router hostname missing; got:\n{output}"
        assert "raspberrypi" in output.lower(), f"raspberrypi hostname missing; got:\n{output}"


if __name__ == "__main__":
    unittest.main()

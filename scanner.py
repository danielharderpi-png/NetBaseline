"""Non-destructive Layer 2/3 network discovery, protocol probing, and device enrichment."""

from __future__ import annotations

import concurrent.futures
import ctypes
from datetime import datetime, timezone
import ipaddress
import os
import re
import socket
import ssl
import struct
import tempfile
import threading
import time
from typing import Any

from mac_vendor_lookup import BaseMacLookup, MacLookup, VendorNotFoundError
import requests
from requests.auth import HTTPBasicAuth
from scapy.all import ARP, Ether, conf, get_if_addr, srp
from smb.SMBConnection import SMBConnection
import urllib3

from scoring import score_device
from translator import evaluate_port_finding, get_ports_for_profile
from version import get_asset

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_MAC_LOCK = threading.Lock()
_MAC_LOOKUP: MacLookup | None = None

DEFAULT_GATEWAY_CREDS = [
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", ""),
    ("admin", "1234"),
    ("root", "root"),
    ("user", "user"),
]


def _resolve_oui_cache_path() -> str | None:
    """Locate the bundled or local OUI vendor database file."""
    candidates = [
        get_asset("cache/mac-vendors.txt"),
        get_asset("mac-vendors.txt"),
        os.path.join("venv", "cache", "mac-vendors.txt"),
    ]
    for path in candidates:
        if path and os.path.exists(path):
            return path
    return None


def get_mac_lookup() -> MacLookup | None:
    """Return a thread-safe singleton MacLookup configured with the local OUI cache."""
    global _MAC_LOOKUP
    with _MAC_LOCK:
        if _MAC_LOOKUP is not None:
            return _MAC_LOOKUP
        cache_path = _resolve_oui_cache_path()
        if cache_path:
            BaseMacLookup.cache_path = cache_path
        try:
            _MAC_LOOKUP = MacLookup()
        except Exception:
            _MAC_LOOKUP = None
        return _MAC_LOOKUP


def lookup_mac_vendor(mac: str) -> str:
    """Resolve a MAC address to its manufacturer using the offline OUI cache."""
    if not mac:
        return "Unknown Manufacturer"
    db = get_mac_lookup()
    if not db:
        return "Unknown Manufacturer"
    try:
        with _MAC_LOCK:
            return db.lookup(mac)
    except (VendorNotFoundError, Exception):
        return "Unknown Manufacturer"


def _int_to_ip(val: int) -> str:
    return socket.inet_ntoa(struct.pack("!I", val & 0xFFFFFFFF))


def get_default_gateway() -> str:
    """Return the active default IPv4 gateway IP, or empty string if unavailable."""
    try:
        gw = conf.route.route("0.0.0.0")[2]
        if gw and gw != "0.0.0.0":
            return gw
    except Exception:
        pass
    return ""


def list_network_interfaces() -> list[dict[str, str]]:
    """Discover active IPv4 interfaces along with their true CIDR subnet and gateway."""
    interfaces: list[dict[str, str]] = []
    seen_ips: set[str] = set()
    default_gw = get_default_gateway()

    try:
        default_route_iface = conf.route.route("0.0.0.0")[0]
    except Exception:
        default_route_iface = None

    # Build a mapping of iface -> (network_cidr, gateway) from Scapy's IPv4 routing table
    iface_subnets: dict[str, tuple[str, int]] = {}
    for route in getattr(conf.route, "routes", []):
        try:
            net_int, mask_int, gw_ip, iface_name, src_ip = route[0], route[1], route[2], route[3], route[4]
            if not src_ip or src_ip.startswith("127.") or src_ip == "0.0.0.0":
                continue
            if mask_int in (0, 0xFFFFFFFF):
                continue
            net_ip = _int_to_ip(net_int)
            mask_ip = _int_to_ip(mask_int)
            network = ipaddress.IPv4Network(f"{net_ip}/{mask_ip}", strict=False)
            if network.prefixlen < 8:
                continue
            # Prefer the most specific subnet that contains src_ip
            if ipaddress.IPv4Address(src_ip) in network:
                prev = iface_subnets.get(str(iface_name))
                if prev is None or network.prefixlen > prev[1]:
                    iface_subnets[str(iface_name)] = (str(network), network.prefixlen)
        except Exception:
            continue

    for iface_obj in list(getattr(conf, "ifaces", {}).values()):
        try:
            ip = getattr(iface_obj, "ip", None)
            if not ip or ip == "0.0.0.0" or ip.startswith("127."):
                continue
            if ip in seen_ips:
                continue
            seen_ips.add(ip)

            name = getattr(iface_obj, "name", "") or getattr(iface_obj, "description", "") or ip
            desc = getattr(iface_obj, "description", "") or name
            iface_id = str(getattr(iface_obj, "network_name", None) or name)

            cidr_info = iface_subnets.get(iface_id) or iface_subnets.get(name)
            if cidr_info:
                cidr = cidr_info[0]
            else:
                cidr = str(ipaddress.IPv4Network(f"{ip}/24", strict=False))

            is_default = (iface_id == str(default_route_iface) or name == str(default_route_iface))
            gw = default_gw if is_default else ""
            if not gw:
                net_obj = ipaddress.IPv4Network(cidr, strict=False)
                gw = str(next(net_obj.hosts(), ip))

            interfaces.append({
                "name": desc,
                "iface": iface_id,
                "ip": ip,
                "cidr": cidr,
                "gateway": gw,
                "is_default": "1" if is_default else "0",
                "label": f"{desc} — {cidr} ({ip})",
            })
        except Exception:
            continue

    if not interfaces:
        try:
            local_ip = get_if_addr(conf.iface)
            if local_ip and local_ip != "0.0.0.0":
                cidr = str(ipaddress.IPv4Network(f"{local_ip}/24", strict=False))
                interfaces.append({
                    "name": str(conf.iface),
                    "iface": str(conf.iface),
                    "ip": local_ip,
                    "cidr": cidr,
                    "gateway": default_gw or "",
                    "is_default": "1",
                    "label": f"Default Adapter — {cidr} ({local_ip})",
                })
        except Exception:
            pass

    interfaces.sort(key=lambda x: (x["is_default"] != "1", x["ip"]))
    return interfaces


def check_preflight() -> dict[str, Any]:
    """Inspect runtime prerequisites (admin elevation, Npcap/L2, OUI cache, adapters)."""
    is_admin = False
    try:
        if os.name == "nt":
            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        else:
            is_admin = (os.geteuid() == 0)  # type: ignore[attr-defined]
    except Exception:
        is_admin = False

    npcap_available = bool(getattr(conf, "use_pcap", False))
    if os.name == "nt" and not npcap_available:
        sys32 = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32")
        npcap_available = (
            os.path.exists(os.path.join(sys32, "Npcap", "wpcap.dll"))
            or os.path.exists(os.path.join(sys32, "wpcap.dll"))
        )

    oui_path = _resolve_oui_cache_path()
    ifaces = list_network_interfaces()
    return {
        "is_admin": is_admin,
        "npcap_available": npcap_available,
        "oui_cache_available": bool(oui_path),
        "oui_cache_path": oui_path or "Default / Not Found",
        "interface_count": len(ifaces),
        "interfaces": ifaces,
    }


def parse_target_spec(target_str: str, max_hosts: int = 1024) -> list[str]:
    """Parse a CIDR, dash range, single IP, or comma-separated target list into IP strings."""
    if not target_str or not target_str.strip():
        raise ValueError("Target specification cannot be empty.")

    ips: list[str] = []
    seen: set[str] = set()

    for raw_part in target_str.split(","):
        part = raw_part.strip()
        if not part:
            continue

        if "/" in part:
            net = ipaddress.IPv4Network(part, strict=False)
            hosts = list(net.hosts()) if net.num_addresses > 2 else [net.network_address]
            for h in hosts:
                s = str(h)
                if s not in seen:
                    seen.add(s)
                    ips.append(s)
                    if len(ips) >= max_hosts:
                        return ips
        elif "-" in part:
            left, right = [x.strip() for x in part.split("-", 1)]
            start_ip = ipaddress.IPv4Address(left)
            if "." in right:
                end_ip = ipaddress.IPv4Address(right)
            else:
                octets = left.split(".")
                octets[-1] = right
                end_ip = ipaddress.IPv4Address(".".join(octets))
            if int(end_ip) < int(start_ip):
                raise ValueError(f"Invalid IP range: {part}")
            for val in range(int(start_ip), int(end_ip) + 1):
                s = str(ipaddress.IPv4Address(val))
                if s not in seen:
                    seen.add(s)
                    ips.append(s)
                    if len(ips) >= max_hosts:
                        return ips
        else:
            addr = str(ipaddress.IPv4Address(part))
            if addr not in seen:
                seen.add(addr)
                ips.append(addr)
                if len(ips) >= max_hosts:
                    return ips

    if not ips:
        raise ValueError("No valid IPv4 targets resolved.")
    return ips


def _tcp_ping_host(ip: str, timeout: float = 0.35) -> dict[str, Any] | None:
    """Fallback Layer-3 host discovery probe when ARP/Npcap is unavailable."""
    probe_ports = (80, 443, 445, 22, 3389, 139)
    t0 = time.perf_counter()
    for port in probe_ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            if sock.connect_ex((ip, port)) == 0:
                latency = round((time.perf_counter() - t0) * 1000, 1)
                return {
                    "ip": ip,
                    "mac": "Unknown (L3)",
                    "vendor": "Unknown Manufacturer",
                    "latency_ms": latency,
                    "discovery_method": "TCP-Sweep",
                }
        except OSError:
            pass
        finally:
            sock.close()
    return None


def scan_subnet(
    target_spec: str,
    iface: str | None = None,
    cancel_event: threading.Event | None = None,
    timeout: float = 2.0,
) -> list[dict[str, Any]]:
    """Discover live hosts via Layer 2 ARP sweep with graceful TCP-sweep fallback."""
    if cancel_event and cancel_event.is_set():
        return []

    target_ips = parse_target_spec(target_spec)
    devices: list[dict[str, Any]] = []

    # Prefer fast Layer 2 ARP sweep when possible
    arp_worked = False
    try:
        arp_target = target_spec.strip() if ("," not in target_spec and "-" not in target_spec) else target_ips
        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=arp_target)
        kwargs: dict[str, Any] = {"timeout": timeout, "verbose": 0}
        if iface:
            kwargs["iface"] = iface
        answered = srp(packet, **kwargs)[0]
        arp_worked = True

        seen_ips: set[str] = set()
        for sent, received in answered:
            if cancel_event and cancel_event.is_set():
                break
            ip = received.psrc
            if ip in seen_ips:
                continue
            seen_ips.add(ip)
            mac = received.hwsrc
            vendor = lookup_mac_vendor(mac)
            latency_ms = None
            try:
                if getattr(sent, "sent_time", None) and getattr(received, "time", None):
                    diff = (float(received.time) - float(sent.sent_time)) * 1000.0
                    if 0 <= diff < 10000:
                        latency_ms = round(diff, 1)
            except Exception:
                pass
            devices.append({
                "ip": ip,
                "mac": mac,
                "vendor": vendor,
                "latency_ms": latency_ms,
                "discovery_method": "ARP",
            })
    except Exception:
        arp_worked = False

    # Fallback to Layer 3 TCP sweep if ARP failed or Npcap isn't installed
    if not arp_worked and not (cancel_event and cancel_event.is_set()):
        with concurrent.futures.ThreadPoolExecutor(max_workers=40) as pool:
            futures = [pool.submit(_tcp_ping_host, ip) for ip in target_ips]
            for fut in concurrent.futures.as_completed(futures):
                if cancel_event and cancel_event.is_set():
                    break
                res = fut.result()
                if res:
                    devices.append(res)

    devices.sort(key=lambda d: [int(p) for p in d["ip"].split(".")])
    return devices


def probe_upnp_ssdp(ip: str, timeout: float = 1.0) -> dict[str, str] | None:
    """Send a unicast SSDP M-SEARCH probe on UDP/1900 to detect UPnP exposure."""
    payload = (
        "M-SEARCH * HTTP/1.1\r\n"
        f"HOST: {ip}:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: upnp:rootdevice\r\n\r\n"
    ).encode("ascii")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(payload, (ip, 1900))
        data, _ = sock.recvfrom(2048)
        text = data.decode("utf-8", errors="ignore")
        if "HTTP/1.1 200" in text.upper() or "ST:" in text.upper():
            server = ""
            location = ""
            for line in text.splitlines():
                low = line.lower()
                if low.startswith("server:"):
                    server = line.split(":", 1)[1].strip()
                elif low.startswith("location:"):
                    location = line.split(":", 1)[1].strip()
            return {"server": server[:80], "location": location[:120]}
    except OSError:
        pass
    finally:
        sock.close()
    return None


def _encode_ber_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _build_snmp_get_packet(community: str, request_id: int = 1) -> bytes:
    """Construct a minimal SNMPv1 GetRequest packet for sysDescr.0 (1.3.6.1.2.1.1.1.0)."""
    oid_bytes = b"\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00"  # 1.3.6.1.2.1.1.1.0
    varbind = b"\x30" + _encode_ber_len(len(oid_bytes) + 2) + oid_bytes + b"\x05\x00"
    varbind_list = b"\x30" + _encode_ber_len(len(varbind)) + varbind
    req_id = b"\x02\x01" + bytes([request_id & 0x7F])
    err_status = b"\x02\x01\x00"
    err_idx = b"\x02\x01\x00"
    pdu_body = req_id + err_status + err_idx + varbind_list
    pdu = b"\xa0" + _encode_ber_len(len(pdu_body)) + pdu_body

    comm_bytes = community.encode("ascii", errors="ignore")
    comm_tlv = b"\x04" + _encode_ber_len(len(comm_bytes)) + comm_bytes
    version_tlv = b"\x02\x01\x00"  # SNMPv1
    msg_body = version_tlv + comm_tlv + pdu
    return b"\x30" + _encode_ber_len(len(msg_body)) + msg_body


def _extract_printable_strings(raw: bytes, min_len: int = 4) -> list[str]:
    matches = re.findall(rb"[ -~]{%d,}" % min_len, raw)
    return [m.decode("ascii", errors="ignore").strip() for m in matches]


def probe_snmp_udp(ip: str, timeout: float = 0.8) -> dict[str, Any] | None:
    """Probe UDP/161 with read-only SNMP GetRequest using common default communities."""
    for idx, community in enumerate(("public", "private"), start=1):
        pkt = _build_snmp_get_packet(community, request_id=idx)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(pkt, (ip, 161))
            resp, _ = sock.recvfrom(2048)
            if resp and resp[0] == 0x30:
                strings = [s for s in _extract_printable_strings(resp, min_len=3) if s != community]
                sys_descr = strings[-1][:80] if strings else "SNMPv1/v2c Response"
                return {
                    "open": True,
                    "default_community": community,
                    "sys_descr": sys_descr,
                }
        except OSError:
            pass
        finally:
            sock.close()
    return None


def probe_dns_udp(ip: str, timeout: float = 0.8) -> dict[str, Any] | None:
    """Send a standard UDP/53 DNS query to detect active resolver & open recursion."""
    # Transaction ID 0x1337, RD=1, QDCOUNT=1, querying "localhost" A IN
    query = (
        b"\x13\x37\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x09localhost\x00\x00\x01\x00\x01"
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, (ip, 53))
        resp, _ = sock.recvfrom(1024)
        if len(resp) >= 12 and resp[:2] == b"\x13\x37":
            flags = struct.unpack("!H", resp[2:4])[0]
            is_response = bool(flags & 0x8000)
            recursion_avail = bool(flags & 0x0080)
            if is_response:
                return {"open": True, "open_recursion": recursion_avail}
    except OSError:
        pass
    finally:
        sock.close()
    return None


def resolve_netbios_name(ip: str, timeout: float = 0.6) -> str | None:
    """Query UDP/137 NBSTAT to resolve a NetBIOS computer/device name."""
    nbstat_query = (
        b"\xa2\x48\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
        b"\x00\x21\x00\x01"
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(nbstat_query, (ip, 137))
        resp, _ = sock.recvfrom(1024)
        if len(resp) < 57:
            return None
        num_names = resp[56]
        offset = 57
        for _ in range(num_names):
            if offset + 18 > len(resp):
                break
            raw_name = resp[offset : offset + 15].decode("ascii", errors="ignore").strip()
            name_type = resp[offset + 15]
            flags = struct.unpack("!H", resp[offset + 16 : offset + 18])[0]
            is_group = bool(flags & 0x8000)
            if not is_group and name_type in (0x00, 0x20) and raw_name:
                return raw_name
            offset += 18
    except OSError:
        pass
    finally:
        sock.close()
    return None


def get_hostname(ip: str) -> str:
    """Resolve IP to hostname via reverse DNS with NetBIOS UDP/137 fallback."""
    try:
        host = socket.gethostbyaddr(ip)[0]
        if host:
            return host
    except (socket.herror, socket.gaierror, OSError):
        pass

    nb_name = resolve_netbios_name(ip)
    if nb_name:
        return nb_name
    return "Unknown Hostname"


def inspect_http(ip: str, port: int, timeout: float = 1.2) -> dict[str, Any]:
    """Inspect HTTP/HTTPS service title, Server header, redirect behavior, and security headers."""
    proto = "https" if port in (443, 8443) else "http"
    url = f"{proto}://{ip}:{port}"
    info: dict[str, Any] = {
        "title": None,
        "server": None,
        "redirects_to_https": False,
        "missing_headers": [],
    }

    try:
        # First check without redirects so we detect safe HTTP -> HTTPS upgrades
        resp_no_redir = requests.get(url, timeout=timeout, verify=False, allow_redirects=False)
        if proto == "http" and resp_no_redir.status_code in (301, 302, 303, 307, 308):
            location = resp_no_redir.headers.get("Location", "")
            if location.lower().startswith("https://"):
                info["redirects_to_https"] = True

        resp = resp_no_redir
        if resp_no_redir.is_redirect:
            try:
                resp = requests.get(url, timeout=timeout, verify=False, allow_redirects=True)
            except requests.exceptions.RequestException:
                resp = resp_no_redir

        server = resp.headers.get("Server") or resp.headers.get("X-Powered-By")
        if server:
            info["server"] = server.strip()[:60]

        match = re.search(r"<title[^>]*>(.*?)</title>", resp.text, re.IGNORECASE | re.DOTALL)
        if match:
            title = re.sub(r"\s+", " ", match.group(1)).strip()
            if title:
                info["title"] = title[:80]

        if proto == "https":
            for hdr in ("Strict-Transport-Security", "X-Frame-Options", "X-Content-Type-Options"):
                if hdr not in resp.headers:
                    info["missing_headers"].append(hdr)
    except requests.exceptions.RequestException:
        pass
    return info


def inspect_tls(ip: str, port: int, timeout: float = 1.5) -> dict[str, Any] | None:
    """Inspect negotiated TLS protocol version and X.509 certificate hygiene."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    tmp_pem_path: str | None = None
    raw_sock = None
    tls_sock = None
    try:
        raw_sock = socket.create_connection((ip, port), timeout=timeout)
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=ip)
        tls_version = tls_sock.version() or "Unknown"
        cipher_info = tls_sock.cipher()
        cipher_name = cipher_info[0] if cipher_info else ""
        der_cert = tls_sock.getpeercert(binary_form=True)

        result: dict[str, Any] = {
            "version": tls_version,
            "cipher": cipher_name,
            "legacy_tls": tls_version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"),
            "subject_cn": "",
            "issuer_cn": "",
            "not_after": "",
            "days_remaining": None,
            "expired": False,
            "expiring_soon": False,
            "self_signed": False,
        }

        if der_cert and hasattr(ssl._ssl, "_test_decode_cert"):
            pem_str = ssl.DER_cert_to_PEM_cert(der_cert)
            with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="ascii") as tmp:
                tmp.write(pem_str)
                tmp_pem_path = tmp.name
            decoded = ssl._ssl._test_decode_cert(tmp_pem_path)

            subject_dict = {k: v for rdn in decoded.get("subject", ()) for k, v in rdn}
            issuer_dict = {k: v for rdn in decoded.get("issuer", ()) for k, v in rdn}
            result["subject_cn"] = subject_dict.get("commonName", "")
            result["issuer_cn"] = issuer_dict.get("commonName", "")
            result["self_signed"] = bool(decoded.get("subject") and decoded.get("subject") == decoded.get("issuer"))

            not_after = decoded.get("notAfter")
            if not_after:
                try:
                    exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    delta_days = (exp_dt - datetime.now(timezone.utc)).days
                    result["not_after"] = exp_dt.strftime("%Y-%m-%d")
                    result["days_remaining"] = delta_days
                    result["expired"] = delta_days < 0
                    result["expiring_soon"] = 0 <= delta_days <= 30
                except ValueError:
                    result["not_after"] = str(not_after)

        return result
    except Exception:
        return None
    finally:
        if tls_sock is not None:
            try:
                tls_sock.close()
            except Exception:
                pass
        elif raw_sock is not None:
            try:
                raw_sock.close()
            except Exception:
                pass
        if tmp_pem_path and os.path.exists(tmp_pem_path):
            try:
                os.unlink(tmp_pem_path)
            except OSError:
                pass


def grab_banner(ip: str, port: int, timeout: float = 1.0) -> str | None:
    """Connect to a TCP socket to capture non-intrusive service banners."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        if port in (80, 8080):
            sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
        if banner:
            first_line = banner.splitlines()[0].strip()
            return first_line[:64] if first_line else None
    except OSError:
        pass
    finally:
        sock.close()
    return None


def check_anonymous_smb(ip: str, timeout: float = 1.5) -> list[str]:
    """Verify whether TCP/445 permits anonymous null-session share enumeration."""
    conn = SMBConnection("", "", "netbaseline", "target", use_ntlm_v2=True, is_direct_tcp=True)
    exposed_shares: list[str] = []
    try:
        if conn.connect(ip, 445, timeout=timeout):
            shares = conn.listShares(timeout=timeout)
            for share in shares:
                exposed_shares.append(share.name)
        conn.close()
    except Exception:
        pass
    return exposed_shares


def check_router_gateway(
    gateway_ip: str,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Perform non-destructive perimeter gateway checks (default creds, HTTP/S, UPnP)."""
    result: dict[str, Any] = {
        "ip": gateway_ip or "Unavailable",
        "compromised": False,
        "status_text": "[NO FINDINGS] Gateway did not accept common default credentials.",
        "details": "",
        "web_title": None,
        "server": None,
        "upnp_exposed": False,
        "upnp_info": None,
        "tls": None,
        "protocols_open": [],
        "redirects_to_https": False,
    }

    if not gateway_ip or (cancel_event and cancel_event.is_set()):
        result["status_text"] = "[UNAVAILABLE] No default IPv4 gateway detected on this interface."
        return result

    for proto in ("http", "https"):
        if cancel_event and cancel_event.is_set():
            break
        url = f"{proto}://{gateway_ip}"
        try:
            resp = requests.get(url, timeout=2.0, verify=False, allow_redirects=False)
            result["protocols_open"].append(proto.upper())

            if proto == "http" and resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location", "")
                if loc.lower().startswith("https://"):
                    result["redirects_to_https"] = True

            if not result["server"] and resp.headers.get("Server"):
                result["server"] = resp.headers.get("Server", "")[:60]

            match = re.search(r"<title[^>]*>(.*?)</title>", resp.text, re.IGNORECASE | re.DOTALL)
            if match and not result["web_title"]:
                result["web_title"] = re.sub(r"\s+", " ", match.group(1)).strip()[:80]

            if resp.status_code == 401:
                for user, pwd in DEFAULT_GATEWAY_CREDS:
                    if cancel_event and cancel_event.is_set():
                        break
                    auth_resp = requests.get(url, auth=HTTPBasicAuth(user, pwd), timeout=2.0, verify=False)
                    if auth_resp.status_code == 200:
                        result["compromised"] = True
                        result["details"] = f"Default router credentials accepted ('{user}':'{pwd}') over {proto.upper()}"
                        result["status_text"] = f"[POTENTIAL EXPOSURE] {result['details']}"
                        break
        except requests.exceptions.RequestException:
            pass

    if "HTTPS" in result["protocols_open"]:
        result["tls"] = inspect_tls(gateway_ip, 443)

    upnp = probe_upnp_ssdp(gateway_ip)
    if upnp:
        result["upnp_exposed"] = True
        result["upnp_info"] = upnp

    return result


def classify_device(
    vendor: str,
    hostname: str,
    open_ports: dict[int, dict[str, Any]],
    findings: list[dict[str, Any]] | None = None,
    gateway_ip: str = "",
    ip: str = "",
) -> tuple[str, str]:
    """Classify a discovered endpoint by vendor OUI, hostname, and open services."""
    v_lower = (vendor or "").lower()
    h_lower = (hostname or "").lower()
    ports = set(open_ports.keys())

    if gateway_ip and ip == gateway_ip:
        return "Perimeter Router / Gateway", "High"
    if any(k in v_lower for k in ("ubiquiti", "unifi", "mikrotik", "fortinet", "sonicwall", "pfsense", "netgear", "tp-link", "asus", "linksys", "cisco", "meraki", "aruba")) and (53 in ports or 80 in ports or 443 in ports or 161 in ports):
        return "Network Router / Switch / AP", "High"
    if 3389 in ports or 5985 in ports or 5986 in ports or any(k in h_lower for k in ("desktop-", "laptop-", "win-", "dc0", "srv")):
        return "Windows Workstation / Server", "High"
    if 554 in ports or any(k in h_lower for k in ("cam", "nvr", "dvr", "ipc")) or any(k in v_lower for k in ("dahua", "hikvision", "axis", "reolink", "amcrest", "wyze", "ring")):
        return "IP Camera / Surveillance", "High"
    if 631 in ports or 9100 in ports or any(k in h_lower for k in ("print", "laserjet", "officejet", "epson", "brother", "canon", "xerox")) or any(k in v_lower for k in ("hewlett", "hp inc", "epson", "brother", "canon", "xerox", "lexmark", "ricoh", "kyocera")):
        return "Network Printer / Scanner", "High"
    if any(k in v_lower for k in ("synology", "qnap", "western digital", "buffalo", "asustor", "truenas")) or any(k in h_lower for k in ("nas", "synology", "qnap")):
        return "Network Attached Storage (NAS)", "High"
    if any(k in v_lower for k in ("apple",)) or any(k in h_lower for k in ("iphone", "ipad", "macbook", "imac", "appletv")):
        return "Apple Device", "High"
    if any(k in v_lower for k in ("vmware", "proxmox", "qemu", "virtualbox", "xen", "hyper-v")):
        return "Virtual Machine / Hypervisor", "High"
    if any(k in v_lower for k in ("polycom", "yealink", "grandstream", "snom", "obihai")) or "voip" in h_lower:
        return "VoIP Phone / Communications", "High"
    if any(k in v_lower for k in ("roku", "sonos", "samsung", "lg electronics", "google", "amazon")) and not (22 in ports or 3389 in ports):
        return "Smart TV / Media / IoT", "Medium"
    if 1883 in ports or any(k in v_lower for k in ("espressif", "tuya", "shelly", "philips hue", "nest", "ecobee")):
        return "IoT / Smart Sensor", "High"
    if 22 in ports and any(p in ports for p in (80, 443, 3306, 5432, 6379, 2375, 9200, 27017)):
        return "Linux / Application Server", "High"
    if any(p in ports for p in (1433, 3306, 5432, 6379, 9200, 27017)):
        return "Database Server", "High"
    if "unknown" in v_lower:
        return "Unidentified Endpoint / IoT", "Low"
    return "Network Connected Device", "Low"


def _probe_tcp_port(ip: str, port: int, timeout: float) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return sock.connect_ex((ip, port)) == 0
    except OSError:
        return False
    finally:
        sock.close()


def deep_scan_device(
    ip: str,
    profile: str = "standard",
    timeout: float = 0.5,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Audit a single host concurrently using the selected scan profile."""
    if cancel_event and cancel_event.is_set():
        return {"hostname": "Unknown Hostname", "open_ports": {}, "findings": [], "risk": score_device([])}

    catalog = get_ports_for_profile(profile)
    tcp_ports = {p: meta for p, meta in catalog.items() if meta["protocol"] in ("tcp", "tcp_udp")}
    open_ports: dict[int, dict[str, Any]] = {}

    hostname = get_hostname(ip)

    # Concurrent TCP connect sweep per host
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        future_map = {
            pool.submit(_probe_tcp_port, ip, port, timeout): (port, meta)
            for port, meta in tcp_ports.items()
        }
        for fut in concurrent.futures.as_completed(future_map):
            if cancel_event and cancel_event.is_set():
                break
            port, meta = future_map[fut]
            try:
                if fut.result():
                    open_ports[port] = {
                        "service": meta["service"],
                        "protocol": "tcp",
                        "details": None,
                        "banner": None,
                    }
            except Exception:
                pass

    # True UDP probes for UDP services in the active profile
    if not (cancel_event and cancel_event.is_set()):
        if 161 in catalog:
            snmp_res = probe_snmp_udp(ip, timeout=max(0.6, timeout))
            if snmp_res:
                open_ports[161] = {
                    "service": "SNMP",
                    "protocol": "udp",
                    "default_community": snmp_res["default_community"],
                    "details": f"Community '{snmp_res['default_community']}' accepted: {snmp_res['sys_descr']}",
                    "banner": snmp_res["sys_descr"],
                }

        if 53 in catalog and 53 not in open_ports:
            dns_res = probe_dns_udp(ip, timeout=max(0.6, timeout))
            if dns_res:
                open_ports[53] = {
                    "service": "DNS",
                    "protocol": "udp",
                    "open_recursion": dns_res["open_recursion"],
                    "details": "Recursion enabled (RA=1)" if dns_res["open_recursion"] else "UDP DNS responder",
                    "banner": None,
                }
        elif 53 in open_ports:
            dns_res = probe_dns_udp(ip, timeout=max(0.6, timeout))
            if dns_res:
                open_ports[53]["open_recursion"] = dns_res["open_recursion"]
                if dns_res["open_recursion"]:
                    open_ports[53]["details"] = "Recursion enabled (RA=1)"

        if 1900 in catalog:
            upnp_res = probe_upnp_ssdp(ip, timeout=max(0.7, timeout))
            if upnp_res:
                open_ports[1900] = {
                    "service": "UPnP/SSDP",
                    "protocol": "udp",
                    "details": f"UPnP Server: {upnp_res['server']}" if upnp_res.get("server") else "UPnP SSDP Active",
                    "banner": upnp_res.get("server"),
                }

    # Contextual enrichment for discovered TCP services
    for port in sorted(open_ports.keys()):
        if cancel_event and cancel_event.is_set():
            break
        pdata = open_ports[port]
        if pdata.get("protocol") == "udp":
            continue

        if port in (80, 443, 8080, 8443):
            http_info = inspect_http(ip, port)
            detail_bits = []
            if http_info.get("title"):
                detail_bits.append(f"Title: {http_info['title']}")
            if http_info.get("server"):
                detail_bits.append(f"Server: {http_info['server']}")
            if http_info.get("redirects_to_https"):
                pdata["redirects_to_https"] = True
                detail_bits.append("Redirects -> HTTPS")
            if detail_bits:
                pdata["details"] = " | ".join(detail_bits)
            if http_info.get("server") and not pdata.get("banner"):
                pdata["banner"] = http_info["server"]

        if port in (443, 8443, 636, 5986):
            tls_info = inspect_tls(ip, port)
            if tls_info:
                pdata["tls"] = tls_info

        if port == 445:
            shares = check_anonymous_smb(ip)
            pdata["anonymous_shares"] = shares
            pdata["details"] = (
                f"Anonymous Access: {', '.join(shares)}"
                if shares
                else "No null-session exposure"
            )

        if not pdata.get("banner") and port not in (443, 8443, 636, 5986, 445):
            banner = grab_banner(ip, port)
            if banner:
                pdata["banner"] = banner

    ordered_ports = dict(sorted(open_ports.items()))
    findings = [evaluate_port_finding(p, d) for p, d in ordered_ports.items()]
    findings.sort(key=lambda f: (-({"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "SECURE": 0}[f["severity"]]), f["port"]))
    risk = score_device(findings)

    return {
        "hostname": hostname,
        "open_ports": ordered_ports,
        "findings": findings,
        "risk": risk,
    }

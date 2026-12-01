"""Port catalog, scan profiles, and context-aware security finding translator."""

from __future__ import annotations

from typing import Any

CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"
SECURE = "SECURE"

SEVERITY_ORDER = (CRITICAL, HIGH, MEDIUM, LOW, SECURE)

SEVERITY_RANK = {
    CRITICAL: 4,
    HIGH: 3,
    MEDIUM: 2,
    LOW: 1,
    SECURE: 0,
}

SEVERITY_WEIGHTS = {
    CRITICAL: 25,
    HIGH: 14,
    MEDIUM: 6,
    LOW: 2,
    SECURE: 0,
}

SEVERITY_COLORS = {
    CRITICAL: "#EF4444",
    HIGH: "#F87171",
    MEDIUM: "#FBBF24",
    LOW: "#60A5FA",
    SECURE: "#34D399",
}

SCAN_PROFILE_INFO = {
    "quick": {
        "label": "Quick (14 Core Ports)",
        "description": "Fast baseline check of the 14 classic infrastructure, web, SMB, and remote-access ports.",
    },
    "standard": {
        "label": "Standard (24 SMB Ports)",
        "description": "Recommended SMB audit adding databases, SNMP/DNS/UPnP UDP probes, VNC, LDAP, MQTT, and JetDirect.",
    },
    "deep": {
        "label": "Deep (32 Full Ports)",
        "description": "Comprehensive sweep adding mail (POP3/IMAP), LDAPS, WinRM, unauth Docker API, Elasticsearch, and MongoDB.",
    },
}

PORT_CATALOG: dict[int, dict[str, Any]] = {
    21: {
        "service": "FTP",
        "protocol": "tcp",
        "profiles": ("quick", "standard", "deep"),
        "title": "FTP Exposed",
        "severity": HIGH,
        "desc": "FTP transmits credentials and file transfers in cleartext without transport encryption.",
        "rec": "Disable FTP and migrate workflows to SFTP (SSH) or FTPS.",
        "layman": "Like sending a postcard in the mail—anyone on the network can read the usernames, passwords, and files in plain text.",
    },
    22: {
        "service": "SSH",
        "protocol": "tcp",
        "profiles": ("quick", "standard", "deep"),
        "title": "SSH Remote Administration",
        "severity": LOW,
        "desc": "Secure Shell administration interface is reachable on the local network.",
        "rec": "Enforce SSH key authentication, disable root password login, and restrict management IPs.",
        "layman": "An encrypted remote-control door for IT staff. Safe when locked with strong keys, dangerous if using a weak password.",
    },
    23: {
        "service": "Telnet",
        "protocol": "tcp",
        "profiles": ("quick", "standard", "deep"),
        "title": "Telnet Cleartext Administration",
        "severity": CRITICAL,
        "desc": "Telnet uses zero encryption, exposing every keystroke and administrative password to passive sniffing.",
        "rec": "Disable Telnet immediately and replace with SSH or HTTPS management.",
        "layman": "An obsolete remote-control channel that shouts passwords across the network like a megaphone.",
    },
    25: {
        "service": "SMTP",
        "protocol": "tcp",
        "profiles": ("standard", "deep"),
        "title": "SMTP Mail Relay Service",
        "severity": LOW,
        "desc": "Mail transfer service detected. Misconfigured relays can be abused for internal spoofing or spam.",
        "rec": "Verify authentication is required and restrict relay permissions to authorized hosts.",
        "layman": "An email sending post office on your network. It should require a badge so nobody can send fake emails as your company.",
    },
    53: {
        "service": "DNS",
        "protocol": "tcp_udp",
        "profiles": ("quick", "standard", "deep"),
        "title": "DNS Resolver Active",
        "severity": LOW,
        "desc": "Device responds to DNS resolution queries.",
        "rec": "Ensure DNS is restricted to internal clients and not exposed on the WAN to prevent amplification attacks.",
        "layman": "The network's phonebook. Normal for routers/servers, but must not answer requests from the outside internet.",
    },
    80: {
        "service": "HTTP",
        "protocol": "tcp",
        "profiles": ("quick", "standard", "deep"),
        "title": "Unencrypted Web Interface",
        "severity": MEDIUM,
        "desc": "Administrative or web interface is served over unencrypted HTTP.",
        "rec": "Enable HTTPS redirection and avoid entering passwords over plain HTTP.",
        "layman": "A website or device login screen missing the browser padlock—passwords typed here can be intercepted.",
    },
    110: {
        "service": "POP3",
        "protocol": "tcp",
        "profiles": ("deep",),
        "title": "Unencrypted POP3 Mail",
        "severity": MEDIUM,
        "desc": "Legacy POP3 mail retrieval port is open without TLS encryption.",
        "rec": "Disable legacy POP3 or enforce POP3S (port 995) with TLS.",
        "layman": "An older email pickup service that sends mail and passwords without an encrypted envelope.",
    },
    139: {
        "service": "NetBIOS",
        "protocol": "tcp",
        "profiles": ("quick", "standard", "deep"),
        "title": "Legacy NetBIOS Session Service",
        "severity": MEDIUM,
        "desc": "Legacy NetBIOS over TCP/IP is active, leaking host/workgroup metadata and widening lateral movement paths.",
        "rec": "Disable NetBIOS over TCP/IP where modern SMBv3/DNS suffices.",
        "layman": "An older Windows networking broadcast feature that shares extra computer details with anyone nearby.",
    },
    143: {
        "service": "IMAP",
        "protocol": "tcp",
        "profiles": ("deep",),
        "title": "Unencrypted IMAP Mail",
        "severity": MEDIUM,
        "desc": "Legacy IMAP mailbox access port is open without transport encryption.",
        "rec": "Enforce IMAPS (port 993) over TLS and disable plaintext IMAP.",
        "layman": "A mailbox connection missing encryption—email logins and messages can be read on the wire.",
    },
    161: {
        "service": "SNMP",
        "protocol": "udp",
        "profiles": ("quick", "standard", "deep"),
        "title": "SNMP Management Agent",
        "severity": MEDIUM,
        "desc": "SNMP monitoring agent responded on UDP/161. SNMPv1/v2c transmit community strings in cleartext.",
        "rec": "Upgrade to SNMPv3 with authPriv or disable SNMP if unused; change default community strings.",
        "layman": "A network health monitor that often acts like an open intercom if left on factory passwords like 'public'.",
    },
    389: {
        "service": "LDAP",
        "protocol": "tcp",
        "profiles": ("standard", "deep"),
        "title": "Unencrypted Directory Service (LDAP)",
        "severity": HIGH,
        "desc": "Cleartext LDAP directory service is exposed, risking credential interception and directory enumeration.",
        "rec": "Enforce LDAPS (port 636) or StartTLS and require LDAP signing/channel binding.",
        "layman": "The company staff directory and login checker running without encryption—like passing employee ID cards in the open.",
    },
    443: {
        "service": "HTTPS",
        "protocol": "tcp",
        "profiles": ("quick", "standard", "deep"),
        "title": "Secure Web Interface (HTTPS)",
        "severity": SECURE,
        "desc": "Encrypted web interface detected.",
        "rec": "Keep TLS certificates valid and verify factory default logins have been changed.",
        "layman": "A padded, encrypted web login screen with the padlock enabled.",
    },
    445: {
        "service": "SMB",
        "protocol": "tcp",
        "profiles": ("quick", "standard", "deep"),
        "title": "File Sharing (SMB)",
        "severity": CRITICAL,
        "desc": "Network file sharing is active.",
        "rec": "Disable anonymous/guest share access and enforce SMBv3 signing.",
        "layman": "Shared company folders. If open to guests, it's like leaving an unlocked filing cabinet in the front lobby.",
    },
    554: {
        "service": "RTSP",
        "protocol": "tcp",
        "profiles": ("quick", "standard", "deep"),
        "title": "RTSP Video Stream Exposed",
        "severity": MEDIUM,
        "desc": "Device is broadcasting a live video/audio stream over RTSP.",
        "rec": "Require strong stream authentication and isolate cameras onto a dedicated IoT/security VLAN.",
        "layman": "A live security camera stream. Without strong passwords and network separation, outsiders could view feeds.",
    },
    631: {
        "service": "IPP",
        "protocol": "tcp",
        "profiles": ("quick", "standard", "deep"),
        "title": "Network Printer (IPP)",
        "severity": LOW,
        "desc": "Internet Printing Protocol interface is accessible on the network.",
        "rec": "Restrict printer admin pages with a strong password and ensure firmware is current.",
        "layman": "Office printer sharing. Attackers often target unpatched printers as a quiet stepping stone into the office network.",
    },
    636: {
        "service": "LDAPS",
        "protocol": "tcp",
        "profiles": ("deep",),
        "title": "Secure Directory Service (LDAPS)",
        "severity": SECURE,
        "desc": "Encrypted LDAP over TLS is active.",
        "rec": "Ensure certificates remain valid and enforce strict bind permissions.",
        "layman": "An encrypted employee directory and login service.",
    },
    1433: {
        "service": "MSSQL",
        "protocol": "tcp",
        "profiles": ("standard", "deep"),
        "title": "Microsoft SQL Server Exposed",
        "severity": HIGH,
        "desc": "Database engine port 1433 is directly reachable on the LAN.",
        "rec": "Restrict SQL Server access via host firewall to application servers only and enforce TLS encryption.",
        "layman": "A core business database is directly reachable by any device on the Wi-Fi or office LAN instead of staying locked to its app.",
    },
    1883: {
        "service": "MQTT",
        "protocol": "tcp",
        "profiles": ("standard", "deep"),
        "title": "Unencrypted IoT Broker (MQTT)",
        "severity": HIGH,
        "desc": "Cleartext MQTT messaging broker detected—commonly used by smart sensors and automation hubs.",
        "rec": "Enable TLS (port 8883), require username/password auth, and isolate IoT devices.",
        "layman": "A smart-device messaging hub running without encryption or passwords, letting anyone eavesdrop or send commands.",
    },
    1900: {
        "service": "UPnP/SSDP",
        "protocol": "udp",
        "profiles": ("standard", "deep"),
        "title": "UPnP / SSDP Discovery Exposed",
        "severity": MEDIUM,
        "desc": "Device responded to UPnP SSDP discovery on UDP/1900. Routers with UPnP enabled can open firewall ports automatically.",
        "rec": "Disable UPnP on perimeter routers and restrict SSDP to trusted media VLANs.",
        "layman": "An auto-connect feature that lets gadgets poke holes in your router's firewall without asking permission.",
    },
    2375: {
        "service": "Docker-API",
        "protocol": "tcp",
        "profiles": ("deep",),
        "title": "Unauthenticated Docker Daemon API",
        "severity": CRITICAL,
        "desc": "Cleartext Docker Engine API (2375) is exposed without TLS client auth—equivalent to instant root host takeover.",
        "rec": "Bind Docker daemon to localhost/Unix socket only or enforce mutual TLS on port 2376.",
        "layman": "An unlocked master control panel for server containers—anyone on the network can take full control of the host machine.",
    },
    3306: {
        "service": "MySQL",
        "protocol": "tcp",
        "profiles": ("standard", "deep"),
        "title": "MySQL / MariaDB Exposed",
        "severity": HIGH,
        "desc": "MySQL/MariaDB database server is accepting network connections across the LAN.",
        "rec": "Bind database to 127.0.0.1 when local, or firewall port 3306 strictly to authorized app servers.",
        "layman": "A business database listening on the general office network instead of staying private to its software.",
    },
    3389: {
        "service": "RDP",
        "protocol": "tcp",
        "profiles": ("quick", "standard", "deep"),
        "title": "Remote Desktop (RDP) Exposed",
        "severity": HIGH,
        "desc": "Windows Remote Desktop is open on the network—the #1 lateral-movement and ransomware entry vector.",
        "rec": "Require Network Level Authentication (NLA), MFA, and restrict RDP to VPN/IT management IPs only.",
        "layman": "Full remote control of the computer screen. This is the single most common doorway ransomware gangs use to spread.",
    },
    5432: {
        "service": "PostgreSQL",
        "protocol": "tcp",
        "profiles": ("standard", "deep"),
        "title": "PostgreSQL Database Exposed",
        "severity": HIGH,
        "desc": "PostgreSQL database listener is reachable from the local subnet.",
        "rec": "Restrict pg_hba.conf and firewall rules to authorized application hosts with SSL enforced.",
        "layman": "A company database accepting outside network connections rather than staying locked to its own server.",
    },
    5900: {
        "service": "VNC",
        "protocol": "tcp",
        "profiles": ("standard", "deep"),
        "title": "VNC Screen Sharing Exposed",
        "severity": HIGH,
        "desc": "VNC remote screen-sharing port is active. Many VNC servers use weak 8-character password limits or no encryption.",
        "rec": "Tunnel VNC over SSH/VPN, disable if unused, and enforce strong authentication.",
        "layman": "Remote screen control that often uses weak passwords and minimal encryption, letting onlookers watch or take over.",
    },
    5985: {
        "service": "WinRM-HTTP",
        "protocol": "tcp",
        "profiles": ("deep",),
        "title": "WinRM Unencrypted Remote Management",
        "severity": MEDIUM,
        "desc": "Windows Remote Management over HTTP (5985) is active for PowerShell remoting.",
        "rec": "Restrict WinRM via firewall to IT admin subnets or migrate to WinRM over HTTPS (5986).",
        "layman": "A Windows IT remote-command channel that should be restricted solely to authorized technician computers.",
    },
    5986: {
        "service": "WinRM-HTTPS",
        "protocol": "tcp",
        "profiles": ("deep",),
        "title": "WinRM Secure Remote Management",
        "severity": LOW,
        "desc": "Encrypted Windows Remote Management (5986) is active.",
        "rec": "Ensure access is restricted to trusted administrative IP addresses.",
        "layman": "An encrypted IT command channel for managing Windows machines.",
    },
    6379: {
        "service": "Redis",
        "protocol": "tcp",
        "profiles": ("standard", "deep"),
        "title": "Redis In-Memory Store Exposed",
        "severity": CRITICAL,
        "desc": "Redis is exposed on the network; default configurations lack authentication and allow rapid data theft or RCE.",
        "rec": "Bind Redis to localhost, enable ACLs/requirepass, and block port 6379 on the network firewall.",
        "layman": "A fast internal data cache that frequently ships with zero password protection—leaving data wide open.",
    },
    8080: {
        "service": "HTTP-Alt",
        "protocol": "tcp",
        "profiles": ("quick", "standard", "deep"),
        "title": "Alternate Unencrypted Web Interface",
        "severity": MEDIUM,
        "desc": "Secondary HTTP web service or proxy management portal detected.",
        "rec": "Review whether this service is still needed, enforce HTTPS, and apply authentication.",
        "layman": "A secondary unencrypted web portal—frequently left behind by cameras, routers, or old business software.",
    },
    8443: {
        "service": "HTTPS-Alt",
        "protocol": "tcp",
        "profiles": ("quick", "standard", "deep"),
        "title": "Alternate Secure Web Interface",
        "severity": SECURE,
        "desc": "Secondary HTTPS web management portal detected.",
        "rec": "Verify certificates are valid and default factory credentials have been replaced.",
        "layman": "A secondary encrypted web login page, commonly used for network controllers or admin dashboards.",
    },
    9100: {
        "service": "JetDirect",
        "protocol": "tcp",
        "profiles": ("standard", "deep"),
        "title": "Raw Printer Port (JetDirect)",
        "severity": LOW,
        "desc": "Direct raw TCP printing port 9100 is open (standard for office laser printers).",
        "rec": "Segment printers onto an office peripherals VLAN and verify firmware updates.",
        "layman": "Direct print job channel. Normal on office printers, though worth keeping isolated from guest Wi-Fi.",
    },
    9200: {
        "service": "Elasticsearch",
        "protocol": "tcp",
        "profiles": ("deep",),
        "title": "Elasticsearch API Exposed",
        "severity": CRITICAL,
        "desc": "Elasticsearch REST API is exposed on the network, frequently lacking authentication in default setups.",
        "rec": "Enable X-Pack security/TLS and bind Elasticsearch to private loopback/backend interfaces.",
        "layman": "A searchable company data index that often has no password by default—exposing stored records to anyone.",
    },
    27017: {
        "service": "MongoDB",
        "protocol": "tcp",
        "profiles": ("deep",),
        "title": "MongoDB Database Exposed",
        "severity": CRITICAL,
        "desc": "MongoDB database port is open on the LAN; misconfigured instances risk unauthenticated data dumps.",
        "rec": "Enable MongoDB authentication, enforce TLS, and bind exclusively to localhost or backend VLANs.",
        "layman": "A database server directly reachable over the office network—if left unlocked, entire customer tables can be copied.",
    },
}


def get_ports_for_profile(profile: str = "standard") -> dict[int, dict[str, Any]]:
    """Return the subset of PORT_CATALOG belonging to the requested scan profile."""
    normalized = (profile or "standard").lower()
    if normalized not in SCAN_PROFILE_INFO:
        normalized = "standard"
    return {
        port: meta
        for port, meta in PORT_CATALOG.items()
        if normalized in meta["profiles"]
    }


def evaluate_port_finding(port: int, port_data: dict[str, Any]) -> dict[str, Any]:
    """Translate raw port scan telemetry into a context-aware finding record."""
    meta = PORT_CATALOG.get(port)
    if not meta:
        return {
            "port": port,
            "protocol": port_data.get("protocol", "tcp"),
            "service": port_data.get("service", f"Port-{port}"),
            "title": f"Open Service on Port {port}",
            "severity": LOW,
            "color": SEVERITY_COLORS[LOW],
            "desc": "Unclassified network service responded to probing.",
            "rec": "Verify this port is required for business operations.",
            "layman": "An active network service was spotted. IT should confirm it belongs there.",
            "evidence": _collect_evidence(port_data),
            "is_flagged": True,
        }

    title = meta["title"]
    severity = meta["severity"]
    desc = meta["desc"]
    rec = meta["rec"]
    layman = meta["layman"]
    is_flagged = severity in (CRITICAL, HIGH, MEDIUM, LOW)

    # Context-aware SMB evaluation (port 445)
    if port == 445:
        shares = port_data.get("anonymous_shares") or []
        details_str = str(port_data.get("details") or "")
        if shares or "Anonymous Access" in details_str:
            share_list = ", ".join(shares) if shares else details_str.replace("Anonymous Access:", "").strip()
            title = "Anonymous File Sharing Exposed (SMB)"
            severity = CRITICAL
            desc = f"Network file sharing allows unauthenticated null-session access. Exposed shares: {share_list or 'Enumerated'}."
            rec = "Disable guest/anonymous SMB access immediately, enforce SMBv3 signing, and audit folder ACLs."
            layman = "Shared folders are unlocked to anyone on the network without a password—like leaving the filing cabinet wide open."
            is_flagged = True
        else:
            title = "Secured File Sharing (SMB)"
            severity = SECURE
            desc = "Network file sharing is active, and anonymous/null-session access is securely blocked."
            rec = "Good practice: maintain strong user passwords and ensure SMBv1 is disabled."
            layman = "File sharing is enabled, but properly locked down so only authorized staff with passwords can open folders."
            is_flagged = False

    # Context-aware SNMP evaluation (port 161)
    elif port == 161:
        default_comm = port_data.get("default_community")
        if default_comm:
            title = f"SNMP Default Community String ('{default_comm}')"
            severity = CRITICAL
            desc = f"Device responded to SNMPv1/v2c read query using factory default community string '{default_comm}'."
            rec = "Change community strings immediately, disable SNMPv1/v2c, and migrate to SNMPv3 with encryption."
            layman = "The device still uses a well-known factory password ('public'/'private'), leaking internal hardware details to anyone."
            is_flagged = True

    # Context-aware DNS evaluation (port 53)
    elif port == 53:
        if port_data.get("open_recursion"):
            title = "DNS Open Recursion Enabled"
            severity = HIGH
            desc = "DNS resolver responded with recursion enabled (RA=1), which can amplify DDoS traffic if reachable externally."
            rec = "Restrict DNS recursion to internal LAN subnets only and block inbound WAN port 53."
            layman = "This device's internet phonebook answers requests openly and could be abused to flood other networks."
            is_flagged = True

    # Context-aware HTTP redirect detection (80, 8080)
    elif port in (80, 8080):
        if port_data.get("redirects_to_https"):
            title = f"{meta['service']} Redirects to HTTPS"
            severity = SECURE
            desc = "Plaintext HTTP listener automatically redirects clients to encrypted HTTPS."
            rec = "Keep HTTP Strict Transport Security (HSTS) enabled so browsers always upgrade automatically."
            layman = "This open web doorway immediately escorts visitors into the encrypted, padlock-protected login page."
            is_flagged = False

    # Context-aware TLS certificate analysis (443, 8443, 636, 5986)
    elif port in (443, 8443, 636, 5986):
        tls = port_data.get("tls") or {}
        issues = []
        worst = SECURE

        if tls.get("expired"):
            issues.append("SSL/TLS certificate is EXPIRED")
            worst = HIGH
        elif tls.get("expiring_soon"):
            days = tls.get("days_remaining")
            issues.append(f"certificate expires soon ({days} days)")
            if SEVERITY_RANK[MEDIUM] > SEVERITY_RANK[worst]:
                worst = MEDIUM

        if tls.get("legacy_tls"):
            issues.append(f"deprecated protocol {tls.get('version')} negotiated")
            worst = HIGH

        if tls.get("self_signed"):
            issues.append("self-signed certificate (untrusted by browsers)")
            if SEVERITY_RANK[MEDIUM] > SEVERITY_RANK[worst]:
                worst = MEDIUM

        if issues:
            severity = worst
            title = f"{meta['service']} TLS Warning"
            desc = f"Encrypted service detected with TLS hygiene issues: {'; '.join(issues)}."
            rec = "Renew expired/self-signed certificates with a trusted CA (or internal PKI) and enforce TLS 1.2/1.3 only."
            layman = "The website has a padlock, but its security ID card is expired, self-made, or uses outdated encryption."
            is_flagged = True
        else:
            severity = SECURE
            is_flagged = False

    return {
        "port": port,
        "protocol": port_data.get("protocol", meta["protocol"]),
        "service": port_data.get("service", meta["service"]),
        "title": title,
        "severity": severity,
        "color": SEVERITY_COLORS[severity],
        "desc": desc,
        "rec": rec,
        "layman": layman,
        "evidence": _collect_evidence(port_data),
        "is_flagged": is_flagged,
    }


def _collect_evidence(port_data: dict[str, Any]) -> str:
    """Build a concise single-string evidence summary for UI cards and reports."""
    parts: list[str] = []
    if port_data.get("details"):
        parts.append(str(port_data["details"]))
    if port_data.get("banner"):
        parts.append(f"Banner: {port_data['banner']}")
    tls = port_data.get("tls")
    if isinstance(tls, dict) and tls.get("version"):
        tls_bits = [tls["version"]]
        if tls.get("subject_cn"):
            tls_bits.append(f"CN={tls['subject_cn']}")
        if tls.get("not_after"):
            tls_bits.append(f"Exp={tls['not_after']}")
        parts.append("TLS: " + ", ".join(tls_bits))
    return " | ".join(parts)

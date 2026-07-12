"""
Port Scanner Module
Performs multithreaded TCP port scanning with service/banner detection.
"""

import socket
import concurrent.futures
from datetime import datetime

# Top common ports with well-known service names (fast default scan)
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPCBind", 135: "MSRPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
    9200: "Elasticsearch", 27017: "MongoDB"
}

SOCKET_TIMEOUT = 1.5


def resolve_target(target: str) -> str:
    """Resolve a hostname to an IP address. Raises socket.gaierror if invalid."""
    return socket.gethostbyname(target)


def grab_banner(sock: socket.socket, port: int) -> str:
    """Attempt to read a service banner from an open socket."""
    try:
        sock.settimeout(1.0)
        # HTTP(S)-like ports need a nudge to respond
        if port in (80, 8080, 8000, 8888):
            sock.sendall(b"HEAD / HTTP/1.1\r\nHost: scan\r\nConnection: close\r\n\r\n")
        banner = sock.recv(256)
        return banner.decode(errors="ignore").strip().split("\n")[0][:200]
    except Exception:
        return ""


def scan_port(ip: str, port: int) -> dict | None:
    """Scan a single TCP port. Returns details dict if open, else None."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(SOCKET_TIMEOUT)
            result = sock.connect_ex((ip, port))
            if result == 0:
                service = COMMON_PORTS.get(port, "unknown")
                try:
                    service_guess = socket.getservbyport(port, "tcp")
                except OSError:
                    service_guess = service
                banner = grab_banner(sock, port)
                return {
                    "port": port,
                    "state": "open",
                    "service": service_guess or service,
                    "banner": banner
                }
    except Exception:
        return None
    return None


def parse_port_range(port_range: str) -> list[int]:
    """Parse a port range string like '1-1000' or '22,80,443' into a list of ints."""
    ports = set()
    if not port_range:
        return sorted(COMMON_PORTS.keys())
    for part in port_range.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            start, end = int(start), int(end)
            if end - start > 5000:
                end = start + 5000  # safety cap
            ports.update(range(start, end + 1))
        elif part.isdigit():
            ports.add(int(part))
    return sorted(ports)


def scan_target(target: str, port_range: str = "", max_workers: int = 100) -> dict:
    """
    Scan a target host for open ports.
    Returns a dict with target info, resolved IP, scan time, and open ports.
    """
    started = datetime.utcnow()
    try:
        ip = resolve_target(target)
    except socket.gaierror:
        return {"error": f"Could not resolve host: {target}"}

    ports = parse_port_range(port_range)
    open_ports = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(scan_port, ip, p): p for p in ports}
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                open_ports.append(res)

    open_ports.sort(key=lambda x: x["port"])
    finished = datetime.utcnow()

    return {
        "target": target,
        "resolved_ip": ip,
        "scanned_ports": len(ports),
        "open_ports": open_ports,
        "started_at": started.isoformat() + "Z",
        "duration_seconds": round((finished - started).total_seconds(), 2)
    }

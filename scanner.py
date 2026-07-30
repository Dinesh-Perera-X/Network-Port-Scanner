#!/usr/bin/env python3
"""
Local Network Port Scanner & Service Enumerator (Day 1)
A defensive network administration tool to identify open TCP ports 
and capture service banners on local network hosts.
"""

import socket
import argparse
from datetime import datetime

# Common port mapping fallback dictionary
COMMON_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    8080: "HTTP-Proxy"
}

def grab_banner(sock):
    """Attempt to read a service identification banner from an open socket."""
    try:
        sock.settimeout(1.5)
        banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
        return banner if banner else "No banner returned"
    except Exception:
        return "No banner returned"

def scan_port(target_ip, port, timeout=1.0):
    """Attempt a TCP connection to a target IP and port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((target_ip, port))
            if result == 0:
                service = COMMON_SERVICES.get(port, "Unknown Service")
                banner = grab_banner(s)
                return {
                    "port": port,
                    "status": "OPEN",
                    "service": service,
                    "banner": banner
                }
    except Exception:
        pass
    return None

def main():
    parser = argparse.ArgumentParser(
        description="Local Network Port Scanner & Service Enumerator"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target IP address (e.g., 127.0.0.1 or local host)"
    )
    parser.add_argument(
        "--ports",
        default="1-1024",
        help="Port range to scan formatted as START-END (default: 1-1024)"
    )

    args = parser.parse_args()

    try:
        target_ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"[ERROR] Could not resolve hostname: {args.target}")
        return

    try:
        start_port, end_port = map(int, args.ports.split("-"))
    except ValueError:
        print("[ERROR] Ports argument must be formatted as START-END (e.g., 1-100)")
        return

    print("=" * 60)
    print(f"[*] Starting Scan on Target: {target_ip}")
    print(f"[*] Port Range: {start_port} - {end_port}")
    print(f"[*] Scan Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    open_ports = 0
    for port in range(start_port, end_port + 1):
        res = scan_port(target_ip, port)
        if res:
            open_ports += 1
            print(f"[+] Port {res['port']:<5} | Status: {res['status']} | Service: {res['service']:<12} | Banner: {res['banner']}")

    print("=" * 60)
    print(f"[*] Scan Complete. Found {open_ports} open port(s).")
    print("=" * 60)

if __name__ == "__main__":
    main()

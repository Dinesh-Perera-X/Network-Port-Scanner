#!/usr/bin/env python3
"""
Local Network Port Scanner & Service Enumerator (Day 3)
A defensive network administration tool to identify open TCP ports,
capture service banners concurrently, and export structured JSON/CSV reports.
"""

import csv
import json
import socket
import argparse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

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
        sock.settimeout(1.0)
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

def export_json(scan_metadata, results, filename):
    """Save scan metadata and open port results to a formatted JSON file."""
    output_data = {
        "scan_info": scan_metadata,
        "open_ports": results
    }
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(output_data, f, indent=4)
    print(f"[+] Scan report exported to JSON: {filename}")

def export_csv(results, filename):
    """Save open port results to a structured CSV report."""
    headers = ["port", "status", "service", "banner"]
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=headers)
        writer.writeheader()
        writer.writerows(results)
    print(f"[+] Scan report exported to CSV: {filename}")

def main():
    parser = argparse.ArgumentParser(
        description="Multi-Threaded Network Port Scanner & Service Enumerator"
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
    parser.add_argument(
        "--threads",
        type=int,
        default=50,
        help="Number of concurrent worker threads (default: 50)"
    )
    parser.add_argument(
        "--output-json",
        metavar="FILE",
        help="Export scan results to a JSON report file"
    )
    parser.add_argument(
        "--output-csv",
        metavar="FILE",
        help="Export scan results to a CSV report file"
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

    scan_start_time = datetime.now()
    print("=" * 65)
    print(f"[*] Target IP        : {target_ip}")
    print(f"[*] Port Range       : {start_port} - {end_port}")
    print(f"[*] Worker Threads   : {args.threads}")
    print(f"[*] Scan Started at  : {scan_start_time.strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 65)

    results = []

    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {
            executor.submit(scan_port, target_ip, port): port
            for port in range(start_port, end_port + 1)
        }

        for future in as_completed(futures):
            res = future.result()
            if res:
                results.append(res)

    results.sort(key=lambda x: x["port"])

    for res in results:
        print(
            f"[+] Port {res['port']:<5} | Status: {res['status']} | "
            f"Service: {res['service']:<12} | Banner: {res['banner']}"
        )

    scan_end_time = datetime.now()
    duration = (scan_end_time - scan_start_time).total_seconds()

    print("=" * 65)
    print(f"[*] Scan Complete in {duration:.2f} seconds. Found {len(results)} open port(s).")
    print("=" * 65)

    scan_metadata = {
        "target": target_ip,
        "port_range": f"{start_port}-{end_port}",
        "timestamp": scan_start_time.isoformat(),
        "scan_duration_seconds": round(duration, 2),
        "total_open_ports": len(results)
    }

    if args.output_json:
        export_json(scan_metadata, results, args.output_json)

    if args.output_csv:
        export_csv(results, args.output_csv)

if __name__ == "__main__":
    main()

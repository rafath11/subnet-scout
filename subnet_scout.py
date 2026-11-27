#!/usr/bin/env python3
"""subnet-scout — list free/used IPs in a small subnet from a used-IP list.

This is a calculator, not a scanner. It never pings, probes, or connects
to anything. You give it a CIDR block and a file of IPs you already know
are in use (from your CMDB, DHCP export, or asset register), and it tells
you what is used, what is still free, and what in your list does not
actually belong in that subnet.

Zero dependencies. Python 3.8+ (stdlib ipaddress).

Usage:
    python3 subnet_scout.py 192.168.10.0/29 --used used.txt
    python3 subnet_scout.py 10.0.5.0/24 --used used.csv --show-used
    python3 subnet_scout.py 192.168.10.0/30 --used used.txt --max-free 10

Exit codes: 0 = free addresses remain, 1 = subnet fully used,
2 = usage/file error.
"""
import argparse
import csv
import ipaddress
import sys


def load_used(path):
    """Load used IPs: text (one per line) or CSV with an ip/address column."""
    ips = []
    if path.lower().endswith(".csv"):
        with open(path, newline="", encoding="utf-8-sig") as fh:
            rows = list(csv.reader(fh))

            if not rows:
                return ips

            header = [column.strip().lower() for column in rows[0]]
            for column in ("ip", "address", "ip_address", "ip address"):
                if column in header:
                    index = header.index(column)
                    return [
                        row[index].strip()
                        for row in rows[1:]
                        if len(row) > index and row[index].strip()
                    ]

    with open(path, encoding="utf-8-sig") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                ips.append(line.split(",")[0].strip())

    return ips


def non_negative_int(value):
    """Parse an integer argument that must be zero or greater."""
    try:
        parsed = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be an integer")

    if parsed < 0:
        raise argparse.ArgumentTypeError("must be zero or greater")

    return parsed


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="List free/used IPs in a small subnet from a provided used-IP list (no scanning)."
    )
    parser.add_argument(
        "cidr",
        help="subnet in CIDR notation, e.g. 192.168.10.0/29",
    )
    parser.add_argument(
        "--used",
        required=True,
        help="file of used IPs (text, one per line, or CSV with an ip column)",
    )
    parser.add_argument(
        "--show-used",
        action="store_true",
        help="also list the used addresses",
    )
    parser.add_argument(
        "--max-free",
        type=non_negative_int,
        default=256,
        help="max free addresses to list (default: 256)",
    )
    args = parser.parse_args(argv)

    try:
        network = ipaddress.ip_network(args.cidr, strict=False)
    except ValueError as error:
        print(f"ERROR: bad CIDR {args.cidr!r}: {error}", file=sys.stderr)
        return 2

    if network.version != 4:
        print(
            f"ERROR: {args.cidr} is IPv6; this tool only supports IPv4 subnets",
            file=sys.stderr,
        )
        return 2

    if network.num_addresses > 65536:
        print(
            f"ERROR: {args.cidr} is too large for a free-IP listing "
            "(max /16); this tool is for small subnets",
            file=sys.stderr,
        )
        return 2

    try:
        raw_used = load_used(args.used)
    except OSError as error:
        print(f"ERROR: cannot read {args.used}: {error}", file=sys.stderr)
        return 2

    used = set()
    outside = []
    invalid = []

    for raw in raw_used:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            invalid.append(raw)
            continue

        if ip.version != 4:
            invalid.append(raw)
            continue

        if ip in network:
            used.add(ip)
        else:
            outside.append(str(ip))

    if invalid:
        print(
            f"ERROR: not valid IPv4 addresses: {', '.join(invalid)}",
            file=sys.stderr,
        )
        return 2

    # IPv4 hosts() excludes network and broadcast addresses, except
    # /31 and /32, where ipaddress includes every address.
    usable = list(network.hosts())
    free = [ip for ip in usable if ip not in used]
    used_usable = [ip for ip in usable if ip in used]

    print(f"Subnet:        {network.with_prefixlen}")
    print(f"Usable hosts:  {len(usable)}")
    print(f"Used (in list): {len(used_usable)}")
    print(f"Free:          {len(free)}")

    if outside:
        print(f"Outside subnet (in your list, ignored): {len(outside)}")
        for ip in outside:
            print(f"  {ip}")

    if args.show_used and used_usable:
        print("\nUSED:")
        for ip in used_usable:
            print(f"  {ip}")

    if free:
        print("\nFREE:")
        for ip in free[: args.max_free]:
            print(f"  {ip}")

        if len(free) > args.max_free:
            print(
                f"  ... and {len(free) - args.max_free} more "
                "(raise --max-free to list them)"
            )

    return 0 if free else 1


if __name__ == "__main__":
    sys.exit(main())

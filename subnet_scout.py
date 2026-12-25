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
    python3 subnet_scout.py 192.168.10.0/29 --used used.txt --json

Exit codes: 0 = free addresses remain, 1 = subnet fully used,
2 = usage/file error.
"""
import argparse
import csv
import ipaddress
import json
import sys
from itertools import chain


def normalized_csv_header(value):
    """Normalize a CSV column name for tolerant header matching."""
    return "".join(character for character in value.lower() if character.isalnum())


def used_value(value):
    """Strip whitespace and a trailing inline comment from an IP value."""
    return value.split("#", 1)[0].strip()


def iter_used(path):
    """Yield used IP strings from text or CSV without loading the whole file."""
    if path.lower().endswith(".csv"):
        with open(path, newline="", encoding="utf-8-sig") as fh:
            reader = csv.reader(fh, strict=True)

            try:
                header = next(reader)
            except StopIteration:
                return

            normalized_header = [
                normalized_csv_header(column.strip()) for column in header
            ]
            index = None

            for column in (
                "ip",
                "address",
                "ipaddress",
                "ipv4",
                "ipv4address",
                "hostip",
                "hostipaddress",
            ):
                if column in normalized_header:
                    index = normalized_header.index(column)
                    break

            if index is not None:
                for row in reader:
                    if len(row) <= index:
                        continue
                    value = used_value(row[index])
                    if value:
                        yield value
                return

            # A .csv file with no recognized header may be headerless.
            # Skip blank/comment rows and an unknown header until the first
            # valid address, then yield every remaining first-column value.
            headerless = False
            for row in chain([header], reader):
                if not row:
                    continue
                value = used_value(row[0])
                if not value:
                    continue
                if not headerless:
                    try:
                        ipaddress.ip_address(value)
                    except ValueError:
                        continue
                    headerless = True
                yield value
            return

    with open(path, encoding="utf-8-sig") as fh:
        for line in fh:
            value = used_value(line)
            if value:
                yield value.split(",", 1)[0].strip()


def load_used(path):
    """Load used IPs: text (one per line) or CSV with an ip/address column."""
    return iter_used(path)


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
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit the result as JSON instead of human-readable text",
    )
    args = parser.parse_args(argv)

    try:
        network = ipaddress.ip_network(args.cidr, strict=False)
    except ValueError as error:
        message = f"bad CIDR {args.cidr!r}: {error}"
        if args.json:
            print(json.dumps({"error": message}))
        else:
            print(f"ERROR: {message}", file=sys.stderr)
        return 2

    if network.version != 4:
        message = f"{args.cidr} is IPv6; this tool only supports IPv4 subnets"
        if args.json:
            print(json.dumps({"error": message}))
        else:
            print(f"ERROR: {message}", file=sys.stderr)
        return 2

    if network.num_addresses > 65536:
        message = (
            f"{args.cidr} is too large for a free-IP listing "
            "(max /16); this tool is for small subnets"
        )
        if args.json:
            print(json.dumps({"error": message}))
        else:
            print(f"ERROR: {message}", file=sys.stderr)
        return 2

    used = set()
    outside = []
    invalid = []

    try:
        raw_used = iter_used(args.used)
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
    except OSError as error:
        message = f"cannot read {args.used}: {error}"
        if args.json:
            print(json.dumps({"error": message}))
        else:
            print(f"ERROR: {message}", file=sys.stderr)
        return 2
    except UnicodeDecodeError as error:
        message = f"cannot decode {args.used}: {error}"
        if args.json:
            print(json.dumps({"error": message}))
        else:
            print(f"ERROR: {message}", file=sys.stderr)
        return 2
    except csv.Error as error:
        message = f"cannot parse CSV {args.used}: {error}"
        if args.json:
            print(json.dumps({"error": message}))
        else:
            print(f"ERROR: {message}", file=sys.stderr)
        return 2

    if invalid:
        message = f"not valid IPv4 addresses: {', '.join(invalid)}"
        if args.json:
            print(json.dumps({"error": message, "invalid": invalid}))
        else:
            print(f"ERROR: {message}", file=sys.stderr)
        return 2

    # IPv4 hosts() excludes network and broadcast addresses, except
    # /31 and /32, where ipaddress includes every address.
    usable = list(network.hosts())
    free = [ip for ip in usable if ip not in used]
    used_usable = [ip for ip in usable if ip in used]

    if args.json:
        result = {
            "subnet": network.with_prefixlen,
            "usable_hosts": len(usable),
            "used": len(used_usable),
            "free": len(free),
            "outside": outside,
            "used_addresses": [str(ip) for ip in used_usable]
            if args.show_used
            else None,
            "free_addresses": [str(ip) for ip in free[: args.max_free]],
            "free_addresses_truncated": len(free) - len(
                free[: args.max_free]
            ),
        }
        print(json.dumps(result, indent=2))
        return 0 if free else 1

    print(f"Subnet: {network.with_prefixlen}")
    print(f"Usable hosts: {len(usable)}")
    print(f"Used (in list): {len(used_usable)}")
    print(f"Free: {len(free)}")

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

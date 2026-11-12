# subnet-scout

**The problem:** a small subnet fills up quietly. The CMDB says one thing,
the DHCP export says another, and the next person who needs a static
address picks one that is already taken.

**The fix:** do the arithmetic from the list you already trust — no
scanning, no guessing.

`subnet-scout` is a single-file, zero-dependency Python script. Give it a
CIDR block and a file of IPs you already know are in use, and it lists
what is used, what is still free, and what in your list does not actually
belong in that subnet.

## Quick start

```bash
# used.txt: one IP per line (# comments and blank lines ignored)
python3 subnet_scout.py 192.168.10.0/29 --used used.txt

# also list the used addresses
python3 subnet_scout.py 10.0.5.0/24 --used used.csv --show-used
```

Example output:

```
Subnet:        192.168.10.0/29
Usable hosts:  6
Used (in list): 3
Free:          3

FREE:
  192.168.10.3
  192.168.10.4
  192.168.10.6
```

## What it deliberately does not do

- It does **not** scan, ping, or probe any network. It is a calculator
  that works only from the used-IP list you provide.
- It does not decide which free address you should assign — allocation
  policy (reserved ranges, gateways, naming) stays with you.
- Subnets larger than a /16 are refused: this is for small subnets,
  not whole address plans.

## Exit codes (built for scripts and cron)

- `0` — free addresses remain
- `1` — subnet fully used
- `2` — usage or file error

MIT licensed. Python 3.8+, no dependencies.

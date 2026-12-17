"""Live collector: pull running configs from devices over SSH (read-only).

Usage:
    netaudit-collect inventory.csv -o configs/ [--audit]

The only command ever sent to a device is `show running-config`.
The password is read from NETAUDIT_PASSWORD or prompted for; it is never accepted
as a command-line argument (it would land in your shell history).
"""
from __future__ import annotations

import argparse
import csv
import getpass
import os
import re
import sys
from pathlib import Path
from typing import Callable

COMMAND = "show running-config"
REQUIRED_COLUMNS = {"host", "username"}


def load_inventory(path: str) -> list[dict]:
    """Read a CSV inventory. Columns: host, username (required); name, device_type, port."""
    with open(path, newline="") as fh:
        lines = [ln for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]
    reader = csv.DictReader(lines)
    missing = REQUIRED_COLUMNS - set(reader.fieldnames or [])
    if missing:
        raise ValueError(f"inventory is missing required column(s): {', '.join(sorted(missing))}")
    rows = []
    for raw in reader:
        row = {k.strip(): (v or "").strip() for k, v in raw.items() if k}
        if not row.get("host"):
            continue
        row.setdefault("name", "")
        row["name"] = row["name"] or row["host"]
        row["device_type"] = row.get("device_type") or "cisco_ios"
        rows.append(row)
    return rows


def safe_filename(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", name).lstrip(".")
    return (cleaned or "device") + ".cfg"


def write_private(path: Path, text: str) -> None:
    """Write a file readable only by the owner (configs can contain secrets/hashes)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)


def netmiko_connector(password: str, secret: str | None) -> Callable:
    from netmiko import ConnectHandler  # imported lazily: netmiko is an optional extra

    def connect(row: dict):
        params = dict(device_type=row["device_type"], host=row["host"],
                      username=row["username"], password=password)
        if row.get("port"):
            params["port"] = int(row["port"])
        if secret:
            params["secret"] = secret
        return ConnectHandler(**params)

    return connect


def collect_one(row: dict, connect: Callable, out_dir: Path, use_enable: bool) -> Path:
    conn = connect(row)
    try:
        if use_enable:
            conn.enable()
        text = conn.send_command(COMMAND)
    finally:
        conn.disconnect()
    if len(text.strip()) < 20 or "Invalid input" in text or "% " in text[:40]:
        raise RuntimeError("device did not return a running config "
                           "(check privilege level / command authorization)")
    path = out_dir / safe_filename(row["name"])
    write_private(path, text)
    return path


def collect_all(rows: list[dict], connect: Callable, out_dir: Path, use_enable: bool = False):
    """Collect from every device; one failure never stops the rest."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    failed: list[tuple[str, str]] = []
    for row in rows:
        try:
            written.append(collect_one(row, connect, out_dir, use_enable))
            print(f"  ok      {row['name']} ({row['host']})")
        except Exception as exc:  # network/auth errors differ per library; report and move on
            failed.append((row["name"], f"{type(exc).__name__}: {exc}"))
            print(f"  FAILED  {row['name']} ({row['host']}): {type(exc).__name__}: {exc}")
    return written, failed


def main(argv: list[str] | None = None, connect: Callable | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="netaudit-collect",
        description="Pull running configs from devices over SSH (read-only) for auditing.")
    ap.add_argument("inventory", help="CSV with columns: host, username [, name, device_type, port]")
    ap.add_argument("-o", "--out-dir", default="configs", help="where to save configs (default: configs/)")
    ap.add_argument("--audit", action="store_true", help="audit the collected configs straight away")
    ap.add_argument("--enable", action="store_true",
                    help="enter enable mode first (secret from NETAUDIT_ENABLE or prompt)")
    args = ap.parse_args(argv)

    try:
        rows = load_inventory(args.inventory)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not rows:
        print("error: inventory has no devices", file=sys.stderr)
        return 2

    if connect is None:
        try:
            import netmiko  # noqa: F401
        except ImportError:
            print("error: netmiko is not installed. Run: python3 -m pip install -e '.[live]'",
                  file=sys.stderr)
            return 2
        password = os.environ.get("NETAUDIT_PASSWORD") or getpass.getpass("SSH password: ")
        secret = None
        if args.enable:
            secret = os.environ.get("NETAUDIT_ENABLE") or getpass.getpass("Enable secret: ")
        connect = netmiko_connector(password, secret)

    print(f"Collecting `{COMMAND}` from {len(rows)} device(s)...")
    written, failed = collect_all(rows, connect, Path(args.out_dir), use_enable=args.enable)
    print(f"Collected {len(written)}, failed {len(failed)}. Saved in {args.out_dir}/")

    code = 1 if failed else 0
    if args.audit and written:
        from .cli import main as audit_main
        print()
        code = max(code, audit_main([str(p) for p in written]))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
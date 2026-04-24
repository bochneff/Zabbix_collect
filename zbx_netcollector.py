#!/usr/bin/env python3
"""
zbx_netcollector.py

Universal SSH-based collector for Zabbix.
The script logs in to a network device, runs commands from a selected profile,
extracts metrics with regular expressions, prints either a single metric or a
JSON object with all collected metrics.

Recommended use in Zabbix:
- External check on Zabbix server/proxy
- Or UserParameter on a dedicated collector host

Examples:
  ./zbx_netcollector.py --device 10.10.10.1 --profile cisco_ios_like --metric cpu
  ./zbx_netcollector.py --device 10.10.10.1 --profile cisco_ios_like --metric bulk

Environment variables:
  NETCOLLECTOR_USER
  NETCOLLECTOR_PASS
  NETCOLLECTOR_KEYFILE
  NETCOLLECTOR_PROFILES=/etc/zabbix/netcollector_profiles.json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

try:
    import paramiko
except Exception as exc:
    print(f"ERROR: paramiko is required: {exc}", file=sys.stderr)
    sys.exit(2)


DEFAULT_PROFILES = {
    "cisco_ios_like": {
        "description": "Starter profile for Cisco IOS / Cisco-like CLI. Adjust regex if needed.",
        "commands": {
            "cpu": {
                "cmd": "show processes cpu | include CPU utilization",
                "regex": r"five seconds:\s*(\d+)%"
            },
            "memory": {
                "cmd": "show processes memory | include Processor",
                "regex": r"Processor\s+\S+\s+\S+\s+(\d+)\s+(\d+)",
                "calc": "percent_used_from_two_numbers"
            },
            "uptime": {
                "cmd": "show version | include uptime",
                "regex": r"uptime is (.+)$",
                "calc": "uptime_to_seconds"
            },
            "temperature": {
                "cmd": "show environment temperature",
                "regex": r"([0-9]{1,3})\s*[Cc]"
            },
            "input_errors": {
                "cmd": "show interfaces | include input errors",
                "regex": r"(\d+)\s+input errors",
                "calc": "sum_all_matches"
            },
            "crc_errors": {
                "cmd": "show interfaces | include CRC",
                "regex": r"(\d+)\s+CRC",
                "calc": "sum_all_matches"
            },
            "output_errors": {
                "cmd": "show interfaces | include output errors",
                "regex": r"(\d+)\s+output errors",
                "calc": "sum_all_matches"
            }
        }
    },
    "linux_network_host": {
        "description": "Starter profile for Linux-based router/firewall/collector over SSH.",
        "commands": {
            "cpu": {
                "cmd": "LANG=C top -bn1 | grep 'Cpu(s)'",
                "regex": r"(\d+\.\d+)\s*id",
                "calc": "cpu_used_from_idle"
            },
            "memory": {
                "cmd": "free -m | awk '/Mem:/ {print $2, $3}'",
                "regex": r"(\d+)\s+(\d+)",
                "calc": "percent_used_from_two_numbers_reversed"
            },
            "uptime": {
                "cmd": "cat /proc/uptime",
                "regex": r"^(\d+(\.\d+)?)",
                "calc": "float_to_int"
            },
            "temperature": {
                "cmd": "for z in /sys/class/thermal/thermal_zone*/temp; do [ -f \"$z\" ] && cat \"$z\"; done | head -n1",
                "regex": r"(\d+)",
                "calc": "millideg_to_deg"
            },
            "input_errors": {
                "cmd": "ip -s link | awk '/RX:/{getline; s+=$3} END{print s+0}'",
                "regex": r"(\d+)"
            },
            "output_errors": {
                "cmd": "ip -s link | awk '/TX:/{getline; s+=$3} END{print s+0}'",
                "regex": r"(\d+)"
            }
        }
    }
}


@dataclass
class SSHAuth:
    username: str
    password: Optional[str] = None
    keyfile: Optional[str] = None
    port: int = 22
    timeout: int = 20


class SSHCollector:
    def __init__(self, device: str, auth: SSHAuth) -> None:
        self.device = device
        self.auth = auth

    def run(self, command: str) -> str:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            kwargs: Dict[str, Any] = {
                "hostname": self.device,
                "port": self.auth.port,
                "username": self.auth.username,
                "timeout": self.auth.timeout,
                "banner_timeout": self.auth.timeout,
                "auth_timeout": self.auth.timeout,
                "look_for_keys": False,
                "allow_agent": False,
            }
            if self.auth.keyfile:
                kwargs["key_filename"] = self.auth.keyfile
            else:
                kwargs["password"] = self.auth.password

            client.connect(**kwargs)
            stdin, stdout, stderr = client.exec_command(command, timeout=self.auth.timeout, get_pty=True)
            out = stdout.read().decode("utf-8", errors="ignore")
            err = stderr.read().decode("utf-8", errors="ignore")
            if err and not out:
                raise RuntimeError(err.strip())
            return out.strip()
        finally:
            client.close()


def load_profiles(path: Optional[str]) -> Dict[str, Any]:
    if not path:
        return DEFAULT_PROFILES
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Profiles file not found: {path}")
    with p.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def calc_value(calc: Optional[str], regex: str, text: str) -> Any:
    if calc == "sum_all_matches":
        vals = re.findall(regex, text, re.MULTILINE)
        vals = [int(v if isinstance(v, str) else v[0]) for v in vals]
        return sum(vals)

    m = re.search(regex, text, re.MULTILINE)
    if not m:
        raise ValueError("No regex match")

    if calc == "percent_used_from_two_numbers":
        total = int(m.group(1))
        used = int(m.group(2))
        return round((used / total) * 100, 2) if total > 0 else 0

    if calc == "percent_used_from_two_numbers_reversed":
        total = int(m.group(1))
        used = int(m.group(2))
        return round((used / total) * 100, 2) if total > 0 else 0

    if calc == "cpu_used_from_idle":
        idle = float(m.group(1))
        return round(100.0 - idle, 2)

    if calc == "millideg_to_deg":
        val = int(m.group(1))
        return round(val / 1000.0, 2)

    if calc == "float_to_int":
        return int(float(m.group(1)))

    if calc == "uptime_to_seconds":
        return uptime_to_seconds(m.group(1).strip())

    if m.lastindex is None:
        return m.group(0)

    if m.lastindex == 1:
        return cast_number(m.group(1))

    return [cast_number(g) for g in m.groups()]


def cast_number(value: str) -> Any:
    value = value.strip()
    if re.fullmatch(r"-?\d+", value):
        return int(value)
    if re.fullmatch(r"-?\d+\.\d+", value):
        return float(value)
    return value


def uptime_to_seconds(text: str) -> int:
    # Handles strings like:
    # "2 weeks, 3 days, 4 hours, 5 minutes"
    # "3 days, 1 hour, 12 minutes"
    # "1 hour, 5 minutes"
    units = {
        "year": 365 * 24 * 3600,
        "years": 365 * 24 * 3600,
        "week": 7 * 24 * 3600,
        "weeks": 7 * 24 * 3600,
        "day": 24 * 3600,
        "days": 24 * 3600,
        "hour": 3600,
        "hours": 3600,
        "minute": 60,
        "minutes": 60,
    }
    total = 0
    for num, unit in re.findall(r"(\d+)\s+(years?|weeks?|days?|hours?|minutes?)", text, re.IGNORECASE):
        total += int(num) * units[unit.lower()]
    return total


def append_spool(spool_dir: Optional[str], device: str, data: Dict[str, Any]) -> None:
    if not spool_dir:
        return
    p = Path(spool_dir)
    p.mkdir(parents=True, exist_ok=True)
    line = {"ts": int(time.time()), "device": device, "data": data}
    with (p / f"{device.replace('/', '_')}.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(line, ensure_ascii=False) + "\n")


def collect_metrics(device: str, profile_name: str, profiles: Dict[str, Any], auth: SSHAuth) -> Dict[str, Any]:
    if profile_name not in profiles:
        raise KeyError(f"Unknown profile: {profile_name}")
    profile = profiles[profile_name]
    commands = profile["commands"]
    ssh = SSHCollector(device, auth)
    result: Dict[str, Any] = {}
    errors: Dict[str, str] = {}

    for metric_name, spec in commands.items():
        cmd = spec["cmd"]
        regex = spec["regex"]
        calc = spec.get("calc")
        try:
            output = ssh.run(cmd)
            value = calc_value(calc, regex, output)
            result[metric_name] = value
        except Exception as exc:
            errors[metric_name] = str(exc)

    if errors:
        result["_errors"] = errors
    return result


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--device", required=True, help="Device hostname or IP")
    ap.add_argument("--profile", required=True, help="Profile name")
    ap.add_argument("--metric", required=True, help="Metric name or 'bulk'")
    ap.add_argument("--profiles-file", default=os.getenv("NETCOLLECTOR_PROFILES"))
    ap.add_argument("--user", default=os.getenv("NETCOLLECTOR_USER"))
    ap.add_argument("--password", default=os.getenv("NETCOLLECTOR_PASS"))
    ap.add_argument("--keyfile", default=os.getenv("NETCOLLECTOR_KEYFILE"))
    ap.add_argument("--port", type=int, default=int(os.getenv("NETCOLLECTOR_PORT", "22")))
    ap.add_argument("--timeout", type=int, default=int(os.getenv("NETCOLLECTOR_TIMEOUT", "20")))
    ap.add_argument("--spool-dir", default=os.getenv("NETCOLLECTOR_SPOOL"))
    args = ap.parse_args()

    if not args.user:
        print("ERROR: SSH username is not set. Use --user or NETCOLLECTOR_USER.", file=sys.stderr)
        return 2
    if not args.password and not args.keyfile:
        print("ERROR: set --password/NETCOLLECTOR_PASS or --keyfile/NETCOLLECTOR_KEYFILE.", file=sys.stderr)
        return 2

    profiles = load_profiles(args.profiles_file)
    auth = SSHAuth(
        username=args.user,
        password=args.password,
        keyfile=args.keyfile,
        port=args.port,
        timeout=args.timeout,
    )

    try:
        data = collect_metrics(args.device, args.profile, profiles, auth)
        append_spool(args.spool_dir, args.device, data)

        if args.metric == "bulk":
            print(json.dumps(data, ensure_ascii=False))
            return 0

        if args.metric not in data:
            # If a metric failed, surface a compact error for Zabbix unsupported item
            if "_errors" in data and args.metric in data["_errors"]:
                print(f"ERROR: {data['_errors'][args.metric]}", file=sys.stderr)
                return 1
            print(f"ERROR: metric '{args.metric}' not found", file=sys.stderr)
            return 1

        value = data[args.metric]
        if isinstance(value, (dict, list)):
            print(json.dumps(value, ensure_ascii=False))
        else:
            print(value)
        return 0

    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

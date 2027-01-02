#!/usr/bin/env python3
"""Collect one TCP connection or listener observation on the actual Linux endpoint."""

import argparse
from datetime import datetime, timezone
from ipaddress import IPv4Address, ip_address
import json
import socket
import subprocess


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def port_number(value):
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("expected one TCP port in 1–65535")
    return port


def endpoint_address(value):
    address = IPv4Address(value)
    if address.is_unspecified or address.is_multicast or address == IPv4Address("255.255.255.255"):
        raise argparse.ArgumentTypeError("expected an IPv4 endpoint address")
    return address


def read_local(*command):
    result = subprocess.run(command, capture_output=True, text=True, check=True, timeout=2)
    if result.stderr.strip():
        raise ValueError("incomplete local output")
    return result.stdout


def local_ipv4s():
    interfaces = json.loads(read_local("ip", "-j", "-4", "addr", "show"))
    return {IPv4Address(entry["local"]) for interface in interfaces for entry in interface["addr_info"]
            if entry["family"] == "inet"}


def source_tcp(source, target, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        connection.settimeout(3)
        try:
            connection.bind((str(source), 0))
        except OSError as error:
            return {"state": "source_unavailable", "stage": "bind", "errno": error.errno}
        result = {"source_port": connection.getsockname()[1]}
        try:
            connection.connect((str(target), port))
            result["state"] = "connected"
        except ConnectionRefusedError:
            result["state"] = "refused"
        except (TimeoutError, socket.timeout):
            result["state"] = "timeout"
        except OSError as error:
            result.update(state="connect_error", errno=error.errno)
        return result


def listener_bindings(port):
    rows = read_local("ss", "-H", "-O", "-ltn", f"sport = :{port}").splitlines()
    bindings = set()
    for row in rows:
        state, _received, _send, local, _peer = row.split()[:5]
        address, _, observed_port = local.rpartition(":")
        if state != "LISTEN" or observed_port != str(port):
            raise ValueError("unexpected ss output")
        address = address.strip("[]").split("%", 1)[0]
        bindings.add("*" if address == "*" else str(ip_address(address)))
    return sorted(bindings)


def target_listener(target, port):
    try:
        bindings = listener_bindings(port)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        return {"state": "query_failed", "stage": "ss", "reason": type(error).__name__}
    if str(target) in bindings or "0.0.0.0" in bindings:
        state = "listening"
    elif any(address in bindings for address in ("*", "::", str(ip_address(f"::ffff:{target}")))):
        state = "binding_unknown"
    else:
        state = "bound_elsewhere" if bindings else "no_listener"
    return {"state": state, "bindings": bindings}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="check", required=True)
    for check in ("source-tcp", "target-listener"):
        mode = modes.add_parser(check)
        if check == "source-tcp":
            mode.add_argument("source_ip", type=endpoint_address)
        mode.add_argument("target_ip", type=endpoint_address)
        mode.add_argument("target_port", type=port_number)
    args = parser.parse_args()
    receipt = {
        "schema": "fault-endpoint-evidence/v1",
        "check": args.check,
        "observed_on": socket.gethostname(),
        "started_at": now(),
        "protocol": "tcp",
        "target_ip": str(args.target_ip),
        "target_port": args.target_port,
    }
    is_source = args.check == "source-tcp"
    address = args.source_ip if is_source else args.target_ip
    if is_source:
        receipt["source_ip"] = str(address)
    try:
        local_addresses = local_ipv4s()
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        result = {"state": "query_failed", "stage": "ip", "reason": type(error).__name__}
    else:
        if address not in local_addresses:
            result = {"state": "source_unavailable" if is_source else "target_unavailable", "stage": "ip"}
        elif is_source:
            try:
                result = source_tcp(address, args.target_ip, args.target_port)
            except OSError as error:
                result = {"state": "query_failed", "stage": "socket", "errno": error.errno}
        else:
            result = target_listener(address, args.target_port)
    receipt.update(result, observed_at=now())
    print(json.dumps(receipt))


if __name__ == "__main__":
    main()

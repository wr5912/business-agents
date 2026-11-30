#!/usr/bin/env python3
"""Observe one TCP connection and capture its local endpoint before closing."""

import errno
from ipaddress import IPv4Address
import json
import socket
import sys


def observe(target, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        connection.settimeout(3)
        try:
            connection.connect((str(target), port))
            result = {"outcome": "connected"}
        except TimeoutError:
            result = {"outcome": "timeout", "code": "ETIMEDOUT"}
        except OSError as error:
            outcome = "refused" if error.errno == errno.ECONNREFUSED else "execution_failed"
            result = {"outcome": outcome, "code": errno.errorcode.get(error.errno, "EIO")}
        address, source_port = connection.getsockname()
        if address != "0.0.0.0" and source_port:
            result.update(address=address, sourcePort=source_port)
        return result


if __name__ == "__main__":
    print(json.dumps(observe(IPv4Address(sys.argv[1]), int(sys.argv[2]))))

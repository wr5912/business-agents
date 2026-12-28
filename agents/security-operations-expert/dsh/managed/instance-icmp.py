#!/usr/bin/env python3
"""Observe one IPv4 ICMP echo from the managed network namespace."""

import errno
from ipaddress import IPv4Address
import json
import os
import socket
import struct
import sys
import time


def observe(target):
    deadline = time.monotonic() + 2
    nonce = os.urandom(8)
    address = None
    try:
        # Linux datagram ICMP applies the current namespace's ping permissions.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as connection:
            connection.settimeout(2)
            connection.connect((str(target), 0))
            address = connection.getsockname()[0]
            connection.send(struct.pack('!BBHHH', 8, 0, 0, 0, 1) + nonce)
            while (remaining := deadline - time.monotonic()) > 0:
                connection.settimeout(remaining)
                packet = connection.recv(64)
                if len(packet) == 16 and packet[:2] == b'\x00\x00' and packet[6:] == b'\x00\x01' + nonce:
                    return {'outcome': 'reply', 'address': address}
    except TimeoutError:
        pass
    except OSError as error:
        return {'outcome': 'execution_failed', 'address': address, 'code': errno.errorcode.get(error.errno, 'EIO')}
    return {'outcome': 'no_reply', 'address': address}


if __name__ == '__main__':
    print(json.dumps(observe(IPv4Address(sys.argv[1]))))

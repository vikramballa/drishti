#!/usr/bin/env python3
"""Try to open a TCP connection to a raw IP. Exit 0 only if it SUCCEEDS.

Used by docker/test-no-network.sh as a fallback where curl is not installed
(e.g. the angr image). A raw IP means a DNS failure cannot be mistaken for
network denial.
"""
import socket
import sys

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(5)
try:
    s.connect(("1.1.1.1", 80))
except OSError as e:
    print(f"connect failed: {e}")
    sys.exit(1)
print("connect succeeded")
sys.exit(0)

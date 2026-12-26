#!/usr/bin/env python3
"""Constant offered load from a member: a UDP datagram to the modem every 5 ms. Whatever the
gate lets through reaches the modem side (and the sniffer); the kernel decides, not this script."""
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setblocking(False)
n = 0
while True:
    try:
        s.sendto(b"x" * 64, ("192.0.2.1", 9))
    except OSError:
        pass
    n += 1
    time.sleep(0.005)

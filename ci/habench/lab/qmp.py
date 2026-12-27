#!/usr/bin/env python3
"""qmp.py SOCK COMMAND [JSON-ARGS]  -> prints the QMP return value as JSON; exit 1 on error"""
import socket, json, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect(sys.argv[1]); f = s.makefile('rw')
f.readline(); f.write(json.dumps({'execute': 'qmp_capabilities'}) + '\n'); f.flush(); f.readline()
c = {'execute': sys.argv[2]}
if len(sys.argv) > 3: c['arguments'] = json.loads(sys.argv[3])
f.write(json.dumps(c) + '\n'); f.flush()
while True:
    r = json.loads(f.readline())
    if 'return' in r: print(json.dumps(r['return'])); break
    if 'error' in r: print(json.dumps(r['error'])); sys.exit(1)

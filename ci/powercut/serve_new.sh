#!/bin/bash
# serve_new.sh: in a box container, serve the binhosts of the current build (binhost2 as "binhost") and of the bad-version scenarios on port 8000
mkdir -p /w/srv-new && cd /w/srv-new
ln -sfn ../binhost2 binhost
for s in never-boots no-network selftest-fails; do ln -sfn ../binhost-$s binhost-$s; done
for p in $(ps -eo pid,args | awk '/http.server 8000/ && !/awk/ {print $1}'); do kill $p; done
sleep 1
(setsid python3 -m http.server 8000 --bind 127.0.0.1 > /tmp/http-new.log 2>&1 &)
sleep 2
curl -s http://127.0.0.1:8000/binhost/amd64/Packages | grep -c '^CPV'

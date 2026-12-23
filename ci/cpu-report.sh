#!/usr/bin/env bash
# Prints this job container's CPU time: `CPU-MIN <minutes>` (cgroup cpu.stat usage_usec). Sibling containers the job
# starts through the docker socket (netlab, Gentoo images) live in their own cgroups and are NOT included.
for f in /sys/fs/cgroup/cpu.stat /sys/fs/cgroup/cpuacct/cpuacct.usage; do
  [ -r "$f" ] || continue
  case "$f" in
    *cpu.stat) u=$(awk '$1=="usage_usec"{print $2}' "$f") ;;
    *) u=$(( $(cat "$f") / 1000 )) ;;
  esac
  awk -v u="${u:-0}" 'BEGIN{printf "CPU-MIN %.1f\n", u/60000000}'
  exit 0
done
echo "CPU-MIN unknown"

#!/bin/bash
# lab copy of azkaban's `table bridge kx_bravo_wan_guard` (same shape as the house: forward, input, output chains), on bravo's real Horcrux WAN tap
# usage: guard.sh add|del|show TAPNAME   (run inside the lab namespace)
T=${2:-tap435ba695i1}
case $1 in
 add) nft list table bridge kx_bravo_wan_guard >/dev/null 2>&1 || nft -f - <<N
table bridge kx_bravo_wan_guard {
	chain forward { type filter hook forward priority -300; policy accept; iifname "$T" counter drop; oifname "$T" counter drop; }
	chain input { type filter hook input priority -300; policy accept; iifname "$T" counter drop; }
	chain output { type filter hook output priority -300; policy accept; oifname "$T" counter drop; }
}
N
 ;;
 del) nft delete table bridge kx_bravo_wan_guard ;;
 show) nft list table bridge kx_bravo_wan_guard ;;
esac

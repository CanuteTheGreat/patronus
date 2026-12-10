# GL.iNet GL-AX1800 (Flint, IPQ6018) board facts (sourced by early, board-network, ap, apply).
# Role: a wired "dumb" access point: every Ethernet port bridged into br-lan, address by DHCP (or AP_ADDR), no DHCP/DNS
# server, Wi-Fi from /etc/patronus/ap.env. Per-unit values (address, SSIDs, passphrases) are never part of the image
# source: assemble.sh installs them from the unit's private directory (UNIT_DIR/ap.env), see ap.env.example.
ROLE=ap
LAN_IF=br-lan
PORTS="lan1 lan2 lan3 lan4 wan"      # DT labels of the QCA8075 ports (qca-nss-dp names them like this)
OWLIB=/usr/lib/openwrt
AP_COUNTRY=00                         # 00 = world regulatory domain until ap.env sets one
AP_CHAN24=auto AP_CHAN5=auto AP_HT5=80 AP_HE=1   # AP_HE=0: no 802.11ax (see libexec/patronus/ap)
# channel plan defaults (libexec/patronus/ap header): ACS picks among 1/6/11 on 2.4 GHz and the non-DFS 5 GHz channels
AP_HT24=20 AP_DFS=0 AP_UNII4=0 AP_CHANLIST24="1 6 11" AP_CHANLIST5= AP_ACS_SCANS=5
# channel coordination between this network's access points (libexec/patronus/ap-coord): ACS avoids the blocks the other units use
AP_COORD24=1 AP_COORD5=1 AP_COORD_PEERS= AP_COORD_MIN_SIGNAL=-90 AP_COORD_DELAY=120 AP_COORD_INTERVAL=3600 AP_COORD_QUIET=1-5 AP_COORD_SCAN_SECS=25
# channel choice by measurement at start and every night, moves by channel switch announcement (libexec/patronus/ap-chan, docs 12.19)
AP_CHAN_SMART24=1 AP_CHAN_SMART5=1 AP_CHAN_RECHECK24=1 AP_CHAN_RECHECK5=1 AP_CHAN_TIME=03:30 AP_CHAN_HYST=20 AP_CHAN_MIN_GAIN=10
AP_CHAN_CONFIRM=3 AP_CHAN_CONFIRM_GAP=300 AP_CHAN_ROUNDS=4 AP_CHAN_DWELL=105 AP_CHAN_SAMPLE_SECS=30 AP_CHAN_BSS_COST=2 AP_CHAN_MIN_SIGNAL=-90
AP_CHAN_CSA=auto AP_CHAN_CSA_COUNT=10 AP_CHAN_WAIT=90 AP_CHAN_JITTER=30 AP_CHAN_SYNC_WAIT=90 AP_CHAN_STAGGER=1800 AP_CHAN_HISTORY=200 AP_CHAN_FORGET=604800
# weak stations are asked (802.11v) to move to an access point of this network they hear better; a disconnect only for
# an idle station that ignored the request, inside AP_STEER_QUIET, at most once per AP_STEER_KICK_EVERY (ap-steer, docs 12.18)
AP_STEER=auto AP_STEER_SIGNAL=-65 AP_STEER_AFTER=600 AP_STEER_IDLE=64 AP_STEER_BLOCK=30 AP_STEER_RETRY=21600 AP_STEER_RETRY_MAX=604800 AP_STEER_MAX=2 AP_STEER_INTERVAL=30 AP_STEER_EXEMPT=
AP_STEER_KICK=quiet AP_STEER_QUIET=01:00-05:00 AP_STEER_LEGACY=quiet AP_STEER_REPORT=active AP_STEER_MARGIN=8 AP_STEER_BTM_EVERY=1800 AP_STEER_BTM_WAIT=300
AP_STEER_QUIET_IDLE=1800 AP_STEER_KICK_EVERY=86400 AP_STEER_HISTORY=500
# band steering: a station on 2.4 GHz that has shown 5 GHz is ASKED (802.11v) to move to this unit's 5 GHz BSS of its SSID,
# never disconnected for it (ap-steer, docs 12.18b)
AP_BANDSTEER=on AP_BANDSTEER_SIGNAL=-60 AP_BANDSTEER_MIN5=-70 AP_BANDSTEER_BUSY=0 AP_BANDSTEER_AFTER=120
# 802.11v BSS transition + 802.11k radio measurement on every BSS (802.11r is opt-in per network: FT_<id>=1 in ap.env, docs 12.6)
AP_BSS_TRANSITION=1 AP_RRM=1 AP_WNM_SLEEP=0
# active steering: stations in use are moved to the better unit within seconds (ap-steer, docs 12.18c); the other unit's
# state reaches this one through ap-coord peerlink (AP_STEER_PEERS = its IP address, empty = found from the neighbour table)
AP_STEER_ACTIVE=1 AP_STEER_ACTIVE_INTERVAL=5 AP_STEER_ACTIVE_SIGNAL5=-70 AP_STEER_ACTIVE_SIGNAL24=-72 AP_STEER_ACTIVE_POOR=-78 AP_STEER_ACTIVE_AFTER=15
AP_STEER_ACTIVE_MARGIN=10 AP_STEER_ACTIVE_LEGACY_MARGIN=15 AP_STEER_ACTIVE_MIN_OTHER=-75 AP_STEER_ACTIVE_BTM_EVERY=45 AP_STEER_ACTIVE_BTM_MAX=900
AP_STEER_ACTIVE_ESCALATE=25 AP_STEER_ACTIVE_TIMER=10 AP_STEER_ACTIVE_KICK_EVERY=300 AP_STEER_ACTIVE_BLOCK=20 AP_STEER_ACTIVE_SETTLE=60
AP_STEER_ACTIVE_HOLD=600 AP_STEER_ACTIVE_REPORT_FRESH=90 AP_STEER_ACTIVE_LEGACY=1 AP_STEER_DRYRUN=0 AP_STEER_DECISION_EVERY=60 AP_STEER_DECISIONS=3000
AP_STEER_PEERS= AP_PEERLINK_PORT=47281 AP_PEERLINK_EVERY=5
# after a roam the station is told where the gateway is, at once (ap-event, docs 12.18c); 0 = off
AP_L2_NUDGE=1
# no joining a radio below this signal (hostapd rssi_reject_assoc_rssi; 0 = off): a station that weak is better served by
# another unit or band, one that is already connected is not touched
AP_REJECT_RSSI5=-85 AP_REJECT_RSSI24=-90 AP_REJECT_TIMEOUT=30
# queueing and airtime sharing per radio, live (libexec/patronus/ap airtime, docs 12.20; needs the rebuilt ath11k, wifi-kmods/);
# 2.4 GHz uses half of mac80211's 5000/12000 us (slower rates, busier channels: measured in docs 12.20)
AP_AQL=on AP_ATF=on AP_AQL_LOW24=2500 AP_AQL_HIGH24=5000 AP_AQL_LOW5=5000 AP_AQL_HIGH5=12000
# limits for misbehaving stations in the image's hostapd (SSID hopping, unacknowledged authentication; docs 12.6d, 12.18)
AP_XBSS_MAX=6 AP_XBSS_WINDOW=60 AP_XBSS_HOLD=30 AP_AUTHFAIL_MAX=10 AP_AUTHFAIL_WINDOW=60 AP_AUTHFAIL_HOLD=60 AP_AUTHFAIL_HOLD_MAX=3600
# the radios' HT/VHT capabilities as OpenWrt 25.12 derives them from `iw phy info` on this board (IPQ6018 ath11k)
AP_HTCAPS24='[LDPC][SHORT-GI-20][SHORT-GI-40][TX-STBC][RX-STBC1][DSSS_CCK-40]'
AP_HTCAPS5='[LDPC][SHORT-GI-20][SHORT-GI-40][TX-STBC][RX-STBC1][MAX-AMSDU-7935][DSSS_CCK-40]'
AP_VHTCAPS5='[RXLDPC][SHORT-GI-80][TX-STBC-2BY1][SU-BEAMFORMER][SU-BEAMFORMEE][MU-BEAMFORMER][MU-BEAMFORMEE][RX-ANTENNA-PATTERN][TX-ANTENNA-PATTERN][RX-STBC-1][SOUNDING-DIMENSION-2][BF-ANTENNA-4][MAX-MPDU-11454][MAX-A-MPDU-LEN-EXP7]'
AP_SSIDS= AP_ADDR= AP_GW= AP_DNS=
# time zone of every hour/window setting above (POSIX TZ string; no zoneinfo on the image): ap.env sets the unit's own
AP_TZ=UTC0
# (a damaged file that does not even parse would end every shell that sources it: it is skipped, defaults apply, config-guard restores it at boot)
[ -f /etc/patronus/ap.env ] && sh -n /etc/patronus/ap.env 2>/dev/null && . /etc/patronus/ap.env
# no country on the unit's own ap.env: the router's chosen country (first-run form), else the world domain 00
if [ "${AP_COUNTRY:-00}" = 00 ] && [ -s /etc/patronus/country ]; then
  c=$(head -c 2 /etc/patronus/country | tr a-z A-Z); case $c in [A-Z][A-Z]) AP_COUNTRY=$c;; esac
fi
export TZ="${AP_TZ:-UTC0}"

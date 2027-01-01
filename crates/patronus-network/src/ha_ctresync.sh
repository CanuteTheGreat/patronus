CTB=${PATRONUS_HA_CONNTRACKD:-/usr/sbin/conntrackd}
CTC=${PATRONUS_HA_CONNTRACKD_CONF:-/etc/conntrackd/conntrackd.conf}
GATEC=${PATRONUS_HA_GATE_CTL:-@GATE_CTL@}
ctrecv() { $CTB -C $CTC -s network 2>/dev/null | sed -n 's/.*[^0-9]\([0-9][0-9]*\) Pckts recv.*/\1/p' | head -1; }
ctext() { $CTB -C $CTC -s cache 2>/dev/null | awk '/^cache:external/{e=1;next} /^cache:/{e=0} e && /creation OK/{gsub("/"," ");c=$(NF-1)} e && /update OK/{gsub("/"," ");u=$(NF-1)} END{print c+u}'; }
ctready() { rm -f "$GATEC/resyncing" 2>/dev/null; [ -d "$GATEC" ] && printf 'confirmed %s\n' $(( $(date +%s%N) / 1000000 )) > "$GATEC/awake.tmp" 2>/dev/null && mv "$GATEC/awake.tmp" "$GATEC/awake" 2>/dev/null; return 0; }
ctlog() { printf '%s %s conntrack resync %s\n' "$(date +%s.%N)" "$1" "$2" >> /run/patronus/ha-ct-resync.log 2>/dev/null; }
# ctresync LABEL POLLS QUIET
#   Ask the peer for its table (the old table keeps forwarding meanwhile), wait for the whole bulk, then drop our table and commit the peer's,
#   back to back with loose mode off. The end of the bulk: a thawed owner (rxlower) knows how many entries the peer's internal cache holds
#   (the peer tells it in its gate message, file peer-ctn) and waits until that many entries were created or updated in its external cache;
#   without that number it takes QUIET polls without a new packet. A bounded wait: no answer or an incomplete bulk keeps the table.
ctresync() {
  [ -x $CTB ] && grep -q '^Sync' $CTC 2>/dev/null || { ctready; return 0; }
  [ -d "$GATEC" ] && : > "$GATEC/resyncing" 2>/dev/null
  CT0=$(ctrecv); PEERN=; X0=
  if [ "$1" = rxlower ]; then PEERN=$(cut -d' ' -f1 "$GATEC/peer-ctn" 2>/dev/null); X0=$(ctext); fi
  $CTB -C $CTC -n >/dev/null 2>&1
  CTP=$CT0; CTN=0; CTS=0; WHY=quiet
  CTMAX=${PATRONUS_HA_CT_POLLS:-$2}; CTQ=${3:-1}
  [ -n "$PEERN" ] && CTQ=2
  while [ $CTN -lt $CTMAX ]; do
    sleep 0.05; CTN=$((CTN+1)); CTC1=$(ctrecv)
    if [ "$CTC1" != "$CT0" ] && [ "$CTC1" = "$CTP" ]; then CTS=$((CTS+1)); else CTS=0; fi
    if [ "$CTC1" != "$CT0" ] && [ $CTS -ge $CTQ ]; then
      if [ -z "$PEERN" ]; then break; fi
      XN=$(ctext); if [ $((XN - X0)) -ge "$PEERN" ] 2>/dev/null; then WHY=count; break; fi
    fi
    CTP=$CTC1
  done
  if [ "$1" = rxlower ]; then
    if [ "$CTC1" = "$CT0" ]; then ctlog "$1" "polls=$CTN recv=$CT0>$CTC1 NO-ANSWER table kept"; ctready; return 0; fi
    if [ -n "$PEERN" ] && [ "$WHY" != count ]; then ctlog "$1" "polls=$CTN recv=$CT0>$CTC1 INCOMPLETE have=$((XN - X0)) want=$PEERN table kept"; ctready; return 0; fi
    [ -z "$PEERN" ] && WHY=quiet-rule-peer-count-unknown
  fi
  LP=${PATRONUS_HA_TCP_LOOSE:-/proc/sys/net/netfilter/nf_conntrack_tcp_loose}
  LOOSE=$(cat $LP 2>/dev/null)
  [ -n "$LOOSE" ] && echo 0 > $LP 2>/dev/null
  $CTB -C $CTC -F >/dev/null 2>&1; $CTB -C $CTC -c
  [ -n "$LOOSE" ] && echo "$LOOSE" > $LP 2>/dev/null
  ctready
  ctlog "$1" "polls=$CTN recv=$CT0>$CTC1 end=$WHY peer-n=${PEERN:--}"
  $CTB -C $CTC -f; $CTB -C $CTC -R; $CTB -C $CTC -B
}

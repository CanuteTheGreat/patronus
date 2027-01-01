# update-pick.awk: the small routers' port of patronus_config::update_policy (Version, series, judge, pick, Index::pick_for).
# busybox awk compatible. Reads the update index JSON (signature checked by the caller), prints key=value lines, never evaluates anything.
#   awk -v inst=<installed version> -v track=stable|testing|daily -v pol=none|in-series|all \
#       -v arch=.. -v init=.. -v tier=.. -v board=.. -f update-pick.awk update-index.json
# Output: install= newer_series= newest= behind=0|1 closed=0|1 note= entry_{track,version,date,image,size,sha256,sig}= avail=track:version:date,...
#         generated=  (and inst_ok=0 when the installed version does not parse). A bad index: ERR=<reason>, exit status 1.
# The same vectors the Rust unit tests use (ci/embedded-common/tests/update-vectors.tsv) are run against this file by tests/update-test.sh.
# Version ids: 0 = the installed version, i+1 = entry i. All per-version data lives in Vn[id,k], Vnn[id], Vpk[id], Vpn[id], Vpa[id], Vlv[id].

# ------------------------------------------------------------------------------------------------ JSON
function ws(  c) { while (P <= N) { c = substr(S, P, 1); if (c == " " || c == "\t" || c == "\n" || c == "\r") P++; else break } }
function pstring(  r, c, e) {
  P++; r = ""
  while (P <= N) {
    c = substr(S, P, 1)
    if (c == "\"") { P++; return r }
    if (c == "\\") { P++; e = substr(S, P, 1); if (e == "n") c = "\n"; else if (e == "t") c = "\t"; else if (e == "u") { c = "?"; P += 4 } else c = e }
    r = r c; P++
  }
  ERR = "unterminated string"; return ""
}
function pvalue(path,   c, i, k) {
  if (ERR != "") return
  ws(); c = substr(S, P, 1)
  if (c == "{") {
    P++; ws(); if (substr(S, P, 1) == "}") { P++; return }
    while (ERR == "") {
      ws(); if (substr(S, P, 1) != "\"") { ERR = "object key expected"; return }
      k = pstring(); ws(); if (substr(S, P, 1) != ":") { ERR = "colon expected"; return }
      P++; pvalue(path "." k); ws(); c = substr(S, P, 1); P++
      if (c == "}") return
      if (c != ",") { ERR = "comma expected"; return }
    }
  } else if (c == "[") {
    P++; i = 0; F[path "#"] = 0; ws(); if (substr(S, P, 1) == "]") { P++; return }
    while (ERR == "") {
      pvalue(path "." i); i++; F[path "#"] = i; ws(); c = substr(S, P, 1); P++
      if (c == "]") return
      if (c != ",") { ERR = "comma expected in array"; return }
    }
  } else if (c == "\"") { F[path] = pstring() }
  else if (match(substr(S, P, 60), /^(-?[0-9]+(\.[0-9]+)?([eE][-+]?[0-9]+)?|true|false|null)/)) { F[path] = substr(S, P, RLENGTH); P += RLENGTH }
  else ERR = "unexpected character in JSON"
}

# ---------------------------------------------------------------------------------------------- versions
function isnum(x) { return x ~ /^\+?[0-9]+$/ }
function num(x) { return sprintf("%.0f", x) }
# vparse(s, id): 1 when s is a Portage-style Patronus version (Version::parse), else 0
function vparse(s, id,   i, k, r, parts, np, ns, nn, suf, name, nstr, d) {
  sub(/^[ \t\r\n]+/, "", s); sub(/[ \t\r\n]+$/, "", s); sub(/^v+/, "", s)
  Vlv[id] = 0; Vpk[id] = -1; Vpn[id] = 0; Vpa[id] = -1
  if (s == "") return 0
  if (s == "9999") { Vlv[id] = 1; Vnn[id] = 1; Vn[id, 1] = 9999; return 1 }
  i = 0
  for (k = length(s) - 1; k >= 1; k--) if (substr(s, k, 2) == "-r") { i = k; break }
  if (i > 0) { r = substr(s, i + 2); if (r != "" && r ~ /^[0-9]+$/) s = substr(s, 1, i - 1) }
  np = split(s, parts, "_")
  nn = split(parts[1], ns, ".")
  for (k = 1; k <= nn; k++) { if (!isnum(ns[k])) return 0; Vn[id, k] = ns[k] + 0 }
  Vnn[id] = nn
  for (k = 2; k <= np; k++) {
    suf = parts[k]; d = match(suf, /[0-9]/)
    if (d == 0) { name = suf; nstr = "" } else { name = substr(suf, 1, d - 1); nstr = substr(suf, d) }
    r = isnum(nstr) ? nstr + 0 : 0
    if (name == "alpha") { Vpk[id] = 0; Vpn[id] = r }
    else if (name == "beta") { Vpk[id] = 1; Vpn[id] = r }
    else if (name == "pre") { Vpk[id] = 2; Vpn[id] = r }
    else if (name == "rc") { Vpk[id] = 3; Vpn[id] = r }
    else if (name == "p") Vpa[id] = r
    else return 0
  }
  return 1
}
# the canonical text (Version's Display), which is what Index::pick_for compares and prints
function vcanon(id,   s, k, nm) {
  if (Vlv[id]) return "9999"
  s = num(Vn[id, 1]); for (k = 2; k <= Vnn[id]; k++) s = s "." num(Vn[id, k])
  if (Vpk[id] >= 0) { split("alpha beta pre rc", nm, " "); s = s "_" nm[Vpk[id] + 1] num(Vpn[id]) }
  if (Vpa[id] >= 0) s = s "_p" num(Vpa[id])
  return s
}
function vcmp(a, b,   i, n, x, y, pa, pb) {
  if (Vlv[a] != Vlv[b]) return Vlv[a] ? 1 : -1
  n = Vnn[a] > Vnn[b] ? Vnn[a] : Vnn[b]
  for (i = 1; i <= n; i++) {
    x = (i <= Vnn[a]) ? Vn[a, i] : 0; y = (i <= Vnn[b]) ? Vn[b, i] : 0
    if (x != y) return x < y ? -1 : 1
  }
  if (Vpk[a] >= 0 && Vpk[b] >= 0) {
    if (Vpk[a] != Vpk[b]) return Vpk[a] < Vpk[b] ? -1 : 1
    if (Vpn[a] != Vpn[b]) return Vpn[a] < Vpn[b] ? -1 : 1
  } else if (Vpk[a] >= 0) return -1
  else if (Vpk[b] >= 0) return 1
  pa = Vpa[a] < 0 ? 0 : Vpa[a]; pb = Vpa[b] < 0 ? 0 : Vpa[b]
  if (pa != pb) return pa < pb ? -1 : 1
  return 0
}
function vseries(id) { if (Vn[id, 1] + 0 == 0) return "0." num((Vnn[id] >= 2) ? Vn[id, 2] : 0); return num(Vn[id, 1]) }
function vkind(id) { if (Vlv[id] || Vpa[id] >= 0) return "daily"; if (Vpk[id] >= 0) return "testing"; return "stable" }
function vrelease(id) { return !Vlv[id] && Vpk[id] < 0 && Vpa[id] < 0 }
function vrc(id) { return !Vlv[id] && Vpk[id] >= 0 }
function vdaily(id) { return !Vlv[id] && Vpa[id] >= 0 }

# ------------------------------------------------------------------------------------------------ index
function fits(have, want) { return have == "" || want == "" || have == want }
# collect(t): the entries a track installs (Index::candidates) into C[1..nc], in index order
function collect(t,   i, id) {
  nc = 0
  for (i = 0; i < NE; i++) {
    if (!OK[i]) continue
    id = i + 1
    if (!(vkind(id) == ET[i] || ET[i] == "daily")) continue          # matching(): the version's own track, or an entry published for daily
    if (t == "stable") { if (!vrelease(id)) continue }
    else if (t == "testing") { if (!(vrelease(id) || vrc(id))) continue }
    else if (Vlv[id]) continue
    if (t != "daily" && ET[i] == "daily") continue
    C[++nc] = id
  }
}
function judge(id,   c) {   # install | newer-series | held | notnewer
  c = vcmp(id, 0); if (c <= 0) return "notnewer"
  if (pol == "none") return "held"
  if (pol == "all") return "install"
  return (vseries(id) == vseries(0)) ? "install" : "newer-series"
}
function jget(path) { return (path in F) ? F[path] : "" }
function emit(k, v) { gsub(/[\n\r]/, " ", v); print k "=" v }

BEGIN {
  S = ""; ERR = ""; NONE_WARNING = "Security fixes will not arrive. The Check and Update buttons still work."
  # test entry points (tests/update-test.sh): -v mode=ver -v a=TEXT | -v mode=cmp -v a=A -v b=B
  if (mode == "ver") { if (vparse(a, 1)) print "ok|" vcanon(1) "|" vseries(1) "|" vkind(1); else print "bad"; DONE = 1; exit 0 }
  if (mode == "cmp") { if (vparse(a, 1) && vparse(b, 2)) { c = vcmp(1, 2); print (c < 0 ? "lt" : (c > 0 ? "gt" : "eq")) } else print "bad"; DONE = 1; exit 0 }
}
{ S = S $0 "\n" }
END {
  if (DONE) exit 0
  N = length(S); P = 1
  pvalue("$"); ws()
  if (ERR == "" && P <= N) ERR = "trailing data after the JSON document"
  if (ERR == "" && F["$.schema"] != 1) ERR = "schema is not 1"
  if (ERR == "" && (!(("$.product") in F) || !(("$.generated") in F) || !(("$.entries#") in F))) ERR = "product, generated or entries missing"
  if (ERR != "") { print "ERR=" ERR; exit 1 }
  emit("generated", F["$.generated"])
  NE = F["$.entries#"] + 0
  for (i = 0; i < NE; i++) {
    p = "$.entries." i "."
    if (!((p "track") in F) || !((p "version") in F) || !((p "date") in F)) { print "ERR=entry " i " lacks track, version or date"; exit 1 }
    ET[i] = F[p "track"]
    if (ET[i] != "stable" && ET[i] != "testing" && ET[i] != "daily") { print "ERR=entry " i ": unknown track " ET[i]; exit 1 }
    if (((p "size") in F) && F[p "size"] !~ /^[0-9]+$/) { print "ERR=entry " i ": size is not a number"; exit 1 }
    OK[i] = fits(jget(p "arch"), arch) && fits(jget(p "init"), init) && fits(jget(p "tier"), tier) && fits(jget(p "board"), board)
    if (OK[i] && !vparse(F[p "version"], i + 1)) OK[i] = 0
  }
  if (!vparse(inst, 0)) { emit("inst_ok", 0); emit("note", "The installed version (" inst ") is not a Patronus version this updater understands."); exit 0 }
  emit("inst_ok", 1)
  # ---- available tracks (Index::available_tracks)
  av = ""
  split("stable testing daily", TR, " ")
  for (t = 1; t <= 3; t++) {
    collect(TR[t]); b = 0
    for (j = 1; j <= nc; j++) if (b == 0 || vcmp(C[j], b) >= 0) b = C[j]     # max_by keeps the LAST maximum
    if (b == 0) continue
    if (TR[t] == "testing" && !vrc(b)) continue
    if (TR[t] == "daily" && !vdaily(b)) continue
    av = av (av == "" ? "" : ",") TR[t] ":" vcanon(b) ":" jget("$.entries." (b - 1) ".date")
  }
  emit("avail", av)
  # ---- the track really followed (Index::decide + pick_for): the daily-image rule, then the fallback of a track with no build
  asked = track; tnote = ""
  if (origin == "default" && track == "stable" && vdaily(0)) {
    collect("stable"); nr = 0
    for (j = 1; j <= nc; j++) if (nr == 0 || vcmp(C[j], nr) > 0) nr = C[j]
    if (nr == 0 || vcmp(nr, 0) <= 0) {
      collect("daily")
      if (nc > 0) { track = "daily"; if (nr == 0 && pol != "none") pol = "all"; tnote = "This install came from a daily image (" vcanon(0) ") and Stable has no release newer than it yet; following Daily until it has one." }
    }
  }
  collect(track)
  if (nc == 0) {
    split(track == "stable" ? "testing daily" : (track == "testing" ? "daily stable" : "testing stable"), OR, " ")
    for (t = 1; t <= 2; t++) {
      collect(OR[t])
      if (nc > 0) {
        tl = toupper(substr(OR[t], 1, 1)) substr(OR[t], 2); al = toupper(substr(track, 1, 1)) substr(track, 2)
        w = (track == "stable") ? "Stable has no release yet for this machine" : al " has no build for this machine yet"
        tnote = tnote (tnote == "" ? "" : " ") w "; following " tl " until it has one."
        track = OR[t]; if (pol != "none") pol = "all"
        break
      }
    }
  }
  emit("effective_track", track); emit("effective_policy", pol); emit("track_note", tnote)
  # ---- pick (update_policy::pick on the candidates of this track)
  collect(track)
  inst_c = vcanon(0)
  newest = 0
  for (j = 1; j <= nc; j++) if (newest == 0 || vcmp(C[j], newest) > 0) newest = C[j]
  behind = 0; closed = 0; ins = 0; nser = 0; note = ""
  if (newest == 0) { note = "This track offers no version for this machine."; emit("newest", ""); }
  else {
    emit("newest", vcanon(newest))
    if (vcmp(newest, 0) <= 0) {
      behind = (vcmp(newest, 0) < 0)
      note = behind ? "This track's newest version (" vcanon(newest) ") is older than the installed " inst_c "; nothing is changed until the track passes it." : "Up to date."
    } else {
      for (j = 1; j <= nc; j++) {
        v = judge(C[j])
        if (v == "install") { if (ins == 0 || vcmp(C[j], ins) > 0) ins = C[j] }
        else if (v == "newer-series") { if (nser == 0 || vcmp(C[j], nser) > 0) nser = C[j] }
      }
      anyns = 0
      for (j = 1; j <= nc; j++) if (vseries(C[j]) != vseries(0) && vcmp(C[j], 0) > 0) anyns = 1
      ns = F["$.supported_series#"] + 0; listed = 0
      for (j = 0; j < ns; j++) if (F["$.supported_series." j] == vseries(0)) listed = 1
      if (anyns && ns > 0 && !listed) closed = 1
      if (pol == "none") note = "Version " vcanon(newest) " is available. " NONE_WARNING
      else if (ins && nser) note = "Version " vcanon(ins) " will be installed. Version " vcanon(nser) " is a new series and is not installed automatically."
      else if (ins) note = "Version " vcanon(ins) " will be installed."
      else if (nser) {
        note = "Version " vcanon(nser) " is a new series (" vseries(nser) "). It is shown, not installed: the policy is In-series."
        if (closed) note = note " The installed series " vseries(0) " gets no more fixes."
      } else note = "Up to date."
      if (pol == "none") { ins = 0; nser = 0 }
    }
  }
  emit("install", ins ? vcanon(ins) : "")
  emit("newer_series", nser ? vcanon(nser) : "")
  emit("behind", behind); emit("closed", closed); emit("note", note)
  if (ins) {
    # the entry Index::pick_for returns: the first candidate whose canonical version is the one picked
    for (j = 1; j <= nc; j++) if (vcanon(C[j]) == vcanon(ins)) { e = C[j] - 1; break }
    p = "$.entries." e "."
    emit("entry_track", F[p "track"]); emit("entry_version", F[p "version"]); emit("entry_date", F[p "date"])
    emit("entry_image", jget(p "image")); emit("entry_size", jget(p "size")); emit("entry_sha256", jget(p "sha256")); emit("entry_sig", jget(p "sig"))
  }
  exit 0
}

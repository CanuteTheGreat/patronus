# pkg-index.awk: what patronus-pkg needs from a Gentoo binhost `Packages` index (busybox awk, no gawk extensions).
#   awk -v mode=header -f pkg-index.awk Packages          TIMESTAMP=.. CHOST=.. ELIBC=.. ARCH=.. one per line
#   awk -v mode=best -v atom=cat/pn -f pkg-index.awk Packages
#                                                         the newest build of the newest version: ver|build|path|size|sha1|rdepend
#   awk -v mode=cmp -v a=1.2.3-r1 -v b=1.2.4 -f pkg-index.awk /dev/null    -1, 0 or 1 (Gentoo/PMS version order)
#   awk -v mode=valid -v a=VERSION -f pkg-index.awk /dev/null              ok|bad
#   awk -v mode=list -f pkg-index.awk Packages            every cat/pn|version|build, for the page
# The version order is PMS 3.2: dotted numbers, an optional letter, suffixes _alpha < _beta < _pre < _rc < (none) < _p, then -rN.
function vparse(v, o,    m, rest, n, i, p, s, num) {
    o["ok"] = 0
    rest = v
    o["rev"] = 0
    if (match(rest, /-r[0-9]+$/)) { o["rev"] = substr(rest, RSTART + 2) + 0; rest = substr(rest, 1, RSTART - 1) }
    if (!match(rest, /^[0-9]+(\.[0-9]+)*/)) return
    s = substr(rest, 1, RLENGTH); rest = substr(rest, RLENGTH + 1)
    o["n"] = split(s, p, ".")
    for (i = 1; i <= o["n"]; i++) o["c" i] = p[i]
    o["letter"] = ""
    if (match(rest, /^[a-z]/)) { o["letter"] = substr(rest, 1, 1); rest = substr(rest, 2) }
    o["ns"] = 0
    while (rest != "") {
        if (!match(rest, /^_(alpha|beta|pre|rc|p)[0-9]*/)) return
        s = substr(rest, 2, RLENGTH - 1); rest = substr(rest, RLENGTH + 1)
        o["ns"]++
        match(s, /[0-9]*$/)
        num = (RLENGTH > 0) ? substr(s, RSTART) + 0 : 0
        s = (RLENGTH > 0) ? substr(s, 1, RSTART - 1) : s
        o["sk" o["ns"]] = (s == "alpha") ? -4 : (s == "beta") ? -3 : (s == "pre") ? -2 : (s == "rc") ? -1 : 1
        o["sv" o["ns"]] = num
    }
    o["ok"] = 1
}
# PMS: the first component numerically; later ones as strings when either starts with 0 (trailing zeros dropped), else numerically
function ccmp(x, y, first,    xs, ys) {
    if (!first && (x ~ /^0/ || y ~ /^0/)) {
        xs = x ""; ys = y ""; sub(/0+$/, "", xs); sub(/0+$/, "", ys)
        return (xs < ys) ? -1 : (xs > ys) ? 1 : 0
    }
    x += 0; y += 0
    return (x < y) ? -1 : (x > y) ? 1 : 0
}
function vcmp(a, b,    A, B, i, n, r, ka, kb) {
    delete A; delete B
    vparse(a, A); vparse(b, B)
    n = (A["n"] > B["n"]) ? A["n"] : B["n"]
    for (i = 1; i <= n; i++) {
        if (i > A["n"]) return -1
        if (i > B["n"]) return 1
        r = ccmp(A["c" i], B["c" i], i == 1); if (r) return r
    }
    if (A["letter"] != B["letter"]) return (A["letter"] < B["letter"]) ? -1 : 1
    n = (A["ns"] > B["ns"]) ? A["ns"] : B["ns"]
    for (i = 1; i <= n; i++) {
        ka = (i <= A["ns"]) ? A["sk" i] : 0; kb = (i <= B["ns"]) ? B["sk" i] : 0
        if (ka != kb) return (ka < kb) ? -1 : 1
        if (i <= A["ns"] && i <= B["ns"] && A["sv" i] != B["sv" i]) return (A["sv" i] < B["sv" i]) ? -1 : 1
        if (i > A["ns"] || i > B["ns"]) {
            # one side has more suffixes: _p adds, _alpha/_beta/_pre/_rc subtract
            if (i > A["ns"]) return (B["sk" i] > 0) ? -1 : 1
            return (A["sk" i] > 0) ? 1 : -1
        }
    }
    return (A["rev"] < B["rev"]) ? -1 : (A["rev"] > B["rev"]) ? 1 : 0
}
function flush(    ver, ent) {
    if (cpv == "") return
    if (mode == "best" && index(cpv, atom "-") == 1) {
        ver = substr(cpv, length(atom) + 2)
        vparse(ver, T)
        if (T["ok"]) {
            if (best == "" || vcmp(ver, bestver) > 0 || (vcmp(ver, bestver) == 0 && build + 0 > bestbuild + 0)) {
                best = ver "|" build "|" path "|" size "|" sha1 "|" rdep; bestver = ver; bestbuild = build
            }
        }
    }
    if (mode == "list") {
        n = split(cpv, q, "/")
        # cat/pn-ver: the version starts at the first "-<digit>" after the category
        s = substr(cpv, length(q[1]) + 2)
        if (match(s, /-[0-9]/)) print q[1] "/" substr(s, 1, RSTART - 1) "|" substr(s, RSTART + 1) "|" build
    }
    cpv = ""; path = ""; size = ""; sha1 = ""; build = "1"; rdep = ""
}
BEGIN { cpv = ""; build = "1"; inhdr = 1
    if (mode == "cmp") { print vcmp(a, b); exit }
    if (mode == "valid") { vparse(a, T); print (T["ok"] ? "ok" : "bad"); exit }
}
mode == "header" || mode == "best" || mode == "list" {
    if (inhdr) {
        if ($0 == "") { inhdr = 0; next }
        if (mode == "header" && $1 ~ /^(TIMESTAMP|CHOST|ELIBC|ARCH|PROFILE|URI|PACKAGES):$/) { k = $1; sub(/:$/, "", k); v = $0; sub(/^[^ ]+ /, "", v); print k "=" v }
        next
    }
    if ($0 == "") { flush(); next }
    if ($1 == "CPV:") cpv = $2
    else if ($1 == "PATH:") path = $2
    else if ($1 == "SIZE:") size = $2
    else if ($1 == "SHA1:") sha1 = $2
    else if ($1 == "BUILD_ID:") build = $2
    else if ($1 == "RDEPEND:") { rdep = $0; sub(/^RDEPEND: */, "", rdep); gsub(/\|/, " ", rdep) }
}
END { if (mode == "best" || mode == "list") { flush(); if (mode == "best" && best != "") print best } }

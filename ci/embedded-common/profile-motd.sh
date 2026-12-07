# Patronus login message: facts read at this login (installed by patronus-motd; sourced by /etc/profile of login shells).
case $- in *i*) [ -x /usr/libexec/patronus/motd ] && /usr/libexec/patronus/motd motd 2>/dev/null ;; esac

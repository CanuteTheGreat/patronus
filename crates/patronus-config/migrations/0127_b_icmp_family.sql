-- ICMP is two protocols: ICMP (IPv4) and ICMPv6. Until now a rule for "icmp" that named no
-- address family matched IPv4 ICMP only, although the page said "IPv4 + IPv6". From now on a rule
-- without a family means both. Rules made before keep what they did: a stored ICMP rule with no
-- family, no IPv6 address and no alias is pinned to IPv4 (the page shows it and offers the change),
-- so no accept rule gets wider and no drop rule gets stricter by the update.
ALTER TABLE firewall_rules ADD COLUMN icmp_type TEXT;

UPDATE firewall_rules
   SET ip_version = 'ipv4'
 WHERE protocol = 'icmp'
   AND ip_version IS NULL
   AND COALESCE(source, '')      NOT LIKE '%:%' AND COALESCE(source, '')      NOT LIKE '$%'
   AND COALESCE(destination, '') NOT LIKE '%:%' AND COALESCE(destination, '') NOT LIKE '$%';

import runpy

decide = runpy.run_path('gentoo/net-firewall/patronus-wan-fence/files/patronus-wan-observe')['decide']
local, a, b = [bytes([i]) * 6 for i in (2, 4, 6)]
source, vip = bytes([192, 0, 2, 10]), bytes([192, 0, 2, 1])
peers = {'tap1': ('a', a), 'tap2': ('b', b)}


def reply(mac):
    return local + mac + bytes.fromhex('08060001080006040002') + mac + vip + local + source


def owner(*samples):
    return decide(samples, peers, vip, local, source)


first, second = ('tap1', reply(a)), ('tap2', reply(b))
assert owner() == owner(first, second) == owner(('tap2', reply(a))) == 'none'
assert owner(first, first) == 'a' and owner(second) == 'b'
assert owner(('tap1', reply(a)[:40])) == 'none'
print('PASS single, missing, truncated, miswired and duplicate VIP replies')

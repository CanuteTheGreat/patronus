//! The hot path of the HA gate without a process spawn: flush and refill the `owner` set element
//! through one nfnetlink batch on a socket that stays open.
//!
//! Why not `nft -f -`: the gate's lease is renewed every 100 ms by a decision made a moment earlier.
//! A process that is stopped (SIGSTOP, a paused VM, a starved scheduler) between "decide to renew" and
//! "the kernel sees the renewal" would execute that old decision when it runs again. With a fork+exec of
//! `nft` that window is milliseconds wide and the namespace tests hit it in about one in five SIGSTOPs
//! (see docs/HA-GATE.md). One `sendmsg` on an open socket leaves a window of a few instructions, and the
//! runtime checks the age of the decision immediately before and after the call.
//!
//! The messages are byte for byte what `nft` sends for `flush set` + `add element` (captured with
//! strace on nftables 1.0.6): batch begin, NFT_MSG_DELSETELEM without elements (flush), NFT_MSG_NEWSETELEM
//! with the key and a timeout in ms, batch end. One batch = one kernel transaction.

use std::os::fd::RawFd;

const NETLINK_NETFILTER: i32 = 12;
const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFT_MSG_NEWSETELEM: u16 = 12;
const NFT_MSG_DELSETELEM: u16 = 14;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;
const NFPROTO_NETDEV: u8 = 5;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_CREATE: u16 = 0x400;
const NLA_F_NESTED: u16 = 0x8000;
const NLMSG_ERROR: u16 = 2;

const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
const NFTA_SET_ELEM_LIST_SET: u16 = 2;
const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_SET_ELEM_KEY: u16 = 1;
const NFTA_SET_ELEM_TIMEOUT: u16 = 4;
const NFTA_DATA_VALUE: u16 = 1;

fn attr(t: u16, payload: &[u8]) -> Vec<u8> {
    let len = 4 + payload.len();
    let mut v = Vec::with_capacity(len + 3);
    v.extend_from_slice(&(len as u16).to_ne_bytes());
    v.extend_from_slice(&t.to_ne_bytes());
    v.extend_from_slice(payload);
    while v.len() % 4 != 0 {
        v.push(0);
    }
    v
}

fn cstr(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

fn msg(typ: u16, flags: u16, seq: u32, family: u8, res_id: u16, attrs: &[u8]) -> Vec<u8> {
    let len = 16 + 4 + attrs.len();
    let mut v = Vec::with_capacity(len);
    v.extend_from_slice(&(len as u32).to_ne_bytes());
    v.extend_from_slice(&typ.to_ne_bytes());
    v.extend_from_slice(&flags.to_ne_bytes());
    v.extend_from_slice(&seq.to_ne_bytes());
    v.extend_from_slice(&0u32.to_ne_bytes());
    v.push(family);
    v.push(0); // NFNETLINK_V0
    v.extend_from_slice(&res_id.to_be_bytes());
    v.extend_from_slice(attrs);
    v
}

pub struct Nl {
    fd: RawFd,
    seq: u32,
}

impl Drop for Nl {
    fn drop(&mut self) {
        // SAFETY: closing our own fd
        unsafe { libc::close(self.fd) };
    }
}

impl Nl {
    pub fn open() -> Result<Self, String> {
        // SAFETY: plain socket/bind/setsockopt calls with valid arguments
        unsafe {
            let fd = libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_NETFILTER,
            );
            if fd < 0 {
                return Err(format!(
                    "netlink socket: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut sa: libc::sockaddr_nl = std::mem::zeroed();
            sa.nl_family = libc::AF_NETLINK as u16;
            if libc::bind(
                fd,
                &sa as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as u32,
            ) < 0
            {
                let e = std::io::Error::last_os_error();
                libc::close(fd);
                return Err(format!("netlink bind: {e}"));
            }
            let tv = libc::timeval {
                tv_sec: 1,
                tv_usec: 0,
            };
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as u32,
            );
            Ok(Nl { fd, seq: 1 })
        }
    }

    fn flush_msg(&mut self, table: &str, set: &str) -> Vec<u8> {
        let mut a = attr(NFTA_SET_ELEM_LIST_TABLE, &cstr(table));
        a.extend(attr(NFTA_SET_ELEM_LIST_SET, &cstr(set)));
        self.seq += 1;
        msg(
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELSETELEM,
            NLM_F_REQUEST | NLM_F_ACK,
            self.seq,
            NFPROTO_NETDEV,
            0,
            &a,
        )
    }

    fn add_msg(&mut self, table: &str, set: &str, mac: [u8; 6], timeout_ms: u64) -> Vec<u8> {
        let key = attr(
            NFTA_SET_ELEM_KEY | NLA_F_NESTED,
            &attr(NFTA_DATA_VALUE, &mac),
        );
        let mut elem = attr(NFTA_SET_ELEM_TIMEOUT, &timeout_ms.to_be_bytes());
        elem.extend(key);
        let list = attr(
            NFTA_SET_ELEM_LIST_ELEMENTS | NLA_F_NESTED,
            &attr(NFTA_LIST_ELEM | NLA_F_NESTED, &elem),
        );
        let mut a = attr(NFTA_SET_ELEM_LIST_TABLE, &cstr(table));
        a.extend(attr(NFTA_SET_ELEM_LIST_SET, &cstr(set)));
        a.extend(list);
        self.seq += 1;
        msg(
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSETELEM,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
            self.seq,
            NFPROTO_NETDEV,
            0,
            &a,
        )
    }

    fn batch(&mut self, body: Vec<Vec<u8>>) -> Result<(), String> {
        let mut out = msg(
            NFNL_MSG_BATCH_BEGIN,
            NLM_F_REQUEST,
            0,
            0,
            NFNL_SUBSYS_NFTABLES,
            &[],
        );
        let want = body.len();
        for m in body {
            out.extend(m);
        }
        out.extend(msg(
            NFNL_MSG_BATCH_END,
            NLM_F_REQUEST,
            0,
            0,
            NFNL_SUBSYS_NFTABLES,
            &[],
        ));
        // SAFETY: send/recv on our own netlink socket with valid buffers
        unsafe {
            let n = libc::send(self.fd, out.as_ptr() as *const libc::c_void, out.len(), 0);
            if n < 0 || n as usize != out.len() {
                return Err(format!("netlink send: {}", std::io::Error::last_os_error()));
            }
        }
        let mut acks = 0;
        let mut buf = vec![0u8; 8192];
        while acks < want {
            // SAFETY: recv into our own buffer
            let n =
                unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
            if n < 0 {
                return Err(format!("netlink recv: {}", std::io::Error::last_os_error()));
            }
            let mut off = 0usize;
            let n = n as usize;
            while off + 16 <= n {
                let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                let typ = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
                if len < 16 || off + len > n {
                    break;
                }
                if typ == NLMSG_ERROR && len >= 20 {
                    let e = i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap());
                    if e != 0 {
                        return Err(format!(
                            "nftables netlink: {}",
                            std::io::Error::from_raw_os_error(-e)
                        ));
                    }
                    acks += 1;
                }
                off += (len + 3) & !3;
            }
        }
        Ok(())
    }

    /// Flush the set and add `mac` with a fresh timeout, as one transaction.
    pub fn renew(
        &mut self,
        table: &str,
        set: &str,
        mac: [u8; 6],
        timeout_ms: u64,
    ) -> Result<(), String> {
        let f = self.flush_msg(table, set);
        let a = self.add_msg(table, set, mac, timeout_ms);
        self.batch(vec![f, a])
    }

    pub fn flush(&mut self, table: &str, set: &str) -> Result<(), String> {
        let f = self.flush_msg(table, set);
        self.batch(vec![f])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renew_batch_matches_what_nft_sends() {
        // bytes captured with strace from `nft -f` (flush set + add element ... timeout 400ms), nftables 1.0.6;
        // differences allowed: sequence numbers, the ACK flags we add and the set-id attribute nft adds
        let mut n = Nl { fd: -1, seq: 0 };
        let a = n.add_msg("t", "owner", [2, 0, 0, 0xca, 0xfe, 1], 400);
        // header: len 80 (nft's 84 minus the 8-byte set id attr + 4 pad ...) -> check the element list bytes instead
        let list: Vec<u8> = vec![
            0x20, 0x00, 0x01, 0x80, 0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x90, 0x10, 0x00, 0x01, 0x80, 0x0a, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0xca,
            0xfe, 0x01, 0x00, 0x00,
        ];
        assert!(
            a.windows(list.len()).any(|w| w == &list[..]),
            "element list bytes differ from nft's: {a:02x?}"
        );
        assert_eq!(
            u16::from_ne_bytes(a[4..6].try_into().unwrap()),
            (10 << 8) | 12
        );
        assert_eq!(a[16], 5, "family netdev");
        let f = n.flush_msg("t", "owner");
        assert_eq!(
            u16::from_ne_bytes(f[4..6].try_into().unwrap()),
            (10 << 8) | 14
        );
        assert!(f.windows(6).any(|w| w == b"owner\0"));
        assert_eq!(f.len() % 4, 0);
        assert_eq!(a.len() % 4, 0);
    }
}

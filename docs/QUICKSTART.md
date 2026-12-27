# Quickstart: install from the ISO

Patronus is pre-1.0. The daily ISOs are test builds: use a spare machine or a virtual machine, not a network you cannot afford to lose. What works today and what does not: [KNOWN-GAPS.md](KNOWN-GAPS.md).

1. **Download** the server ISO for your CPU (x86_64 or aarch64, OpenRC or systemd) from the Download section of the start page, with its `.sha256` and `.asc` files.
2. **Verify** it: `sha256sum -c <file>.iso.sha256`, and check the signature with the release key shown on the start page (`gpg --verify <file>.iso.asc <file>.iso`).
3. **Boot** it in a VM, or write it to a USB stick with `dd` and boot that. Secure Boot can stay on: on the first boot you enroll our key once (x86_64 and aarch64; see [Secure Boot](SECURE-BOOT.md)). This is tested in virtual machines only, not yet on real hardware. The default entry starts the graphical installer; a text wizard is also offered.
4. **Install**: pick the disk (the install erases it), assign one network interface as WAN and one as LAN, set the administrator password (at least 12 characters) and the notification e-mail, and confirm. Details: [ISO-INSTALL.md](ISO-INSTALL.md).
5. **Reboot** without the install medium. The web UI is on `https://<LAN address>/` (the LAN default is `192.168.1.1`, with a self-signed certificate). Sign in with the system administrator user, not `admin`: see [WEB-LOGIN.md](WEB-LOGIN.md).
6. **First rule**: in the web UI open Firewall, add a rule, save and apply. The LAN keeps an anti-lockout rule for SSH and the web UI; the WAN drops everything inbound.

Installing from the Gentoo overlay or building from source: [GENTOO-INTEGRATION.md](GENTOO-INTEGRATION.md).

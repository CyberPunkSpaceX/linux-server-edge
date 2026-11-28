# Roadmap

Done in PR 1: TOTP two-factor sign-in, one-use expiring install commands, unattended security
updates on boxes, remove-server revokes peer + Salt key, per-server routes and firewall with rollback.

1. **PR 2: Console.** Done: web SSH and serial console (SSH + picocom on the box, so no ser2net listener),
   xterm.js terminal with port/baud picker, session audit log with output.
2. **PR 3: Desktop.** Done: optional XFCE + xrdp + Firefox per box, RDP in the browser via guacd behind portal
   auth, clipboard both ways, Ctrl-Alt-Del, full screen, sessions in the same audit log.
3. **PR 4: Security.** Box hardening (SSH only over WireGuard, fail2ban, auditd); short-lived SSH
   certificates signed by the master; one-click kill switch (peer, keys, tokens, SSH certs); new boxes
   stay pending until an admin approves them.
4. **PR 5: Health and alerts.** Dashboard (tunnel, last handshake, CPU, disk, temperature, WAN/Starlink
   latency graph); offline alerts by SMTP or ntfy.
5. **PR 6: Links and power.** Cellular/LTE fallback route; Wake-on-LAN; smart PDU power-cycle.
6. **PR 7: Integrations.** Scheduled switch config backups over the console to /mnt/gluster/backups;
   NetBox auto-sync of boxes.

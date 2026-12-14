# Linux Server Edge

Out-of-band access to Ubuntu boxes, from one portal. Every box you manage phones
home to a hub on the Docker Swarm over WireGuard, and Salt keeps its routes and
firewall the way you set them in the portal. When a site's internet VPN, firewall
or switch dies, the little Ubuntu box there is still on the line.

## What it does

- **One-command install.** Add a server, get `curl -fsSL https://<portal>/agent/install/<token> | sudo bash`.
  The script updates the box, installs WireGuard, nftables and salt-minion, makes the box's own keys
  (private keys never leave it), registers and brings the tunnel up.
- **Install commands expire.** Each one works once, and only for the time you pick (15 minutes to 24 hours).
  You can cancel it early. Only a hash is stored. A stolen copy can't enroll a rogue device.
- **Per server, in the portal:**
  - default route: the box's own gateway, through the master (hub NATs it), or through a pfSense the hub forwards to;
  - static routes for public IPs that must always use the box's own gateway (remote-access tools, your office);
  - firewall: open, or only the destinations you list (`10.20.0.0/16`, `8.8.8.8 udp 53`, `203.0.113.7 tcp 22,443`);
  - site networks: LANs behind the box that admins can reach through the tunnel.
- **Console in the browser.** SSH to the box, or a USB serial console (any `/dev/ttyUSB*`, `/dev/ttyACM*` or
  `/dev/serial/by-id/*`, baud picked per session), over the tunnel. Every session is logged: who, when,
  from where, and the output, on the server's Session log page (client Admins and Super Admins).
- **Desktop in the browser (optional, per server).** XFCE + Firefox on the box over RDP, drawn in the
  browser through the portal (guacd on the hub, no second login, password never leaves the portal).
  For when you need a GUI web browser on the remote LAN, like a Starlink dish page.
- **Can't strand a box.** After every change the box checks it can still reach the hub; if not, it rolls itself back.
- **Same sign-in as Switch Config Builder:** users, Super Admin / Admin / Configurator / Read-only, clients and the
  "Which client?" picker, TOTP 2FA, API tokens, lockout.
- **Clients page and device map:** after sign-in you pick or create a client, which opens its map: the hub, the
  client's servers on their tunnels (green when online), plus firewalls, switches and other devices you add by hand,
  with cables. Drag to lay it out, like Switch Config Builder's Global map. A sample client shows the idea.

  ![Sample Co device map](docs/screenshots/map-sample.png)

- **Clients are walled off.** Each client gets its own tunnel /24 and boxes can't talk to each other through the hub.

More screenshots, step by step: [INSTALL.md](INSTALL.md).

## How it fits together

| Service | Runs as | Job |
|---|---|---|
| `portal` | unprivileged, host network, port 8089 | web UI, enrollment, writes the desired state |
| `hub` | host network + NET_ADMIN | `wg0`, peers, routes, nftables, NAT |
| `salt` | host network | Salt master; accepts only the keys the portal lists; pushes changes |
| `guacd` | host network, 127.0.0.1:4822 only | Apache Guacamole's RDP engine for in-browser desktops |
| `backup` | root, bind mount | nightly DB + hub key to `/mnt/gluster/backups/linux-server-edge` |

The portal never touches the network; it writes `state.json`, pillar files and the minion list to the
shared volume, and the hub and Salt containers apply them.

Address plan: tunnel `10.250.0.0/16`, hub `10.250.0.1`, client N gets `10.250.N.0/24`.

Install and deploy: see [INSTALL.md](INSTALL.md).

## Develop

```
pip install -e '.[dev,web]'
pytest -q
```

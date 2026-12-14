# Installing Linux Server Edge

The homelab version: Swarm managers CP-DOCKER-SWARM-01/02/03, hub pinned to
**CP-DOCKER-SWARM-01 (10.40.45.200)**. Swap the names for your own if they differ.

## 1. Prepare the hub node (once, on SWARM-01)

```
docker version --format '{{.Server.Version}}'     # must be 20.10 or newer (cap_add in stacks)
sudo modprobe wireguard && echo wireguard | sudo tee /etc/modules-load.d/wireguard.conf
cat /proc/sys/net/ipv4/ip_forward                 # must print 1 (Docker normally sets it)
sudo mkdir -p /mnt/gluster/backups/linux-server-edge
```

If the node runs UFW (SWARM-01 does), open the host-network ports. Docker's published ports skip UFW,
but LSE runs on the host network, so without these NPM gets a 504 and boxes can't reach WireGuard:

```
sudo ufw allow from 10.40.45.201 to any port 8089 proto tcp comment 'LSE portal via NPM'
sudo ufw allow from 10.40.45.202 to any port 8089 proto tcp comment 'LSE portal via NPM'
sudo ufw allow 51821/udp comment 'LSE WireGuard hub'
```

## 2. FortiGate: let boxes reach the hub

1. Sign in to the FortiGate (https://10.40.45.1:444).
2. **Policy & Objects > Virtual IPs > Create New > Virtual IP.**
   - Name `lse-wireguard`, Interface: your WAN, External IP `0.0.0.0`, Mapped IP `10.40.45.200`.
   - Turn on **Port Forwarding**, Protocol **UDP**, External port `51821`, Map to port `51821`. **OK.**
3. **Policy & Objects > Firewall Policy > Create New**: Incoming WAN, Outgoing your LAN, Source `all`,
   Destination `lse-wireguard`, Service `ALL_UDP` (or a custom UDP/51821 service), Action **ACCEPT**, NAT **off**. **OK.**
4. DNS: add an A record `wg.cyberpunkx.ca` pointing at your public IP.

Optional, to reach boxes and site networks straight from the LAN (the hub NATs admin traffic,
so the boxes see 10.250.0.1): **Network > Static Routes > Create New**, Destination `10.250.0.0/16`,
Gateway `10.40.45.200`, Interface your LAN.

**Default route via pfSense**, picked per server:

- *pfSense in the homelab*: give the server the pfSense's LAN address in the portal, and on the
  pfSense add a static route `10.250.0.0/16` via `10.40.45.200` so replies find their way back.
- *pfSense at the site*: the box gets its own WireGuard tunnel (`lse1`) straight to that pfSense.
  On the pfSense: **VPN > WireGuard > Tunnels > Add Tunnel** (listen port, e.g. 51822), then
  **Peers > Add Peer** with the server's public key from the portal and Allowed IPs = the box's
  tunnel address as a /32. Assign the tunnel as an interface, allow it in the firewall, add an
  outbound NAT rule. In the portal enter the pfSense endpoint, its tunnel public key and the box's
  address (e.g. `10.99.0.2/24`). The management tunnel to the hub stays up either way.

## 3. Deploy the stack

Portainer: **Stacks > Add stack**, name `lse`, paste `deploy/lse-stack.yml`, and add these
environment variables:

| Name | Value |
|---|---|
| `LSE_NODE` | `CP-DOCKER-SWARM-01` |
| `LSE_PUBLIC_URL` | `https://servers.cyberpunkx.ca` |
| `LSE_WG_ENDPOINT` | `wg.cyberpunkx.ca:51821` |
| `LSE_WG_PORT` | `51821` (NetBird already has 51820 on SWARM-01) |

Or on SWARM-01:

```
LSE_NODE=CP-DOCKER-SWARM-01 docker stack deploy -c deploy/lse-stack.yml --with-registry-auth lse
```

## 4. First sign-in

Open http://10.40.45.200:8089, sign in as **admin / admin**, choose a new password, set up
two-factor sign-in (required for Super Admins). Check **Hub**: the hub public key should show.

![Sign-in page](docs/screenshots/login.png)

*The sign-in page.*

After sign-in you land on **Clients**. Click a card to open that client's map, or create a client in the dashed card.

![Clients page](docs/screenshots/clients.png)

*The Clients page.*

## 5. NPM proxy host

NPM admin (:81) > **Hosts > Proxy Hosts > Add Proxy Host**: Domain `servers.cyberpunkx.ca`,
Scheme `http`, Forward `10.40.45.200` (the hub node: the portal runs on its host network, so the VIP's routing mesh doesn't carry it), Port `8089`, **Websockets Support** on (the web terminal needs it), **Block Common Exploits** on, **SSL** tab:
request a certificate, **Force SSL** on. Save.

## 6. Add your first box

Portal > pick the client > **Servers > Add server** > pick how long the command stays valid >
copy the command > paste it on the box. Done when it says *Welcome to the hive*.

![Install command after Add server](docs/screenshots/add-server.png)

*Right after Add server. The command works once and only for the time you picked, and it's never shown again (the token is blanked out here).*

## 7. Find your way around the portal

**Device map.** Each client's map shows the hub on top, its servers on their WireGuard tunnels, and the
firewalls, switches and other devices you draw in, joined by cables. Drag boxes to lay it out; the layout
is saved for everyone.

![Sample Co device map](docs/screenshots/map-sample.png)

*The Sample Co map (made-up demo data).*

![Server states on the map](docs/screenshots/map-states.png)

*Reading a server box: red border = offline, dashed grey = waiting for install, green = online.*

**Server settings.** Open a server for its default route, static routes, firewall and site networks.
Click **Save and apply**; if the box can't reach the hub afterwards it rolls back within a minute.

![Routing and firewall settings](docs/screenshots/settings.png)

*Routing and firewall on a server page.*

**Console.** On an enrolled server click **Console**, then **SSH to the box**, or pick a serial port and
click **Open console**. The terminal opens in the black area. Every session is logged.

![Console page](docs/screenshots/console.png)

*The Console page. This example box is offline, so it says it can't reach it over SSH.*

## Backups and restore

The `backup` service writes `lse-<date>.db` and `hub-<date>.tar` to
`/mnt/gluster/backups/linux-server-edge` at 02:30 (container `TZ`, default UTC), keeping 14.
Restore: stop the stack, copy the `.db` into the `lse_data` volume as `lse.db`, untar the hub
tar into the `lse_hub` volume, start the stack. Without the hub key every box has to re-enroll.

## Good to know

- Docker sets the FORWARD policy to drop; the hub adds `DOCKER-USER` accept rules for `wg0`
  and does the real filtering in its own nftables table `inet lse_hub`.
- Salt ports 4505/4506 are dropped from anywhere except `wg0` and loopback.
- Remote desktop: turn it on from the server page. Salt installs XFCE, xrdp and Firefox (from
  packages.mozilla.org, not the snap), about 1 GB, so the first time takes 5 to 15 minutes. xrdp listens
  on the box's tunnel address only. If the box's firewall is in allow-list mode, add the Ubuntu mirrors and
  `packages.mozilla.org` (tcp 80,443) first, or the install can't download anything.
  The `guacd` service in the stack must be running; the portal says so if it isn't.
- On a box: `sudo lse-agent status`, `sudo lse-net show`, `sudo lse-agent uninstall`.

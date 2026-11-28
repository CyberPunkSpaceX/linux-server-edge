# Linux Server Edge: what every enrolled box gets.
# The settings come from the pillar the portal writes (pillar key "lse").
{% if pillar.get('lse') %}
lse-packages:
  pkg.installed:
    - pkgs: [nftables, wireguard-tools, iproute2, iputils-ping, python3, openssh-server, picocom]

/usr/local/sbin/lse-net:
  file.managed:
    - source: salt://lse/files/lse-net
    - mode: '0755'

/etc/systemd/system/lse-net.service:
  file.managed:
    - source: salt://lse/files/lse-net.service
    - mode: '0644'

lse-net-enabled:
  service.enabled:
    - name: lse-net
    - require:
      - file: /etc/systemd/system/lse-net.service

/etc/lse/net.json:
  file.serialize:
    - dataset_pillar: lse
    - serializer: json
    - mode: '0600'
    - makedirs: True

# Applies routes and firewall, then checks the hub still answers. If it doesn't,
# lse-net puts the last good settings back by itself (like Junos "commit confirmed").
lse-net-apply:
  cmd.run:
    - name: /usr/local/sbin/lse-net apply
    - onchanges:
      - file: /etc/lse/net.json
      - file: /usr/local/sbin/lse-net
    - require:
      - pkg: lse-packages
# Web terminal and serial console: the portal signs in as "lse", and only from the hub's tunnel address.
{% set ssh = pillar['lse'].get('ssh', {}) %}
{% if ssh.get('portal_key') %}
lse-user:
  user.present:
    - name: {{ ssh.user }}
    - shell: /bin/bash
    - createhome: True
    - groups: [dialout]
    - remove_groups: False

/home/{{ ssh.user }}/.ssh/authorized_keys:
  file.managed:
    - contents: 'from="{{ ssh['from'] }}",no-agent-forwarding,no-X11-forwarding {{ ssh.portal_key }}'
    - user: {{ ssh.user }}
    - group: {{ ssh.user }}
    - mode: '0600'
    - makedirs: True
    - dir_mode: '0700'
    - require:
      - user: lse-user

# Admins in the web terminal can become root, the way they would on the box's own console.
/etc/sudoers.d/lse:
  file.managed:
    - contents: '{{ ssh.user }} ALL=(ALL) NOPASSWD:ALL'
    - mode: '0440'
    - check_cmd: /usr/sbin/visudo -cf

lse-sshd:
  service.running:
    - name: ssh
    - enable: True
    - require:
      - pkg: lse-packages
{% endif %}
{% endif %}

# Remote desktop (optional, per server): XFCE + Firefox over xrdp, reachable only on the tunnel address.
# The portal's guacd is the only RDP client; the password lives in the portal and in this pillar only.
{% if pillar.get('lse') %}
{% set desk = pillar.get('lse_desktop', {}) %}
{% if desk.get('enabled') %}
lse-desktop-packages:
  pkg.installed:
    - pkgs: [xfce4, xfce4-terminal, xorgxrdp, xrdp, dbus-x11, fonts-dejavu, curl, gnupg]
    - install_recommends: False

# Firefox from Mozilla's own apt repo: Ubuntu's "firefox" package is a snap, and snaps misbehave in xrdp sessions.
lse-mozilla-key:
  cmd.run:
    - name: >-
        install -d -m 0755 /etc/apt/keyrings &&
        curl -fsSL https://packages.mozilla.org/apt/repo-signing-key.gpg -o /tmp/lse-mozilla.asc &&
        gpg -n -q --import --import-options import-show /tmp/lse-mozilla.asc | grep -q 35BAA0B33E9EB396F59CA838C0BA5CE6DC6315A3 &&
        mv /tmp/lse-mozilla.asc /etc/apt/keyrings/packages.mozilla.org.asc
    - creates: /etc/apt/keyrings/packages.mozilla.org.asc
    - require:
      - pkg: lse-desktop-packages

/etc/apt/preferences.d/lse-mozilla:
  file.managed:
    - contents: |
        Package: *
        Pin: origin packages.mozilla.org
        Pin-Priority: 1000

lse-mozilla-repo:
  pkgrepo.managed:
    - name: deb [signed-by=/etc/apt/keyrings/packages.mozilla.org.asc] https://packages.mozilla.org/apt mozilla main
    - file: /etc/apt/sources.list.d/mozilla.list
    - refresh: True
    - require:
      - cmd: lse-mozilla-key
      - file: /etc/apt/preferences.d/lse-mozilla

lse-firefox:
  pkg.installed:
    - name: firefox
    - refresh: True
    - require:
      - pkgrepo: lse-mozilla-repo

lse-desktop-user:
  user.present:
    - name: {{ desk.user }}
    - shell: /bin/bash
    - createhome: True
    - password: {{ desk.password | tojson }}
    - hash_password: True
    - enforce_password: True

/home/{{ desk.user }}/.xsession:
  file.managed:
    - contents: 'exec startxfce4'
    - user: {{ desk.user }}
    - group: {{ desk.user }}
    - mode: '0644'
    - require:
      - user: lse-desktop-user

lse-desktop-unlock:
  cmd.run:
    - name: usermod -U {{ desk.user }}
    - onlyif: passwd -S {{ desk.user }} | grep -q ' L '
    - require:
      - user: lse-desktop-user

# Listen on the tunnel address only, never on the box's LAN or WAN.
lse-xrdp-port:
  file.replace:
    - name: /etc/xrdp/xrdp.ini
    - pattern: '^port=.*$'
    - repl: 'port=tcp://{{ desk.bind }}:{{ desk.port }}'
    - count: 1
    - require:
      - pkg: lse-desktop-packages

lse-xrdp-ssl-cert:
  group.present:
    - name: ssl-cert
    - addusers: [xrdp]
    - require:
      - pkg: lse-desktop-packages

# No "authentication required to create a color managed device" pop-ups in RDP sessions.
/etc/polkit-1/localauthority/50-local.d/45-lse-colord.pkla:
  file.managed:
    - makedirs: True
    - contents: |
        [Allow colord for remote desktop users]
        Identity=unix-user:{{ desk.user }}
        Action=org.freedesktop.color-manager.create-device;org.freedesktop.color-manager.create-profile;org.freedesktop.color-manager.delete-device;org.freedesktop.color-manager.delete-profile;org.freedesktop.color-manager.modify-device;org.freedesktop.color-manager.modify-profile
        ResultAny=no
        ResultInactive=no
        ResultActive=yes

lse-xrdp:
  service.running:
    - name: xrdp
    - enable: True
    - watch:
      - file: lse-xrdp-port
      - group: lse-xrdp-ssl-cert
    - require:
      - pkg: lse-firefox
{% else %}
# Off: stop xrdp and lock the desktop user. The packages stay, so turning it back on is quick.
lse-xrdp-off:
  service.dead:
    - name: xrdp
    - enable: False
    - onlyif: test -e /lib/systemd/system/xrdp.service

lse-desktop-lock:
  cmd.run:
    - name: usermod -L {{ desk.get('user', 'lse-desktop') }} && pkill -u {{ desk.get('user', 'lse-desktop') }} || true
    - onlyif: id {{ desk.get('user', 'lse-desktop') }} && ! passwd -S {{ desk.get('user', 'lse-desktop') }} | grep -q ' L '
{% endif %}
{% endif %}

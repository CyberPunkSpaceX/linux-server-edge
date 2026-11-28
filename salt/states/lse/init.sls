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

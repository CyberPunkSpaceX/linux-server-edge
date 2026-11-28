# Linux Server Edge: what every enrolled box gets.
# The settings come from the pillar the portal writes (pillar key "lse").
{% if pillar.get('lse') %}
lse-packages:
  pkg.installed:
    - pkgs: [nftables, wireguard-tools, iproute2, iputils-ping, python3]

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
{% endif %}

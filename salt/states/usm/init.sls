# Ubuntu Server Manager: what every enrolled box gets.
# The settings come from the pillar the portal writes (pillar key "usm").
{% if pillar.get('usm') %}
usm-packages:
  pkg.installed:
    - pkgs: [nftables, wireguard-tools, iproute2, iputils-ping, python3]

/usr/local/sbin/usm-net:
  file.managed:
    - source: salt://usm/files/usm-net
    - mode: '0755'

/etc/systemd/system/usm-net.service:
  file.managed:
    - source: salt://usm/files/usm-net.service
    - mode: '0644'

usm-net-enabled:
  service.enabled:
    - name: usm-net
    - require:
      - file: /etc/systemd/system/usm-net.service

/etc/usm/net.json:
  file.serialize:
    - dataset_pillar: usm
    - serializer: json
    - mode: '0600'
    - makedirs: True

# Applies routes and firewall, then checks the hub still answers. If it doesn't,
# usm-net puts the last good settings back by itself (like Junos "commit confirmed").
usm-net-apply:
  cmd.run:
    - name: /usr/local/sbin/usm-net apply
    - onchanges:
      - file: /etc/usm/net.json
      - file: /usr/local/sbin/usm-net
    - require:
      - pkg: usm-packages
{% endif %}

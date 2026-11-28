# syntax=docker/dockerfile:1
# Salt master for Ubuntu Server Manager. Host network (it must listen on the
# tunnel address); the hub's nftables rules keep 4505/4506 tunnel-only.
FROM debian:bookworm-slim
ARG SALT_VERSION=3007
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates python3 \
 && install -d -m 755 /etc/apt/keyrings \
 && curl -fsSL https://packages.broadcom.com/artifactory/api/security/keypair/SaltProjectKey/public \
      -o /etc/apt/keyrings/salt-archive-keyring.pgp \
 && curl -fsSL https://github.com/saltstack/salt-install-guide/releases/latest/download/salt.sources \
      -o /etc/apt/sources.list.d/salt.sources \
 && printf 'Package: salt-*\nPin: version %s.*\nPin-Priority: 1001\n' "$SALT_VERSION" > /etc/apt/preferences.d/salt-pin-1001 \
 && apt-get update && apt-get install -y --no-install-recommends salt-master \
 && rm -rf /var/lib/apt/lists/*
LABEL org.opencontainers.image.source="https://github.com/CyberPunkSpaceX/ubuntu-server-manager" \
      org.opencontainers.image.description="Ubuntu Server Manager: Salt master"
COPY master.d/ /etc/salt/master.d/
COPY states/ /srv/salt/
COPY saltloop.py /usr/local/bin/saltloop.py
VOLUME ["/etc/salt/pki"]
CMD ["python3", "/usr/local/bin/saltloop.py"]

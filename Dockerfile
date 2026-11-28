# syntax=docker/dockerfile:1
# One image, two jobs: the web portal (default command) and the WireGuard hub
# (command usm-hubd, host network + NET_ADMIN). See deploy/usm-stack.yml.
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip wheel --no-cache-dir --wheel-dir /wheels '.[web]'

FROM python:3.12-slim
LABEL org.opencontainers.image.source="https://github.com/CyberPunkSpaceX/ubuntu-server-manager" \
      org.opencontainers.image.description="Ubuntu Server Manager: portal and WireGuard hub"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Tools for the hub. The portal never runs them; it runs as an unprivileged user.
RUN apt-get update && apt-get install -y --no-install-recommends wireguard-tools nftables iptables iproute2 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --no-create-home usm \
 && mkdir -p /data && chown usm /data
ENV USM_DATA_DIR=/data HOME=/tmp
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels
USER usm
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz').status==200 else 1)"
# Access logs are off on purpose: install links carry enrollment tokens.
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "--timeout", "120", "--preload", "usm.web:create_app()"]

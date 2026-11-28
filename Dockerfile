# syntax=docker/dockerfile:1
# One image, two jobs: the web portal (default command) and the WireGuard hub
# (command lse-hubd, host network + NET_ADMIN). See deploy/lse-stack.yml.
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip wheel --no-cache-dir --wheel-dir /wheels '.[web]'

FROM python:3.12-slim
LABEL org.opencontainers.image.source="https://github.com/CyberPunkSpaceX/linux-server-edge" \
      org.opencontainers.image.description="Linux Server Edge: portal and WireGuard hub"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Tools for the hub. The portal never runs them; it runs as an unprivileged user.
RUN apt-get update && apt-get install -y --no-install-recommends wireguard-tools nftables iptables iproute2 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --no-create-home lse \
 && mkdir -p /data && chown lse /data
ENV LSE_DATA_DIR=/data HOME=/tmp
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels
USER lse
ENV LSE_PORT=8080
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import os,urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('LSE_PORT','8080')).status==200 else 1)"
# Access logs are off on purpose: install links carry enrollment tokens.
# Threads, because each open web terminal holds one for as long as it is open.
CMD ["sh", "-c", "exec gunicorn --bind 0.0.0.0:${LSE_PORT} --workers 2 --worker-class gthread --threads 32 --timeout 120 --preload 'lse.web:create_app()'"]

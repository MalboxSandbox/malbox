# malbox-gateway with the tools it drives: FakeNet-NG, WireGuard, tun2socks, Tor.
# Build from the repository root:
#   docker build -f deploy/gateway/Dockerfile -t malbox-gateway .
# Not part of the Nix images: FakeNet-NG needs Python packages nixpkgs does not
# carry (NetfilterQueue) or has only in versions it cannot use (pyOpenSSL).

FROM docker.io/library/rust:1.95-bookworm AS gateway
RUN apt-get update \
 && apt-get install -y --no-install-recommends protobuf-compiler \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY back-end/ .
RUN cargo build --release --locked --target x86_64-unknown-linux-gnu -p malbox-gateway \
 && cp target/x86_64-unknown-linux-gnu/release/malbox-gateway /malbox-gateway

FROM docker.io/library/python:3.11-slim-bookworm AS fakenet
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc git libc6-dev libnetfilter-queue-dev \
 && rm -rf /var/lib/apt/lists/*
# pyOpenSSL is pinned: FakeNet-NG uses X509Extension, which newer versions drop.
RUN python -m venv /opt/fakenet \
 && /opt/fakenet/bin/pip install --no-cache-dir setuptools==75.8.0 wheel==0.45.1 \
 && /opt/fakenet/bin/pip install --no-cache-dir \
      pyOpenSSL==24.2.1 cryptography==43.0.3 pyftpdlib==1.5.10 dpkt==1.9.8 \
      dnslib==0.9.26 netifaces==0.11.0 jinja2==3.1.6 NetfilterQueue==1.1.0
# v3.5
RUN /opt/fakenet/bin/pip install --no-cache-dir --no-deps \
      git+https://github.com/mandiant/flare-fakenet-ng@82c01b00f8da2f29fc4ae77c6f5546bb26dd8904
COPY deploy/gateway/fakenet-proxy-tls.patch /tmp/
RUN cd /opt/fakenet/lib/python3.11/site-packages && git apply -v /tmp/fakenet-proxy-tls.patch

FROM docker.io/library/python:3.11-slim-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl iproute2 iptables libnetfilter-queue1 nftables tcpdump tor \
      unzip util-linux wireguard-tools \
 && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/tun2socks.zip \
      https://github.com/xjasonlyu/tun2socks/releases/download/v2.7.0/tun2socks-linux-amd64.zip \
 && echo "a612baa287a3b6de6221f74fd02b442a50888508227ecf51e1288a5ccbb77381  /tmp/tun2socks.zip" \
      | sha256sum -c - \
 && unzip -q /tmp/tun2socks.zip -d /tmp/tun2socks \
 && install -m 0755 /tmp/tun2socks/tun2socks-linux-amd64 /usr/local/bin/tun2socks \
 && rm -rf /tmp/tun2socks /tmp/tun2socks.zip
COPY --from=fakenet /opt/fakenet /opt/fakenet
RUN ln -s /opt/fakenet/bin/fakenet /usr/local/bin/fakenet
COPY --from=gateway /malbox-gateway /usr/local/bin/malbox-gateway
COPY back-end/bin/malbox-gateway/backends/ /usr/share/malbox-gateway/backends/
ENTRYPOINT ["malbox-gateway"]
CMD ["serve"]

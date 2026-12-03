FROM python:3.15-alpine@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd

COPY requirements.txt /app/requirements.txt
RUN apk upgrade --no-cache \
    && python -m pip install --no-cache-dir --require-hashes --only-binary=:all: --requirement /app/requirements.txt \
    && python -m pip check \
    && python -m pip uninstall --yes pip setuptools urllib3 \
    && python -c 'import RNS, cffi, cryptography, msgpack, serial; import importlib.util; assert importlib.util.find_spec("urllib3") is None' \
    && addgroup -S -g 10002 noctweave \
    && adduser -S -D -u 10002 -G noctweave -h /home/noctweave noctweave \
    && mkdir -p /app /config /data /usr/share/doc/noctweave-reticulum-bridge \
    && chown -R noctweave:noctweave /config /data

# Alpine aports f8081b25590214e2695a4faa77c7892bd902a4e8 supplies the patched library.
# Verify the single package with the stable image's Alpine keys and keep its repositories unchanged.
RUN set -eu; \
    arch="$(apk --print-arch)"; \
    case "$arch" in \
        aarch64) sqlite_sha256=e92861972b07c848fbf7e2e5ed20ca872c00f3a87550d01a5f7820d4d02df526 ;; \
        x86_64) sqlite_sha256=5dfd76936e795efd988d6bad4949b8d20c410d6dc9dd256da884111f668f3915 ;; \
        *) echo "No verified SQLite package for Alpine architecture $arch" >&2; exit 1 ;; \
    esac; \
    sqlite_apk=/tmp/sqlite-libs-3.54.1-r0.apk; \
    wget -O "$sqlite_apk" "https://dl-cdn.alpinelinux.org/alpine/edge/main/$arch/sqlite-libs-3.54.1-r0.apk"; \
    echo "$sqlite_sha256  $sqlite_apk" | sha256sum -c; \
    apk verify "$sqlite_apk"; \
    apk add --no-cache --no-network "$sqlite_apk"; \
    rm "$sqlite_apk"; \
    apk info -e 'sqlite-libs=3.54.1-r0'

COPY noctweave_reticulum_bridge.py /app/noctweave_reticulum_bridge.py
COPY RETICULUM_LICENSE_NOTICE.md /usr/share/doc/noctweave-reticulum-bridge/RETICULUM_LICENSE_NOTICE.md
WORKDIR /app
RUN python -c 'import noctweave_reticulum_bridge'

USER noctweave:noctweave
VOLUME ["/config", "/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9341/bridge/health', timeout=2).read(1024)"]
ENTRYPOINT ["python", "/app/noctweave_reticulum_bridge.py"]

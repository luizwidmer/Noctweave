#!/usr/bin/env python3
"""Verify post-quantum TLS 1.3 on a disposable OpenSSL or final Caddy listener."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time


HOST = "relay.example.test"
CADDY_HOST = "relay.example.com"
GROUP = "MLKEM1024"
CIPHER = "TLS_AES_256_GCM_SHA384"
SIGNATURE = "mldsa87"


def issue_chain(openssl, directory, label, host=HOST, root_algorithm="ML-DSA-87"):
    root_cert = f"{label}-root.pem"
    root_key = f"{label}-root.key"
    leaf_cert = f"{label}-relay.pem"
    leaf_key = f"{label}-relay.key"
    leaf_request = f"{label}-relay.csr"
    commands = [
        ["req", "-new", "-x509", "-newkey", root_algorithm, "-noenc",
         "-subj", f"/CN=Noctweave {label} test root", "-days", "1",
         "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign",
         "-keyout", root_key, "-out", root_cert],
        ["req", "-new", "-newkey", "ML-DSA-87", "-noenc", "-subj", f"/CN={host}",
         "-addext", f"subjectAltName=DNS:{host}",
         "-addext", "basicConstraints=critical,CA:FALSE",
         "-addext", "keyUsage=critical,digitalSignature",
         "-addext", "extendedKeyUsage=serverAuth",
         "-keyout", leaf_key, "-out", leaf_request],
        ["x509", "-req", "-in", leaf_request, "-CA", root_cert, "-CAkey", root_key,
         "-set_serial", "1", "-copy_extensions", "copy", "-days", "1", "-out", leaf_cert],
    ]
    for command in commands:
        result = subprocess.run([openssl, *command], cwd=directory, capture_output=True, text=True, timeout=10)
        if result.returncode:
            raise RuntimeError(result.stderr.strip())
    return root_cert, leaf_cert, leaf_key


@contextmanager
def run_server(openssl, directory, cert, key):
    log_path = directory / "server.log"
    with log_path.open("w") as log:
        server = subprocess.Popen(
            [openssl, "s_server", "-accept", "127.0.0.1:0", "-cert", cert, "-key", key,
             "-tls1_3", "-groups", GROUP, "-ciphersuites", CIPHER, "-sigalgs", SIGNATURE,
             "-no_cache", "-num_tickets", "0", "-www"],
            cwd=directory, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
        )
        try:
            deadline = time.monotonic() + 5
            while True:
                output = log_path.read_text()
                address = re.search(r"^ACCEPT (127\.0\.0\.1:\d+)$", output, re.MULTILINE)
                if address:
                    break
                if server.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f"OpenSSL server could not start\n{output}")
                time.sleep(0.02)
            yield address.group(1)
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()


def check_connection(openssl, directory, address, roots, *, group=GROUP, cipher=CIPHER,
                     signature=SIGNATURE, version="-tls1_3", host=HOST, sni=HOST,
                     offered_groups=None, offered_ciphers=None, rejection=None):
    arguments = [
        openssl, "s_client", "-connect", address, "-brief", version, "-groups", offered_groups or group,
        "-verify_hostname", host, "-verify_return_error",
        "-CAfile", roots, "-no-CApath", "-no-CAstore", "-ciphersuites", offered_ciphers or cipher,
    ]
    arguments.extend(["-servername", sni] if sni is not None else ["-noservername"])
    if version == "-tls1_3":
        arguments.extend(["-sigalgs", signature])
    result = subprocess.run(arguments, cwd=directory, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
    output = result.stdout + result.stderr
    if rejection is not None:
        if result.returncode == 0 or rejection not in output.lower():
            raise RuntimeError(f"Expected TLS rejection for {rejection}\n{output}")
        return
    fields = dict(line.split(": ", 1) for line in output.splitlines() if ": " in line)
    expected = {"Protocol version": "TLSv1.3", "Ciphersuite": cipher, "Verification": "OK"}
    # OpenSSL describes classical ECDHE under Peer Temp Key.
    temp_key_group = fields.get("Peer Temp Key", "").partition(",")[0]
    negotiated_group = fields.get("Negotiated TLS1.3 group", temp_key_group)
    peer_signature = fields.get("Signature type", "").lower().replace("-", "")
    if (result.returncode or negotiated_group.casefold() != group.casefold() or peer_signature != signature
            or any(fields.get(k) != v for k, v in expected.items())):
        raise RuntimeError(f"Expected TLS 1.3 with {group} and {signature} authentication\n{output}")


def docker_command(*arguments):
    result = subprocess.run(["docker", *arguments], capture_output=True, text=True, timeout=25)
    if result.returncode:
        raise RuntimeError(f"Docker {arguments[0]} failed\n{result.stderr.strip()}")
    return result.stdout.strip()


@contextmanager
def run_caddy(image, platform, directory):
    cid_file = directory.parent / "caddy.cid"
    try:
        container = docker_command(
            "run", "--detach", "--cidfile", str(cid_file), "--pull", "never",
            "--platform", platform, "--no-healthcheck", "--publish", "127.0.0.1::443/tcp",
            "--entrypoint", "/usr/bin/caddy",
            "--mount", f"type=bind,src={directory.resolve()},dst=/audit,readonly",
            image, "run", "--config", "/audit/caddy.json",
        )
        address = docker_command("port", container, "443/tcp")
        if not re.fullmatch(r"127\.0\.0\.1:[0-9]+", address):
            raise RuntimeError(f"Unexpected Caddy probe address: {address}")
        deadline = time.monotonic() + 15
        while True:
            result = subprocess.run(["docker", "logs", container], capture_output=True, text=True, timeout=5)
            output = result.stdout + result.stderr
            if '"msg":"serving initial configuration"' in output:
                break
            running = docker_command("inspect", "--format", "{{.State.Running}}", container)
            if running != "true" or time.monotonic() >= deadline:
                raise RuntimeError(f"Final Caddy image could not start\n{output}")
            time.sleep(0.1)
        yield address
    finally:
        if cid_file.exists():
            docker_command("rm", "--force", "--volumes", cid_file.read_text().strip())
            cid_file.unlink()


def write_caddy_credentials(openssl, directory, mount, leaf, leaf_key):
    (mount / "relay.pem").write_bytes((directory / leaf).read_bytes())
    result = subprocess.run(
        [openssl, "pkey", "-in", leaf_key, "-out", str(mount / "relay.key"),
         "-provparam", "ml-dsa.output_formats=seed-only"],
        cwd=directory, capture_output=True, text=True, timeout=10,
    )
    if result.returncode:
        raise RuntimeError(result.stderr.strip())
    (mount / "relay.pem").chmod(0o644)
    (mount / "relay.key").chmod(0o644)


def check_caddy_image(openssl, directory, image, adapted_config, platform, strict=False):
    root, leaf, leaf_key = issue_chain(openssl, directory, "caddy", CADDY_HOST)
    # The parent is private and the mount is read-only. The image's own user
    # must be able to read the disposable fixture files inside the container.
    mount = directory / "caddy-fixtures"
    mount.mkdir()
    mount.chmod(0o755)
    write_caddy_credentials(openssl, directory, mount, leaf, leaf_key)
    config = json.loads(adapted_config.read_text())
    servers = config["apps"]["http"]["servers"]
    listener = next(server for server in servers.values() if server["listen"] == [":443"])
    if strict:
        config["admin"] = {"disabled": True}
        policies = listener["tls_connection_policies"]
        if not policies or any(policy.get("noctweave_cnsa2") is not True for policy in policies):
            raise RuntimeError("Every policy on the strict Caddy listener must require the CNSA profile")
    else:
        listener["automatic_https"] = {"disable": True}
        config = {
            "admin": {"disabled": True},
            "apps": {
                "http": {"servers": {"relay": listener}},
                "tls": {"certificates": {"load_files": [{
                    "certificate": "/audit/relay.pem", "key": "/audit/relay.key",
                }]}},
            },
        }
    (mount / "caddy.json").write_text(json.dumps(config))

    with run_caddy(image, platform, mount) as address:
        if strict:
            check_strict_caddy_listener(openssl, directory, address, root)
        else:
            for group in ("X25519MLKEM768", "X25519"):
                check_connection(openssl, directory, address, root, group=group,
                                 host=CADDY_HOST, sni=CADDY_HOST)
            check_connection(openssl, directory, address, root, group="X25519",
                             version="-tls1_2", host=CADDY_HOST, sni=None,
                             rejection="alert protocol version")
    if strict:
        wrong_root, wrong_leaf, wrong_key = issue_chain(
            openssl, directory, "caddy-mldsa65-root", CADDY_HOST, root_algorithm="ML-DSA-65",
        )
        write_caddy_credentials(openssl, directory, mount, wrong_leaf, wrong_key)
        with run_caddy(image, platform, mount) as address:
            check_connection(openssl, directory, address, wrong_root,
                             host=CADDY_HOST, sni=CADDY_HOST, rejection="alert bad certificate")
        print(f"Verified strict Caddy TLS 1.3: {GROUP}, {CIPHER}, ML-DSA-87 and weaker-offer rejection")
    else:
        print("Verified final Caddy image: ML-DSA-87 chain, TLS 1.3 with X25519MLKEM768 and X25519, "
              "and TLS 1.2 rejection without SNI")


def check_strict_caddy_listener(openssl, directory, address, root):
    router = {"host": CADDY_HOST, "sni": CADDY_HOST}
    check_connection(openssl, directory, address, root, **router)
    check_connection(openssl, directory, address, root, **router,
                     offered_groups="X25519:X25519MLKEM768:MLKEM1024",
                     offered_ciphers="TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:" + CIPHER)
    for group in ("X25519", "X25519MLKEM768", "SecP384r1MLKEM1024"):
        check_connection(openssl, directory, address, root, **router, group=group,
                         rejection="alert handshake failure")
    for cipher in ("TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"):
        check_connection(openssl, directory, address, root, **router, cipher=cipher,
                         rejection="alert handshake failure")
    check_connection(openssl, directory, address, root, **router, signature="mldsa65",
                     rejection="alert handshake failure")
    check_connection(openssl, directory, address, root, host=CADDY_HOST, sni=None,
                     group="X25519", rejection="alert handshake failure")
    check_connection(openssl, directory, address, root, host=CADDY_HOST, sni=None,
                     group="X25519", version="-tls1_2", rejection="alert protocol version")
    check_connection(openssl, directory, address, root, host="wrong.example.test", sni=CADDY_HOST,
                     rejection="hostname mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl", help="Path to OpenSSL with ML-DSA TLS support")
    parser.add_argument("--caddy", nargs=2, metavar=("IMAGE", "ADAPTED_CONFIG"),
                        help="Probe a locally built Caddy image using its adapted configuration")
    parser.add_argument("--strict", action="store_true",
                        help="Probe the adapted Caddyfile.cnsa2 listener")
    parser.add_argument("--platform", default="linux/amd64", choices=("linux/amd64", "linux/arm64"),
                        help="Caddy image platform")
    args = parser.parse_args()
    if args.strict and not args.caddy:
        parser.error("--strict requires --caddy with an adapted Caddyfile.cnsa2")
    openssl = os.path.abspath(args.openssl) if os.path.sep in args.openssl else args.openssl
    with tempfile.TemporaryDirectory(prefix="nw-pq-tls-") as working_dir:
        directory = Path(working_dir)
        if args.caddy:
            image, adapted_config = args.caddy
            check_caddy_image(openssl, directory, image, Path(adapted_config), args.platform, args.strict)
            return
        old_root, old_leaf, old_key = issue_chain(openssl, directory, "old")
        new_root, new_leaf, new_key = issue_chain(openssl, directory, "new")
        both_roots = directory / "transition-roots.pem"
        both_roots.write_bytes((directory / old_root).read_bytes() + (directory / new_root).read_bytes())
        with run_server(openssl, directory, old_leaf, old_key) as address:
            check_connection(openssl, directory, address, both_roots.name)
        with run_server(openssl, directory, new_leaf, new_key) as address:
            check_connection(openssl, directory, address, both_roots.name)
            check_connection(openssl, directory, address, new_root)
            check_connection(openssl, directory, address, old_root, rejection="certificate verify failed")
            check_connection(openssl, directory, address, new_root, host="wrong.example.test", rejection="hostname mismatch")
            check_connection(openssl, directory, address, new_root, group="X25519", rejection="alert handshake failure")
            check_connection(openssl, directory, address, new_root, group="SecP384r1MLKEM1024",
                             rejection="alert handshake failure")
            check_connection(openssl, directory, address, new_root, cipher="TLS_AES_128_GCM_SHA256",
                             rejection="alert handshake failure")
            check_connection(openssl, directory, address, new_root, signature="mldsa65",
                             rejection="alert handshake failure")
            check_connection(openssl, directory, address, new_root, version="-tls1_2", rejection="alert protocol version")
        with run_server(openssl, directory, old_leaf, old_key) as address:
            check_connection(openssl, directory, address, new_root, rejection="certificate verify failed")
    print(f"Verified ML-DSA-87 trust rotation and TLS 1.3 with {GROUP} and {CIPHER}")


if __name__ == "__main__":
    main()

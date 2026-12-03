#!/usr/bin/env python3
import argparse
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import quote


ROOT = Path(__file__).resolve().parents[1]
NOCTWEB_OQS = ROOT / "NoctweaveRelayServer/Sources/NoctweaveRelayServer/Resources/NoctwebOQS"


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_text(path):
    return path.read_text(encoding="utf-8")


def package_resolved_components():
    components = []
    for path in (
        ROOT / "NoctweaveRelayServer" / "Package.resolved",
        ROOT / "NoctweaveSecurityKeys" / "Package.resolved",
    ):
        payload = json.loads(read_text(path))
        for pin in payload.get("pins", []):
            state = pin.get("state", {})
            components.append(
                {
                    "type": "swift-package",
                    "name": pin.get("identity"),
                    "version": state.get("version"),
                    "revision": state.get("revision"),
                    "source": pin.get("location"),
                    "pinFile": str(path.relative_to(ROOT)),
                }
            )
    return sorted(components, key=lambda item: (item["name"] or "", item["pinFile"]))


def docker_components():
    components = []
    paths = [
        ROOT / "NoctweaveRelayServer" / "Dockerfile",
        ROOT / "NoctweaveRelayServer" / "Dockerfile.caddy-l4",
        ROOT / "NoctweaveRelayServer" / "Dockerfile.coturn",
        ROOT / "NoctweaveRelayServer" / "ReticulumBridge" / "Dockerfile",
    ]
    for path in paths:
        if not path.exists():
            continue
        text = read_text(path)
        for index, match in enumerate(
            re.finditer(r"^FROM\s+([^\s]+)(?:\s+AS\s+([^\s]+))?", text, flags=re.MULTILINE),
            start=1,
        ):
            reference = match.group(1)
            image, separator, digest = reference.partition("@sha256:")
            stage = match.group(2) or f"stage-{index}"
            image_name, version_separator, image_version = image.rpartition(":")
            if not version_separator or "/" in image_version:
                image_name = image
                image_version = None
            components.append(
                {
                    "type": "container-base-image",
                    "name": image_name,
                    "version": image_version,
                    "revision": digest if separator else None,
                    "source": "Dockerfile FROM",
                    "stage": stage,
                    "pinFile": str(path.relative_to(ROOT)),
                }
            )

        sqlite = re.search(r"\bsqlite_apk=/tmp/sqlite-libs-([0-9.]+-r[0-9]+)\.apk", text)
        if sqlite:
            version = sqlite.group(1)
            pin_file = path.relative_to(ROOT)
            packages = re.findall(r"\b(aarch64|x86_64)\) sqlite_sha256=([0-9a-f]{64})", text)
            if sorted(arch for arch, _ in packages) != ["aarch64", "x86_64"]:
                raise ValueError(f"Missing one or more SQLite architecture pins in {pin_file}")
            for arch, digest in packages:
                components.append(
                    {
                        "type": "alpine-package",
                        "name": "sqlite-libs",
                        "version": version,
                        "revision": digest,
                        "source": f"https://dl-cdn.alpinelinux.org/alpine/edge/main/{arch}/sqlite-libs-{version}.apk",
                        "architecture": arch,
                        "stage": f"{path.parent.name}-{arch}",
                        "pinFile": str(pin_file),
                    }
                )

        liboqs_match = re.search(r"^ARG\s+LIBOQS_VERSION=([^\s]+)", text, flags=re.MULTILINE)
        if liboqs_match:
            version = liboqs_match.group(1)
            commit_match = re.search(r"^ARG\s+LIBOQS_COMMIT=([0-9a-f]{40})", text, flags=re.MULTILINE)
            revision = commit_match.group(1) if commit_match else None
            components.append(
                {
                    "type": "source-build",
                    "name": "liboqs",
                    "version": version,
                    "revision": revision,
                    "source": "https://github.com/open-quantum-safe/liboqs.git",
                    "pinFile": str(path.relative_to(ROOT)),
                }
            )
    return components


def caddy_go_components():
    dockerfile = ROOT / "NoctweaveRelayServer" / "Dockerfile.caddy-l4"
    patch_dir = dockerfile.parent / "CaddyPatches"
    text = read_text(dockerfile)
    pins = {}

    for module, version in re.findall(
        r"^\s*--with\s+([^\s@\\]+)@(v[0-9][^\s\\]+)", text, flags=re.MULTILINE
    ):
        pins[module] = version
    for module, _replacement, version in re.findall(
        r"^\s*--replace\s+([^=\s]+)=([^\s@\\]+)@(v[0-9][^\s\\]+)",
        text, flags=re.MULTILINE,
    ):
        pins[module] = version

    caddy = re.search(r"\bxcaddy build (v[0-9][^\s\\]+)", text)
    xcaddy = re.search(r"go install github.com/caddyserver/xcaddy/cmd/xcaddy@(v[0-9][^\s\\]+)", text)
    jose_v3 = re.search(r"go mod download github.com/go-jose/go-jose/v3@(v[0-9][^\s\\]+)", text)
    go_version = re.search(r'"\$\(go env GOVERSION\)" = (go[0-9.]+)', text)
    if not (caddy and xcaddy and jose_v3 and go_version):
        raise ValueError("Caddy Go dependency or toolchain pins are missing")
    pins["github.com/caddyserver/caddy/v2"] = caddy.group(1)
    pins["github.com/caddyserver/xcaddy"] = xcaddy.group(1)
    pins["github.com/go-jose/go-jose/v3"] = jose_v3.group(1)
    patches = {
        "github.com/go-jose/go-jose/v3": patch_dir / "go-jose-v3-rsa-limit.patch",
        "github.com/caddyserver/caddy/v2": patch_dir / f"caddy-{caddy.group(1)}-noctweave-cnsa2-tls.patch",
        "stdlib": patch_dir / f"{go_version.group(1)}-noctweave-cnsa2-tls.patch",
    }
    pins["stdlib"] = go_version.group(1).removeprefix("go")

    components = []
    for module, version in sorted(pins.items()):
        component = {
            "type": "go-module",
            "name": module,
            "version": version,
            "source": "https://go.dev/src/" if module == "stdlib" else
                      f"https://{re.sub(r'/v[0-9]+$', '', module) if module.startswith('github.com/') else module}",
            "pinFile": str(dockerfile.relative_to(ROOT)),
        }
        if module == "github.com/caddyserver/xcaddy":
            component["buildOnly"] = True
        if patch := patches.get(module):
            component["patchFile"] = str(patch.relative_to(ROOT))
            component["patchSha256"] = sha256_file(patch)
        components.append(component)
    return components


def python_components():
    path = ROOT / "NoctweaveRelayServer" / "ReticulumBridge" / "requirements.txt"
    if not path.exists():
        return []
    components = []
    for line in read_text(path).splitlines():
        requirement = line.strip()
        if not requirement or requirement.startswith("#"):
            continue
        match = re.fullmatch(
            r"([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)((?: --hash=sha256:[0-9a-f]{64})+)",
            requirement,
        )
        if match is None:
            raise ValueError(f"Python dependency in {path} needs a version and wheel digests: {requirement}")
        name, version, hash_options = match.groups()
        components.append(
            {
                "type": "python-package",
                "name": name,
                "version": version,
                "revision": None,
                "source": f"https://pypi.org/project/{name}/{version}/",
                "pinFile": str(path.relative_to(ROOT)),
                "wheelSha256": re.findall(r"sha256:([0-9a-f]{64})", hash_options),
            }
        )
    return components


def bun_components():
    lock_path = ROOT / "NoctweaveRelayServer" / "bun.lock"
    package_path = ROOT / "NoctweaveRelayServer" / "package.json"
    if not lock_path.exists():
        return []

    direct_names = set()
    if package_path.exists():
        manifest = json.loads(read_text(package_path))
        for field in ("dependencies", "devDependencies", "optionalDependencies"):
            direct_names.update((manifest.get(field) or {}).keys())

    quoted_json_string = r'"(?:\\.|[^"\\])*"'
    entry_pattern = re.compile(
        rf"^\s{{4}}({quoted_json_string}):\s*\[({quoted_json_string})",
        flags=re.MULTILINE,
    )
    components = {}
    for match in entry_pattern.finditer(read_text(lock_path)):
        resolved = json.loads(match.group(2))
        separator = resolved.rfind("@")
        if separator <= 0 or separator == len(resolved) - 1:
            raise ValueError(f"Unsupported Bun lock package identifier: {resolved}")
        name = resolved[:separator]
        version = resolved[separator + 1 :]
        components[(name, version)] = {
            "type": "npm-package",
            "name": name,
            "version": version,
            "revision": None,
            "source": f"https://www.npmjs.com/package/{quote(name, safe='@/')}/v/{quote(version, safe='.-_~')}",
            "pinFile": str(lock_path.relative_to(ROOT)),
            "direct": name in direct_names,
        }
    return [components[key] for key in sorted(components)]


def vendored_components():
    components = []
    liboqs = ROOT / "NoctweaveCore" / "Vendor" / "liboqs.xcframework"
    if liboqs.exists():
        version_header = liboqs / "macos-arm64" / "Headers" / "oqs" / "oqsconfig.h"
        version = None
        if version_header.exists():
            match = re.search(
                r'^#define OQS_VERSION_TEXT "([^"]+)"',
                read_text(version_header),
                flags=re.MULTILINE,
            )
            version = match.group(1) if match else None
        files = sorted(path for path in liboqs.rglob("*") if path.is_file())
        tree_digest = hashlib.sha256()
        for file_path in files:
            relative = file_path.relative_to(ROOT).as_posix()
            file_digest = sha256_file(file_path)
            tree_digest.update(relative.encode("utf-8"))
            tree_digest.update(b"\0")
            tree_digest.update(file_digest.encode("ascii"))
            tree_digest.update(b"\0")
        components.append(
            {
                "type": "vendored-binary",
                "name": "liboqs.xcframework",
                "version": version,
                "revision": tree_digest.hexdigest(),
                "source": str(liboqs.relative_to(ROOT)),
                "fileCount": len(files),
            }
        )
    wasm_provenance = NOCTWEB_OQS / "provenance.json"
    wasm_metadata = json.loads(read_text(wasm_provenance))
    for filename in ("noctweave_oqs.js", "noctweave_oqs.wasm"):
        path = NOCTWEB_OQS / filename
        digest = sha256_file(path)
        if digest != wasm_metadata["sha256"][filename]:
            raise ValueError(f"Noctweb WASM provider asset does not match its pin: {filename}")
        components.append({
            "type": "vendored-binary" if path.suffix == ".wasm" else "vendored-source",
            "name": filename,
            "version": wasm_metadata["liboqsVersion"],
            "revision": digest,
            "upstreamRevision": wasm_metadata["liboqsCommit"],
            "source": path.relative_to(ROOT).as_posix(),
            "pinFile": wasm_provenance.relative_to(ROOT).as_posix(),
            "emscriptenVersion": wasm_metadata["emscriptenVersion"],
            "emscriptenRevision": wasm_metadata["emscriptenCommit"],
        })
    yubikit = ROOT / "NoctweaveSecurityKeys" / "Vendor" / "YubiKit"
    if yubikit.exists():
        metadata = json.loads(read_text(yubikit / "upstream.json"))
        files = sorted([*yubikit.glob("Sources/**/*.swift"), *[
            yubikit / name for name in ("Package.swift", "LICENSE", "UPSTREAM.md",
                                        "upstream.json", "upstream-sha256.json", metadata["patch"])
        ]])
        tree_digest = hashlib.sha256()
        for path in files:
            tree_digest.update(path.relative_to(ROOT).as_posix().encode("utf-8"))
            tree_digest.update(b"\0")
            tree_digest.update(sha256_file(path).encode("ascii"))
            tree_digest.update(b"\0")
        components.append({
            "type": "vendored-source",
            "name": metadata["name"],
            "version": metadata["version"],
            "revision": tree_digest.hexdigest(),
            "upstreamRevision": metadata["revision"],
            "source": metadata["repository"],
            "license": metadata["license"],
            "pinFile": str((yubikit / "upstream.json").relative_to(ROOT)),
            "patchFile": str((yubikit / metadata["patch"]).relative_to(ROOT)),
            "fileCount": len(files),
        })
    return components


def workspace_components():
    return [
        {
            "type": "local-source",
            "name": "NoctweaveCore",
            "source": "NoctweaveCore",
        },
        {
            "type": "local-source",
            "name": "NoctweaveSecurityKeys",
            "source": "NoctweaveSecurityKeys",
        },
        {
            "type": "local-source",
            "name": "NoctweaveSecurityKeyBridge",
            "source": "NoctweaveSecurityKeys/Sources/NoctweaveSecurityKeyBridge",
        },
        {
            "type": "local-source",
            "name": "NoctweaveCLI",
            "source": "NoctweaveCore/Sources/NoctweaveCLI",
        },
        {
            "type": "local-source",
            "name": "NoctweaveRelayServer",
            "source": "NoctweaveRelayServer",
        },
        {
            "type": "local-source",
            "name": "@noctweave/relay-desktop",
            "source": "NoctweaveRelayServer/desktop",
        },
    ]


def make_sbom():
    components = []
    components.extend(workspace_components())
    components.extend(package_resolved_components())
    components.extend(docker_components())
    components.extend(caddy_go_components())
    components.extend(python_components())
    components.extend(bun_components())
    components.extend(vendored_components())
    return {
        "schema": "noctweave-sbom-v1",
        "name": "Noctweave",
        "generatedBy": "scripts/generate-sbom.py",
        "inputs": [
            "NoctweaveRelayServer/Package.resolved",
            "NoctweaveSecurityKeys/Package.resolved",
            "NoctweaveRelayServer/Dockerfile",
            "NoctweaveRelayServer/Dockerfile.caddy-l4",
            "NoctweaveRelayServer/CaddyPatches/go-jose-v3-rsa-limit.patch",
            "NoctweaveRelayServer/CaddyPatches/go1.27.4-noctweave-cnsa2-tls.patch",
            "NoctweaveRelayServer/CaddyPatches/caddy-v2.11.9-noctweave-cnsa2-tls.patch",
            "NoctweaveRelayServer/Dockerfile.coturn",
            "NoctweaveRelayServer/ReticulumBridge/Dockerfile",
            "NoctweaveRelayServer/ReticulumBridge/requirements.txt",
            "NoctweaveRelayServer/package.json",
            "NoctweaveRelayServer/bun.lock",
            NOCTWEB_OQS.relative_to(ROOT).as_posix(),
            "NoctweaveCore/Vendor/liboqs.xcframework",
            "NoctweaveSecurityKeys/Vendor/YubiKit",
        ],
        "components": components,
    }


def cyclonedx_component(component):
    component_type = component.get("type")
    name = component.get("name")
    version = component.get("version") or component.get("revision") or "unknown"
    purl = None
    external_references = []

    if component_type == "swift-package":
        purl = f"pkg:swift/{name}@{version}"
    elif component_type == "python-package":
        purl = f"pkg:pypi/{name}@{version}"
    elif component_type == "npm-package":
        purl = f"pkg:npm/{quote(name, safe='/')}@{quote(version, safe='.-_~')}"
    elif component_type == "container-base-image":
        image_name = name or "unknown"
        image_version = component.get("version")
        purl = f"pkg:docker/{image_name}@{image_version}" if image_version else f"pkg:docker/{image_name}"
    elif component_type == "alpine-package":
        purl = f"pkg:apk/alpine/{name}@{version}?arch={component['architecture']}&distro=alpine-edge"
    elif component_type == "go-module":
        purl = f"pkg:golang/{name}@{version}"
    elif name == "YubiKit Swift":
        purl = f"pkg:github/Yubico/yubikit-swift@{version}"
    elif name in ("liboqs", "noctweave_oqs.wasm"):
        purl = f"pkg:github/open-quantum-safe/liboqs@{version}"

    source = component.get("source")
    pin_file = component.get("pinFile")
    if source:
        external_references.append(
            {
                "type": "distribution",
                "url": source if re.match(r"^https?://", source) else f"file:{source}",
            }
        )
    if pin_file and pin_file != source:
        external_references.append({"type": "documentation", "url": f"file:{pin_file}"})

    bom_ref_name = re.sub(r"[^A-Za-z0-9_.:-]+", "-", name or "unknown")
    bom_ref_parts = [component_type or "component", bom_ref_name, version]
    if component.get("stage"):
        bom_ref_parts.append(component["stage"])
    payload = {
        "type": "library" if component_type != "container-base-image" else "container",
        "name": name,
        "version": version,
        "bom-ref": ":".join(bom_ref_parts),
    }
    if purl:
        payload["purl"] = purl
    revision = component.get("revision")
    if revision and re.fullmatch(r"[0-9a-fA-F]{64}", revision):
        payload["hashes"] = [{"alg": "SHA-256", "content": component["revision"]}]
    elif revision:
        payload["properties"] = [{"name": "noctweave:revision", "value": revision}]
    if component.get("upstreamRevision"):
        payload.setdefault("properties", []).append({
            "name": "noctweave:upstreamRevision", "value": component["upstreamRevision"]
        })
    for digest in component.get("wheelSha256", []):
        payload.setdefault("properties", []).append({"name": "noctweave:wheelSha256", "value": digest})
    for name in ("emscriptenVersion", "emscriptenRevision"):
        if component.get(name):
            payload.setdefault("properties", []).append({
                "name": f"noctweave:{name}", "value": component[name]
            })
    if component.get("patchFile"):
        external_references.append({"type": "vcs", "url": f"file:{component['patchFile']}"})
    if component.get("patchSha256"):
        payload.setdefault("properties", []).append({
            "name": "noctweave:patchSha256", "value": component["patchSha256"]
        })
    if component.get("buildOnly"):
        payload.setdefault("properties", []).append({
            "name": "noctweave:buildOnly", "value": "true"
        })
    if component.get("license"):
        payload["licenses"] = [{"license": {"id": component["license"]}}]
    if external_references:
        payload["externalReferences"] = external_references
    return payload


def make_cyclonedx_sbom(noctweave_sbom):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:00000000-0000-0000-0000-000000000001",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "scripts/generate-sbom.py",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": noctweave_sbom["name"],
                "bom-ref": "application:Noctweave",
            },
        },
        "components": [cyclonedx_component(component) for component in noctweave_sbom["components"]],
    }


def main():
    parser = argparse.ArgumentParser(description="Generate the Noctweave machine-readable SBOM snapshot.")
    parser.add_argument(
        "--output",
        default="NoctweaveDocumentation/noctweave_sbom.json",
        help="Output path relative to the repository root.",
    )
    parser.add_argument(
        "--cyclonedx-output",
        default="NoctweaveDocumentation/noctweave_cyclonedx_sbom.json",
        help="CycloneDX JSON output path relative to the repository root.",
    )
    args = parser.parse_args()

    output = ROOT / args.output
    cyclonedx_output = ROOT / args.cyclonedx_output
    output.parent.mkdir(parents=True, exist_ok=True)
    cyclonedx_output.parent.mkdir(parents=True, exist_ok=True)
    payload = make_sbom()
    output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    cyclonedx_output.write_text(
        json.dumps(make_cyclonedx_sbom(payload), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    for path in (output, cyclonedx_output):
        try:
            print(path.relative_to(ROOT))
        except ValueError:
            print(path)


if __name__ == "__main__":
    main()

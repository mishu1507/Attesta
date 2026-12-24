"""Generate a dependency inventory and sign or verify the source ZIP and inventory offline."""
import argparse
from hashlib import sha256
from importlib.metadata import distributions
import json
from pathlib import Path
import zipfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from attesta.evidence.identity import generate, read_key, require_trusted


def inventory(bundle):
    with zipfile.ZipFile(bundle) as archive:
        lock = json.loads(archive.read("attesta/frontend/package-lock.json"))
    packages = {("pypi", d.metadata["Name"], d.version) for d in distributions() if d.metadata["Name"]}
    for path, data in lock["packages"].items():
        if path and data.get("version"):
            packages.add(("npm", data.get("name") or path.split("node_modules/")[-1], data["version"]))
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "components": [dict(type="library", name=name, version=version,
                                properties=[dict(name="attesta:ecosystem", value=kind)])
                           for kind, name, version in sorted(packages)]}


def message(bundle):
    sbom = bundle.with_suffix(".cdx.json")
    return b"attesta-release-v1\0" + sha256(bundle.read_bytes()).digest() + sha256(sbom.read_bytes()).digest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["init", "inventory", "sign", "verify"])
    parser.add_argument("--bundle", type=Path, default=Path("dist/attesta-bundle.zip"))
    parser.add_argument("--key", type=Path, help="Dedicated private release key outside checkout")
    parser.add_argument("--public", help="Independently trusted public hex")
    args = parser.parse_args()
    bundle = args.bundle
    signature = bundle.with_suffix(".sig")
    if args.action == "inventory":
        bundle.with_suffix(".cdx.json").write_text(json.dumps(inventory(bundle), sort_keys=True,
                                                              indent=2), encoding="utf8")
        return
    if args.action == "verify":
        if not args.public:
            parser.error("Provide --public")
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(args.public))
        require_trusted(public)
        public.verify(bytes.fromhex(signature.read_text(encoding="ascii")), message(bundle))
        print("Verified bundle and SBOM")
        return
    if not args.key or args.key.resolve().is_relative_to(Path(__file__).resolve().parents[1]):
        parser.error("Provide --key outside checkout")
    if args.action == "init":
        print(generate(args.key).public_key().public_bytes_raw().hex())
        return
    key = read_key(args.key)
    with signature.open("x", encoding="ascii") as output:
        output.write(key.sign(message(bundle)).hex())


if __name__ == "__main__":
    main()

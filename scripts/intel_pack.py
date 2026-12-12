#!/usr/bin/env python3
"""Publisher and operator tool for signed File Guard intelligence packs (offline).

  keygen  --private KEYFILE                       write a new signing key (0600) and print the public key
  build   --source DIR --out DIR --private KEYFILE --pack-id ID --version N --publisher NAME
  verify  --pack DIR --trusted-key HEX
  install --root DIR --pack DIR --trusted-key HEX [--revoked KEYID ...]
  rollback / status --root DIR --trusted-key HEX
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from file_guard.intel_pack import PackError, PackManager, build_pack, generate_keypair  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    keygen = sub.add_parser("keygen"); keygen.add_argument("--private", type=Path, required=True)
    build = sub.add_parser("build")
    build.add_argument("--source", type=Path, required=True); build.add_argument("--out", type=Path, required=True)
    build.add_argument("--private", type=Path, required=True); build.add_argument("--pack-id", required=True)
    build.add_argument("--version", type=int, required=True); build.add_argument("--publisher", required=True)
    build.add_argument("--valid-days", type=int, default=90)
    for name in ("verify", "install", "rollback", "status"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--trusted-key", action="append", required=True)
        cmd.add_argument("--revoked", action="append", default=[])
        if name in {"verify", "install"}:
            cmd.add_argument("--pack", type=Path, required=True)
        if name != "verify":
            cmd.add_argument("--root", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            print(json.dumps({"public_key": generate_keypair(args.private)}))
            return 0
        if args.command == "build":
            manifest = build_pack(args.source, args.out, private_key_hex=args.private.read_text(), pack_id=args.pack_id,
                                  version=args.version, publisher=args.publisher, valid_days=args.valid_days)
            print(json.dumps({"built": str(args.out), "version": manifest["version"], "key_id": manifest["key_id"]}))
            return 0
        root = getattr(args, "root", None) or Path(".")
        manager = PackManager(root, args.trusted_key, set(args.revoked))
        if args.command == "verify":
            print(json.dumps({"valid": True, "manifest": manager.verify(args.pack)}, sort_keys=True))
        elif args.command == "install":
            print(json.dumps(manager.install(args.pack), sort_keys=True))
        elif args.command == "rollback":
            print(json.dumps(manager.rollback(), sort_keys=True))
        else:
            print(json.dumps(manager.status(), sort_keys=True))
    except (PackError, OSError, ValueError) as exc:
        print(json.dumps({"status": "failed", "error": str(exc)}), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

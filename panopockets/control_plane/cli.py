"""panopockets-admin CLI for TUF-Lite bundle signing, key rotation, revocation, and serving."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from panopockets.common.crypto import BundleVerificationError
from panopockets.common.models import Environment
from panopockets.common.tls import inject_corporate_tls
from panopockets.control_plane.server import create_control_plane_app
from panopockets.control_plane.tuf_signer import (
    DEFAULT_MIN_DAEMON_VERSION,
    TUFKeyStore,
    TUFLitePublisher,
    build_control_plane_metadata_summary,
    verify_release_dir,
)


def _cmd_init(args: argparse.Namespace) -> int:
    store = TUFKeyStore.initialize(
        tenant_id=args.tenant_id,
        environment=Environment(args.environment),
        root_threshold=args.root_threshold,
        root_key_count=args.root_key_count,
    )
    keys_dir = Path(args.keys_dir)
    store.save_to_dir(keys_dir)
    print(
        json.dumps(
            {
                "status": "initialized",
                "keys_dir": str(keys_dir),
                "tenant_id": store.tenant_id,
                "environment": store.environment.value,
                "root_version": store.root_version,
                "roles": {r: list(rt.key_ids) for r, rt in store.roles.items()},
            },
            indent=2,
        )
    )
    return 0


def _cmd_publish(args: argparse.Namespace) -> int:
    keys_dir = Path(args.keys_dir)
    store = TUFKeyStore.load_from_dir(keys_dir)
    publisher = TUFLitePublisher(store)
    release = publisher.publish_directory(
        Path(args.bundle_dir),
        bundle_version=args.bundle_version,
        min_daemon_version=args.min_daemon_version,
    )
    out_dir = Path(args.out_dir)
    publisher.export_release(release, out_dir)
    store.save_to_dir(keys_dir)
    print(
        json.dumps(
            {
                "status": "published",
                "out_dir": str(out_dir),
                **build_control_plane_metadata_summary(release),
            },
            indent=2,
        )
    )
    return 0


def _cmd_rotate(args: argparse.Namespace) -> int:
    keys_dir = Path(args.keys_dir)
    store = TUFKeyStore.load_from_dir(keys_dir)
    new_ids = store.rotate_key(
        args.role,
        revoke_old=args.revoke_old,
        reason=args.reason,
    )
    store.save_to_dir(keys_dir)
    print(
        json.dumps(
            {
                "status": "rotated",
                "role": args.role,
                "new_key_ids": new_ids,
                "root_version": store.root_version,
                "revoke_old": args.revoke_old,
            },
            indent=2,
        )
    )
    return 0


def _cmd_revoke(args: argparse.Namespace) -> int:
    keys_dir = Path(args.keys_dir)
    store = TUFKeyStore.load_from_dir(keys_dir)
    store.revoke_key(args.key_id, reason=args.reason)
    store.save_to_dir(keys_dir)
    print(
        json.dumps(
            {
                "status": "revoked",
                "key_id": args.key_id,
                "root_version": store.root_version,
                "revoked_key_ids": sorted(set(store.revoked_key_ids)),
            },
            indent=2,
        )
    )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    try:
        verified = verify_release_dir(
            Path(args.release_dir),
            Path(args.pinned_root),
            daemon_version=args.daemon_version,
            expected_tenant_id=args.tenant_id,
            expected_environment=Environment(args.environment),
            current_verified_bundle_version=args.current_version,
        )
    except BundleVerificationError as exc:
        print(json.dumps({"status": "rejected", "error": str(exc)}, indent=2), file=sys.stderr)
        return 1
    print(
        json.dumps(
            {
                "status": "verified",
                "bundle_version": verified.manifest.bundle_version,
                "root_version": verified.root.root_version,
                "timestamp_version": verified.timestamp.timestamp_version,
                "file_count": len(verified.file_contents),
            },
            indent=2,
        )
    )
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    inject_corporate_tls()
    import uvicorn

    if args.keys_dir and (Path(args.keys_dir) / "keystore.json").is_file():
        store = TUFKeyStore.load_from_dir(Path(args.keys_dir))
    else:
        store = TUFKeyStore.initialize(
            tenant_id=args.tenant_id,
            environment=Environment(args.environment),
        )
        if args.keys_dir:
            store.save_to_dir(Path(args.keys_dir))
    publisher = TUFLitePublisher(store)
    app = create_control_plane_app(
        publisher,
        initial_bundle_dir=Path(args.bundle_dir),
        enable_fault_injection=not args.disable_fault_injection,
    )
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="panopockets-admin",
        description="PanoPockets TUF-Lite Control Plane administration CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize dual-key TUF-Lite keystore and root.json")
    p_init.add_argument("--keys-dir", required=True)
    p_init.add_argument("--tenant-id", default="acme-synth")
    p_init.add_argument("--environment", choices=[e.value for e in Environment], default="sandbox")
    p_init.add_argument("--root-threshold", type=int, default=2)
    p_init.add_argument("--root-key-count", type=int, default=2)
    p_init.set_defaults(func=_cmd_init)

    p_pub = sub.add_parser("publish", help="Validate and sign a control-plane bundle directory")
    p_pub.add_argument("--keys-dir", required=True)
    p_pub.add_argument("--bundle-dir", required=True)
    p_pub.add_argument("--out-dir", required=True)
    p_pub.add_argument("--bundle-version", type=int, default=None)
    p_pub.add_argument("--min-daemon-version", default=DEFAULT_MIN_DAEMON_VERSION)
    p_pub.set_defaults(func=_cmd_publish)

    p_rot = sub.add_parser("rotate", help="Rotate signing key(s) for a TUF-Lite role")
    p_rot.add_argument("--keys-dir", required=True)
    p_rot.add_argument("--role", choices=["root", "targets", "timestamp"], required=True)
    p_rot.add_argument("--revoke-old", action="store_true")
    p_rot.add_argument("--reason", default="scheduled rotation")
    p_rot.set_defaults(func=_cmd_rotate)

    p_rev = sub.add_parser("revoke", help="Revoke a compromised key ID in a new root.json")
    p_rev.add_argument("--keys-dir", required=True)
    p_rev.add_argument("--key-id", required=True)
    p_rev.add_argument("--reason", default="compromised")
    p_rev.set_defaults(func=_cmd_revoke)

    p_ver = sub.add_parser("verify", help="Verify an exported bundle release against pinned root.json")
    p_ver.add_argument("--release-dir", required=True)
    p_ver.add_argument("--pinned-root", required=True)
    p_ver.add_argument("--tenant-id", required=True)
    p_ver.add_argument("--environment", choices=[e.value for e in Environment], required=True)
    p_ver.add_argument("--daemon-version", default=DEFAULT_MIN_DAEMON_VERSION)
    p_ver.add_argument("--current-version", type=int, default=0)
    p_ver.set_defaults(func=_cmd_verify)

    p_srv = sub.add_parser("serve", help="Run local TUF-Lite Control Plane HTTP server")
    p_srv.add_argument("--bundle-dir", default="control_plane_bundle")
    p_srv.add_argument("--keys-dir", default=None)
    p_srv.add_argument("--tenant-id", default="acme-synth")
    p_srv.add_argument("--environment", choices=[e.value for e in Environment], default="sandbox")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8780)
    p_srv.add_argument("--disable-fault-injection", action="store_true")
    p_srv.set_defaults(func=_cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

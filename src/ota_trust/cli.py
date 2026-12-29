"""Offline signing tool for the root and release roles.

    python -m ota_trust <command> --help

It works on a directory with one product's metadata (`1.root.json`, `2.root.json`, ...,
`targets.json`). These files are public, so keep them in version control. Private keys
belong somewhere else.

Changing a file and signing it are separate steps, so that several people can sign one root
on their own machines by passing the file around. Only `publish` needs a network.
"""

import argparse
import copy
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import timedelta
from pathlib import Path

from tuf.api.metadata import Metadata, Root, Targets, Timestamp

from ota_server.services import signing
from ota_trust import keys, profile
from ota_trust.profile import ProfileError


class Repository:
    """One product's metadata directory."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def root_versions(self) -> list[int]:
        found = (re.fullmatch(r"([1-9]\d*)\.root\.json", p.name) for p in self.path.glob("*.json"))
        return sorted(int(m[1]) for m in found if m)

    def root(self, version: int | None = None) -> Metadata[Root]:
        versions = self.root_versions()
        if not versions:
            raise ProfileError(f"no root in {self.path}, run init first")
        return profile.parse(
            Root, (self.path / f"{version or versions[-1]}.root.json").read_bytes()
        )

    def targets(self) -> Metadata[Targets] | None:
        path = self.path / "targets.json"
        return profile.parse(Targets, path.read_bytes()) if path.exists() else None

    @property
    def product(self) -> str:
        return str(self.root().signed.unrecognized_fields[profile.PRODUCT])

    def save(self, md: Metadata) -> Path:
        name = (
            "targets.json" if md.signed.type == Targets.type else f"{md.signed.version}.root.json"
        )
        path = self.path / name
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(profile.dump(md))
        tmp.replace(path)
        return path

    def missing(self, md: Metadata) -> dict[str, int]:
        """Signatures still needed, by the version whose keys must give them."""
        if md.signed.type == Targets.type:
            root = self.root().signed
            return {"release keys": profile.missing_signatures(root, Targets.type, md)}
        need = {"new root keys": profile.missing_signatures(md.signed, Root.type, md)}
        if md.signed.version > 1:
            old = self.root(md.signed.version - 1).signed
            need["current root keys"] = profile.missing_signatures(old, Root.type, md)
        return need

    def check(self) -> None:
        """Raise unless the whole directory is ready to publish."""
        previous = None
        product = self.product
        for number, version in enumerate(self.root_versions(), start=1):
            if version != number:
                raise ProfileError(f"{number}.root.json is missing")
            md = self.root(version)
            profile.check_root_signed(md, previous, product)
            previous = md.signed
        targets = self.targets()
        if previous is None or targets is None:
            raise ProfileError("targets.json is missing, run renew or add-target")
        profile.check_targets(targets.signed, product)
        profile.verify(previous, Targets.type, targets)
        for signed in (previous, targets.signed):
            if signed.is_expired():
                raise ProfileError(f"{signed.type} metadata has expired")


def _public_keys(paths: list[Path]) -> list:
    return [profile.key_from_dict(json.loads(p.read_text())) for p in paths]


def _report(repo: Repository, md: Metadata, path: Path) -> None:
    need = {who: n for who, n in repo.missing(md).items() if n}
    text = ", ".join(f"{n} more from the {who}" for who, n in need.items())
    print(f"{path}: {'needs ' + text if text else 'fully signed'}")


def cmd_keygen(args: argparse.Namespace) -> None:
    passphrase = None if args.no_passphrase else keys.read_passphrase(confirm=True)
    public = keys.generate(args.file, passphrase)
    print(f"private key: {args.file}\npublic key:  {public}")


def cmd_init(args: argparse.Namespace) -> None:
    repo = Repository(args.dir)
    if repo.path.exists() and repo.root_versions():
        raise ProfileError(f"{args.dir} already has a root, use rotate")
    root = profile.new_root(
        args.product,
        {
            "root": _public_keys(args.root),
            "targets": _public_keys(args.release),
            "online": _public_keys(args.online),
        },
        {"root": args.root_threshold, "targets": args.release_threshold},
        timedelta(days=args.days),
    )
    repo.path.mkdir(parents=True, exist_ok=True)
    _report(repo, root, repo.save(root))


def cmd_rotate(args: argparse.Namespace) -> None:
    repo = Repository(args.dir)
    current = repo.root()
    if any(repo.missing(current).values()):
        raise ProfileError(f"version {current.signed.version} is not fully signed yet")
    root = copy.deepcopy(current.signed)
    for name, paths, threshold in (
        ("root", args.root, args.root_threshold),
        ("targets", args.release, args.release_threshold),
        ("online", args.online, None),
    ):
        role = root.roles[Timestamp.type if name == "online" else name]
        public = _public_keys(paths) if paths else [root.keys[k] for k in role.keyids]
        profile.set_role_keys(root, name, public, threshold or role.threshold)
    root.version += 1
    now = profile.utcnow()
    root.expires = now + timedelta(days=args.days)
    root.unrecognized_fields[profile.ISSUED] = profile.format_time(now)
    profile.check_root(root, repo.product)
    md = Metadata(root)
    _report(repo, md, repo.save(md))
    targets = repo.targets()
    if targets and profile.missing_signatures(root, Targets.type, targets):
        print("the release key changed: run renew, then sign targets with the new key")


def _edit_targets(args: argparse.Namespace, change) -> None:
    """Apply `change` to the draft target list, or to a new version if the last is signed."""
    repo = Repository(args.dir)
    current = repo.targets()
    now = profile.utcnow()
    if current is None:
        targets = profile.new_targets(repo.product, timedelta(days=args.days), now)
    else:
        targets = copy.deepcopy(current.signed)
        targets.version += 1 if current.signatures else 0
        targets.expires = now + timedelta(days=args.days)
        targets.unrecognized_fields[profile.ISSUED] = profile.format_time(now)
    change(targets)
    profile.check_targets(targets, repo.product)
    if current is not None:
        profile.check_successor(targets, current.signed)
    md = Metadata(targets)
    _report(repo, md, repo.save(md))


def cmd_add_target(args: argparse.Namespace) -> None:
    def change(targets: Targets) -> None:
        name = profile.target_name(str(targets.unrecognized_fields[profile.PRODUCT]), args.version)
        if name in targets.targets:
            raise ProfileError(f"{name} is already listed; give changed firmware a new version")
        counter = args.security_counter
        if counter is None:
            counter = profile.highest_counter(targets)
        target = profile.add_target(
            targets, args.version, args.hw, args.image.read_bytes(), counter, args.min_from
        )
        print(f"{name}: sha256 {target.hashes['sha256']}, security counter {counter}")

    _edit_targets(args, change)


def cmd_remove_target(args: argparse.Namespace) -> None:
    def change(targets: Targets) -> None:
        name = profile.target_name(str(targets.unrecognized_fields[profile.PRODUCT]), args.version)
        if targets.targets.pop(name, None) is None:
            raise ProfileError(f"{name} is not listed")

    _edit_targets(args, change)


def cmd_renew(args: argparse.Namespace) -> None:
    _edit_targets(args, lambda targets: None)


def cmd_sign(args: argparse.Namespace) -> None:
    repo = Repository(args.dir)
    md: Metadata
    if args.what == "root":
        md = repo.root()
        profile.check_root(md.signed, repo.product)
    else:
        found = repo.targets()
        if found is None:
            raise ProfileError("there is no targets.json to sign")
        md = found
        profile.check_targets(md.signed, repo.product)
    cmd_show(args)
    signer = keys.load(args.key)
    allowed = set(repo.root().signed.roles[args.what].keyids)
    if args.what == "root" and md.signed.version > 1:
        allowed |= set(repo.root(md.signed.version - 1).signed.roles[Root.type].keyids)
    if signer.public_key.keyid not in allowed:
        raise ProfileError(f"{args.key} is not a {args.what} key of {repo.product}")
    md.sign(signer, append=True)
    _report(repo, md, repo.save(md))


def cmd_show(args: argparse.Namespace) -> None:
    """What a signer should read before signing."""
    repo = Repository(args.dir)
    root = repo.root().signed
    print(f"{repo.product}: root version {root.version}, expires {root.expires:%Y-%m-%d}")
    for name, role in sorted(root.roles.items()):
        ids = ", ".join(k[:16] for k in role.keyids)
        print(f"  {name}: {role.threshold} of {len(role.keyids)} ({ids})")
    targets = repo.targets()
    if targets:
        signed = targets.signed
        print(f"targets version {signed.version}, expires {signed.expires:%Y-%m-%d}")
        for name, target in sorted(signed.targets.items()):
            custom = target.custom
            print(
                f"  {name}: {target.length} bytes, sha256 {target.hashes['sha256']},"
                f" {'/'.join(custom['hw_revisions'])}, counter {custom['security_counter']}"
            )


def cmd_verify(args: argparse.Namespace) -> None:
    Repository(args.dir).check()
    print("ready to publish")


def _call(args: argparse.Namespace, method: str, path: str, body: dict | None = None) -> dict:
    request = urllib.request.Request(
        args.url.rstrip("/") + path,
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"X-API-Key": os.environ.get("API_KEY", ""), "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read())


def cmd_publish(args: argparse.Namespace) -> None:
    repo = Repository(args.dir)
    repo.check()
    path = f"/api/v2/trust/{repo.product}"
    try:
        published = _call(args, "GET", path)["versions"]
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
        published = {}
    targets = repo.targets()
    assert targets is not None
    body = {
        "roots": [
            profile.to_dict(repo.root(v))
            for v in repo.root_versions()
            if v > published.get("root", 0)
        ],
        "targets": (
            profile.to_dict(targets)
            if targets.signed.version > published.get("targets", 0)
            else None
        ),
    }
    if not body["roots"] and not body["targets"]:
        print("already published")
        return
    print(json.dumps(_call(args, "POST", path, body), indent=2))


def cmd_sign_v1(args: argparse.Namespace) -> None:
    """Signature for devices that still use v1, made away from the server."""
    key = signing.load_private_key(args.key.read_text().strip())
    image = args.image.read_bytes()
    fields = signing.manifest_fields(
        args.product,
        args.version,
        signing.sha256_hex(image),
        len(image),
        set(args.hw),
        args.min_from,
    )
    print(signing.sign(key, fields))


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ota_trust", description="Sign update trust metadata away from the server."
    )
    sub = p.add_subparsers(dest="command", required=True)

    def command(name: str, func, text: str, days: int | None = None) -> argparse.ArgumentParser:
        c = sub.add_parser(name, help=text, description=text)
        c.set_defaults(func=func)
        if name not in ("keygen", "sign-v1"):
            c.add_argument("--dir", type=Path, required=True, help="metadata directory")
        if days:
            c.add_argument("--days", type=int, default=days, help=f"lifetime (default {days})")
        return c

    def revisions(text: str) -> list[str]:
        return [r.strip() for r in text.split(",") if r.strip()]

    c = command("keygen", cmd_keygen, "create a key pair for an offline role")
    c.add_argument("file", type=Path, help="private key file to create, e.g. root-1.pem")
    c.add_argument("--no-passphrase", action="store_true", help="for tests only")

    c = command("init", cmd_init, "create version 1 of the root", days=365)
    c.add_argument("--product", required=True)
    c.add_argument("--root", type=Path, action="append", required=True, help="public key file")
    c.add_argument("--root-threshold", type=int, default=1)
    c.add_argument("--release", type=Path, action="append", required=True)
    c.add_argument("--release-threshold", type=int, default=1)
    c.add_argument("--online", type=Path, action="append", required=True)

    c = command("rotate", cmd_rotate, "create the next root; roles not named stay", days=365)
    c.add_argument("--root", type=Path, action="append", help="complete new list of public keys")
    c.add_argument("--root-threshold", type=int)
    c.add_argument("--release", type=Path, action="append")
    c.add_argument("--release-threshold", type=int)
    c.add_argument("--online", type=Path, action="append")

    c = command("add-target", cmd_add_target, "list a firmware image", days=90)
    c.add_argument("--image", type=Path, required=True)
    c.add_argument("--version", required=True)
    c.add_argument("--hw", type=revisions, required=True, help="comma list of revisions")
    c.add_argument("--min-from", help="lowest version that may update to this one")
    c.add_argument(
        "--security-counter",
        type=int,
        help="raise it when older firmware must never run again (default: the highest ever listed)",
    )
    c = command("remove-target", cmd_remove_target, "stop trusting an image", days=90)
    c.add_argument("--version", required=True)
    command("renew", cmd_renew, "extend the target list without changing it", days=90)

    c = command("sign", cmd_sign, "add a signature to the newest root or targets")
    c.add_argument("what", choices=[Root.type, Targets.type])
    c.add_argument("--key", type=Path, required=True)
    command("show", cmd_show, "print what the metadata says")
    command("verify", cmd_verify, "check that everything is signed and consistent")
    c = command("publish", cmd_publish, "send new files to the server (API key in API_KEY)")
    c.add_argument("--url", default="http://localhost:8000")

    c = command("sign-v1", cmd_sign_v1, "sign a release for devices that still use v1")
    c.add_argument("--key", type=Path, required=True, help="file with the value of OTA_SIGNING_KEY")
    c.add_argument("--image", type=Path, required=True)
    c.add_argument("--product", required=True)
    c.add_argument("--version", required=True)
    c.add_argument("--hw", type=revisions, required=True)
    c.add_argument("--min-from")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        args.func(args)
    except urllib.error.HTTPError as exc:
        print(f"error: server answered {exc.code}: {exc.read().decode()}", file=sys.stderr)
        return 1
    except (ProfileError, signing.SigningError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0

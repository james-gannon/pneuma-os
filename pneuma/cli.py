"""`pneuma` command-line interface: forge and verify Souls."""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import click

from . import PNEUMA_VERSION
from .forge import BeaconValue, CeremonyInputs, fresh_owner_entropy, mint
from .signing import KeyPair
from .verify import verify_manifest


def _load_key(path: Path | None) -> KeyPair:
    if path is None:
        return KeyPair.generate()
    raw = Path(path).read_bytes()
    if len(raw) == 64 and all(c in b"0123456789abcdefABCDEF\n\r " for c in raw):
        raw = bytes.fromhex(raw.decode().strip())
    if len(raw) != 32:
        raise click.ClickException(f"key at {path} must be 32 raw bytes or 64 hex chars")
    return KeyPair.from_secret(raw)


def _save_key(kp: KeyPair, path: Path) -> None:
    path.write_text(kp.secret_bytes.hex() + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


@click.group()
@click.version_option(PNEUMA_VERSION, prog_name="pneuma")
def cli() -> None:
    """Pneuma — portable, verifiable personalities for humanoid robots."""


# ---------------------------------------------------------------------------
# forge: mint a new Soul
# ---------------------------------------------------------------------------


@cli.command("forge")
@click.option("--owner-key", "owner_key_path", type=click.Path(path_type=Path),
              help="Owner Ed25519 secret key (hex). Generated if omitted.")
@click.option("--issuer-key", "issuer_key_path", type=click.Path(path_type=Path),
              help="Issuer Ed25519 secret key (hex). Generated if omitted.")
@click.option("--beacon-source", default="local:urandom",
              help="Beacon identifier recorded in the manifest.")
@click.option("--beacon-round", type=int, default=0, show_default=True)
@click.option("--beacon-hex",
              help="Beacon value in hex. If omitted, 32 bytes are read from os.urandom.")
@click.option("--output", "-o", "output_path", type=click.Path(path_type=Path),
              required=True, help="Write the signed Soul manifest to this file.")
@click.option("--save-owner-key", type=click.Path(path_type=Path),
              help="If owner key was generated, save it here.")
@click.option("--save-issuer-key", type=click.Path(path_type=Path),
              help="If issuer key was generated, save it here.")
def forge_cmd(
    owner_key_path: Path | None,
    issuer_key_path: Path | None,
    beacon_source: str,
    beacon_round: int,
    beacon_hex: str | None,
    output_path: Path,
    save_owner_key: Path | None,
    save_issuer_key: Path | None,
) -> None:
    """Run a birth ceremony and write a signed Soul manifest."""

    owner_kp = _load_key(owner_key_path)
    issuer_kp = _load_key(issuer_key_path)

    if owner_key_path is None and save_owner_key:
        _save_key(owner_kp, save_owner_key)
    if issuer_key_path is None and save_issuer_key:
        _save_key(issuer_kp, save_issuer_key)

    beacon_bytes = bytes.fromhex(beacon_hex) if beacon_hex else os.urandom(32)
    owner_entropy, owner_salt = fresh_owner_entropy()

    inputs = CeremonyInputs(
        issued_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        beacon=BeaconValue(source=beacon_source, round=beacon_round, value=beacon_bytes),
        owner_entropy=owner_entropy,
        owner_salt=owner_salt,
        issuer=issuer_kp,
        owner=owner_kp,
    )

    manifest = mint(inputs)
    output_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")

    click.echo(f"minted {manifest['soul_id']}")
    click.echo(f"  archetype:   {manifest['birth']['core']['archetype']}")
    click.echo(f"  written to:  {output_path}")


# ---------------------------------------------------------------------------
# verify: check a Soul manifest
# ---------------------------------------------------------------------------


@cli.command("verify")
@click.argument("manifest_path", type=click.Path(path_type=Path, exists=True))
@click.option("--quiet", is_flag=True, help="Only print the final verdict.")
def verify_cmd(manifest_path: Path, quiet: bool) -> None:
    """Verify a Soul manifest end-to-end."""

    manifest = json.loads(Path(manifest_path).read_text())
    result = verify_manifest(manifest)

    if not quiet:
        click.echo(result.summary())
    verdict = "VALID" if result.ok else "INVALID"
    click.echo(f"{verdict}: {manifest.get('soul_id', '<no id>')}")
    sys.exit(0 if result.ok else 1)


# ---------------------------------------------------------------------------
# describe: pretty-print a Soul's personality (no crypto checks)
# ---------------------------------------------------------------------------


@cli.command("describe")
@click.argument("manifest_path", type=click.Path(path_type=Path, exists=True))
def describe_cmd(manifest_path: Path) -> None:
    """Print a human-readable description of a Soul's birth core."""

    manifest = json.loads(Path(manifest_path).read_text())
    core = manifest["birth"]["core"]

    click.echo(f"Soul: {manifest['soul_id']}")
    click.echo(f"Archetype: {core['archetype']}")
    click.echo(f"Resonant phoneme: {core['resonant_phoneme']}")
    click.echo("")
    click.echo("OCEAN:")
    for k, v in core["ocean"].items():
        click.echo(f"  {k:>18}: {v}")
    click.echo("Values:")
    for k, v in core["values"].items():
        click.echo(f"  {k:>18}: {v}")
    click.echo("Cognition:")
    for k, v in core["cognition"].items():
        click.echo(f"  {k:>24}: {v}")
    click.echo("Temperament:")
    for k, v in core["temperament"].items():
        click.echo(f"  {k:>12}: {v}")
    click.echo("Voice:")
    for k, v in core["voice"].items():
        click.echo(f"  {k:>22}: {v}")
    click.echo("Quirks:")
    for q in core["quirks"]:
        click.echo(f"  - {q}")


if __name__ == "__main__":
    cli()

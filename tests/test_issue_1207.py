"""Issue #1207: a two-image release (#1067/ADR-0133) publishes and pins both digests.

Since #1067 a commit has two images — ``ghcr.io/<repo>`` (the ``api`` target)
and ``ghcr.io/<repo>-worker`` (the ``worker`` target), both tagged
``sha-<commit>`` by main's CI, each with its own SBOM and attestations — and
[docs/docker.md](docs/docker.md#pulling-a-pre-built-image-adr0047) tells the
operator to pin **both** by digest in ``.env``.  #1207 found the release path
still single-image: the install/upgrade command blocks wrote only
``CTI_IMAGE``, and the release tooling resolved, attested, recorded and
published only the api image's digest.

These tests hold the two images together end to end: the README/upgrading
blocks pin both variables, ``scripts/release_files.sh`` resolves, attests and
records both images and writes two SBOMs, ``scripts/release.py notes`` prints
both digests, ``release.yml`` versions both recorded images, and
``scripts/check_clean_install.sh`` substitutes and checks both variables.

Static, except one dry run of ``release_files.sh`` with ``docker`` and ``gh``
stubbed (no registry, no attestations: the stubs answer for both images).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
README = (REPO / "README.md").read_text(encoding="utf-8")
UPGRADING = (REPO / "docs" / "upgrading.md").read_text(encoding="utf-8")
DOCKER_MD = (REPO / "docs" / "docker.md").read_text(encoding="utf-8")
COMPOSE = (REPO / "compose.yaml").read_text(encoding="utf-8")
RELEASE_FILES = (REPO / "scripts" / "release_files.sh").read_text(encoding="utf-8")
RELEASE_YML = (REPO / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
CHECK = (REPO / "scripts" / "check_clean_install.sh").read_text(encoding="utf-8")

API_DIGEST = "sha256:" + "ab" * 32
WORKER_DIGEST = "sha256:" + "cd" * 32
API_IMAGE = f"ghcr.io/stixaly/ctiparsor@{API_DIGEST}"
WORKER_IMAGE = f"ghcr.io/stixaly/ctiparsor-worker@{WORKER_DIGEST}"

ECHO_API = 'echo "CTI_IMAGE=ghcr.io/stixaly/ctiparsor@$digest" >> .env'
ECHO_WORKER = 'echo "CTI_WORKER_IMAGE=ghcr.io/stixaly/ctiparsor-worker@$worker_digest" >> .env'


def _block(text: str, name: str) -> list[str]:
    """The lines of the documentation's command block marked `name`."""
    m = re.search(rf"<!-- scripts/check_clean_install\.sh: {name} -->\n```bash\n(.*?)\n```", text, re.S)
    assert m, f"no block marked {name}"
    return m.group(1).split("\n")


# ── The documented install/upgrade blocks pin both images ───────────────────

def test_the_readme_install_block_sets_cti_image_and_cti_worker_image():
    lines = _block(README, "INSTALL_FILES")
    # Line 1 is the values line scripts/clean_install_journey.py validates and the check replaces.
    assert re.fullmatch(r"version=\S+ digest=sha256:[0-9a-f]{64}", lines[0])
    # Line 2 carries the worker image's digest; the check replaces it too.
    assert re.fullmatch(r"worker_digest=sha256:[0-9a-f]{64}", lines[1])
    assert lines[-2] == ECHO_API
    assert lines[-1] == ECHO_WORKER


def test_the_upgrading_block_sets_both_variables_and_clears_both_on_upgrade():
    lines = _block(UPGRADING, "UPGRADE_COMMANDS")
    assert re.fullmatch(r"old=\S+ new=\S+ digest=sha256:[0-9a-f]{64}", lines[0])
    assert re.fullmatch(r"worker_digest=sha256:[0-9a-f]{64}", lines[1])
    assert any(line.startswith("sed -i") and "/^CTI_IMAGE=/d" in line and "/^CTI_WORKER_IMAGE=/d" in line
               for line in lines), "the upgrade must drop both old pins before writing the new ones"
    assert lines[-6] == ECHO_API
    assert lines[-5] == ECHO_WORKER
    # Only the service images are rebuilt. Both release images stay pinned.
    assert lines[-4:-1] == [
        "docker compose pull",
        "if [ -f docker/patched/Dockerfile ]; then bash scripts/rebuild_service_images.sh; fi",
        "docker compose up -d",
    ]
    assert not any("build" in line.split() for line in lines)


def test_docker_md_promises_both_digests_and_points_at_the_release_notes():
    assert re.search(r"CTI_IMAGE=ghcr\.io/stixaly/ctiparsor@sha256:<digest of the api image from the Release notes>",
                     DOCKER_MD)
    assert re.search(r"CTI_WORKER_IMAGE=ghcr\.io/stixaly/ctiparsor-worker@sha256:<digest of the worker image>",
                     DOCKER_MD)
    assert "Release notes" in DOCKER_MD


def test_compose_pins_both_images_and_says_a_release_pins_both():
    assert re.search(r"^x-worker-image: &worker-image\n  image: \$\{CTI_WORKER_IMAGE:-ctiparsor:worker\}",
                     COMPOSE, re.M)
    assert "A release pins both" in COMPOSE


# ── release.py notes carries both digests ────────────────────────────────────

def test_notes_with_both_images_print_both_digests_and_both_sboms():
    from scripts.release import release_notes
    notes = release_notes(REPO, "1.0.0", image=API_IMAGE, worker_image=WORKER_IMAGE)
    assert "## Container images" in notes
    # The pin block an operator copies into .env, both variables by digest.
    assert f"CTI_IMAGE={API_IMAGE}" in notes
    assert f"CTI_WORKER_IMAGE={WORKER_IMAGE}" in notes
    # Both images are pulled and both attestations verified, by digest.
    assert f"docker pull {API_IMAGE}" in notes
    assert f"docker pull {WORKER_IMAGE}" in notes
    assert notes.count("--signer-workflow Stixaly/CTIParsor/.github/workflows/ci.yml "
                       "--source-ref refs/heads/main") >= 2
    assert f"gh attestation verify oci://{API_IMAGE}" in notes
    assert f"gh attestation verify oci://{WORKER_IMAGE}" in notes
    # Both SBOM files are named.
    assert "ctiparsor-1.0.0-image.cdx.json" in notes
    assert "ctiparsor-1.0.0-worker-image.cdx.json" in notes
    assert "{" not in notes  # every placeholder of the annex was filled


def test_notes_cli_accepts_worker_image_and_refuses_it_without_image_or_digest(capsys):
    from scripts.release import main
    assert main(["notes", "1.0.0", "--image", API_IMAGE, "--worker-image", WORKER_IMAGE]) == 0
    out = capsys.readouterr().out
    assert f"CTI_WORKER_IMAGE={WORKER_IMAGE}" in out
    assert main(["notes", "1.0.0", "--worker-image", WORKER_IMAGE]) == 1
    assert "--worker-image" in capsys.readouterr().err
    assert main(["notes", "1.0.0", "--image", API_IMAGE, "--worker-image", "ghcr.io/stixaly/ctiparsor-worker"]) == 1
    assert "digest" in capsys.readouterr().err


# ── release_files.sh resolves, attests and records both images ───────────────

def test_release_files_sh_resolves_attests_and_publishes_both_images():
    assert 'worker_name="$name-worker"' in RELEASE_FILES
    # Both sha-<commit> tags are resolved to a digest.
    assert re.search(r"sha-\$commit.*\$name|\$name.*sha-\$commit", RELEASE_FILES) or "digest_of" in RELEASE_FILES
    assert "worker" in RELEASE_FILES and "release/worker-image" in RELEASE_FILES
    # Both images' attestations are verified against ci.yml on main at <commit>.
    assert RELEASE_FILES.count("--source-digest \"$commit\"") >= 1
    # Two SBOMs, from each image's own verified attestation.
    assert "ctiparsor-$version-image.cdx.json" in RELEASE_FILES
    assert "ctiparsor-$version-worker-image.cdx.json" in RELEASE_FILES
    # SHA256SUMS covers the archive and both SBOMs; the notes get both refs.
    assert "--worker-image" in RELEASE_FILES and "--image" in RELEASE_FILES
    assert subprocess.run(["bash", "-n", str(REPO / "scripts" / "release_files.sh")],
                          capture_output=True).returncode == 0


def _stub_bin(tmp_path: Path) -> Path:
    """A bin/ with stub `docker` and `gh` answering for both images."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "docker").write_text(f"""#!/usr/bin/env bash
# Stub: buildx imagetools inspect NAME:sha-<commit> answers the digest NAME would have.
if [ "$1" = buildx ] && [ "$2" = imagetools ] && [ "$3" = inspect ]; then
    case "$4" in
        *-worker:*) echo '{{"digest": "{WORKER_DIGEST}"}}' ;;
        *)          echo '{{"digest": "{API_DIGEST}"}}' ;;
    esac
    exit 0
fi
echo "stub docker: refused: $*" >&2
exit 1
""")
    (bin_dir / "gh").write_text("""#!/usr/bin/env bash
# Stub: `gh attestation verify oci://REF ... --format json` answers one CycloneDX
# attestation whose predicate names the subject, so each SBOM is its image's own.
subject=""
for a in "$@"; do case "$a" in oci://*) subject="$a" ;; esac; done
case " $* " in
  *" --format json "*)
    printf '[{"verificationResult": {"statement": {"predicateType": "https://cyclonedx.org/bom", '
    printf '"predicate": {"bomFormat": "CycloneDX", "specVersion": "1.6", "subject": "%s"}}}}]\\n' "$subject"
    ;;
esac
exit 0
""")
    for f in (bin_dir / "docker", bin_dir / "gh"):
        f.chmod(0o755)
    return bin_dir


def _release_tree(tmp_path: Path) -> None:
    """A minimal releasable tree: the version files, a CHANGELOG section, the two scripts, one commit."""
    (tmp_path / "pipeline").mkdir()
    (tmp_path / "pipeline" / "__init__.py").write_text('__version__ = "1.2.3"\n', encoding="utf-8")
    (tmp_path / "frontend").mkdir()
    (tmp_path / "frontend" / "package.json").write_text('{"name": "ctiparsor", "version": "1.2.3"}\n',
                                                        encoding="utf-8")
    (tmp_path / "frontend" / "package-lock.json").write_text(
        '{"name": "ctiparsor", "version": "1.2.3", "packages": {"": {"version": "1.2.3"}}}\n', encoding="utf-8")
    (tmp_path / "CHANGELOG.md").write_text(
        "# Changelog\n\n## [Unreleased]\n\n## [1.2.3] - 2026-12-19\n\n#### Entry, 2026-12-19\n\nText.\n",
        encoding="utf-8")
    (tmp_path / "scripts").mkdir()
    shutil.copy(REPO / "scripts" / "release.py", tmp_path / "scripts" / "release.py")
    shutil.copy(REPO / "scripts" / "release_files.sh", tmp_path / "scripts" / "release_files.sh")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "x"],
                   cwd=tmp_path, check=True)


def test_release_files_dry_run_writes_notes_with_both_digests_and_two_sboms(tmp_path):
    """The dry run of #1207's acceptance: notes carry both digests, dist/ holds two SBOMs."""
    _release_tree(tmp_path)
    bin_dir = _stub_bin(tmp_path)
    commit = "b" * 40
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "GITHUB_REPOSITORY": "Stixaly/CTIParsor"}
    done = subprocess.run(["bash", "scripts/release_files.sh", "v1.2.3", commit], cwd=tmp_path, env=env,
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stdout + done.stderr
    assert API_IMAGE in done.stdout and WORKER_IMAGE in done.stdout

    notes = (tmp_path / "release" / "notes.md").read_text(encoding="utf-8")
    assert f"CTI_IMAGE=ghcr.io/stixaly/ctiparsor@{API_DIGEST}" in notes
    assert f"CTI_WORKER_IMAGE=ghcr.io/stixaly/ctiparsor-worker@{WORKER_DIGEST}" in notes
    assert f"docker pull {API_IMAGE}" in notes and f"docker pull {WORKER_IMAGE}" in notes

    assert (tmp_path / "release" / "image").read_text(encoding="utf-8").strip() == API_IMAGE
    assert (tmp_path / "release" / "worker-image").read_text(encoding="utf-8").strip() == WORKER_IMAGE

    dist = tmp_path / "release" / "dist"
    assert (dist / "ctiparsor-1.2.3.tar.gz").is_file()
    api_sbom = json.loads((dist / "ctiparsor-1.2.3-image.cdx.json").read_text(encoding="utf-8"))
    worker_sbom = json.loads((dist / "ctiparsor-1.2.3-worker-image.cdx.json").read_text(encoding="utf-8"))
    # Each SBOM is its own image's attested predicate, not the other's.
    assert api_sbom["subject"] == f"oci://{API_IMAGE}"
    assert worker_sbom["subject"] == f"oci://{WORKER_IMAGE}"

    sums = (dist / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    assert len(sums) == 3 and all(line.split()[1].startswith("ctiparsor-1.2.3") for line in sums)
    assert any("worker-image.cdx.json" in line for line in sums)
    checked = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=dist, capture_output=True, text=True)
    assert checked.returncode == 0, checked.stdout + checked.stderr


# ── release.yml versions both recorded images ────────────────────────────────

def test_release_yml_reads_both_recorded_digests_and_versions_both_images():
    assert "release/worker-image" in RELEASE_YML
    assert "release/image" in RELEASE_YML
    # Both jobs still go through the one script.
    assert RELEASE_YML.count("scripts/release_files.sh") >= 2
    # The header says the Release carries both SBOMs and both digests in the notes.
    assert "worker" in RELEASE_YML.split("jobs:")[0]


# ── check_clean_install.sh substitutes and checks both variables ─────────────

def test_check_clean_install_substitutes_and_checks_both_digests():
    assert 'WORKER_NAME="$IMAGE_NAME-worker"' in CHECK
    # The candidate's worker digest is resolved from the sha-<commit> tag of the worker package.
    assert re.search(r"CAND_WORKER_DIGEST=.*sha-\$COMMIT", CHECK, re.S)
    # Both values lines are replaced: the install block's and the upgrade block's.
    assert "worker_digest=$PREV_WORKER_DIGEST" in CHECK
    assert "worker_digest=$CAND_WORKER_DIGEST" in CHECK
    # The previous release's worker digest is read from the README block's second line.
    assert re.search(r"worker_digest=\(sha256", CHECK)
    # The .env gate requires both pins by digest.
    assert "CTI_WORKER_IMAGE=$WORKER_NAME@$PREV_WORKER_DIGEST" in CHECK
    assert "CTI_IMAGE=$IMAGE_NAME@$PREV_DIGEST" in CHECK
    assert subprocess.run(["bash", "-n", str(REPO / "scripts" / "check_clean_install.sh")],
                          capture_output=True).returncode == 0

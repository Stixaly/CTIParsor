"""Deployment files: the build context, the air-gap bundle, the two proxies,
the compose environment and the CI images."""
from __future__ import annotations

import fnmatch
import ipaddress
import os
import re
import shutil
import subprocess
from pathlib import Path, PurePosixPath

import pytest
import yaml

from pipeline.web_capture import _ip_is_public

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / "scripts" / "offline_lib_docker.sh"
SERVICES = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))["services"]

requires_bash = pytest.mark.skipif(not shutil.which("bash"), reason="the offline scripts are bash")
requires_ssh_keygen = pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="signing needs ssh-keygen")


# ── .dockerignore ─────────────────────────────────────────────────────────────

def _in_context(path: str) -> bool:
    """Whether .dockerignore leaves `path` in the build context: each pattern is
    anchored at the root unless it starts with `**/`, matches a file or one of its
    parent directories, and the last match wins."""
    ignored = False
    parts = PurePosixPath(path).parts
    for line in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines():
        pattern = line.strip()
        if not pattern or pattern.startswith("#"):
            continue
        keep = pattern.startswith("!")
        pattern = pattern.lstrip("!").rstrip("/")
        any_depth = pattern.startswith("**/")
        wanted = pattern.removeprefix("**/").split("/")
        starts = range(len(parts)) if any_depth else range(1)
        if any(len(parts) >= start + len(wanted)
               and all(fnmatch.fnmatchcase(part, glob) for part, glob in zip(parts[start:], wanted, strict=False))
               for start in starts):
            ignored = not keep
    return not ignored


def _copied_directories() -> list[str]:
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    found = re.findall(r"^COPY (?!--from)(\S+/) \S+$", text, re.MULTILINE)
    assert "docker/" in found, "the Dockerfile scan is wrong"
    return found


@pytest.mark.parametrize("name", [".env", ".env.local", ".env.bak", ".secrets/db_password"])
def test_no_env_file_or_secret_of_a_copied_directory_enters_the_context(name: str) -> None:
    for directory in [*_copied_directories(), "", "docker/opencti-test/", "frontend/", "a/b/c/"]:
        assert not _in_context(directory + name), directory + name


@pytest.mark.parametrize("path", [".env.example", "docker/opencti-test/.env.example", "docker/entrypoint.sh"])
def test_the_example_files_and_the_code_stay_in_the_context(path: str) -> None:
    assert _in_context(path)


# ── The air-gap bundle ────────────────────────────────────────────────────────

MANIFEST = 'BUNDLE_ARCH=x86_64\nBUNDLE_GIT_REV=abc1234\nBUNDLE_IMAGES="ctiparsor:local postgres:18@sha256:ab"\n'


def _bash(script: str, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-euc", f'source "$1"; shift; {script}', "bash", str(LIB), *args],
                          env={"PATH": os.environ["PATH"], **(env or {})}, capture_output=True, text=True,
                          timeout=60)


def _bundle(tmp_path: Path, manifest: str = MANIFEST) -> Path:
    """A staged bundle with its SHA256SUMS, written the way anyone can write one."""
    bundle = tmp_path / "offline"
    bundle.mkdir()
    (bundle / "bundle.env").write_text(manifest, encoding="utf-8")
    (bundle / "images.tar.gz").write_bytes(b"images")
    subprocess.run("find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS",
                   shell=True, cwd=bundle, check=True)
    return bundle


def _validate(bundle: Path, **env: str) -> subprocess.CompletedProcess:
    env.setdefault("OFFLINE_FORCE", "1")   # the architecture of the test host is not the point
    return _bash('offline_validate_bundle "$1"; echo "images=$BUNDLE_IMAGES"', str(bundle), env=env)


def _digest(bundle: Path) -> str:
    return _bash('offline_bundle_digest "$1"', str(bundle)).stdout.strip()


def _key(tmp_path: Path, name: str) -> tuple[Path, str]:
    """A fresh signing key, and its allowed_signers line."""
    key = tmp_path / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    return key, f"{name}@example.org " + key.with_suffix(".pub").read_text(encoding="utf-8")


def _signed_bundle(tmp_path: Path) -> tuple[Path, Path]:
    bundle = _bundle(tmp_path)
    key, line = _key(tmp_path, "builder")
    (tmp_path / "allowed_signers").write_text(line, encoding="utf-8")
    done = _bash('offline_seal_bundle "$1"', str(bundle), env={"OFFLINE_SIGNING_KEY": str(key)})
    assert done.returncode == 0, done.stderr
    return bundle, tmp_path / "allowed_signers"


@requires_bash
def test_a_bundle_with_no_proof_of_origin_is_refused(tmp_path: Path) -> None:
    done = _validate(_bundle(tmp_path))
    assert done.returncode != 0
    for name in ("OFFLINE_ALLOWED_SIGNERS", "OFFLINE_BUNDLE_DIGEST", "OFFLINE_ALLOW_UNVERIFIED=1"):
        assert name in done.stderr
    assert "checksums OK" not in done.stdout


@requires_bash
def test_the_digest_or_an_explicit_choice_lets_the_bundle_in(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    by_digest = _validate(bundle, OFFLINE_BUNDLE_DIGEST=_digest(bundle).upper())
    assert by_digest.returncode == 0, by_digest.stderr
    assert "images=ctiparsor:local postgres:18@sha256:ab" in by_digest.stdout
    unverified = _validate(bundle, OFFLINE_ALLOW_UNVERIFIED="1")
    assert unverified.returncode == 0, unverified.stderr
    assert "NOT verified" in unverified.stderr


@requires_bash
def test_a_wrong_digest_is_refused_even_with_the_explicit_choice(tmp_path: Path) -> None:
    done = _validate(_bundle(tmp_path), OFFLINE_BUNDLE_DIGEST="0" * 64, OFFLINE_ALLOW_UNVERIFIED="1")
    assert done.returncode != 0
    assert "does not match OFFLINE_BUNDLE_DIGEST" in done.stderr


@requires_bash
@pytest.mark.parametrize("extra", ["extra.sh", ".hidden", "sub/bundle.env", "sub/SHA256SUMS"])
def test_a_file_the_checksums_do_not_list_is_refused(tmp_path: Path, extra: str) -> None:
    bundle = _bundle(tmp_path)
    (bundle / extra).parent.mkdir(exist_ok=True)
    (bundle / extra).write_text("x", encoding="utf-8")
    done = _validate(bundle, OFFLINE_ALLOW_UNVERIFIED="1")
    assert done.returncode != 0
    assert "not a file listed in SHA256SUMS" in done.stderr


@requires_bash
def test_a_bundle_directory_that_is_a_link_is_refused(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(bundle)
    for path in (link, f"{link}/"):
        assert _validate(path, OFFLINE_ALLOW_UNVERIFIED="1").returncode != 0
    assert _validate(bundle, OFFLINE_ALLOW_UNVERIFIED="1").returncode == 0


def test_the_documented_commands_unpack_a_bundle_outside_the_source_tree() -> None:
    for name in ("README.md", "docs/deployment.md", "scripts/package_offline_docker.sh",
                 "scripts/package_offline_corpora.sh"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert re.search(r"tar xf \S.* -C (\.\./)?bundle", text), name
        assert not re.search(r"tar xf \S+ offline\b", text), name


@requires_bash
def test_a_link_in_the_bundle_is_refused(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    (bundle / "cti-cache.tar.gz").symlink_to("/etc/hostname")
    assert _validate(bundle, OFFLINE_ALLOW_UNVERIFIED="1").returncode != 0


@requires_bash
@pytest.mark.parametrize("line", [
    'BUNDLE_GIT_REV=$(touch marker)', 'BUNDLE_GIT_REV=`touch marker`', 'BUNDLE_IMAGES="a; touch marker"',
    'BUNDLE_ARCH=x86_64; touch marker', 'touch marker', 'PATH=/tmp', 'BUNDLE_OTHER=1',
    'BUNDLE_IMAGES="--help"', 'BUNDLE_IMAGES=*',
])
def test_bundle_env_is_read_as_data_and_nothing_else(tmp_path: Path, line: str) -> None:
    bundle = _bundle(tmp_path, MANIFEST + line + "\n")
    done = subprocess.run(["bash", "-euc", 'source "$1"; offline_validate_bundle "$2"', "bash", str(LIB),
                           str(bundle)], cwd=tmp_path,
                          env={"PATH": os.environ["PATH"], "OFFLINE_ALLOW_UNVERIFIED": "1"},
                          capture_output=True, text=True, timeout=60)
    assert done.returncode != 0
    assert "line 4" in done.stderr
    assert not list(tmp_path.rglob("marker"))


@requires_bash
def test_bundle_values_do_not_come_from_the_shell(tmp_path: Path) -> None:
    done = _bash('offline_read_bundle_env "$1"; echo "model=[$BUNDLE_OLLAMA_MODEL]"',
                 str(_bundle(tmp_path) / "bundle.env"), env={"BUNDLE_OLLAMA_MODEL": "from-the-shell"})
    assert done.stdout.strip() == "model=[]", done.stderr


@requires_bash
@requires_ssh_keygen
def test_a_signed_bundle_is_accepted_for_its_signer(tmp_path: Path) -> None:
    bundle, signers = _signed_bundle(tmp_path)
    assert "SHA256SUMS.sig" not in (bundle / "SHA256SUMS").read_text(encoding="utf-8")
    done = _validate(bundle, OFFLINE_ALLOWED_SIGNERS=str(signers))
    assert done.returncode == 0, done.stderr
    assert "signature OK (signer: builder@example.org)" in done.stdout


@requires_bash
@requires_ssh_keygen
def test_rewritten_checksums_are_refused_even_with_the_explicit_choice(tmp_path: Path) -> None:
    bundle, _ = _signed_bundle(tmp_path)
    with (bundle / "SHA256SUMS").open("a", encoding="utf-8") as sums:
        sums.write("\n")
    done = _validate(bundle, OFFLINE_ALLOW_UNVERIFIED="1")
    assert done.returncode != 0
    assert "not a valid signature" in done.stderr


@requires_bash
@requires_ssh_keygen
def test_another_signer_or_a_removed_signature_is_refused(tmp_path: Path) -> None:
    bundle, signers = _signed_bundle(tmp_path)
    (tmp_path / "others").write_text(_key(tmp_path, "other")[1], encoding="utf-8")
    other = _validate(bundle, OFFLINE_ALLOWED_SIGNERS=str(tmp_path / "others"), OFFLINE_ALLOW_UNVERIFIED="1")
    assert other.returncode != 0
    assert "does not list" in other.stderr
    (bundle / "SHA256SUMS.sig").unlink()
    unsigned = _validate(bundle, OFFLINE_ALLOWED_SIGNERS=str(signers), OFFLINE_ALLOW_UNVERIFIED="1")
    assert unsigned.returncode != 0
    assert "not signed" in unsigned.stderr


@requires_bash
def test_sealing_prints_the_digest_the_target_asks_for(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    done = _bash('offline_seal_bundle "$1"', str(bundle))
    assert done.returncode == 0, done.stderr
    assert f"SHA256SUMS sha256: {_digest(bundle)}" in done.stdout
    assert not (bundle / "SHA256SUMS.sig").exists()
    assert _validate(bundle, OFFLINE_BUNDLE_DIGEST=_digest(bundle)).returncode == 0


@pytest.mark.parametrize("script", ["package_offline_docker.sh", "package_offline_corpora.sh"])
def test_both_packagers_seal_their_bundle(script: str) -> None:
    text = (ROOT / "scripts" / script).read_text(encoding="utf-8")
    assert 'offline_seal_bundle "$STAGE_DIR"' in text
    assert "offline_check_signing_key" in text


@pytest.mark.parametrize("script", ["setup.sh", "scripts/check_offline_bundle_docker.sh",
                                    "scripts/update_offline_corpora.sh"])
def test_every_install_path_validates_before_it_uses_the_bundle(script: str) -> None:
    text = (ROOT / script).read_text(encoding="utf-8")
    validated = text.index("\n", text.index("offline_validate_bundle \"$"))
    for use in ("offline_docker_load_images \"$", "offline_docker_restore", "docker run "):
        assert use not in text[:validated] or script == "setup.sh" and use == "docker run "
    assert not re.search(r"^\s*(source|\.)\s+\S*bundle\.env", text + LIB.read_text(encoding="utf-8"), re.MULTILINE)


# ── nginx ─────────────────────────────────────────────────────────────────────

def test_every_password_gated_location_is_rate_limited() -> None:
    conf = (ROOT / "docker" / "nginx" / "default.conf").read_text(encoding="utf-8")
    assert re.search(r"^limit_req_zone \$binary_remote_addr zone=gate:\d+m rate=10r/s;$", conf, re.MULTILINE)
    locations = re.findall(r"^    location (.+?) \{\n(.*?)^    \}$", conf, re.MULTILINE | re.DOTALL)
    assert {name for name, _ in locations} >= {"/", "= /metrics"}
    for name, body in locations:
        assert re.search(r"^\s*limit_req\s+zone=gate burst=1000 nodelay;$", body, re.MULTILINE), name
        assert re.search(r"^\s*limit_req_status\s+429;$", body, re.MULTILINE), name


# ── Squid ─────────────────────────────────────────────────────────────────────

MAPPED = ipaddress.ip_network("::ffff:0:0/96")   # how Squid stores IPv4: judged by the IPv4 lines


def _blocked_ranges() -> list[tuple[ipaddress._BaseAddress, ipaddress._BaseAddress]]:
    conf = (ROOT / "docker" / "squid" / "squid.conf").read_text(encoding="utf-8")
    ranges = []
    for entry in re.findall(r"^acl blocked_dst dst (\S+)$", conf, re.MULTILINE):
        if "-" in entry:
            first, last = (ipaddress.ip_address(part) for part in entry.split("-"))
        else:
            net = ipaddress.ip_network(entry)
            first, last = net[0], net[-1]
        ranges.append((first, last))
    return ranges


def _blocked(address, ranges) -> bool:
    return any(first.version == address.version and first <= address <= last for first, last in ranges)


def _python_networks():
    """Every network `ipaddress` builds its classification on, the globally
    reachable exceptions included."""
    for constants in (ipaddress._IPv4Constants, ipaddress._IPv6Constants):
        for name, value in vars(constants).items():
            if name.startswith("_") and "network" in name:
                yield from value if isinstance(value, list) else [value]


def test_squid_blocks_what_the_application_calls_not_public() -> None:
    """Both rule sets are piecewise constant, so their edges decide every address."""
    ranges = _blocked_ranges()
    networks = list(_python_networks())
    exceptions = [net for net in networks
                  if net in getattr(ipaddress._IPv4Constants, "_private_networks_exceptions", [])
                  + getattr(ipaddress._IPv6Constants, "_private_networks_exceptions", [])]
    edges = [edge for net in networks for edge in (net[0], net[-1])] + [edge for pair in ranges for edge in pair]
    checked = 0
    for edge in edges:
        for step in (-1, 0, 1):
            try:
                address = edge + step
            except ipaddress.AddressValueError:
                continue
            if address.version == 6 and address in MAPPED:
                continue
            checked += 1
            if not _ip_is_public(str(address)):
                assert _blocked(address, ranges), f"{address}: not public, and Squid lets it through"
            elif _blocked(address, ranges):
                assert any(address in net for net in exceptions), f"{address}: public, and Squid blocks it"
    assert checked > 100


def test_squid_has_no_range_next_to_the_ipv4_blocks() -> None:
    """Squid ignores a `first-last` range that ends just before the mapped range."""
    text = (ROOT / "docker" / "squid" / "squid.conf").read_text(encoding="utf-8")
    spans = re.findall(r"^acl blocked_dst dst (\S+)-(\S+)$", text, re.MULTILINE)
    assert all(ipaddress.ip_address(first) > MAPPED[-1] for first, _ in spans), spans


def test_squid_leaves_the_mapped_range_alone() -> None:
    ranges = _blocked_ranges()
    assert not _blocked(MAPPED[0], ranges) and not _blocked(MAPPED[-1], ranges)


# ── compose ───────────────────────────────────────────────────────────────────

def test_env_file_cannot_bring_the_database_password_into_a_container() -> None:
    with_env_file = {name for name, service in SERVICES.items() if "env_file" in service}
    assert with_env_file >= {"app", "worker", "bootstrap", "dev"}
    for name in with_env_file:
        assert SERVICES[name]["environment"]["CTI_DB_PASSWORD"] == "", name


def test_nothing_that_runs_in_a_container_reads_the_blanked_variable() -> None:
    sources = [ROOT / "docker" / "entrypoint.sh", ROOT / "main.py",
               *(ROOT / "api").rglob("*.py"), *(ROOT / "pipeline").rglob("*.py")]
    assert not [path for path in sources if "CTI_DB_PASSWORD" in path.read_text(encoding="utf-8")
                and re.search(r"""(environ|getenv)\W+['"]?CTI_DB_PASSWORD|\$\{?CTI_DB_PASSWORD""",
                              path.read_text(encoding="utf-8"))]


def test_prometheus_serves_reads_only() -> None:
    command = SERVICES["prometheus"]["command"]
    assert not [arg for arg in command if "enable-admin-api" in arg or "enable-lifecycle" in arg]
    assert "ports" not in SERVICES["prometheus"]
    # No password: it listens on the one network that Grafana alone shares with the app.
    assert "--web.listen-address=prometheus:9090" in command
    networks = {name: service.get("networks", {}) for name, service in SERVICES.items()}
    assert {name for name, joined in networks.items() if "monitoring" in joined} == {"app", "grafana"}
    assert networks["app"]["monitoring"] == {"aliases": ["prometheus"]}
    assert list(networks["grafana"]) == ["monitoring"]


# ── CI ────────────────────────────────────────────────────────────────────────

def test_the_service_images_of_ci_are_pinned_by_digest() -> None:
    jobs = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))["jobs"]
    images = [service["image"] for job in jobs.values() for service in job.get("services", {}).values()]
    assert images
    for image in images:
        assert re.search(r"@sha256:[0-9a-f]{64}$", image), image


def test_no_checkout_leaves_the_token_in_the_git_config() -> None:
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        for name, job in yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"].items():
            for step in job.get("steps", []):
                if str(step.get("uses", "")).startswith("actions/checkout@"):
                    assert step.get("with", {}).get("persist-credentials") is False, (path.name, name)

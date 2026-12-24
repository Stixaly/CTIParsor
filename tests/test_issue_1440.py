"""Tests for automated HTTPS proxy setup (`bash setup.sh --https`, issue #1440)."""
from __future__ import annotations

import base64
import http.server
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

pytestmark = pytest.mark.skipif(
    not shutil.which("bash") or not shutil.which("openssl"),
    reason="setup.sh --https requires bash and openssl",
)

FAKE_DOCKER = """#!/usr/bin/env bash
case "$1" in
    --version) echo "Docker version 27.0.0, build fake" ;;
    info) exit 0 ;;
    compose)
        if [ "$2" = "version" ]; then
            if [ "$3" = "--short" ]; then echo "2.29.0"; else echo "Docker Compose version v2.29.0"; fi
            exit 0
        fi
        if [ "$2" = "config" ]; then
            exit 0
        fi
        exit 0
        ;;
    *) exit 1 ;;
esac
"""


def _prepare_workdir(tmp_path: Path, env_content: str | bytes | None = None) -> Path:
    work = tmp_path / "work"
    (work / "scripts").mkdir(parents=True)
    (work / "docker" / "nginx").mkdir(parents=True)

    shutil.copy2(ROOT / "setup.sh", work / "setup.sh")
    shutil.copy2(ROOT / "scripts" / "setup_https.sh", work / "scripts" / "setup_https.sh")
    shutil.copy2(ROOT / "docker" / "nginx" / "default.conf", work / "docker" / "nginx" / "default.conf")
    shutil.copy2(ROOT / "compose.yaml", work / "compose.yaml")
    shutil.copy2(ROOT / ".env.example", work / ".env.example")

    if env_content is not None:
        env_path = work / ".env"
        if isinstance(env_content, bytes):
            env_path.write_bytes(env_content)
        else:
            env_path.write_text(env_content, encoding="utf-8")
        env_path.chmod(0o600)

    return work


def _fake_bin(tmp_path: Path) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    docker_bin = bin_dir / "docker"
    docker_bin.write_text(FAKE_DOCKER, encoding="utf-8")
    docker_bin.chmod(0o755)
    return bin_dir


def _run_setup(
    work: Path,
    *args: str,
    env_overrides: dict[str, str] | None = None,
    use_fake_docker: bool = False,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    for key in list(env):
        if key.startswith("SETUP_HTTPS_"):
            del env[key]
    if use_fake_docker:
        bin_dir = _fake_bin(work.parent)
        env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
    if env_overrides:
        env.update(env_overrides)
    return subprocess.run(
        ["bash", str(work / "setup.sh"), *args],
        cwd=work,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=90,
    )


def _parse_env(path: Path) -> tuple[dict[str, str], list[str]]:
    values: dict[str, str] = {}
    duplicates: list[str] = []
    seen: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        if not raw or raw.lstrip().startswith("#") or "=" not in raw:
            continue
        key, val = raw.split("=", 1)
        if key in seen:
            duplicates.append(key)
        seen.add(key)
        values[key] = val
    return values, duplicates


def _make_cert(
    out_dir: Path,
    name: str,
    cn: str,
    san: str,
    days: int = 30,
) -> tuple[Path, Path]:
    cert = out_dir / f"{name}.crt"
    key = out_dir / f"{name}.key"
    cmd = [
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-days", str(days),
        "-keyout", str(key), "-out", str(cert),
        "-subj", f"/CN={cn}",
        "-addext", f"subjectAltName={san}",
    ]
    subprocess.run(cmd, check=True, capture_output=True, timeout=60)
    return cert, key


def _make_expired_cert(out_dir: Path, cn: str, san: str) -> tuple[Path, Path]:
    """Create a self-signed certificate whose validity ended in the past."""
    key = out_dir / "expired.key"
    csr = out_dir / "expired.csr"
    cert = out_dir / "expired.crt"
    ext = out_dir / "expired.ext"
    ext.write_text(f"subjectAltName={san}\n", encoding="utf-8")

    subprocess.run(
        ["openssl", "genrsa", "-out", str(key), "2048"],
        check=True, capture_output=True, timeout=60,
    )
    subprocess.run(
        ["openssl", "req", "-new", "-key", str(key), "-out", str(csr), "-subj", f"/CN={cn}"],
        check=True, capture_output=True, timeout=60,
    )
    proc = subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(csr), "-signkey", str(key),
            "-out", str(cert), "-extfile", str(ext),
            "-not_before", "20200101000000Z", "-not_after", "20200102000000Z",
        ],
        capture_output=True, text=True, timeout=60,
    )
    if proc.returncode != 0:
        # Older OpenSSL fallback via `openssl ca` with fake index/serial
        ca_dir = out_dir / "ca"
        ca_dir.mkdir(exist_ok=True)
        (ca_dir / "index.txt").write_text("", encoding="utf-8")
        (ca_dir / "serial").write_text("01\n", encoding="utf-8")
        ca_cnf = ca_dir / "ca.cnf"
        ca_cnf.write_text(
            f"""[ca]
default_ca = CA_default
[CA_default]
dir = {ca_dir}
database = {ca_dir}/index.txt
new_certs_dir = {ca_dir}
serial = {ca_dir}/serial
private_key = {key}
certificate = {out_dir}/tmp_ca.crt
default_md = sha256
policy = policy_any
x509_extensions = v3_ext
[policy_any]
commonName = supplied
[v3_ext]
subjectAltName = {san}
""",
            encoding="utf-8",
        )
        subprocess.run(
            [
                "openssl", "req", "-x509", "-key", str(key),
                "-out", str(out_dir / "tmp_ca.crt"), "-days", "1", "-subj", f"/CN={cn}",
            ],
            check=True, capture_output=True, timeout=60,
        )
        subprocess.run(
            [
                "openssl", "ca", "-batch", "-config", str(ca_cnf),
                "-in", str(csr), "-out", str(cert),
                "-startdate", "20200101000000Z", "-enddate", "20200102000000Z",
            ],
            check=True, capture_output=True, timeout=60,
        )
    return cert, key


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_legacy_setup_without_https_and_flag_rejections(tmp_path: Path):
    work = _prepare_workdir(tmp_path)

    # Without --https: normal setup.sh creates .env and .secrets, no nginx artifacts.
    done = _run_setup(work, use_fake_docker=True)
    assert done.returncode == 0, done.stdout + done.stderr
    assert (work / ".secrets" / "db_password").is_file()
    assert not (work / "docker" / "nginx" / "certs").exists()
    assert not (work / "docker" / "nginx" / "htpasswd").exists()

    # Reject combining --https and --offline=...
    combo = _run_setup(work, "--https", "--offline=/tmp/bundle", use_fake_docker=True)
    assert combo.returncode == 2
    assert "Cannot combine --https and --offline" in (combo.stdout + combo.stderr)

    # Reject unknown flags with exit code 2.
    unknown = _run_setup(work, "--no-such-flag", use_fake_docker=True)
    assert unknown.returncode == 2
    assert "Unknown option" in (unknown.stdout + unknown.stderr)


@pytest.mark.parametrize(
    "host,check_flag",
    [
        ("cti.example.internal", "-checkhost"),
        ("127.0.0.1", "-checkip"),
    ],
)
def test_fresh_https_install_dns_and_ip(tmp_path: Path, host: str, check_flag: str):
    secret_pw = "UltraSecretGatePass!9876"
    work = _prepare_workdir(
        tmp_path,
        env_content=(
            "LLM_PROVIDER=anthropic\n"
            "ANTHROPIC_API_KEY=sk-ant-test-key-do-not-print\n"
            "CTI_DB_PASSWORD=db-secret-do-not-print\n"
        ),
    )

    done = _run_setup(
        work,
        "--https",
        env_overrides={
            "SETUP_HTTPS_SKIP_DOCKER_CHECK": "1",
            "SETUP_HTTPS_HOST": host,
            "SETUP_HTTPS_BIND": "127.0.0.1",
            "SETUP_HTTPS_PORT": "9443",
            "SETUP_HTTPS_SELF_SIGNED": "1",
            "SETUP_HTTPS_USER": "alice",
            "SETUP_HTTPS_PASSWORD": secret_pw,
        },
    )
    combined = done.stdout + done.stderr
    assert done.returncode == 0, combined
    assert secret_pw not in combined
    assert "sk-ant-test-key-do-not-print" not in combined
    assert "db-secret-do-not-print" not in combined
    assert "SHA256 Fingerprint=" in combined or "sha256 Fingerprint=" in combined
    assert f"https://{host}:9443" in combined
    assert "docker compose exec app python -m api.admin create-admin --username alice" in combined

    crt = work / "docker" / "nginx" / "certs" / "cti.crt"
    key = work / "docker" / "nginx" / "certs" / "cti.key"
    htpasswd = work / "docker" / "nginx" / "htpasswd"
    assert crt.is_file() and key.is_file() and htpasswd.is_file()
    assert "$apr1$" not in htpasswd.read_text(encoding="utf-8")

    # Verify SAN matches host/IP.
    check = subprocess.run(
        ["openssl", "x509", "-in", str(crt), "-noout", check_flag, host],
        capture_output=True, text=True, check=True, timeout=30,
    )
    assert "does match certificate" in check.stdout

    # Backup created.
    backups = list(work.glob(".env.bak.*"))
    assert len(backups) == 1
    assert (backups[0].stat().st_mode & 0o777) == 0o600

    # .env contents verified.
    env_vals, dupes = _parse_env(work / ".env")
    assert dupes == []
    assert env_vals["CTI_BIND"] == "127.0.0.1"
    assert env_vals["CTI_TLS_BIND"] == "127.0.0.1"
    assert env_vals["CTI_TLS_PORT"] == "9443"
    assert env_vals["AUTH_MODE"] == "local"
    assert env_vals["FORWARDED_ALLOW_IPS"] == "*"
    assert env_vals["COMPOSE_PROFILES"] == "proxy"
    assert env_vals.get("ALLOW_PLAINTEXT_HTTP", "0") not in {"1", "true", "yes", "on"}
    allowed = env_vals["API_ALLOWED_HOSTS"].split(",")
    for expected in ("localhost", "127.0.0.1", "[::1]", "app", host):
        assert expected in allowed


def test_idempotent_rerun_preserves_secrets_and_files(tmp_path: Path):
    work = _prepare_workdir(
        tmp_path,
        env_content=(
            "LLM_PROVIDER=anthropic\r\n"
            "ANTHROPIC_API_KEY=sk-ant-keep-me\r\n"
            "CTI_DB_PASSWORD=keep-db-pass\r\n"
        ),
    )

    first = _run_setup(
        work,
        "--https",
        env_overrides={
            "SETUP_HTTPS_SKIP_DOCKER_CHECK": "1",
            "SETUP_HTTPS_HOST": "cti.example.internal",
            "SETUP_HTTPS_SELF_SIGNED": "1",
            "SETUP_HTTPS_USER": "alice",
            "SETUP_HTTPS_PASSWORD": "InitialPassword!1",
        },
    )
    assert first.returncode == 0, first.stdout + first.stderr

    crt_bytes = (work / "docker" / "nginx" / "certs" / "cti.crt").read_bytes()
    key_bytes = (work / "docker" / "nginx" / "certs" / "cti.key").read_bytes()
    ht_bytes = (work / "docker" / "nginx" / "htpasswd").read_bytes()

    # Re-run without replacement cert/key or htpasswd credentials.
    second = _run_setup(
        work,
        "--https",
        env_overrides={
            "SETUP_HTTPS_SKIP_DOCKER_CHECK": "1",
            "SETUP_HTTPS_HOST": "cti.example.internal",
        },
    )
    assert second.returncode == 0, second.stdout + second.stderr
    assert (work / "docker" / "nginx" / "certs" / "cti.crt").read_bytes() == crt_bytes
    assert (work / "docker" / "nginx" / "certs" / "cti.key").read_bytes() == key_bytes
    assert (work / "docker" / "nginx" / "htpasswd").read_bytes() == ht_bytes

    env_vals, dupes = _parse_env(work / ".env")
    assert dupes == []
    assert env_vals["CTI_DB_PASSWORD"] == "keep-db-pass"
    assert env_vals["ANTHROPIC_API_KEY"] == "sk-ant-keep-me"
    assert env_vals["COMPOSE_PROFILES"] == "proxy"
    assert env_vals["API_ALLOWED_HOSTS"].split(",").count("cti.example.internal") == 1


@pytest.mark.parametrize("case", ["mismatch", "expired", "wrong_san"])
def test_invalid_cert_pairs_rollback_cleanly(tmp_path: Path, case: str):
    work = _prepare_workdir(
        tmp_path,
        env_content="CTI_DB_PASSWORD=orig-db\nAUTH_MODE=off\n",
    )
    original_env = (work / ".env").read_text(encoding="utf-8")
    certs_src = tmp_path / "certs_src"
    certs_src.mkdir()

    if case == "mismatch":
        cert, _ = _make_cert(certs_src, "a", "cti.example.internal", "DNS:cti.example.internal")
        _, key = _make_cert(certs_src, "b", "cti.example.internal", "DNS:cti.example.internal")
    elif case == "expired":
        cert, key = _make_expired_cert(certs_src, "cti.example.internal", "DNS:cti.example.internal")
    else:
        cert, key = _make_cert(certs_src, "wrong", "other.example.internal", "DNS:other.example.internal")

    done = _run_setup(
        work,
        "--https",
        env_overrides={
            "SETUP_HTTPS_SKIP_DOCKER_CHECK": "1",
            "SETUP_HTTPS_HOST": "cti.example.internal",
            "SETUP_HTTPS_CERT": str(cert),
            "SETUP_HTTPS_KEY": str(key),
            "SETUP_HTTPS_USER": "alice",
            "SETUP_HTTPS_PASSWORD": "SecretPassword!1",
        },
    )
    assert done.returncode != 0
    assert (work / ".env").read_text(encoding="utf-8") == original_env
    assert not (work / "docker" / "nginx" / "certs" / "cti.crt").exists()
    assert not (work / "docker" / "nginx" / "certs" / "cti.key").exists()
    assert not (work / "docker" / "nginx" / "htpasswd").exists()


def test_failed_rerun_preserves_existing_valid_files(tmp_path: Path):
    work = _prepare_workdir(tmp_path, env_content="CTI_DB_PASSWORD=orig-db\n")
    ok_run = _run_setup(
        work,
        "--https",
        env_overrides={
            "SETUP_HTTPS_SKIP_DOCKER_CHECK": "1",
            "SETUP_HTTPS_HOST": "cti.example.internal",
            "SETUP_HTTPS_SELF_SIGNED": "1",
            "SETUP_HTTPS_USER": "alice",
            "SETUP_HTTPS_PASSWORD": "ValidPassword!1",
        },
    )
    assert ok_run.returncode == 0, ok_run.stdout + ok_run.stderr

    env_before = (work / ".env").read_text(encoding="utf-8")
    crt_before = (work / "docker" / "nginx" / "certs" / "cti.crt").read_bytes()
    key_before = (work / "docker" / "nginx" / "certs" / "cti.key").read_bytes()
    ht_before = (work / "docker" / "nginx" / "htpasswd").read_bytes()

    certs_src = tmp_path / "bad"
    certs_src.mkdir()
    bad_cert, _ = _make_cert(certs_src, "a", "cti.example.internal", "DNS:cti.example.internal")
    _, bad_key = _make_cert(certs_src, "b", "cti.example.internal", "DNS:cti.example.internal")

    bad_run = _run_setup(
        work,
        "--https",
        env_overrides={
            "SETUP_HTTPS_SKIP_DOCKER_CHECK": "1",
            "SETUP_HTTPS_HOST": "cti.example.internal",
            "SETUP_HTTPS_CERT": str(bad_cert),
            "SETUP_HTTPS_KEY": str(bad_key),
            "SETUP_HTTPS_USER": "bob",
            "SETUP_HTTPS_PASSWORD": "NewPassword!2",
        },
    )
    assert bad_run.returncode != 0
    assert (work / ".env").read_text(encoding="utf-8") == env_before
    assert (work / "docker" / "nginx" / "certs" / "cti.crt").read_bytes() == crt_before
    assert (work / "docker" / "nginx" / "certs" / "cti.key").read_bytes() == key_before
    assert (work / "docker" / "nginx" / "htpasswd").read_bytes() == ht_before


@pytest.mark.parametrize(
    "override_key",
    ["SETUP_HTTPS_COMPOSE_TEST_CMD", "SETUP_HTTPS_NGINX_TEST_CMD"],
)
def test_validation_failure_rolls_back(tmp_path: Path, override_key: str):
    work = _prepare_workdir(
        tmp_path,
        env_content="CTI_DB_PASSWORD=orig-db\nAUTH_MODE=off\n",
    )
    original_env = (work / ".env").read_text(encoding="utf-8")

    done = _run_setup(
        work,
        "--https",
        env_overrides={
            "SETUP_HTTPS_SKIP_DOCKER_CHECK": "1",
            "SETUP_HTTPS_HOST": "cti.example.internal",
            "SETUP_HTTPS_SELF_SIGNED": "1",
            "SETUP_HTTPS_USER": "alice",
            "SETUP_HTTPS_PASSWORD": "SecretPassword!1",
            override_key: "false",
        },
    )
    assert done.returncode != 0
    assert (work / ".env").read_text(encoding="utf-8") == original_env
    assert not (work / "docker" / "nginx" / "certs" / "cti.crt").exists()
    assert not (work / "docker" / "nginx" / "certs" / "cti.key").exists()
    assert not (work / "docker" / "nginx" / "htpasswd").exists()


def test_coexistence_with_monitoring_oidc_and_plaintext_reset(tmp_path: Path):
    work = _prepare_workdir(
        tmp_path,
        env_content=(
            "CTI_DB_PASSWORD=orig-db\n"
            "COMPOSE_PROFILES=monitoring\n"
            "AUTH_MODE=oidc\n"
            "ALLOW_PLAINTEXT_HTTP=1\n"
        ),
    )

    first = _run_setup(
        work,
        "--https",
        env_overrides={
            "SETUP_HTTPS_SKIP_DOCKER_CHECK": "1",
            "SETUP_HTTPS_HOST": "cti.example.internal",
            "SETUP_HTTPS_SELF_SIGNED": "1",
            "SETUP_HTTPS_USER": "alice",
            "SETUP_HTTPS_PASSWORD": "SecretPassword!1",
        },
    )
    assert first.returncode == 0, first.stdout + first.stderr

    # Re-run to verify no duplicate profile entries.
    second = _run_setup(
        work,
        "--https",
        env_overrides={
            "SETUP_HTTPS_SKIP_DOCKER_CHECK": "1",
            "SETUP_HTTPS_HOST": "cti.example.internal",
        },
    )
    assert second.returncode == 0, second.stdout + second.stderr

    env_vals, dupes = _parse_env(work / ".env")
    assert dupes == []
    assert env_vals["COMPOSE_PROFILES"] == "monitoring,proxy"
    assert env_vals["AUTH_MODE"] == "oidc"
    assert env_vals["ALLOW_PLAINTEXT_HTTP"] == "0"


def test_real_docker_compose_config_ports(tmp_path: Path):
    if not shutil.which("docker"):
        pytest.skip("docker binary not installed")
    probe = subprocess.run(["docker", "compose", "version"], capture_output=True, text=True, timeout=15)
    if probe.returncode != 0:
        pytest.skip("docker compose plugin not available")

    work = _prepare_workdir(
        tmp_path,
        env_content="CTI_DB_PASSWORD=compose-test-secret\n",
    )
    done = _run_setup(
        work,
        "--https",
        env_overrides={
            "SETUP_HTTPS_SKIP_DOCKER_CHECK": "1",
            "SETUP_HTTPS_HOST": "cti.example.internal",
            "SETUP_HTTPS_BIND": "127.0.0.1",
            "SETUP_HTTPS_PORT": "9443",
            "SETUP_HTTPS_SELF_SIGNED": "1",
            "SETUP_HTTPS_USER": "alice",
            "SETUP_HTTPS_PASSWORD": "SecretPassword!1",
        },
    )
    assert done.returncode == 0, done.stdout + done.stderr

    cfg = subprocess.run(
        ["docker", "compose", "config"],
        cwd=work,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert cfg.returncode == 0, cfg.stderr
    assert "127.0.0.1" in cfg.stdout
    assert "8000" in cfg.stdout
    assert "9443" in cfg.stdout
    assert "proxy:" in cfg.stdout
    # Confirm app port stays on loopback and proxy exposes the configured TLS port.
    app_section = cfg.stdout.split("\n  app:\n", 1)[1].split("\n  backup", 1)[0]
    if "\n  capture-proxy:\n" in app_section:
        app_section = app_section.split("\n  capture-proxy:\n", 1)[0]
    assert 'host_ip: 127.0.0.1' in app_section
    assert 'published: "8000"' in app_section
    proxy_section = cfg.stdout.split("\n  proxy:\n", 1)[1].split("\nnetworks:", 1)[0]
    assert 'host_ip: 127.0.0.1' in proxy_section
    assert 'published: "9443"' in proxy_section


def _find_nginx() -> str | None:
    found = shutil.which("nginx")
    if found:
        return found
    for candidate in ("/usr/sbin/nginx", "/sbin/nginx"):
        if Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def test_real_nginx_https_basic_auth(tmp_path: Path):
    nginx_bin = _find_nginx()
    if not nginx_bin:
        pytest.skip("nginx binary not installed on host")

    work = _prepare_workdir(tmp_path, env_content="CTI_DB_PASSWORD=nginx-test-secret\n")
    pw = "NginxTestPass!42"
    done = _run_setup(
        work,
        "--https",
        env_overrides={
            "SETUP_HTTPS_SKIP_DOCKER_CHECK": "1",
            "SETUP_HTTPS_HOST": "127.0.0.1",
            "SETUP_HTTPS_BIND": "127.0.0.1",
            "SETUP_HTTPS_PORT": "9443",
            "SETUP_HTTPS_SELF_SIGNED": "1",
            "SETUP_HTTPS_USER": "alice",
            "SETUP_HTTPS_PASSWORD": pw,
        },
    )
    assert done.returncode == 0, done.stdout + done.stderr

    backend_port = _free_port()
    https_port = _free_port()

    class _MockHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            auth = self.headers.get("Authorization")
            body = f"ok auth={auth or 'dropped'}".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    backend = http.server.HTTPServer(("127.0.0.1", backend_port), _MockHandler)
    thread = threading.Thread(target=backend.serve_forever, daemon=True)
    thread.start()

    nginx_dir = Path(tempfile.mkdtemp(prefix="cti-nginx-test-"))
    nginx_proc: subprocess.Popen[str] | None = None
    try:
        for sub in ("body", "proxy", "fastcgi", "uwsgi", "scgi"):
            (nginx_dir / "temp" / sub).mkdir(parents=True)

        default_conf = (work / "docker" / "nginx" / "default.conf").read_text(encoding="utf-8")
        default_conf = (
            default_conf
            .replace("listen 8443 ssl;", f"listen 127.0.0.1:{https_port} ssl;")
            .replace("/etc/nginx/certs/cti.crt", f'"{work / "docker/nginx/certs/cti.crt"}"')
            .replace("/etc/nginx/certs/cti.key", f'"{work / "docker/nginx/certs/cti.key"}"')
            .replace("/etc/nginx/htpasswd", f'"{work / "docker/nginx/htpasswd"}"')
            .replace("http://app:8000", f"http://127.0.0.1:{backend_port}")
        )
        site_conf = nginx_dir / "site.conf"
        site_conf.write_text(default_conf, encoding="utf-8")
        main_conf = nginx_dir / "nginx.conf"
        main_conf.write_text(
            f"""pid "{nginx_dir / 'nginx.pid'}";
error_log stderr warn;
events {{}}
http {{
    client_body_temp_path "{nginx_dir / 'temp/body'}";
    proxy_temp_path "{nginx_dir / 'temp/proxy'}";
    fastcgi_temp_path "{nginx_dir / 'temp/fastcgi'}";
    uwsgi_temp_path "{nginx_dir / 'temp/uwsgi'}";
    scgi_temp_path "{nginx_dir / 'temp/scgi'}";
    access_log off;
    include "{site_conf}";
}}
""",
            encoding="utf-8",
        )

        nginx_proc = subprocess.Popen(
            [nginx_bin, "-g", "daemon off;", "-e", "stderr", "-p", str(nginx_dir), "-c", str(main_conf)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        ctx = ssl.create_default_context(cafile=str(work / "docker" / "nginx" / "certs" / "cti.crt"))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if nginx_proc.poll() is not None:
                _, err = nginx_proc.communicate(timeout=5)
                raise AssertionError(f"nginx exited early: {err}")
            try:
                with socket.create_connection(("127.0.0.1", https_port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise AssertionError("nginx did not start listening in time")

        url = f"https://127.0.0.1:{https_port}/"
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(url, context=ctx, timeout=5)
        assert exc_info.value.code == 401

        token = base64.b64encode(f"alice:{pw}".encode("utf-8")).decode("ascii")
        req = urllib.request.Request(url, headers={"Authorization": f"Basic {token}"})
        with urllib.request.urlopen(req, context=ctx, timeout=5) as resp:
            assert resp.status == 200
            body = resp.read().decode("utf-8")
            assert body == "ok auth=dropped"
    finally:
        if nginx_proc is not None and nginx_proc.poll() is None:
            nginx_proc.terminate()
            try:
                nginx_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                nginx_proc.kill()
        backend.shutdown()
        backend.server_close()
        shutil.rmtree(nginx_dir, ignore_errors=True)

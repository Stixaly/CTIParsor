"""What compose.yaml and docker/entrypoint.sh do by default: addresses, users, keys in files."""
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
SERVICES = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))["services"]
ENTRYPOINT = (ROOT / "docker" / "entrypoint.sh").read_text(encoding="utf-8")


def test_every_published_port_is_on_loopback_by_default():
    ports = {f"{name}: {port}" for name, service in SERVICES.items() for port in service.get("ports", [])}
    assert len(ports) >= 4
    assert not [p for p in ports if not re.search(r': (127\.0\.0\.1:|\$\{CTI_(TLS_)?BIND:-127\.0\.0\.1\}:)', p)]


def test_ollama_runs_without_root_on_a_volume_it_owns():
    init, ollama = SERVICES["ollama-init"], SERVICES["ollama"]
    assert ollama["user"] == "1001:1001"
    assert ollama["depends_on"] == {"ollama-init": {"condition": "service_completed_successfully"}}
    assert ollama["volumes"] == [f"ollama-models:{ollama['environment']['HOME']}/.ollama"]
    assert init["entrypoint"] == ["/bin/chown", "-R", ollama["user"], "/models"]
    assert init["volumes"] == ["ollama-models:/models"]
    assert (init["network_mode"], init["cap_drop"], init["cap_add"]) == ("none", ["ALL"],
                                                                          ["CHOWN", "DAC_READ_SEARCH"])
    assert init["image"] == ollama["image"]


def test_every_service_that_reads_env_can_take_its_keys_from_files():
    for name, service in SERVICES.items():
        if "env_file" in service:
            assert "./.secrets/env:/run/secrets/env:ro" in service["volumes"], name


def test_the_opencti_check_does_not_mount_the_keys_of_the_checkout():
    script = (ROOT / "scripts" / "check_opencti_candidate.sh").read_text(encoding="utf-8")
    assert script.count('"$TMP/secrets/env:/run/secrets/env:ro"') == 2             # app and worker


@pytest.fixture()
def run_entrypoint(tmp_path):
    def run(files, **env):
        keys = tmp_path / "keys"
        keys.mkdir(exist_ok=True)
        for name, value in files.items():
            (keys / name).write_bytes(value.encode())
        return subprocess.run(["bash", str(ROOT / "docker" / "entrypoint.sh"), "env"],
                              env={"PATH": os.environ["PATH"], "CTIPARSOR_SECRET_ENV_DIR": str(keys), **env},
                              capture_output=True, text=True, check=True).stdout.splitlines()
    return run


def test_a_key_file_gives_the_variable_and_wins_over_the_environment(run_entrypoint):
    env = run_entrypoint({"MISTRAL_API_KEY": "from-file\r\n", "VLLM_API_KEY": "a b$c"}, MISTRAL_API_KEY="from-env")
    assert "MISTRAL_API_KEY=from-file" in env
    assert "VLLM_API_KEY=a b$c" in env


def test_an_empty_file_or_no_file_leaves_the_environment(run_entrypoint):
    env = run_entrypoint({"GEMINI_API_KEY": "\n"}, GEMINI_API_KEY="kept", HF_TOKEN="too")
    assert {"GEMINI_API_KEY=kept", "HF_TOKEN=too"} <= set(env)


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root enters every directory")
def test_a_directory_the_container_cannot_enter_is_an_error(tmp_path):
    keys = tmp_path / "keys"
    keys.mkdir(mode=0o600)
    result = subprocess.run(["bash", str(ROOT / "docker" / "entrypoint.sh"), "env"], capture_output=True, text=True,
                            env={"PATH": os.environ["PATH"], "CTIPARSOR_SECRET_ENV_DIR": str(keys)})
    assert result.returncode == 1
    assert "chmod 755" in result.stderr


def test_only_the_listed_names_are_read(run_entrypoint):
    env = run_entrypoint({"DATABASE_URL": "x", "API_HOST": "x"})
    assert not [line for line in env if line.startswith(("DATABASE_URL=", "API_HOST="))]


def test_every_provider_key_of_the_example_file_is_listed():
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    keys = set(re.findall(r"^(?:# )?([A-Z]+_API_KEY|HF_TOKEN|METRICS_TOKEN)=", example, re.M))
    listed = re.search(r"for name in (.*?); do", ENTRYPOINT, re.S)
    assert listed and keys == set(listed[1].replace("\\", " ").split())

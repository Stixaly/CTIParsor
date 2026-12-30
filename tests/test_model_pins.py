"""The default NLP models are downloaded at one revision and checked file by file (pipeline/model_pins.py)."""
import hashlib
import sys
import types

import pytest

from pipeline import model_pins

REVISION = "a" * 40
FILES = {"config.json": b"{}", "sub/model.safetensors": b"weights"}
SHA = {name: hashlib.sha256(data).hexdigest() for name, data in FILES.items()}


@pytest.fixture()
def hub(tmp_path, monkeypatch):
    """A Hub that serves FILES: `calls` lists what was asked, `served` can be changed."""
    state = types.SimpleNamespace(calls=[], served=dict(FILES), cache=tmp_path)

    def snapshot_download(repo, revision, allow_patterns):
        state.calls.append((repo, revision, sorted(allow_patterns)))
        root = tmp_path / ("models--" + repo.replace("/", "--")) / "snapshots" / revision
        for name, data in state.served.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists():
                path.write_bytes(data)
        return str(root)

    package = types.ModuleType("huggingface_hub")
    package.constants = types.SimpleNamespace(HF_HUB_CACHE=str(tmp_path))
    package.snapshot_download = snapshot_download
    download = types.ModuleType("huggingface_hub.file_download")
    download.repo_folder_name = lambda repo_id, repo_type: "models--" + repo_id.replace("/", "--")
    monkeypatch.setitem(sys.modules, "huggingface_hub", package)
    monkeypatch.setitem(sys.modules, "huggingface_hub.file_download", download)
    pin = model_pins.Pin("org/model", REVISION, SHA)
    monkeypatch.setattr(model_pins, "_pins", lambda: {"org/model": pin, "short": pin})
    return state


def _main(hub):
    ref = hub.cache / "models--org--model" / "refs" / "main"
    return ref.read_text(encoding="utf-8") if ref.exists() else None


def test_the_pinned_files_alone_are_downloaded_at_the_pinned_revision(hub):
    assert model_pins.fetch("short") is True
    assert hub.calls == [("org/model", REVISION, sorted(FILES))]
    assert _main(hub) == REVISION


def test_a_complete_cache_is_read_without_a_request(hub):
    model_pins.fetch("org/model")
    hub.calls.clear()
    assert model_pins.fetch("org/model") is True
    assert hub.calls == []


def test_a_damaged_file_of_the_cache_is_downloaded_again(hub):
    model_pins.fetch("org/model")
    damaged = hub.cache / "models--org--model" / "snapshots" / REVISION / "config.json"
    damaged.write_bytes(b"{")
    assert model_pins.fetch("org/model") is True
    assert damaged.read_bytes() == FILES["config.json"]


def test_a_cache_that_followed_another_revision_is_moved_to_the_pin(hub):
    ref = hub.cache / "models--org--model" / "refs" / "main"
    ref.parent.mkdir(parents=True)
    ref.write_text("b" * 40, encoding="utf-8")
    model_pins.fetch("org/model")
    assert _main(hub) == REVISION


def test_another_content_is_refused_deleted_and_downloaded_again(hub):
    hub.served["sub/model.safetensors"] = b"other"
    with pytest.raises(model_pins.ModelIntegrityError, match="not the file of the manifest"):
        model_pins.fetch("org/model")
    assert _main(hub) is None                       # a load by name finds nothing
    hub.served = dict(FILES)
    assert model_pins.fetch("org/model") is True


def test_a_missing_file_is_refused(hub):
    del hub.served["config.json"]
    with pytest.raises(model_pins.ModelIntegrityError, match="missing"):
        model_pins.fetch("org/model")


def test_a_model_of_the_operator_is_left_to_the_caller(hub):
    assert model_pins.fetch("me/other") is False
    assert hub.calls == []


def test_every_hugging_face_model_of_the_manifest_is_pinned():
    from pipeline import stage2c_ttp_semantic
    model_pins._pins.cache_clear()
    for name in ("all-MiniLM-L6-v2", "sentence-transformers/all-MiniLM-L6-v2", "microsoft/deberta-v3-large",
                 "urchade/gliner_large-v2.1", "PranavaKailash/CyNER-2.0-DeBERTa-v3-base",
                 stage2c_ttp_semantic._LEGACY_MODEL):
        assert model_pins.pinned(name), name
    for companions in model_pins._COMPANIONS.values():
        assert all(model_pins.pinned(repo) for repo in companions)


def _library(monkeypatch, name, **attributes):
    module = types.ModuleType(name)
    for key, value in attributes.items():
        setattr(module, key, value)
    monkeypatch.setitem(sys.modules, name, module)


@pytest.fixture()
def loads(monkeypatch):
    """The model libraries, faked: (class, model, local_files_only) of each load, and what fetch was asked."""
    seen = types.SimpleNamespace(loads=[], fetched=[])

    def loader(kind):
        def load(model_id, local_files_only=False, **_):
            seen.loads.append((kind, model_id, local_files_only))
            if seen.fetched == []:
                raise OSError("not in the cache")
            return kind
        return load

    auto = {name: types.SimpleNamespace(from_pretrained=loader(name))
            for name in ("AutoModelForTokenClassification", "AutoTokenizer")}
    _library(monkeypatch, "transformers", pipeline=lambda *a, **k: "ner",
             logging=types.SimpleNamespace(set_verbosity_error=lambda: None), **auto)
    _library(monkeypatch, "sentence_transformers", SentenceTransformer=loader("SentenceTransformer"))
    _library(monkeypatch, "gliner", GLiNER=types.SimpleNamespace(from_pretrained=loader("GLiNER")))
    monkeypatch.setattr(model_pins, "fetch", lambda model_id: seen.fetched.append(model_id) or True)
    return seen


def test_the_bootstrap_checks_each_model_before_it_loads_it(loads, monkeypatch):
    monkeypatch.syspath_prepend(str(model_pins.MANIFEST.parent.parent))
    from docker import warm_models
    monkeypatch.setattr(warm_models, "fetch", model_pins.fetch)
    monkeypatch.setenv("CYNER_ENABLED", "true")
    monkeypatch.setenv("GLINER_ENABLED", "true")
    for name in ("TTP_EMBEDDING_MODEL", "CYNER_MODEL", "GLINER_MODEL"):
        monkeypatch.delenv(name, raising=False)
    assert warm_models.main() == 0
    assert len(loads.fetched) == 3 and all(model_pins.pinned(name) for name in loads.fetched)
    assert len(loads.loads) == 4 and all(local for _, _, local in loads.loads)

    def refuse(model_id):
        raise model_pins.ModelIntegrityError(model_id)
    loads.loads.clear()
    monkeypatch.setattr(warm_models, "fetch", refuse)
    assert warm_models.main() == 1
    assert loads.loads == []


def test_stage_2d_checks_a_model_it_downloads(loads, monkeypatch, tmp_path):
    from pipeline import stage2d_cyner
    monkeypatch.setattr(stage2d_cyner, "_SKIP_HEAVY", False)
    monkeypatch.setattr(stage2d_cyner, "_CYNER_ENABLED", True)
    monkeypatch.setattr(stage2d_cyner, "_SENTINEL_PATH", tmp_path / "absent")
    stage2d_cyner._load_pipeline.cache_clear()
    try:
        assert stage2d_cyner._load_pipeline() == "ner"
    finally:
        stage2d_cyner._load_pipeline.cache_clear()
    assert loads.fetched == [stage2d_cyner._MODEL_ID]
    assert all(local for _, _, local in loads.loads)


def test_the_indexes_are_built_with_the_checked_model(loads):
    from scripts import build_indexes
    assert build_indexes._encoder("all-MiniLM-L6-v2") == "SentenceTransformer"
    assert loads.fetched == ["all-MiniLM-L6-v2"]
    assert loads.loads == [("SentenceTransformer", "all-MiniLM-L6-v2", True)]


def test_stage_2c_checks_a_model_it_downloads(loads):
    from pipeline import stage2c_ttp_semantic
    assert stage2c_ttp_semantic._open_model("all-MiniLM-L6-v2") == "SentenceTransformer"
    assert loads.fetched == ["all-MiniLM-L6-v2"]
    assert [local for _, _, local in loads.loads] == [True, True]          # the cache, then the checked files

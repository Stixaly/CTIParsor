"""The Hugging Face models the pipeline downloads, at the revision and with the content the manifest gives.

`requirements/nlp-models.toml` (#1466) names one commit and the SHA-256 of each file for every model CTIParsor
loads by default. `fetch` downloads those files, and only those, at that commit, checks them, then makes the
commit the cache's `main`, which a load by name with `local_files_only=True` reads. The caller must not load the
model when `fetch` raises. A model an operator chose (`TTP_EMBEDDING_MODEL`, `GLINER_MODEL`, `CYNER_MODEL`)
that the manifest does not know is not checked.
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import tomllib
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

logger = logging.getLogger(__name__)

MANIFEST = Path(__file__).resolve().parent.parent / "requirements" / "nlp-models.toml"

#: GLiNER takes its tokenizer and its configuration from the model it was trained from.
_COMPANIONS = {"urchade/gliner_large-v2.1": ("microsoft/deberta-v3-large",)}

_REVISION = re.compile(r"[0-9a-f]{40}")


class ModelIntegrityError(RuntimeError):
    """A model file is missing, or is not the one the manifest gives."""


@dataclass(frozen=True)
class Pin:
    repo: str
    revision: str
    sha256: dict[str, str]


@lru_cache(maxsize=1)
def _pins() -> dict[str, Pin]:
    """The pinned models, by repository and by the short name the settings use."""
    with MANIFEST.open("rb") as handle:
        models = tomllib.load(handle)["models"]
    pins: dict[str, Pin] = {}
    for model in models:
        if model["provider"] != "huggingface":
            continue
        revision, files = model.get("approved_revision", ""), model.get("expected_sha256", {})
        if not _REVISION.fullmatch(revision) or not files:
            raise ModelIntegrityError(f"{MANIFEST.name}: {model['id']} has no revision or no file digest")
        pins[model["repo"]] = pins[model["default_id"] or model["repo"]] = Pin(model["repo"], revision, dict(files))
    return pins


def pinned(model_id: str) -> Pin | None:
    """The pin of a model, or None for one the manifest does not know."""
    return _pins().get(model_id)


def _sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _check(snapshot: Path, pin: Pin) -> None:
    for name, expected in pin.sha256.items():
        path = snapshot / name
        if not path.is_file():
            raise ModelIntegrityError(f"{pin.repo}@{pin.revision[:12]}: {name} is missing")
        if _sha256(path) != expected:
            # Both names of the file go (the cache links to a blob), so that the next try downloads it again.
            path.resolve().unlink(missing_ok=True)
            path.unlink(missing_ok=True)
            raise ModelIntegrityError(f"{pin.repo}@{pin.revision[:12]}: {name} is not the file of the manifest; "
                                      "it was deleted from the cache")


def fetch(model_id: str) -> bool:
    """Download and check a pinned model; True when it is in the cache, checked: load it with local_files_only.

    False for a model the manifest does not know: the caller downloads it by name. Raises when the download
    fails or a file differs. A complete cache is read without a request: huggingface_hub 2 asks the Hub for the
    list of files even then, and fails under HF_HUB_OFFLINE.
    """
    pin = pinned(model_id)
    if pin is None:
        logger.warning(f"{model_id} is not in {MANIFEST.name}: its revision and its files are not checked")
        return False
    from huggingface_hub import constants, snapshot_download
    from huggingface_hub.file_download import repo_folder_name
    parts = [_pins()[repo] for repo in (pin.repo, *_COMPANIONS.get(pin.repo, ()))]
    folders = [Path(constants.HF_HUB_CACHE) / repo_folder_name(repo_id=part.repo, repo_type="model") for part in parts]
    for part, folder in zip(parts, folders, strict=True):
        try:
            _check(folder / "snapshots" / part.revision, part)
        except ModelIntegrityError as exc:
            logger.warning(f"{exc}: downloading")
            _check(Path(snapshot_download(part.repo, revision=part.revision, allow_patterns=list(part.sha256))), part)
    for part, folder in zip(parts, folders, strict=True):          # once every file is checked
        ref = folder / "refs" / "main"
        if not ref.is_file() or ref.read_text(encoding="utf-8").strip() != part.revision:
            ref.parent.mkdir(parents=True, exist_ok=True)
            draft = ref.with_name(f"main.{os.getpid()}")
            draft.write_text(part.revision, encoding="utf-8")
            os.replace(draft, ref)
    return True

"""The ATT&CK index of the release this API runs (ADR-0087).

The interface reads technique names and tactics from here: the selected
track's `mitre_index.json`, the file Stages 3c and 4 read, served as it is.
It used to read a static copy, `frontend/public/mitre_index.json`, that
stayed on the default track (and lacked two mobile tactics) whatever
ATTACK_RELEASE said.
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, Response

from api.logging_config import get_logger
from api.routes._common import if_none_match_matches
from pipeline import attack_data

logger = get_logger(__name__)

router = APIRouter(prefix="/api/attack", tags=["attack"])

# The default track's file; attack_data.resolve() maps it to the selected one.
_INDEX = attack_data.DATA_DIR / "mitre_index.json"


@router.get(
    "/index",
    responses={
        200: {
            "content": {"application/json": {}},
            "description": "The selected track's mitre_index.json, unmodified",
            "headers": {
                "X-Attack-Release": {"description": "Its release: 19.2, 20.0", "schema": {"type": "string"}},
                "ETag": {"description": "Its sha256, quoted", "schema": {"type": "string"}},
            },
        },
        304: {"description": "The index the browser holds (If-None-Match) is the one served"},
        404: {"description": "The selected track has no mitre_index.json"},
    },
)
def attack_index(request: Request):
    """The selected track's `mitre_index.json`, its release in `X-Attack-Release`.

    The ETag is the file's sha256 and `Cache-Control` is `no-cache`: a browser
    asks again on each load and gets a 304 while the file is unchanged.  Left
    to heuristic caching (Last-Modified), it would keep the index of the last
    track after a restart on another ATTACK_RELEASE.  A track without the file
    answers 404, never with the default track's.  `X-Attack-Release` carries the
    release only when it is numeric (the rule of #703): a manifest naming
    another thing is warned about in the logs and the header is not sent (#1098).
    """
    rel = attack_data.current()
    path = attack_data.resolve(_INDEX)
    digest = attack_data.sha256(path)
    if digest is None:
        raise HTTPException(404, f"ATT&CK {rel.version} has no mitre_index.json")
    # The release label goes into the header only when it IS a numeric ATT&CK
    # release (the rule of #703: validate, warn otherwise) — the default
    # manifest's `release` is read as a string, not checked (#1098).
    release = rel.version if attack_data.is_version(rel.version) else None
    if release is None:
        logger.warning("the ATT&CK manifest names release %r, which is not a numeric release; "
                       "X-Attack-Release is not sent", rel.version)
    headers = {"ETag": f'"{digest}"', "Cache-Control": "no-cache"}
    if release is not None:
        headers["X-Attack-Release"] = release
    if if_none_match_matches(request.headers.get("if-none-match"), headers["ETag"]):
        return Response(status_code=304, headers=headers)
    return FileResponse(path, media_type="application/json", headers=headers)

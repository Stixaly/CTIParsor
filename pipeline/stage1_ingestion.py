"""Stage 1: read a CTI report file and turn it into normalised text.

ingest() reads PDF, DOCX, PPTX, XLSX, CSV, HTML and plain text files, rejoins
words split by a line break, reads scanned PDF pages with OCR and keeps the rows
of tables.  The module also finds the report's reference date
(extract_reference_date(), extract_anchor()), reads publication metadata from
HTML captures, and splits the text into overlapping chunks for Stage 3
(chunk_text()).
"""

import codecs
import csv
import errno
import io
import logging
import os
import posixpath
import re
import zipfile
import zlib
from array import array
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import date, datetime, time, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from xml.etree.ElementTree import Element
from zipfile import ZipFile

import defusedxml.ElementTree as ET
import openpyxl
import pdfplumber
from bs4 import BeautifulSoup, CData, NavigableString, Tag
from defusedxml import DefusedXmlException
from openpyxl.utils.cell import coordinate_to_tuple, range_boundaries
from pdfminer.converter import TextConverter
from pdfminer.layout import LAParams
from pdfminer.pdfinterp import PDFPageInterpreter, PDFResourceManager
from pdfplumber.page import Page
from pptx import Presentation
from pptx.enum.shapes import MSO_SHAPE_TYPE

# Initialize logging
from api.logging_config import get_logger
from pipeline.env_flags import env_bounded_int
from pipeline.partial_reads import PartialRead, partial_read
from pipeline.regex_safety import compile_pattern
from pipeline.render_limits import page_pixels, render_dpi

logger = get_logger(__name__)

# pdfminer (used internally by pdfplumber) emits WARNING-level messages for PDFs
# with incomplete font descriptors ("Could not get FontBBox…").  These are benign
# — the text is still extracted correctly — but they spam the server log.
logging.getLogger("pdfminer").setLevel(logging.ERROR)

# Matches an alphanumeric token ending with a hyphen immediately before a line
# break (single or double \n).  PDFs break long tokens — especially domain names
# and paths — at column/page boundaries: "git-\n\ntanstack[.]com" must become
# "git-tanstack[.]com" BEFORE defanging so the full domain is preserved.
_HYPHEN_LINEBREAK = compile_pattern(r"([A-Za-z0-9])-[ \t]*\n\n?[ \t]*([A-Za-z0-9])")


def _join_hyphen_linebreaks(text: str) -> str:
    """
    Rejoin words/tokens split by a soft hyphen across a PDF line or page break.

    Examples:
        "git-\\n\\ntanstack[.]com"  →  "git-tanstack[.]com"
        "trans-\\nformers.pyz"      →  "trans-formers.pyz"

    Applied during ingestion so chunks never contain split tokens.
    """
    return _HYPHEN_LINEBREAK.sub(r"\1-\2", text)

try:
    from markitdown import MarkItDown
    _MARKITDOWN_AVAILABLE = True
except ModuleNotFoundError:
    _MARKITDOWN_AVAILABLE = False   # optional: the image installs it, the light runtime does not
except Exception as _exc:  # installed but broken (a native library, a bad dependency)
    _MARKITDOWN_AVAILABLE = False
    logger.warning(f"[Stage 1] markitdown is installed but does not load, PDFs are read as "
                   f"plain text and their tables lose their structure: {type(_exc).__name__}: {_exc}")

try:
    import pytesseract
    from pdf2image import convert_from_path
    _OCR_AVAILABLE = True
except ImportError:
    _OCR_AVAILABLE = False

# What the OCR summary says when the OCR libraries are not installed.
_OCR_LIBS_MISSING = "OCR libraries not installed (pytesseract, pdf2image)"


def ocr_available() -> bool:
    """True when the OCR libraries import and the Tesseract and poppler
    (pdftoppm) binaries are on PATH.  Said once at worker start (#982)."""
    import shutil
    return _OCR_AVAILABLE and bool(shutil.which("tesseract")) and bool(shutil.which("pdftoppm"))

# Minimum average chars per page to consider a PDF text-based (not scanned)
_MIN_CHARS_PER_PAGE = 50
_DETECTION_SAMPLE_PAGES = 3


# What one input file may weigh on disk: the API's upload cap
# (api/routes/upload.py _MAX_BYTES), enforced here too so the CLI refuses what
# the API refuses.
_MAX_INPUT_BYTES = 50 * 1024 * 1024


def _read_corrupt_as_value_error(path: Path, reader: Callable[[Path], str], ext: str) -> str:
    """Run a PDF/DOCX reader; a parser exception on a corrupt file becomes ValueError (#609).

    The parsers (pdfplumber's PdfminerException, zipfile.BadZipFile, ...) raise
    their own types, which callers do not expect.  ValueError (a size guard, say)
    passes as-is; an OSError (missing file, no permission), MemoryError and
    KeyboardInterrupt are not a corrupt file and are re-raised untouched.  Two
    OSErrors are the file's fault (#1025 fuzz): EINVAL, when zipfile seeks to an
    offset the archive gives and a corrupt one lands before byte 0, and one with
    no errno at all, which a decompressor raises on a bad stream (bz2's
    "Invalid data stream").  An OSError with any other errno is the system's.
    """
    try:
        return reader(path)
    except TimeoutError:
        # A run-stop from the OCR stop check, not a corrupt file: the worker's
        # hooks.check_timeout raises TimeoutError when the job timeout is
        # exceeded, and TimeoutError is an OSError — without this clause the
        # OSError arm below would report a job timeout as "unreadable or
        # corrupt file" (#1225).
        raise
    except OSError as exc:
        if exc.errno not in (None, errno.EINVAL):
            raise
        raise ValueError(f"{path.name}: unreadable or corrupt {ext} file "
                         f"({type(exc).__name__}: {exc})") from exc
    except (ValueError, MemoryError, KeyboardInterrupt):
        raise
    except Exception as exc:
        if getattr(exc, "run_stop", False):
            # The worker's JobCancelled, raised by the hooks' cancel check
            # during OCR: a run-stop, not a corrupt file (#1225, #1150).
            raise
        raise ValueError(f"{path.name}: unreadable or corrupt {ext} file "
                         f"({type(exc).__name__}: {exc})") from exc


def cap_report_text(text: str) -> tuple[str, PartialRead | None]:
    """The report's text cut to MAX_REPORT_CHARS, and the cut for the stage report
    (None when nothing was cut).

    Called once, after ingestion and before any pass that keeps an offset per
    character.  The text is cut at the end of a line; a text with no line end in
    the second half of the bound is cut at the bound."""
    limit = env_bounded_int("MAX_REPORT_CHARS", default=10_000_000)
    if len(text) <= limit:
        return text, None
    end = text.rfind("\n", limit // 2, limit)
    kept = text[:end if end >= 0 else limit]
    logger.warning(f"[Stage 1] report text cut at {len(kept):,} of {len(text):,} characters (MAX_REPORT_CHARS)")
    return kept, partial_read("max_report_chars", "report text", "characters",
                              read=len(kept), total=len(text), limit=limit, env="MAX_REPORT_CHARS")


def ingest(file_path: str) -> str:
    """
    Lit un fichier CTI (PDF, DOCX, PPTX, XLSX, CSV, HTML, TXT) et retourne le texte brut normalisé.

    Args:
        file_path: chemin vers le fichier rapport

    Returns:
        Le texte extrait, nettoyé des espaces superflus

    Raises:
        ValueError: si le format n'est pas supporté, ou si le PDF/DOCX/PPTX/XLSX est illisible ou corrompu
        FileNotFoundError: si le fichier n'existe pas
    """
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Fichier introuvable : {file_path}")

    # The API caps an upload at 50 MB (api/routes/upload.py _MAX_BYTES); the CLI
    # used to read a file of any size.  The same cap here, at the one entry
    # point both paths share.
    size = path.stat().st_size
    if size > _MAX_INPUT_BYTES:
        raise ValueError(f"Fichier trop volumineux : {size} octets "
                         f"(maximum {_MAX_INPUT_BYTES}, comme l'upload API)")

    suffix = path.suffix.lower()

    # Wrap formats whose parsers can raise their own exception types.
    if suffix == ".pdf":
        raw = _read_corrupt_as_value_error(path, _read_pdf, "pdf")
    elif suffix == ".docx":
        raw = _read_corrupt_as_value_error(path, _read_docx, "docx")
    elif suffix == ".pptx":
        raw = _read_corrupt_as_value_error(path, _read_pptx, "pptx")
    elif suffix == ".xlsx":
        raw = _read_corrupt_as_value_error(path, _read_xlsx, "xlsx")
    elif suffix == ".csv":
        raw = _read_corrupt_as_value_error(path, _read_csv, "csv")
    elif suffix in (".html", ".htm"):
        raw = _read_corrupt_as_value_error(path, _read_html, "HTML")
    elif suffix in (".txt", ".md"):
        raw = _read_text(path)
    else:
        raise ValueError(f"Format non supporté : {suffix}. "
                         f"Formats acceptés : pdf, docx, pptx, xlsx, csv, html, htm, txt, md")

    # Rejoin tokens split by PDF soft-hyphen line wraps before chunking
    return _join_hyphen_linebreaks(raw)


# PDF Info dictionary date string (ISO 32000-1:2008 7.9.4), e.g.
# "D:20230315120000+00'00'" or "D:20230315203811Z00'00'". The "D:" prefix is
# occasionally missing on non-compliant producers, so it is optional here;
# everything after the seconds field (timezone offset) is ignored — a
# reference anchor for resolving relative dates only needs day precision.
_PDF_DATE_RE = compile_pattern(
    r"^(?:D:)?([0-9]{4})([0-9]{2})?([0-9]{2})?([0-9]{2})?([0-9]{2})?([0-9]{2})?")


def _plausible_reference_year(dt: datetime) -> bool:
    return 1990 <= dt.year <= datetime.now(timezone.utc).year + 1


def _parse_pdf_date(raw: str | None) -> datetime | None:
    """Parse a PDF Info dictionary CreationDate/ModDate string into a UTC
    datetime, or None if absent/unparseable/implausible. Never raises."""
    if not raw:
        return None
    m = _PDF_DATE_RE.match(raw.strip())
    if not m:
        return None
    year, month, day, hour, minute, second = m.groups()
    try:
        dt = datetime(
            int(year), int(month or "01"), int(day or "01"),
            int(hour or "00"), int(minute or "00"), int(second or "00"),
            tzinfo=timezone.utc,
        )
    except ValueError:
        return None
    return dt if _plausible_reference_year(dt) else None


_DOCX_CORE_NS = {"dcterms": "http://purl.org/dc/terms/"}

# CPython 3.14's ZipExtFile.MAX_N is (1<<31)-1: read() on a member whose header
# LIES about its uncompressed size calls decompress(data, MAX_N), which can
# return up to 2 GB in one shot before the result is truncated to the declared
# size — a 2 GB transient allocation per member, from an upload of at most
# 50 MB.  Bounded here to 1 MB per _read1: the bytes RETURNED are still capped
# by the declared size (whose sum is checked below), only the transient buffer
# shrinks.  python-pptx and openpyxl read members through ZipFile.read(), so
# this one class attribute covers their reads too.
_MAX_ZIP_READ_BLOCK = 1 << 20
zipfile.ZipExtFile.MAX_N = _MAX_ZIP_READ_BLOCK

# A zip bomb inflates a few megabytes of XML into gigabytes.  Every OOXML
# container (.docx, .pptx, .xlsx alike) gets the same cap on what its members
# would inflate to (#1025).
_MAX_DOCX_UNCOMPRESSED_BYTES = 512 * 1024 * 1024
# A hostile archive does not get an unbounded member count either.  A
# central-directory entry is at least 46 bytes, so a file of `size` bytes
# holds at most size // 46 entries: at or below the cap this bound alone proves
# the archive safe; above it the entry headers are counted directly (see
# _count_central_directory_entries) before infolist() materialises every
# ZipInfo of a hostile archive.
_MIN_ZIP_ENTRY_BYTES = 46
_MAX_OOXML_ENTRIES = 50_000
# Zip depth is bounded at one: the readers never recurse into an embedded
# archive, and a member that is itself an archive is refused outright.
_OOXML_ARCHIVE_SUFFIXES = (".zip", ".jar", ".war", ".ear", ".7z", ".rar", ".tar", ".gz",
                           ".bz2", ".xz", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp")
# A VBA macro is never executed — python-pptx and openpyxl only read XML parts —
# and a container that carries one is refused whole.  Matched by exact member
# path (the three standard locations, lower-cased as the member names are), not
# by substring.
_VBA_MEMBERS = frozenset({"word/vbaproject.bin", "xl/vbaproject.bin", "ppt/vbaproject.bin"})
# docProps/core.xml is a few KB in practice; never read more of it than this.
_MAX_CORE_XML_BYTES = 1024 * 1024


_EOCD_SIG = b"PK\x05\x06"
_EOCD64_LOC_SIG = b"PK\x06\x07"
_EOCD64_SIG = b"PK\x06\x06"
_CDIR_ENTRY_SIG = b"PK\x01\x02"


def _count_central_directory_entries(path: Path, size: int) -> int:
    """Count central-directory entry headers without building ZipInfo objects,
    so a hostile archive cannot materialise a huge infolist().  A member name or
    comment may itself contain the PK\\x01\\x02 bytes, which only over-counts:
    the check fails safe."""
    with open(path, "rb") as f:
        window = min(size, 65536 + 22)
        f.seek(size - window)
        tail = f.read(window)
        i = tail.rfind(_EOCD_SIG)
        if i < 0 or i + 22 > len(tail):
            raise ValueError("Archive illisible : pas de fin de central directory")
        eocd = tail[i:i + 22]
        cd_size = int.from_bytes(eocd[12:16], "little")
        cd_offset = int.from_bytes(eocd[16:20], "little")
        if cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF:
            j = tail.rfind(_EOCD64_LOC_SIG)
            if j < 0:
                raise ValueError("Archive illisible : pas de localisateur ZIP64")
            z64_offset = int.from_bytes(tail[j + 8:j + 16], "little")
            f.seek(z64_offset)
            rec = f.read(56)
            if len(rec) < 56 or rec[:4] != _EOCD64_SIG:
                raise ValueError("Archive illisible : pas d'EOCD ZIP64")
            cd_size = int.from_bytes(rec[40:48], "little")
            cd_offset = int.from_bytes(rec[48:56], "little")
        f.seek(cd_offset)
        # The central directory lives inside the file: never read more than the
        # file's own size, whatever the (attacker-controlled) EOCD claims — a lying
        # cd_size of up to 4 GiB would otherwise be allocated before reading.
        cd = f.read(min(cd_size, size))
    return cd.count(_CDIR_ENTRY_SIG)


def _check_ooxml_size(path: Path) -> None:
    """Refuse an OOXML container (.docx/.pptx/.xlsx) that is a zip bomb, holds
    too many members, nests an archive (zip depth is bounded at one) or carries
    a VBA macro (#1025)."""
    size = path.stat().st_size
    if size // _MIN_ZIP_ENTRY_BYTES > _MAX_OOXML_ENTRIES:
        # size // 46 is an UPPER bound on the entry count, not a lower one: a
        # big archive is not refused outright, its central directory is counted
        # first (cheap, no ZipInfo) and only then is the archive opened.
        if _count_central_directory_entries(path, size) > _MAX_OOXML_ENTRIES:
            raise ValueError(f"Trop d'entrées dans l'archive : plus de {_MAX_OOXML_ENTRIES} "
                             f"entrées de central directory (fichier de {size} octets)")
    with zipfile.ZipFile(path) as zf:
        infos = zf.infolist()
        if len(infos) > _MAX_OOXML_ENTRIES:
            raise ValueError(f"Trop d'entrées dans l'archive : {len(infos)} "
                             f"(maximum {_MAX_OOXML_ENTRIES})")
        total = 0
        for info in infos:
            total += info.file_size
            name = info.filename.lower()
            if name.endswith(_OOXML_ARCHIVE_SUFFIXES):
                # No member name in the message: it is read from the document and
                # would end up in the job's error field and the Stage 1 report (#1118).
                raise ValueError("Membre d'archive imbriquée refusé "
                                 "(la profondeur de zip est bornée à 1)")
            if name in _VBA_MEMBERS:
                raise ValueError("Macro VBA refusée (aucune macro n'est exécutée)")
        if total > _MAX_DOCX_UNCOMPRESSED_BYTES:
            raise ValueError(f"Document trop volumineux : {total} octets décompressés "
                             f"(maximum {_MAX_DOCX_UNCOMPRESSED_BYTES})")


def _ooxml_created_date(path: Path) -> datetime | None:
    """Read docProps/core.xml's dcterms:created straight out of the OOXML zip.

    ingest() already constructs a full python-docx/python-pptx/openpyxl object
    to read the body; doing that a second time here just to reach one metadata
    field (the libraries' own core_properties.created read this exact element)
    doubles a non-trivial parse for every job. Every OOXML container is a zip
    archive with the creation timestamp in its own small XML part, independent
    of the body -- reading that part directly (with defusedxml, the input is
    attacker-controlled) avoids the second full parse.
    """
    _check_ooxml_size(path)
    with zipfile.ZipFile(path) as zf:
        try:
            # Bounded read, not zf.read(): a member's declared size alone can be
            # huge, and only the first bytes of core.xml are ever needed.
            with zf.open("docProps/core.xml") as f:
                data = f.read(_MAX_CORE_XML_BYTES + 1)
        except KeyError:
            return None
    if len(data) > _MAX_CORE_XML_BYTES:
        raise ValueError(f"docProps/core.xml fait plus de {_MAX_CORE_XML_BYTES} octets, refusé")
    try:
        el = ET.fromstring(data).find("dcterms:created", _DOCX_CORE_NS)
    except Exception:
        # #1118: the XML parser's messages quote what the document declares (an
        # entity's name, a DTD's id), and reference_date_error() copies the
        # exception's message into the Stage 1 report — name the part, never its
        # content.
        raise ValueError("docProps/core.xml is not readable XML") from None
    if el is None or not el.text:
        return None
    text = el.text.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        # #1118: fromisoformat's message quotes the value read from the
        # document, and reference_date_error() puts the exception's message
        # in the Stage 1 report — name the field, never the value.
        raise ValueError("dcterms:created is not a readable date") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def extract_reference_date(file_path: str) -> datetime | None:
    """
    Best-effort "document creation time" for a report — the file's own
    metadata timestamp, used by Stage 3 to anchor an LLM's resolution of
    RELATIVE relationship dates ("since last month"). This mirrors the
    standard TimeML/TIMEX3 practice of resolving relative expressions against
    a document creation time (DCT) rather than leaving them unresolved.

    Caveat, confirmed on real samples in this repo: file metadata reflects
    when the FILE was produced, not necessarily when the underlying report
    was first published — a web article "printed to PDF" carries the print
    timestamp, which can be months or years after the article's own date.
    This is why Stage 3's prompt treats the value as a best-effort anchor,
    not ground truth, and stays conservative (omits the date) when resolving
    against it would be a guess rather than a straightforward calculation.

    Returns None for formats with no reliable creation-date metadata (HTML,
    TXT, MD) or when extraction fails for any reason — Stage 3 already
    degrades gracefully to "explicit dates only" in that case.
    """
    path = Path(file_path)
    suffix = path.suffix.lower()
    try:
        if suffix == ".pdf":
            with pdfplumber.open(path) as pdf:
                meta = pdf.metadata or {}
            return (
                _parse_pdf_date(meta.get("CreationDate"))
                or _parse_pdf_date(meta.get("ModDate"))
            )
        if suffix in (".docx", ".pptx", ".xlsx"):
            created = _ooxml_created_date(path)
            return created if created and _plausible_reference_year(created) else None
    except Exception as exc:
        # Deliberately still returns None either way (see the docstring), but
        # a systematic failure here (a pdfplumber/python-docx version bump
        # breaking metadata access, a permissions error) should leave a trail
        # -- every sibling broad-except added this month logs before
        # swallowing; this one silently did not.
        logger.debug(f"[reference date] {suffix} metadata extraction failed for {file_path}: {exc}")
        record = _ingestion_record.get()
        if record is not None:
            record["reference_date_error"] = f"{type(exc).__name__}: {exc}"
        return None
    return None


def capture_meta_path(source: Path) -> Path:
    """Where a URL capture leaves the page's publication metadata for the job
    whose source is `source` (ADR-0063 §4).  A subdirectory, so the
    ``uploads/{job_id}.*`` globs that find a job's source file never see it."""
    return source.parent / "meta" / f"{source.stem}.json"


def html_publication_candidates(html: str) -> list[dict]:
    """Publication-date candidates from an HTML page's own metadata:
    ``<meta>`` names and properties, JSON-LD ``datePublished`` /
    ``dateModified``, and ``<time itemprop=…>``.  ``html_to_text`` drops all of
    it, so it is read here, from the file, before the markup is gone."""
    from pipeline.temporal import publication_candidates

    soup = BeautifulSoup(html, "html.parser")
    metas: list[tuple[str, str]] = []
    for tag in soup.find_all("meta"):
        key = tag.get("property") or tag.get("name") or tag.get("itemprop") or ""
        content = tag.get("content") or ""
        if isinstance(key, str) and isinstance(content, str) and key and content:
            metas.append((key, content))
    jsonld = [s.get_text() for s in soup.find_all("script", attrs={"type": "application/ld+json"})]
    times: list[tuple[str, str]] = []
    for tag in soup.find_all("time"):
        prop, value = tag.get("itemprop"), tag.get("datetime")
        if isinstance(prop, str) and isinstance(value, str):
            times.append((prop, value))
    return publication_candidates(metas, jsonld, times)


def extract_anchor(file_path: str | None, text: str):
    """The document anchor relationship dates are resolved against (ADR-0063
    §4), with its source: a URL capture's publication metadata, an HTML
    file's, an explicit "Published …" line near the top of the text, and only
    then the file's own timestamp — which is kept but, being when the file was
    produced, never resolves "last month".  Returns a ``pipeline.temporal.
    Anchor`` carrying every candidate seen, or None."""
    from pipeline.temporal import choose_anchor, header_candidates

    candidates: list[dict] = []
    path = Path(file_path) if file_path else None
    if path is not None:
        sidecar = capture_meta_path(path)
        try:
            if sidecar.is_file():
                import json as _json
                for c in _json.loads(sidecar.read_text(encoding="utf-8")).get("candidates", []):
                    if isinstance(c, dict):
                        candidates.append(c)
        except Exception as exc:
            logger.debug(f"[anchor] capture metadata unreadable for {file_path}: {exc}")
        if path.suffix.lower() in (".html", ".htm"):
            try:
                candidates.extend(html_publication_candidates(_read_html_source(path)))
            except Exception as exc:
                logger.debug(f"[anchor] HTML metadata unreadable for {file_path}: {exc}")
                _note_incomplete(f"HTML publication metadata unreadable: {type(exc).__name__}")
    candidates.extend(header_candidates(text or ""))
    if path is not None:
        created = extract_reference_date(str(path))
        if created is not None:
            candidates.append({"value": created.date().isoformat(), "source": "file_metadata",
                               "kind": "created", "detail": path.suffix.lower().lstrip(".")})
    return choose_anchor(candidates)


def _is_scanned_pdf(path: Path) -> bool:
    """
    Returns True if the PDF has no embedded text layer (scanned / image-only).
    Samples the first few pages — fast, no full parse needed.
    """
    try:
        with pdfplumber.open(path) as pdf:
            pages = pdf.pages[:_DETECTION_SAMPLE_PAGES]
            if not pages:
                return False
            total_chars = sum(len(page.extract_text() or "") for page in pages)
            avg_chars = total_chars / len(pages)
            return avg_chars < _MIN_CHARS_PER_PAGE
    except Exception as exc:
        logger.warning(f"[Stage 1] could not tell whether {Path(path).name} is a scan, reading it as "
                       f"text (no OCR): {type(exc).__name__}: {exc}")
        _note_incomplete(f"scan detection failed, read as text without OCR: {type(exc).__name__}: {exc}")
        return False


# Pages rasterized per convert_from_path() call.  A single A4 page at 300 DPI
# is ~25-30 MB uncompressed in RAM; converting a whole document in one call
# (the previous behaviour) holds every page's image at once, so a 100-page
# scanned report could spike to ~3 GB before Tesseract reads the first page.
# Batching bounds peak RAM to roughly this many pages regardless of document
# length, at the cost of one extra poppler invocation per batch.
_OCR_BATCH_PAGES = 10
# ... and at most about this many pixels, since a page may be far larger than A4.
_OCR_BATCH_PIXELS = 100_000_000

# The most pages one PDF is OCR'd for (all its pages for a scan, its scanned
# pages for a mixed one).  OCR_MAX_PAGES caps a scan of
# thousands of pages, which at seconds per page would hold a worker far past
# WORKER_JOB_TIMEOUT (#1225); beyond the cap the read stops cleanly, as an
# incomplete read (#994), with the unread pages counted as failed.  0 or less
# means no cap.


def _ocr_max_pages() -> int:
    """OCR_MAX_PAGES as an integer within ENV_NUMBER_BOUNDS (#1452): 500 when unset or refused, 0 is no limit.
    The default is written here, a literal: the registry of api/admin_settings.py reads it from this call."""
    return env_bounded_int("OCR_MAX_PAGES", default=500)


# The run-stop check the OCR loops consult between pages and batches, set while
# the orchestrator reads a document (see ocr_timeout_check()): the worker passes
# its hooks.check_timeout there, so WORKER_JOB_TIMEOUT and the cancel notice
# apply during OCR too (#1225).  None = no check (CLI, scripts, tests).
_ocr_check_timeout: ContextVar[Callable[[], None] | None] = ContextVar(
    "stage1_ocr_check_timeout", default=None)


@contextmanager
def ocr_timeout_check(check: Callable[[], None] | None) -> Iterator[None]:
    """Sets the callback the OCR loops call between page batches (and before each
    page's Tesseract run); it raises to stop the run — the worker's
    hooks.check_timeout.  Nothing is set outside the block."""
    token = _ocr_check_timeout.set(check)
    try:
        yield
    finally:
        _ocr_check_timeout.reset(token)


def _check_ocr_stop() -> None:
    """Consults the run's stop check, when one is set (ocr_timeout_check)."""
    check = _ocr_check_timeout.get()
    if check is not None:
        check()


def _ocr_batches(dpis: list[int | None], pixels: list[int]) -> Iterator[tuple[int, int, int | None]]:
    """(first page, last page, dpi) of each rasterizing call, pages from 1: at most
    _OCR_BATCH_PAGES pages and _OCR_BATCH_PIXELS pixels, rendered at one
    resolution.  A page too large to render (dpi None) comes alone."""
    start = 0
    while start < len(dpis):
        end, held = start + 1, pixels[start]
        while (dpis[start] is not None and end < len(dpis) and dpis[end] == dpis[start]
               and end - start < _OCR_BATCH_PAGES and held + pixels[end] <= _OCR_BATCH_PIXELS):
            held += pixels[end]
            end += 1
        yield start + 1, end, dpis[start]
        start = end


def _note_reduced_page() -> None:
    """A page read at less than 300 DPI: its text may be less accurate."""
    _note_once("large pages were read by OCR below 300 DPI")


def _note_oversized_page(path: Path, page_number: int) -> None:
    """A page whose rendering would exceed the pixel bound at any readable resolution."""
    logger.warning(f"OCR skipped page {page_number} of {path.name}: page too large to render")
    _note_once("pages too large to render were not read by OCR")
    _note_failed()


def _read_pdf_ocr(path: Path) -> str:
    """OCR path for scanned PDFs — rasterizes and OCRs in fixed-size page
    batches so a large scan never holds every page as an image in RAM at once."""
    try:
        with pdfplumber.open(path) as pdf:
            num_pages = len(pdf.pages)
            max_pages = _ocr_max_pages()
            dpis = [render_dpi(page, 300) for page in pdf.pages[:max_pages or None]]
            pixels = [page_pixels(page, dpi or 0) for page, dpi in zip(pdf.pages, dpis, strict=False)]
    except Exception as e:
        logger.warning(f"OCR failed: could not open {path.name}: {e}")
        _note_unavailable(f"PDF could not be opened for OCR: {e}")
        return ""
    _note_pages_total(num_pages)
    if not _OCR_AVAILABLE:
        logger.warning("OCR libraries not available. Install pdf2image and pytesseract.")
        logger.warning("On Linux: sudo apt install tesseract-ocr && pip install pdf2image pytesseract")
        _note_unavailable(_OCR_LIBS_MISSING)
        _note_failed(num_pages)
        return ""

    if 0 < max_pages < num_pages:
        # #1225: a scan of thousands of pages would hold a worker for hours;
        # OCR only the first OCR_MAX_PAGES pages and stop cleanly, as an
        # incomplete read (#994).
        skipped = num_pages - max_pages
        logger.warning(f"OCR capped at {max_pages} pages (OCR_MAX_PAGES) for {path.name}: "
                       f"{skipped} of {num_pages} pages not read")
        _note_incomplete(f"OCR stopped after {max_pages} of {num_pages} pages "
                         f"(OCR_MAX_PAGES={max_pages}): {skipped} pages not read")
        _note_failed(skipped)
        num_pages = max_pages

    pages_text: list[str] = []
    for start, end, dpi in _ocr_batches(dpis, pixels):
        _check_ocr_stop()   # #1225: the job timeout / cancel apply between batches
        if dpi is None:
            _note_oversized_page(path, start)
            continue
        if dpi < 300:
            _note_reduced_page()
        try:
            images = convert_from_path(str(path), dpi=dpi, first_page=start, last_page=end)
        except Exception as e:
            logger.warning(f"OCR failed on pages {start}-{end} of {path.name}: {e}")
            _note_failed(end - start + 1)
            continue
        # A batch that rasterizes fewer pages than asked for loses the rest silently.
        _note_failed(max(0, end - start + 1 - len(images)))
        try:
            for page, img in enumerate(images, start):
                _check_ocr_stop()   # #1225: ... and before each page's Tesseract run
                try:
                    langs, script = _page_langs(img)
                    text = pytesseract.image_to_string(img, lang=langs)
                except Exception as e:
                    logger.warning(f"OCR failed on page {page} of {path.name}: {e}")
                    _note_failed()
                    continue
                _note_page(langs, script)
                pages_text.append(text)
        finally:
            # Close all PIL images to free resources before the next batch
            for img in images:
                img.close()

    return "\n".join(t for t in pages_text if t.strip())


# OCR_LANG=auto: each scanned page is read in the languages of the script that
# Tesseract's orientation and script detection (OSD) finds on that page.
OCR_LANG_AUTO = "auto"

# What a scanned page is read with when OCR_LANG is unset or blank: auto.  On the
# English pages measured for this default, the Latin set read English within
# 0.0006 character error rate of "eng"; the speed cost is in docs/configuration.md.
OCR_LANG_DEFAULT = OCR_LANG_AUTO

# The languages a Latin-script page is read in.  Also the set for a page whose
# script is not in _OCR_SCRIPT_LANGS, whose OSD fails, or whose script
# confidence is below _OSD_MIN_SCRIPT_CONFIDENCE.
_OCR_LATIN_LANGS = "eng+fra+spa+por+deu+ita+pol+tur+vie+ind"

# Languages per script name as Tesseract's OSD writes it.
_OCR_SCRIPT_LANGS = {
    "Latin": _OCR_LATIN_LANGS,
    "Cyrillic": "rus+ukr",
    "Han": "chi_sim+chi_tra",
    "Japanese": "jpn",
    "Hangul": "kor",
    "Arabic": "ara+fas+urd",
    "Devanagari": "hin",
    "Bengali": "ben",
    "Hebrew": "heb",
    "Thai": "tha",
}

# OSD script confidence below which the script is not trusted.
_OSD_MIN_SCRIPT_CONFIDENCE = 1.0

# OCR_LANG as requested, mapped to the languages Tesseract has data for.
_ocr_langs_in_use: dict[str, str] = {}

# The languages Tesseract has data for, listed once ("installed") or the error
# of the listing ("error").
_installed_cache: dict[str, Any] = {}

# Per-document OCR record, set while ingest() runs (see ocr_summary()).
_ocr_summary: ContextVar[dict[str, Any] | None] = ContextVar("stage1_ocr_summary", default=None)


def _ocr_setting() -> str:
    """OCR_LANG as written, or OCR_LANG_DEFAULT when it is unset or blank."""
    return (os.getenv("OCR_LANG") or "").strip() or OCR_LANG_DEFAULT


def ocr_lang() -> str:
    """Tesseract language(s) for a scanned page, e.g. "eng" or "eng+fra": OCR_LANG,
    or OCR_LANG_DEFAULT when it is unset or blank.  With OCR_LANG=auto the value
    is "auto", and each page's languages come from ocr_page_lang().  Languages
    that Tesseract has no data for are left out (see _resolve_ocr_lang)."""
    requested = _ocr_setting()
    if requested == OCR_LANG_AUTO:
        return OCR_LANG_AUTO
    if requested not in _ocr_langs_in_use:
        _ocr_langs_in_use[requested] = _resolve_ocr_lang(requested, f"OCR_LANG={requested}")
    return _ocr_langs_in_use[requested]


def _installed_languages() -> frozenset[str] | None:
    """The Tesseract languages with data, listed once; None when they cannot be listed."""
    if "installed" not in _installed_cache:
        try:
            _installed_cache["installed"] = frozenset(pytesseract.get_languages(config=""))
        except Exception as exc:
            _installed_cache["error"] = f"{type(exc).__name__}: {exc}"
            return None
    return _installed_cache["installed"]


def _resolve_ocr_lang(requested: str, label: str) -> str:
    """The requested languages that Tesseract has installed, joined with "+".

    `label` names the setting in the warning (e.g. "OCR_LANG=eng+fra").  One
    warning names the languages left out.  When none is installed, or the
    installed list cannot be read, the setting is returned unchanged: each
    page's OCR then fails and logs its own warning, as before."""
    if not _OCR_AVAILABLE:
        return requested
    installed = _installed_languages()
    if installed is None:
        logger.warning(f"[Stage 1] could not list the Tesseract languages "
                       f"({_installed_cache['error']}); {label} is used as set")
        return requested
    wanted = [lang for lang in requested.split("+") if lang]
    usable = [lang for lang in wanted if lang in installed]
    missing = [lang for lang in wanted if lang not in installed]
    if not missing:
        return requested
    if not usable:
        logger.warning(f"[Stage 1] {label}: Tesseract has no data for any of these "
                       f"languages ({', '.join(missing)}); scanned pages will fail to OCR. "
                       f"Install the tesseract-ocr-<lang> packages.")
        return requested
    logger.warning(f"[Stage 1] {label}: Tesseract has no data for "
                   f"{', '.join(missing)}; scanned pages are read in {'+'.join(usable)}. "
                   f"Install the tesseract-ocr-<lang> packages for the missing languages.")
    return "+".join(usable)


def _page_script(img: Any) -> tuple[str, float]:
    """The script and its confidence that Tesseract's OSD finds on one page image.

    ("", 0.0) when OSD fails (it does on a page with little text) or its output
    has no script line."""
    try:
        osd = pytesseract.image_to_osd(img)
    except Exception as exc:
        logger.debug(f"[Stage 1] OSD found no script on a page: {type(exc).__name__}: {exc}")
        return "", 0.0
    fields: dict[str, str] = {}
    for line in osd.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            fields[key.strip()] = value.strip()
    try:
        return fields.get("Script", ""), float(fields.get("Script confidence", "0"))
    except ValueError:
        return "", 0.0


def _languages_for_script(script: str, confidence: float) -> tuple[str, str]:
    """(script to report, languages to read the page with) for an OSD answer."""
    if not script or confidence < _OSD_MIN_SCRIPT_CONFIDENCE:
        return "unknown", _OCR_LATIN_LANGS
    return script, _OCR_SCRIPT_LANGS.get(script, _OCR_LATIN_LANGS)


def _auto_langs(script: str, langs: str) -> str:
    """The languages of one script, filtered by the installed ones.  A script
    with no installed language is read in the Latin set (one warning)."""
    key = f"{OCR_LANG_AUTO}:{script}"
    if key not in _ocr_langs_in_use:
        label = f"OCR_LANG=auto, {script} pages"
        installed = _installed_languages() if _OCR_AVAILABLE else None
        if langs != _OCR_LATIN_LANGS and installed is not None \
                and not set(langs.split("+")) & installed:
            logger.warning(f"[Stage 1] {label}: Tesseract has no data for {langs}; "
                           f"these pages are read in the Latin set")
            langs = _OCR_LATIN_LANGS
            label = "OCR_LANG=auto, Latin set"
        _ocr_langs_in_use[key] = _resolve_ocr_lang(langs, label)
    return _ocr_langs_in_use[key]


def _count(counts: dict[str, int], key: str) -> None:
    counts[key] = counts.get(key, 0) + 1


def _note_page(langs: str, script: str | None) -> None:
    """Adds one OCR'd page to the document's record, when one is collecting.
    Called only for a page whose text was read."""
    summary = _ocr_summary.get()
    if summary is None:
        return
    summary["pages"] = summary.get("pages", 0) + 1
    _count(summary.setdefault("languages", {}), langs)
    if script is not None:
        _count(summary.setdefault("scripts", {}), script)


def _note_pages_total(total: int) -> None:
    """The page count of a document that needs OCR, and the zero counts that go
    with it, when one is collecting."""
    summary = _ocr_summary.get()
    if summary is None:
        return
    summary.setdefault("pages", 0)
    summary.setdefault("pages_failed", 0)
    summary["pages_total"] = total


def _note_failed(pages: int = 1) -> None:
    """Pages that needed OCR and were not read: OCR failed on them, or could not run."""
    summary = _ocr_summary.get()
    if summary is None:
        return
    summary.setdefault("pages", 0)
    summary["pages_failed"] = summary.get("pages_failed", 0) + pages


def _note_unavailable(reason: str) -> None:
    """Why OCR could not run on the document, when one is collecting."""
    summary = _ocr_summary.get()
    if summary is None:
        return
    summary.setdefault("pages", 0)
    summary.setdefault("pages_failed", 0)
    summary["unavailable"] = reason


def _page_langs(img: Any) -> tuple[str, str | None]:
    """The languages one page image is read with, and its script (None unless
    OCR_LANG=auto).  Records nothing: the page is noted once its text is read."""
    if _ocr_setting() != OCR_LANG_AUTO:
        return ocr_lang(), None
    script, langs = _languages_for_script(*_page_script(img))
    return _auto_langs(script, langs), script


def ocr_page_lang(img: Any) -> str:
    """The languages one page image is read with.

    ocr_lang() for an explicit OCR_LANG; with OCR_LANG=auto, the languages of
    the script that OSD finds on the page (see _languages_for_script)."""
    langs, script = _page_langs(img)
    _note_page(langs, script)
    return langs


@contextmanager
def ocr_summary() -> Iterator[dict[str, Any]]:
    """Collects, for the document read inside the block, the pages OCR'd, the
    languages each page was read with and, with OCR_LANG=auto, the scripts found.
    The dict stays empty when no page was OCR'd.  It holds counts only, never
    page text."""
    summary: dict[str, Any] = {}
    token = _ocr_summary.set(summary)
    try:
        yield summary
    finally:
        _ocr_summary.reset(token)


# Per-document record of the reads that came out incomplete, set while the
# orchestrator reads a document (see ingestion_record()).
_ingestion_record: ContextVar[dict[str, Any] | None] = ContextVar("stage1_ingestion_record", default=None)


@contextmanager
def ingestion_record() -> Iterator[None]:
    """Collects, for the document read inside the block, the reads that came out
    incomplete (ingestion_notes()) and why the reference date is missing
    (reference_date_error()).  Nothing is collected outside the block."""
    token = _ingestion_record.set({"notes": {}, "reference_date_error": None})
    try:
        yield
    finally:
        _ingestion_record.reset(token)


def _note_incomplete(note: str) -> None:
    """Adds one read that came out incomplete to the document's record, when one is collecting.
    A message already there is counted, not repeated (see ingestion_notes())."""
    record = _ingestion_record.get()
    if record is not None:
        record["notes"][note] = record["notes"].get(note, 0) + 1


def _note_once(note: str) -> None:
    """Adds a note to the document's record once, however often it is raised."""
    record = _ingestion_record.get()
    if record is not None:
        record["notes"].setdefault(note, 1)


def ingestion_notes() -> list[str]:
    """The reads of the document inside ingestion_record() that came out incomplete:
    one note per distinct message, with the count when it was raised more than once;
    [] for an ordinary document."""
    record = _ingestion_record.get()
    if record is None:
        return []
    return [note if count == 1 else f"{note} (repeated {count} times)"
            for note, count in record["notes"].items()]


def reference_date_error() -> str | None:
    """Why extract_reference_date() found no date for the document inside
    ingestion_record(), "<Type>: <message>"; None when it failed on nothing."""
    record = _ingestion_record.get()
    return record["reference_date_error"] if record is not None else None


# A page is read as a scan when it carries almost no text and an image covers
# at least this share of it.  The image test is what keeps a blank page, a
# sparse cover or a divider out of OCR.
_SCAN_IMAGE_COVERAGE = 0.5

# A page whose text is drawn as glyph outlines has no text layer and no image
# either: each glyph is a small filled path.  "Microsoft Print to PDF" writes a
# web page that way when it cannot embed its fonts (a CERT-UA advisory: 0
# characters, 3,777 such paths, an image over 7 % of the page), and the page
# used to be read as text, which gave nothing.  A page with almost no text and
# at least this many glyph-sized filled paths is read as a scan.  A vector logo
# on a cover stays below it; a diagram above it has its labels read by OCR,
# which is the only reading it can have.
_OUTLINED_GLYPHS = 100
_GLYPH_MAX_POINTS = 24.0   # width and height of a body or heading glyph


def _outlined_glyphs(page) -> int:
    """Filled paths of a glyph's size on the page."""
    return sum(
        1 for c in page.curves
        if c.get("fill")
        and float(c["x1"]) - float(c["x0"]) <= _GLYPH_MAX_POINTS
        and float(c["bottom"]) - float(c["top"]) <= _GLYPH_MAX_POINTS
    )


# The top and bottom bands where a scanner or a document system stamps its line (a
# file name, a page number, a date): a tenth of the page, and of an A4 at most.
_PAGE_MARGIN = 0.1
_PAGE_MARGIN_MAX_PT = 84.0


def _page_margin(page) -> float:
    """The height of the top band, and of the bottom band, of a page."""
    return min(float(page.height) * _PAGE_MARGIN, _PAGE_MARGIN_MAX_PT)


def _page_is_scanned(page) -> bool:
    """True when a page has almost no text layer but something to read: an
    image over half of it, or text drawn as glyph outlines.  Text in the margins
    does not count: a footer stamped on a scan does not make it a text page (#983)."""
    # Glyph count rather than extract_text(): the detection runs on every page
    # of every PDF, and text-layout grouping is the expensive part.
    margin = _page_margin(page)
    low = float(page.height) - margin
    if sum(1 for c in page.chars if not c["text"].isspace()
           and float(c["bottom"]) > margin and float(c["top"]) < low) >= _MIN_CHARS_PER_PAGE:
        return False
    area = float(page.width * page.height) or 1.0
    covered = sum(
        max(0.0, float(img["x1"]) - float(img["x0"])) * max(0.0, float(img["bottom"]) - float(img["top"]))
        for img in page.images
    )
    return covered / area >= _SCAN_IMAGE_COVERAGE or _outlined_glyphs(page) >= _OUTLINED_GLYPHS


def _ocr_page(path: Path, page_number: int, dpi: int = 300) -> str:
    """OCR one page (1-based); "" when OCR is unavailable or fails."""
    if not _OCR_AVAILABLE:
        _note_unavailable(_OCR_LIBS_MISSING)
        _note_failed()
        return ""
    try:
        images = convert_from_path(str(path), dpi=dpi, first_page=page_number, last_page=page_number)
    except Exception as e:
        logger.warning(f"OCR failed on page {page_number} of {path.name}: {e}")
        _note_failed()
        return ""
    try:
        texts = []
        for img in images:
            langs, script = _page_langs(img)
            texts.append(pytesseract.image_to_string(img, lang=langs))
            _note_page(langs, script)
    except Exception as e:
        logger.warning(f"OCR failed on page {page_number} of {path.name}: {e}")
        _note_failed()
        return ""
    finally:
        for img in images:
            img.close()
    if not texts:
        _note_failed()
    return "\n".join(texts)


# ── IoCs in wrapped table cells (audit B 8.1.5) ─────────────────────────────
# A narrow table column wraps a hash or a URL over several lines, and neither
# markitdown nor pdfplumber's page text keeps the pieces together: markitdown
# writes the continuation lines outside the table row, so on the audit's
# generated report Stage 2 found 0 of 12 SHA-256 and 0 of 6 URLs (16 of 34
# IoCs).  pdfplumber's table finder gives each cell's text whole; a cell whose
# lines are single tokens that join into one IoC-shaped value is glued back.
# The body text is kept as it is (ADR-0032 measured what replacing markitdown
# with pdfplumber's text costs: 18.2 % of the characters, hashes among them);
# the rows that had such a cell are added after it, under a marker.
_TABLE_MARK = "[[table rows rejoined from wrapped cells: page {page}]]"
_MAX_TABLES = 200          # a hostile PDF does not get to run the finder forever
_MAX_CELLS = 20_000
_IOC_SHAPED = compile_pattern(
    r"^(?:[0-9a-fA-F]{32,128}"                               # a hash
    r"|[A-Za-z][A-Za-z0-9+.-]*://\S+"                        # a URL
    r"|(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[0-9]{1,5})?"       # an IPv4[:port]
    r"|[^\s@]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"            # an email address
    r"|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}(?:[/:?#]\S*)?"   # a domain, a file
    r"|[A-Za-z]:\\\S+)$"                                     # a Windows path
)
_DEFANGS = (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[:]", ":"), ("[at]", "@"), ("[@]", "@"),
            ("hxxp", "http"), ("fxp", "ftp"))


def _join_cell(cell: str | None) -> tuple[str, bool]:
    """A table cell's text on one line, and whether wrapped lines were glued.

    Lines are glued without a space only when each is a single token and the
    result, refanged, is IoC-shaped; prose is joined with spaces."""
    lines = [line.strip() for line in (cell or "").splitlines() if line.strip()]
    if len(lines) > 1 and not any(any(ch.isspace() for ch in line) for line in lines):
        glued = "".join(lines)
        live = glued
        for fanged, plain in _DEFANGS:
            live = live.replace(fanged, plain)
        if _IOC_SHAPED.match(live):
            return glued, True
    return " ".join(lines), False


def _rejoined_table_rows(path: Path, skip_pages: frozenset[int] = frozenset()) -> str:
    """The rows of the PDF's tables in which a wrapped cell was glued back, one
    per line with its cells joined by " | " (as Word tables are read), under a
    marker per page; "" when there is none.  `skip_pages` (0-based): scans."""
    return "\n\n".join(_pdf_table_rows_by_page(path, skip_pages).values())


def _pdf_table_rows_by_page(path: Path, skip_pages: frozenset[int]) -> dict[int, str]:
    out: dict[int, str] = {}
    tables = cells = 0
    try:
        with pdfplumber.open(path) as pdf:
            for index, page in enumerate(pdf.pages):
                if index in skip_pages:
                    continue
                rows: list[str] = []
                for table in page.extract_tables() or []:
                    tables += 1
                    for row in table:
                        cells += len(row)
                        joined = [_join_cell(c) for c in row]
                        if any(glued for _, glued in joined):
                            rows.append(" | ".join(text for text, _ in joined))
                    if tables >= _MAX_TABLES or cells >= _MAX_CELLS:
                        break
                if rows:
                    out[index] = _TABLE_MARK.format(page=index + 1) + "\n" + "\n".join(rows)
                if tables >= _MAX_TABLES or cells >= _MAX_CELLS:
                    logger.warning(f"[Stage 1] {path.name}: table pass stopped at {tables} tables, "
                                   f"{cells} cells")
                    _note_incomplete(f"table pass stopped at {tables} tables, {cells} cells")
                    break
    except Exception as exc:
        logger.warning(f"[Stage 1] {path.name}: tables not read, wrapped IoCs in table cells may be "
                       f"lost: {type(exc).__name__}: {exc}")
        _note_incomplete(f"tables not read, IoCs wrapped in table cells may be lost: "
                         f"{type(exc).__name__}: {exc}")
        return {}
    if out:
        logger.info(f"[Stage 1] {path.name}: {sum(b.count(chr(10)) for b in out.values())} table rows "
                    "with wrapped IoC cells rejoined")
    return out


def _with_table_rows(text: str, path: Path, skip_pages: frozenset[int] = frozenset()) -> str:
    rows = _rejoined_table_rows(path, skip_pages)
    return f"{text}\n\n{rows}" if rows else text


def _read_pdf(path: Path) -> str:
    """Text of a PDF, with OCR decided page by page.

    The decision used to be made once, on the first few pages: a report whose
    first pages carried text and whose later pages were scans lost those pages
    entirely, and one that opened with a scanned cover was OCR'd throughout,
    text layer and all.
    """
    try:
        with pdfplumber.open(path) as pdf:
            n_pages = len(pdf.pages)
            scanned = frozenset(i for i, page in enumerate(pdf.pages) if _page_is_scanned(page))
            dpis = {i: render_dpi(pdf.pages[i], 300) for i in scanned}
            page_texts = (
                [((page.extract_text() or "") if i in scanned else _read_pdf_text(path, page))
                 for i, page in enumerate(pdf.pages)]
                if 0 < len(scanned) < n_pages else []
            )
    except Exception as exc:
        logger.warning(f"Could not read {path.name} page by page ({exc}); using the "
                       "whole-document heuristic")
        _note_incomplete(f"PDF page routing failed; used document heuristic: {type(exc).__name__}")
        if _is_scanned_pdf(path):
            logger.info("Scanned PDF detected — using OCR")
            return _read_pdf_ocr(path)
        return _read_pdf_text(path)

    if n_pages and len(scanned) == n_pages:
        logger.info("Scanned PDF detected — using OCR")
        return _read_pdf_ocr(path)
    if scanned:
        # Mixed document: keep each page in place, OCR only the scanned ones.
        logger.info(f"{len(scanned)} of {n_pages} pages are scans — OCR on those pages "
                    f"(lang={ocr_lang()})")
        _note_pages_total(n_pages)
        tables = _pdf_table_rows_by_page(path, scanned)
        to_ocr = sorted(scanned)
        max_pages = _ocr_max_pages()
        if 0 < max_pages < len(to_ocr):
            # #1225: the same cap as a fully scanned PDF, on the scanned pages; the
            # ones beyond it keep their text layer.
            skipped = len(to_ocr) - max_pages
            logger.warning(f"OCR capped at {max_pages} pages (OCR_MAX_PAGES) for {path.name}: "
                           f"{skipped} of {len(to_ocr)} scanned pages not read")
            _note_incomplete(f"OCR stopped after {max_pages} of {len(to_ocr)} scanned pages "
                             f"(OCR_MAX_PAGES={max_pages}): {skipped} scanned pages not read")
            _note_failed(skipped)
            to_ocr = to_ocr[:max_pages]
        within_cap = frozenset(to_ocr)
        for i, text in enumerate(page_texts):
            _check_ocr_stop()   # #1225: the job timeout / cancel apply per page here too
            if i in within_cap:
                dpi = dpis[i]
                if dpi is None:
                    _note_oversized_page(path, i + 1)      # the text layer is kept
                elif dpi == 300:
                    page_texts[i] = _ocr_page(path, i + 1) or text
                else:
                    _note_reduced_page()
                    page_texts[i] = _ocr_page(path, i + 1, dpi) or text
            elif i in tables:
                page_texts[i] = f"{text}\n\n{tables[i]}"
        return "\n".join(text for text in page_texts if text.strip())
    return _read_pdf_text(path)


def _read_pdf_text(path: Path, page: Page | None = None) -> str:
    """Prefer rich text, falling back to pdfplumber, for a file or one page.

    Wrapped rows are collected separately for mixed PDFs so their markers
    retain the original page numbers and the existing per-document limits.
    """
    if _MARKITDOWN_AVAILABLE:
        try:
            text = (MarkItDown().convert(str(path)).text_content if page is None
                    else _markitdown_pdf_page(page))
            if text and len(text.strip()) > 100:
                return _with_table_rows(text, path) if page is None else text
        except Exception as exc:
            # The fallback below loses the tables' structure: say so.
            logger.warning(f"[Stage 1] markitdown could not convert {path.name} ({exc}); "
                           "falling back to pdfplumber plain text")
            if page is not None:
                # No page number: a note per page would let a long file fill the stage report.
                _note_incomplete(f"rich PDF text failed on a page: {type(exc).__name__}")

    if page is not None:
        return page.extract_text() or ""
    text_parts = []
    with pdfplumber.open(path) as pdf:
        for page in pdf.pages:
            text = page.extract_text()
            if text:
                text_parts.append(text)
    return _with_table_rows("\n".join(text_parts), path)


def _markitdown_pdf_page(page: Page) -> str:
    # The locked MarkItDown's public converter accepts whole streams. Reuse
    # its form renderer and prose settings without copying or reopening PDFs.
    from markitdown.converters._pdf_converter import (
        _extract_form_content_from_words,
        _merge_partial_numbering_lines,
    )

    text = _extract_form_content_from_words(page)
    if text is not None:
        return _merge_partial_numbering_lines(text.strip())
    resources = PDFResourceManager()
    with io.StringIO() as output:
        device = TextConverter(resources, output, laparams=LAParams())
        PDFPageInterpreter(resources, device).process_page(page.page_obj)
        return _merge_partial_numbering_lines(output.getvalue())


_WORD_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_W = f"{{{_WORD_NS}}}"
_WORD = {"w": _WORD_NS}
_MC = "{http://schemas.openxmlformats.org/markup-compatibility/2006}"
_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_PKG_REL = "{http://schemas.openxmlformats.org/package/2006/relationships}"
_STRICT_DOCUMENT = "http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument"
_DOCX_WRAPPERS = {_W + name for name in ("sdt", "sdtContent", "ins", "moveTo", "fldSimple", "smartTag",
                                         "customXml")}
_DOCX_HIDDEN = {_W + "del", _W + "moveFrom"}
# Bounds the rendering walk, independently of archive size or paragraph count.
_MAX_DOCX_DEPTH = 32


class DocxDoctype(ValueError):
    """A Word XML part holds a DOCTYPE: it is not read.  In the main document that refuses the
    file; in an optional part (a header, a note) the part is noted and the body is kept."""


# Relationships read from one .rels part.  A typical Word report has a few hundred (one per
# image, hyperlink or part); a 10,000-entry part is about 60 KB and reads in ~0.1 s and ~6 MB
# of peak memory, where 300,000 cost 2.7 s and 188 MB (measured on generated files).  The
# relationships past the bound are not read, and that is noted.
_MAX_DOCX_RELATIONSHIPS = 10_000


def _docx_xml(archive: ZipFile, member: str) -> Element:
    try:
        with archive.open(member) as stream:
            return ET.parse(stream, forbid_dtd=True).getroot()
    except DefusedXmlException as exc:
        # defusedxml's message quotes the DOCTYPE / entity declaration read from
        # the document — name the rule, never it.
        raise DocxDoctype("a Word XML part holds a DOCTYPE") from exc
    except (KeyError, zipfile.BadZipFile, RuntimeError, zlib.error, EOFError):
        # #1118-class: the member's name can come from the document (a
        # relationship target) and the error text travels to the job's error —
        # name the rule, never the member.
        raise ValueError("a Word XML part is missing or unreadable") from None


def _docx_relationships(archive: ZipFile, member: str = "") -> dict[str, dict[str, str]]:
    """The relationships of a part, by Id, each as its attributes.  Streamed: at most
    _MAX_DOCX_RELATIONSHIPS are kept, and an entry is dropped as soon as it is read."""
    folder, name = posixpath.split(member)
    rels = posixpath.join(folder, "_rels", f"{name}.rels")
    try:
        stream = archive.open(rels)
    except KeyError:
        if member:
            return {}
        raise
    out: dict[str, dict[str, str]] = {}
    root: Element | None = None
    depth = seen = 0
    try:
        with stream:
            for event, element in ET.iterparse(stream, events=("start", "end"), forbid_dtd=True):
                if event == "start":
                    depth += 1
                    if root is None:
                        root = element
                        if root.tag != _PKG_REL + "Relationships":
                            raise ValueError("invalid DOCX relationships")
                    continue
                depth -= 1
                if depth != 1 or root is None:      # only the root's own children are relationships
                    continue
                seen += 1
                if seen > _MAX_DOCX_RELATIONSHIPS:
                    _note_incomplete(f"DOCX relationships beyond {_MAX_DOCX_RELATIONSHIPS} not read")
                    break
                if element.tag == _PKG_REL + "Relationship" and "Id" in element.attrib:
                    out[element.attrib["Id"]] = dict(element.attrib)
                root.remove(element)
    except DefusedXmlException as exc:
        raise DocxDoctype("a DOCX relationships part holds a DOCTYPE") from exc
    return out


def _docx_target(rel: dict[str, str], source: str) -> str:
    if rel.get("TargetMode", "Internal") != "Internal":
        raise ValueError("external relationship ignored")
    target = rel["Target"]
    if not target or "\\" in target or any(ch in target for ch in ":?#"):
        raise ValueError("invalid relationship target")
    # Resolve OPC paths inside the ZIP. No filesystem or URL is opened.
    return posixpath.normpath(posixpath.join("/", posixpath.dirname(source), target)).lstrip("/")


def _read_docx(path: Path) -> str:
    """Render the main story and the related Word text parts independently."""
    _check_ooxml_size(path)
    with ZipFile(path) as archive:
        types = _docx_xml(archive, "[Content_Types].xml")
        if types.tag != "{http://schemas.openxmlformats.org/package/2006/content-types}Types":
            raise ValueError("DOCX has invalid package content types")
        main_rel = next((rel for rel in _docx_relationships(archive).values()
                         if rel.get("Type") == f"{_REL}/officeDocument"), None)
        if main_rel is None:
            # python-docx and this reader know the transitional format only; a strict
            # file (purl.oclc.org namespaces) is refused by name, not as a corrupt file.
            if any(rel.get("Type") == _STRICT_DOCUMENT for rel in _docx_relationships(archive).values()):
                raise ValueError("DOCX in strict OOXML (purl.oclc.org namespaces) is not supported")
            raise ValueError("DOCX has no main document relationship")
        member = _docx_target(main_rel, "")
        document = _docx_xml(archive, member)
        body = document.find("w:body", _WORD)
        if document.tag != _W + "document" or body is None:
            raise ValueError("DOCX has no document body")
        story = _DocxStory("body")
        lines = [line for line in story.blocks(body, 0) if line.strip()]
        lines.extend(_docx_additional_parts(archive, member, story.sections, document))
    return "\n".join(lines)


_DOCX_PART_ERRORS = (ValueError, SyntaxError, KeyError, zipfile.BadZipFile, RuntimeError,
                     OSError, EOFError, zlib.error)


def _docx_additional_parts(archive: ZipFile, member: str, sections: list[Element],
                           document: Element) -> Iterator[str]:
    # Each member is parsed once for the whole document, however many relationships and
    # kinds name it; a member that fails is remembered as failing, not parsed again.
    parsed: dict[str, Element | BaseException] = {member: document}

    def part(target: str) -> Element:
        if target not in parsed:
            try:
                parsed[target] = _docx_xml(archive, target)
            except _DOCX_PART_ERRORS as exc:
                parsed[target] = exc
        cached = parsed[target]
        if isinstance(cached, BaseException):
            raise cached
        return cached

    try:
        relationships = _docx_relationships(archive, member)
    except _DOCX_PART_ERRORS as exc:
        _note_incomplete(f"DOCX header/footer/notes relationships unreadable: {type(exc).__name__}")
        return
    section_refs: dict[str, list[str]] = {"header": [], "footer": []}
    for section in sections:
        for kind, refs in section_refs.items():
            refs.extend(ref.get(f"{{{_REL}}}id", "") for ref in section.findall(f"w:{kind}Reference", _WORD))
    for kind, root_name, note_name in (
        ("header", "hdr", ""),
        ("footer", "ftr", ""),
        ("footnotes", "footnotes", "footnote"),
        ("endnotes", "endnotes", "endnote"),
    ):
        ids = section_refs.get(kind, [])
        if note_name:
            ids = [rid for rid, rel in relationships.items() if rel.get("Type") == f"{_REL}/{kind}"]
        seen_members: set[str] = set()
        seen_text: set[str] = set()
        for rid in dict.fromkeys(ids):
            try:
                rel = relationships[rid]
                if rel.get("Type") != f"{_REL}/{kind}":
                    raise ValueError("unexpected relationship type")
                target = _docx_target(rel, member)
                if target in seen_members:
                    continue
                seen_members.add(target)
                root = part(target)
                if root.tag != _W + root_name:
                    raise ValueError("unexpected part root")
                story = _DocxStory(kind)
                blocks = root if note_name else (root,)
                text = "\n".join(
                    line
                    for block in blocks
                    if not note_name or (block.tag == _W + note_name
                                         and block.get(_W + "type", "normal") == "normal")
                    for line in story.blocks(block, 0)
                    if line.strip()
                )
            except _DOCX_PART_ERRORS as exc:
                _note_incomplete(f"DOCX {kind} part unreadable: {type(exc).__name__}")
                continue
            if text and text not in seen_text:
                seen_text.add(text)
                yield f"[[DOCX {kind}]]"
                yield text


# A grid count (w:gridBefore, w:gridSpan) above this is read as this: a column count of a
# real table is far below it, and the value only moves a grid position.
_MAX_GRID_COLUMNS = 1000


def _grid_value(element: Element | None, default: int, minimum: int) -> int:
    """The w:val of a grid element as a column count.  A missing, empty, signed or non-numeric
    value is `default`; ASCII digits only; a value above _MAX_GRID_COLUMNS is that cap.  A
    malformed optional attribute never refuses the document (#983, second review)."""
    raw = element.get(_W + "val") if element is not None else None
    digits = raw.strip() if raw is not None else ""
    if not re.fullmatch(r"[0-9]+", digits):
        return default
    value = digits.lstrip("0") or "0"
    number = _MAX_GRID_COLUMNS if len(value) > len(str(_MAX_GRID_COLUMNS)) else int(value)
    return min(max(number, minimum), _MAX_GRID_COLUMNS)


class _DocxStory:
    def __init__(self, part: str):
        self.part = part
        self.truncated = False
        self.sections: list[Element] = []

    def children(self, element: Element, depth: int) -> Iterator[tuple[Element, int]]:
        if depth >= _MAX_DOCX_DEPTH:
            if len(element) and not self.truncated:
                self.truncated = True
                _note_incomplete(f"DOCX {self.part} nesting limit reached ({_MAX_DOCX_DEPTH})")
            return
        for child in element:
            if child.tag in _DOCX_HIDDEN:
                continue
            if child.tag in _DOCX_WRAPPERS:
                yield from self.children(child, depth + 1)
            elif child.tag == _MC + "AlternateContent":
                branch = child.find(_MC + "Choice")
                if branch is None:
                    branch = child.find(_MC + "Fallback")
                if branch is not None:
                    yield from self.children(branch, depth + 1)
            else:
                yield child, depth + 1

    def blocks(self, element: Element, depth: int) -> Iterator[str]:
        for child, level in self.children(element, depth):
            if child.tag == _W + "p":
                text: list[str] = []
                boxes: list[str] = []
                self.paragraph(child, level, text, boxes)
                yield "".join(text)
                yield from boxes
                section = child.find("w:pPr/w:sectPr", _WORD)
                if section is not None:
                    self.sections.append(section)
            elif child.tag == _W + "tbl":
                yield from self.table(child, level)
            elif child.tag == _W + "sectPr":
                self.sections.append(child)

    def paragraph(self, paragraph: Element, depth: int, text: list[str], boxes: list[str]) -> None:
        for child, level in self.children(paragraph, depth):
            if child.tag == _W + "hyperlink":
                self.paragraph(child, level, text, boxes)
            elif child.tag == _W + "r":
                for item, run_level in self.children(child, level):
                    if item.tag == _W + "t":
                        text.append(item.text or "")
                    elif item.tag in (_W + "tab", _W + "ptab"):
                        text.append("\t")
                    elif item.tag == _W + "noBreakHyphen":
                        text.append("-")
                    elif item.tag == _W + "cr" or (item.tag == _W + "br"
                                                   and item.get(_W + "type", "textWrapping") == "textWrapping"):
                        text.append("\n")
                    elif item.tag in (_W + "drawing", _W + "pict", _W + "object"):
                        boxes.extend(self.textboxes(item, run_level))

    def textboxes(self, element: Element, depth: int) -> Iterator[str]:
        for child, level in self.children(element, depth):
            if child.tag == _W + "txbxContent":
                yield from self.blocks(child, level)
            else:
                yield from self.textboxes(child, level)

    def table(self, table: Element, depth: int) -> Iterator[str]:
        # Track the preceding row by grid position, without expanding gridSpan
        # or recursively following a chain of vertical merge continuations.
        above: dict[int, str] = {}
        for row, row_level in self.children(table, depth):
            if row.tag != _W + "tr":
                continue
            # A row deleted with tracked changes is not read: a merge that crosses it goes on in
            # the row below, and one that starts in it carries no text there.
            deleted = row.find("w:trPr/w:del", _WORD) is not None
            cells: list[str] = []
            merged: dict[int, str] = {}
            position = _grid_value(row.find("w:trPr/w:gridBefore", _WORD), default=0, minimum=0)
            for cell, level in self.children(row, row_level):
                if cell.tag != _W + "tc":
                    continue
                merge = cell.find("w:tcPr/w:vMerge", _WORD)
                if merge is not None and merge.get(_W + "val", "continue") == "continue":
                    text = above.get(position, "")
                elif deleted:
                    text = ""
                else:
                    text = " ".join(line.strip() for line in self.blocks(cell, level) if line.strip())
                cells.append(text)
                if merge is not None:
                    merged[position] = text
                position += _grid_value(cell.find("w:tcPr/w:gridSpan", _WORD), default=1, minimum=1)
            if any(cells) and not deleted:
                yield " | ".join(cells)
            above = merged


# ── PPTX / XLSX / CSV — the office formats (#1025, ADR-0113) ─────────────────

# Caps on what one hostile file gets to make the reader walk: the 512 Mo
# decompressed cap of _check_ooxml_size bounds the zip, these bound the walk
# over what the zip holds.
_MAX_PPTX_SLIDES = 5_000
_MAX_PPTX_GROUP_DEPTH = 10
_MAX_XLSX_CELLS = 500_000
_MAX_CSV_ROWS = 200_000
_MAX_CSV_FIELD_BYTES = 1024 * 1024
# Array formulas reading outside the workbook whose range covers one row: each
# cell of the row is checked against them.
_MAX_XLSX_EXTERNAL_ARRAYS = 100
_XLSX_NAMED_FORMULAS = 5   # coordinates quoted in the note on discarded values

# A formula that reads data from outside its workbook (#1025): its cached value
# is what another source answered on the author's machine, not what the report
# says.  HYPERLINK is not listed: it calls nothing, and it often carries an IoC.
_EXTERNAL_CALL = compile_pattern(
    r"(?:^|[^A-Za-z0-9_.])(?:_xlfn\.|_xlws\.)*"
    r"(?:WEBSERVICE|FILTERXML|IMAGE|RTD|CALL|REGISTER\.ID|SQL\.REQUEST)[ \t\r\n]*\(",
    re.IGNORECASE)
_FORMULA_SPECIAL = compile_pattern(r"""["'\[]""")
_BRACKET_SPECIAL = compile_pattern(r"['\[\]]")
# `[1]Sheet!A1`, `[file.xlsx]Sheet!A1`, `[1]!Name`, once the brackets are emptied.  A
# table's structured reference (`Table1[Col]`) has no `!` after its bracket.
_EXTERNAL_BOOK = compile_pattern(r"""\[\][^\[\]!'"+*/^&=<>,;(){} -]*!""")


def _read_pptx(path: Path) -> str:
    """One block per slide, headed by the slide's title, then its speaker notes.

    A report published as slides keeps its structure slide by slide: the header
    `[Diapositive N : titre]` (or `[Diapositive N]` without a title) names the
    block, the slide's shapes follow in reading order — a text frame's text, a
    table's rows joined by " | " as Word tables are read, a group's shapes
    recursively — and the presenter's notes close the block under
    `[Notes de la diapositive N]`.  The title shape itself is not repeated in
    the body.  Images are not read (ADR-0113: slide figures are a later step,
    Stage 1f stays PDF-only).
    """
    _check_ooxml_size(path)
    prs = Presentation(str(path))
    blocks: list[str] = []
    for index, slide in enumerate(prs.slides, 1):
        if index > _MAX_PPTX_SLIDES:
            _note_incomplete(f"lecture arrêtée à {_MAX_PPTX_SLIDES} diapositives")
            logger.warning(f"[Stage 1] {path.name}: lecture arrêtée à {_MAX_PPTX_SLIDES} diapositives")
            break
        title_shape = slide.shapes.title
        title = title_shape.text.strip() if title_shape is not None else ""
        header = f"[Diapositive {index} : {title}]" if title else f"[Diapositive {index}]"
        parts = [header]
        for shape in slide.shapes:
            if title_shape is not None and shape.shape_id == title_shape.shape_id:
                continue
            text = _pptx_shape_text(shape, 0)
            if text:
                parts.append(text)
        if slide.has_notes_slide:
            # notes_text_frame is None when the notes slide has no BODY
            # placeholder — a valid .pptx, not a corrupt one (#1265).
            notes_tf = slide.notes_slide.notes_text_frame
            notes = notes_tf.text.strip() if notes_tf is not None else ""
            if notes:
                parts.append(f"[Notes de la diapositive {index}]\n{notes}")
        blocks.append("\n".join(parts))
    return "\n\n".join(blocks)


def _pptx_shape_text(shape: Any, depth: int) -> str:
    """The text of one slide shape: its text frame, its table's rows, or its
    group's shapes, recursively — group nesting bounded at _MAX_PPTX_GROUP_DEPTH
    (a hostile file does not get an unbounded recursion)."""
    lines: list[str] = []
    if getattr(shape, "has_text_frame", False):
        text = shape.text_frame.text.strip()
        if text:
            lines.append(text)
    if getattr(shape, "has_table", False):
        for row in shape.table.rows:
            cells = [" ".join(cell.text.split()) for cell in row.cells]
            if any(cells):
                lines.append(" | ".join(cells))
    if shape.shape_type == MSO_SHAPE_TYPE.GROUP:
        if depth >= _MAX_PPTX_GROUP_DEPTH:
            raise ValueError(f"Groupes de diapositives imbriqués sur plus de "
                             f"{_MAX_PPTX_GROUP_DEPTH} niveaux, refusés")
        for child in shape.shapes:
            text = _pptx_shape_text(child, depth + 1)
            if text:
                lines.append(text)
    return "\n".join(lines)


def _cell_text(value: Any) -> str:
    """One line per cell: a date/time as ISO, anything else as its text with
    whitespace collapsed, so a multi-line cell stays one `… = valeur` line."""
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    return " ".join(str(value).split())


def _bracket_end(formula: str, start: int) -> int:
    """The index after the bracket that closes the one at `start`, or -1.  Inside
    a structured reference brackets nest and `'` escapes the next character
    (`Table1['#Hits]`)."""
    depth, i = 1, start + 1
    while depth:
        special = _BRACKET_SPECIAL.search(formula, i)
        if special is None:
            return -1
        i = special.end()
        if special.group() == "'":
            i += 1
        else:
            depth += 1 if special.group() == "[" else -1
    return i


def _reads_outside_workbook(formula: str) -> bool:
    """True when a formula's text fetches data from outside its workbook: a web,
    RTD, DLL or SQL function, a DDE link (`prog|topic!item`) or a reference to
    another workbook.  The formula is only read as text, never evaluated."""
    # A function name or a "|" inside a string, a sheet name or a column name is
    # only text: each is emptied before the search.
    parts: list[str] = []
    i = 0
    while (special := _FORMULA_SPECIAL.search(formula, i)) is not None:
        start, mark = special.start(), special.group()
        # A doubled quote reads as two quoted texts in a row.
        end = _bracket_end(formula, start) if mark == "[" else formula.find(mark, start + 1) + 1
        if end <= 0:
            break                       # never closed: the rest is searched as it is
        if mark == "'" and "[" in formula[start:end]:
            return True                 # '[file.xlsx]Sheet name'!A1
        parts += (formula[i:start], "[]" if mark == "[" else '""')
        i = end
    bare = "".join([*parts, formula[i:]])
    return "|" in bare or bool(_EXTERNAL_CALL.search(bare)) or bool(_EXTERNAL_BOOK.search(bare))


_XLSX_MAIN_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
_XLSX_REL_ID = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"


@dataclass
class _ExternalCells:
    """The cells of one sheet whose cached value comes from a formula reading
    outside the workbook."""
    cells: set[tuple[int, int]] = field(default_factory=set)                 # (row, column)
    # (first row, first column, last row, last column) of the array formulas:
    # only their first cell carries the formula, the others a cached value.
    arrays: list[tuple[int, int, int, int]] = field(default_factory=list)


def _xlsx_sheet_members(archive: ZipFile) -> list[str]:
    """The archive member of each worksheet, by xl/workbook.xml and its
    relationships.  A target outside the archive is a ValueError."""
    with archive.open("xl/_rels/workbook.xml.rels") as stream:
        rels = {rel.get("Id"): rel for rel in ET.parse(stream, forbid_dtd=True).getroot()}
    with archive.open("xl/workbook.xml") as stream:
        sheets = ET.parse(stream, forbid_dtd=True).getroot().iter(f"{_XLSX_MAIN_NS}sheet")
        ids = [sheet.get(_XLSX_REL_ID) for sheet in sheets]
    names = set(archive.namelist())
    members: list[str] = []
    for rel_id in ids:
        rel = rels[rel_id]
        if not rel.get("Type", "").endswith("/worksheet"):
            continue                    # a chart sheet holds no cell
        target = rel.get("Target", "")
        member = posixpath.normpath(target.lstrip("/") if target.startswith("/")
                                    else posixpath.join("xl", target))
        if rel.get("TargetMode") == "External" or member not in names:
            raise ValueError("a worksheet relationship points outside the archive")
        members.append(member)
    return members


def _xlsx_external_cells(stream: Any, found: _ExternalCells, budget: int) -> int:
    """Reads the `<f>` elements of one worksheet XML, as a stream, into `found`.

    A formula's text is tested once: the cells sharing it (t="shared") inherit the
    verdict of the cell that holds it, by `si`, without any translation, and an
    array formula (t="array") covers its whole `ref`.  Only the coordinates of
    external cells are kept, and each element is dropped once read.  Returns what
    is left of `budget`, the cells with a value or a formula still to check;
    negative when the walk stopped there."""
    shared: dict[str, bool] = {}
    open_elements: list[Element] = []
    row_number = column = in_cell = 0
    for event, element in ET.iterparse(stream, events=("start", "end"), forbid_dtd=True):
        if event == "start":
            open_elements.append(element)
            if element.tag == f"{_XLSX_MAIN_NS}row":
                # A row or a cell without `r` follows the previous one, as openpyxl counts.
                row_number = int(element.get("r") or row_number + 1)
                column = 0
            elif element.tag == f"{_XLSX_MAIN_NS}c":
                in_cell += 1
            continue
        open_elements.pop()
        if element.tag == f"{_XLSX_MAIN_NS}c":
            in_cell -= 1
            coordinate = element.get("r")
            row, column = coordinate_to_tuple(coordinate) if coordinate else (row_number, column + 1)
            if element.get("t") == "inlineStr":
                valued = element.find(f"{_XLSX_MAIN_NS}is") is not None
            else:
                valued = bool(element.findtext(f"{_XLSX_MAIN_NS}v"))
            external = False
            formula = element.find(f"{_XLSX_MAIN_NS}f")
            # A formula counts even without a value: `shared` and `found.arrays` grow with it.
            if valued or formula is not None:
                budget -= 1
                if budget < 0:
                    return budget
            if formula is not None:
                kind, group = formula.get("t"), formula.get("si", "")
                if kind == "shared" and group in shared:
                    external = shared[group]
                else:
                    external = bool(formula.text) and _reads_outside_workbook(formula.text)
                    if kind == "shared" and formula.text:
                        shared[group] = external
                    if kind == "array" and external and formula.get("ref"):
                        first_col, first_row, last_col, last_row = range_boundaries(formula.get("ref"))
                        if None in (first_col, first_row, last_col, last_row):
                            raise ValueError("an array formula's range is not a cell range")
                        found.arrays.append((first_row, first_col, last_row, last_col))
            if valued and external:
                found.cells.add((row, column))
        if not in_cell and open_elements:
            open_elements[-1].remove(element)
    return budget


def _xlsx_formula_check(path: Path) -> tuple[dict[str, _ExternalCells], bool]:
    """The external cells of each worksheet of a workbook, keyed by its archive
    member, and whether every worksheet was checked.  What could not be checked is
    one note, and is read as it is."""
    checked: dict[str, _ExternalCells] = {}
    try:
        with zipfile.ZipFile(path) as archive:
            budget = _MAX_XLSX_CELLS
            for member in _xlsx_sheet_members(archive):
                checked[member] = found = _ExternalCells()
                with archive.open(member) as stream:
                    budget = _xlsx_external_cells(stream, found, budget)
                if budget < 0:
                    _note_incomplete(f"XLSX formulas not checked past {_MAX_XLSX_CELLS} cells")
                    return checked, False
    except MemoryError:
        raise
    except Exception as exc:
        # The type alone: the message may quote the document (#1118).
        _note_incomplete(f"XLSX formulas could not be checked: {type(exc).__name__}")
        logger.warning(f"[Stage 1] {path.name}: formulas could not be checked: {type(exc).__name__}")
        return checked, False
    return checked, True


def _xlsx_lines(wb: Any, checked: dict[str, _ExternalCells], complete: bool, name: str,
                discarded: list[str]) -> list[str]:
    """The cell lines of a workbook.  The coordinate of each cached value left out
    because its formula reads outside the workbook is added to `discarded`."""
    lines: list[str] = []
    cells = 0
    for ws in wb.worksheets:
        # openpyxl's own member for the sheet: were it not the one the formulas
        # were read from, the check would say nothing about these values.
        member = getattr(ws, "_worksheet_path", "")
        if complete and member not in checked:
            _note_once("XLSX formulas could not be checked: a sheet was not matched to its part")
        found = checked.get(member) or _ExternalCells()
        pending = sorted(found.arrays, reverse=True)
        arrays: list[tuple[int, int, int, int]] = []     # those covering the current row
        for row_number, row in enumerate(ws.iter_rows(), 1):
            while pending and pending[-1][0] <= row_number:
                arrays.append(pending.pop())
            arrays = [a for a in arrays if a[2] >= row_number]
            if len(arrays) > _MAX_XLSX_EXTERNAL_ARRAYS:
                _note_incomplete(f"XLSX read stopped: more than {_MAX_XLSX_EXTERNAL_ARRAYS} "
                                 "array formulas reading outside the workbook")
                return lines
            for cell in row:
                if cell.value is None:
                    continue
                cells += 1
                if cells > _MAX_XLSX_CELLS:
                    _note_incomplete(f"lecture arrêtée à {_MAX_XLSX_CELLS} cellules")
                    logger.warning(f"[Stage 1] {name}: lecture arrêtée à {_MAX_XLSX_CELLS} cellules")
                    return lines
                if ((cell.row, cell.column) in found.cells
                        or any(first <= cell.column <= last for _, first, _, last in arrays)):
                    discarded.append(f"{ws.title}!{cell.coordinate}")
                    continue
                lines.append(f"{ws.title}!{cell.coordinate} = {_cell_text(cell.value)}")
    return lines


def _read_xlsx(path: Path) -> str:
    """Every non-empty cell as one line `Feuille!Cellule = valeur` (sheet name,
    `!` the cell's coordinate, `= ` the value), so an IoC Stage 2 finds in a
    workbook cites the exact cell it came from as its evidence span.

    openpyxl reads with `data_only=True`: a formula cell yields its cached value
    and formulas are NEVER evaluated — no macro, no recalculation; a workbook that
    was never calculated simply yields nothing for those cells.  The exception is
    a formula that reads data from outside the workbook (_reads_outside_workbook):
    its cached value is left out and the read is noted as incomplete.  The formula
    texts are read from the sheets' XML (_xlsx_formula_check), not with openpyxl,
    which translates each shared formula cell by cell.
    """
    _check_ooxml_size(path)
    discarded: list[str] = []
    wb = openpyxl.load_workbook(filename=str(path), read_only=True, data_only=True)
    try:
        checked, complete = _xlsx_formula_check(path)
        lines = _xlsx_lines(wb, checked, complete, path.name, discarded)
    finally:
        wb.close()
    if discarded:
        named = ", ".join(discarded[:_XLSX_NAMED_FORMULAS])
        more = ", ..." if len(discarded) > _XLSX_NAMED_FORMULAS else ""
        _note_incomplete(f"{len(discarded)} XLSX cached values left out, their formula reads outside "
                         f"the workbook ({named}{more})")
        logger.warning(f"[Stage 1] {path.name}: {len(discarded)} cached values of external formulas left out")
    return "\n".join(lines)


def _read_csv(path: Path) -> str:
    """Each row as `L<numéro> : cellule | cellule | …`.

    The csv module re-joins the fields, so a quoted separator or a line break
    inside a quoted field stays one cell instead of cutting the row (and an IoC
    in it) in two; the delimiter is sniffed on a sample, comma by default.
    """
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    try:
        dialect = csv.Sniffer().sniff(text[:8192], delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    rows: list[str] = []
    for number, row in enumerate(csv.reader(io.StringIO(text), dialect), 1):
        if number > _MAX_CSV_ROWS:
            _note_incomplete(f"lecture arrêtée à {_MAX_CSV_ROWS} lignes")
            logger.warning(f"[Stage 1] {path.name}: lecture arrêtée à {_MAX_CSV_ROWS} lignes")
            break
        for cell in row:
            # Per-field cap.  csv.field_size_limit() is NOT touched here: it is
            # process-global and concurrent reads would race on it (the reader's
            # own default limit still fires inside csv.reader, wrapped into a
            # ValueError by ingest()).
            if len(cell) > _MAX_CSV_FIELD_BYTES:
                raise ValueError(f"{path.name}: champ CSV de {len(cell)} caractères "
                                 f"(maximum {_MAX_CSV_FIELD_BYTES})")
        line = " | ".join(" ".join(cell.split()) for cell in row)
        if line.strip(" |"):
            rows.append(f"L{number} : {line}")
    return "\n".join(rows)


# Elements a browser lays out as blocks (or as a line break): the text on
# either side of one is not one word.  Everything else (span, a, b, code, …) is
# inline and adds no separator.
_HTML_BLOCKS = frozenset({
    "address", "article", "aside", "blockquote", "body", "br", "caption", "dd", "details",
    "dialog", "div", "dl", "dt", "fieldset", "figcaption", "figure", "footer", "form",
    "h1", "h2", "h3", "h4", "h5", "h6", "head", "header", "hgroup", "hr", "html", "li",
    "main", "nav", "ol", "option", "p", "pre", "section", "summary", "table", "tbody",
    "td", "tfoot", "th", "thead", "title", "tr", "ul",
})


# A line break inside a table cell is a space, so it is not a block there.
_HTML_CELL_BLOCKS = _HTML_BLOCKS - {"br"}
# A cell with more non-empty block elements than this is layout, and noted.  Empty blocks do
# not count.
_MAX_CELL_BLOCKS = 64
# A row-spanning cell repeats its text on each row it covers, so the grid of a table can
# hold more values than the table has cells.  The grid is rendered row by row only while
# it holds at most _HTML_GRID_FACTOR values per cell, plus one per row and _HTML_GRID_SLACK.
_HTML_GRID_FACTOR = 4
_HTML_GRID_SLACK = 1024


# HTML's white space is these five ASCII characters.
_HTML_SPACE = " \t\n\f\r"
# A span is read as HTML reads it: optional ASCII white space, then ASCII digits; anything after
# the digits is ignored, and a value without digits (a sign, another script's digits) is 1.
_MAX_HTML_ROWSPAN = 65534
_MAX_HTML_COLSPAN = 1000


def _html_span(cell: Tag, name: str) -> int:
    """rowspan or colspan of a cell.  An explicit rowspan of 0 runs to the end of the table
    and is returned as 0; any other value is at least 1, and the HTML caps apply."""
    raw = cell.get(name)
    text = raw.lstrip(_HTML_SPACE) if isinstance(raw, str) else ""
    end = next((i for i, char in enumerate(text) if char not in "0123456789"), len(text))
    if end == 0:
        return 1
    digits = text[:end].lstrip("0") or "0"
    value = 10 ** 7 if len(digits) > 7 else int(digits)
    if name == "rowspan":
        return min(value, _MAX_HTML_ROWSPAN)
    return min(max(value, 1), _MAX_HTML_COLSPAN)


def _html_cell(cell: Tag) -> tuple[str, int, int] | None:
    """(text, rowspan, colspan) of a cell with one block at most; None for a cell with several
    non-empty blocks, or text beside a block, which is layout.

    One pass over the cell in document order, with a frame per open element: a block's
    non-space characters are known as it closes, so an empty block costs nothing toward the
    limit and no text is scanned twice.  A block is innermost when it holds no non-empty
    block; a cell with two innermost blocks, or text outside the one, is layout.  More than
    _MAX_CELL_BLOCKS non-empty blocks is layout too, and noted once per document.  A comment
    is not text; CDATA is."""
    pieces: list[str] = []
    # One frame per open element: [element, its children, non-space characters so far,
    # holds a non-empty block, is a block].
    root: list[Any] = [cell, iter(cell.children), 0, False, False]
    frames: list[list[Any]] = [root]
    filled = innermost = innermost_chars = 0
    while frames:
        frame = frames[-1]
        child = next(frame[1], None)
        if child is None:
            frames.pop()
            if not frames:
                break
            chars, holds = frame[2], frame[3]
            if frame[4] and chars:
                filled += 1
                if filled > _MAX_CELL_BLOCKS:
                    _note_once(f"HTML cell with more than {_MAX_CELL_BLOCKS} blocks left as text")
                    return None
                if not holds:
                    innermost += 1
                    innermost_chars = chars
                holds = True
            parent = frames[-1]
            parent[2] += chars
            parent[3] = parent[3] or holds
            continue
        if type(child) in (NavigableString, CData):
            text = str(child)
            pieces.append(text)
            frame[2] += len("".join(text.split()))
        elif isinstance(child, Tag):
            if child.name == "br":
                pieces.append(" ")
            else:
                frames.append([child, iter(child.children), 0, False, child.name in _HTML_CELL_BLOCKS])
    if innermost > 1 or (innermost == 1 and innermost_chars != root[2]):
        return None
    return " ".join("".join(pieces).split()), _html_span(cell, "rowspan"), _html_span(cell, "colspan")


def _html_grid_row(cells: list[tuple[str, int, int]], carried: dict[int, tuple[str, int, int]],
                   total_rows: int) -> tuple[list[str], dict[int, tuple[str, int, int]]]:
    """The texts of one row of a table grid, in column order, and the row-spanning cells
    that continue below it.  `carried` maps a start column to (text, rows still covered
    from the next row on, colspan) for the cells of the rows above."""
    values: list[str] = []
    below: dict[int, tuple[str, int, int]] = {}
    starts = sorted(carried)
    k = 0
    position = 0
    queue = iter(cells)
    while True:
        if k < len(starts) and starts[k] <= position:
            start = starts[k]
            k += 1
            text, left, width = carried[start]
            values.append(text)
            if left > 1:
                below[start] = (text, left - 1, width)
            position = max(position, start + width)
            continue
        cell = next(queue, None)
        if cell is None:
            if k == len(starts):
                break
            position = starts[k]
            continue
        text, rowspan, colspan = cell
        values.append(text)
        if rowspan != 1:
            below[position] = (text, rowspan - 1 if rowspan else total_rows, colspan)
        position += colspan
    return values, below


def _html_table_rows(table: Tag) -> list[tuple[Tag, str]] | None:
    """Each row of a data table with its text, one line per row, its cells joined by " | ";
    None for a layout table, which is left alone."""
    parsed: list[tuple[Tag, list[tuple[str, int, int]]]] = []
    for row in table.find_all("tr"):
        cells: list[tuple[str, int, int]] = []
        for child in row.children:
            if isinstance(child, Tag):
                if child.name not in ("td", "th"):
                    return None
                cell = _html_cell(child)
                if cell is None:
                    return None
                cells.append(cell)
            elif type(child) in (NavigableString, CData) and str(child).strip():
                # Text (CDATA included) outside the cells: a malformed row, left alone.
                return None
        parsed.append((row, cells))
    grid_limit = (_HTML_GRID_FACTOR * sum(len(cells) for _, cells in parsed)
                  + len(parsed) + _HTML_GRID_SLACK)
    rows: list[tuple[Tag, str]] = []
    carried: dict[int, tuple[str, int, int]] = {}
    values_total = 0
    for row, cells in parsed:
        values, carried = _html_grid_row(cells, carried, len(parsed))
        values_total += len(values)
        if values_total > grid_limit:
            _note_incomplete("HTML table too large to render row by row, left as text")
            return None
        rows.append((row, " | ".join(values) if any(values) else ""))
    return rows


def _html_data_rows(soup: BeautifulSoup) -> None:
    """Render simple data rows; leave an entire layout table alone."""
    nested: set[int] = set()
    for table in soup.find_all("table"):
        if id(table) in nested:
            continue
        inner = table.find_all("table")
        if inner:
            nested.update(id(child) for child in inner)
            continue
        for row, text in _html_table_rows(table) or []:
            row.clear()
            row.append(text)


def html_to_text(html: str) -> str:
    """
    Strip markup from an HTML document and return its visible text.

    Split out of `_read_html` so the ingestion API can measure what the pipeline
    will actually read from a pasted document before it creates a job: raw HTML
    can be thousands of characters and yield almost no prose, and a job built on
    that runs five stages to produce nothing.
    """
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "noscript", "template"]):
        tag.decompose()
    _html_data_rows(soup)
    # A line break between blocks only, as a browser renders it: a separator
    # between EVERY text node split "down<span>load</span>" into "down\nload",
    # and the URL it was part of was extracted cut (#295).
    # The separators are emitted while walking the tree once, in document
    # order, exactly where insert_before/insert_after used to put them: each
    # of those insertions is O(number of siblings), so a page of N blocks
    # cost O(N^2) (#1116); this walk is O(N) and yields the same bytes.  The
    # stack is explicit, so a deeply nested page cannot exhaust the recursion
    # limit.  Strings count as get_text() counts them: NavigableString and
    # CData exactly, never a comment, doctype or processing instruction.
    pieces: list[str] = []
    stack: list[tuple[Iterator, Tag | None]] = [(iter(soup.children), None)]
    while stack:
        children, block = stack[-1]
        child = next(children, None)
        if child is None:
            stack.pop()
            if block is not None:
                pieces.append("\n")
            continue
        if isinstance(child, Tag):
            if child.name == "br":
                pieces.append("\n")
            elif child.name in _HTML_BLOCKS:
                pieces.append("\n")
                stack.append((iter(child.children), child))
            else:
                stack.append((iter(child.children), None))
        elif type(child) in Tag.MAIN_CONTENT_STRING_TYPES:
            pieces.append(child)
    return "".join(pieces)


# HTML's encoding prescan examines only the first 1024 bytes. Use an HTML
# parser so a comment or a quoted attribute containing "<meta" is not a tag.
_HTML_PRESCAN_BYTES = 1024
# The codecs a page may declare, by codecs.lookup() name.  A label is read as the WHATWG
# Encoding Standard reads it, with a superset where the standard names one: ascii and
# iso-8859-1 are windows-1252, gb2312 and gbk are gb18030, shift_jis is cp932, euc-kr is
# cp949 and big5 is big5hkscs.  utf-7, iso-2022-*, hz and utf-32 are refused.
_HTML_DECODERS = {
    "ascii": "cp1252", "iso8859-1": "cp1252", "gb2312": "gb18030", "gbk": "gb18030",
    "shift_jis": "cp932", "euc_kr": "cp949", "big5": "big5hkscs",
}
_HTML_TEXT_ENCODINGS = frozenset({
    "utf-8", "utf-16", "utf-16-le", "utf-16-be", "cp1252", "koi8-r", "koi8-u", "cp932", "euc_jp",
    "gb18030", "big5hkscs", "cp949",
    *(f"cp{number}" for number in range(1250, 1259)),
    *(f"iso8859-{number}" for number in range(2, 17) if number != 12),
})
_HTML_BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32-le"),
    (codecs.BOM_UTF32_BE, "utf-32-be"),
    (codecs.BOM_UTF8, "utf-8"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
)


class _HtmlCharset(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.labels: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "meta":
            return
        attributes = dict(attrs)
        if "charset" in attributes:
            self.labels.append(attributes["charset"] or "")
        elif (attributes.get("http-equiv") or "").strip().lower() == "content-type":
            for part in (attributes.get("content") or "").split(";"):
                name, _, value = part.partition("=")
                value = value.lstrip(_HTML_SPACE)
                value = value[1:] if value[:1] in ("'", '"') else value
                end = next((i for i, char in enumerate(value) if char in _HTML_SPACE + "'\""), len(value))
                if end and name.strip(_HTML_SPACE).lower() == "charset":
                    self.labels.append(value[:end])
                    break


def _html_charset_labels(prefix: str) -> list[str]:
    detector = _HtmlCharset()
    detector.feed(prefix)
    return detector.labels


def _html_note(reason: str) -> None:
    _note_once(f"HTML encoding: {reason}")


def _html_declared_encoding(labels: list[str]) -> str | None:
    encodings: set[str] = set()
    for label in labels:
        try:
            name = codecs.lookup(label.strip()).name
        except (LookupError, ValueError):
            name = ""
        name = _HTML_DECODERS.get(name, name)
        if name in _HTML_TEXT_ENCODINGS:
            encodings.add(name)
        else:
            _html_note("unsupported declared encoding")
    if len(encodings) > 1:
        _html_note("conflicting declared encodings")
        return None
    return next(iter(encodings), None)


def _strict(raw: bytes, encoding: str) -> str | None:
    try:
        return raw.decode(encoding)
    except UnicodeDecodeError:
        return None


def _has_utf8_sequence(raw: bytes) -> bool:
    """True when the bytes hold at least one valid multi-byte UTF-8 sequence."""
    return not raw.decode("utf-8", errors="ignore").isascii()


def _windows_1252(raw: bytes, note: Callable[[str], None] = _html_note) -> str:
    text = _strict(raw, "cp1252")
    if text is None:
        note("fell back to Windows-1252; undefined bytes replaced")
        return raw.decode("cp1252", errors="replace")
    note("fell back to Windows-1252")
    return text


def _damaged_utf8_or_windows_1252(raw: bytes, note: Callable[[str], None] = _html_note) -> str:
    """For bytes that are not valid UTF-8 and have no usable declaration.  Any valid
    multi-byte sequence makes them damaged UTF-8: only the invalid bytes are replaced,
    so a page of accents with one bad byte loses one character.  With none, the page
    is Windows-1252 (a single accidental pair in such a page costs its accents, as
    it did before, but never its IoCs).  The note is the caller's (#1867: .txt and .md
    say "text encoding: ", HTML says "HTML encoding: ")."""
    if _has_utf8_sequence(raw):
        note("UTF-8 bytes damaged: invalid bytes replaced")
        return raw.decode("utf-8", errors="replace")
    return _windows_1252(raw, note)


def _decode_html(raw: bytes, declared: str | None) -> str:
    """The text of an HTML file without a byte order mark (#983, decision A)."""
    utf8 = _strict(raw, "utf-8")
    if utf8 is not None and not raw.isascii():
        # Valid UTF-8 with 8-bit bytes is UTF-8, whatever an 8-bit declaration says.
        if declared not in (None, "utf-8"):
            _html_note("declaration does not match the bytes, read as UTF-8")
        return utf8
    if declared not in (None, "utf-8"):
        text = _strict(raw, declared)
        if text is not None:
            return text
        _html_note(f"bytes do not match declared encoding {declared}: invalid bytes replaced")
        return raw.decode(declared, errors="replace")
    if utf8 is not None:
        return utf8
    if declared == "utf-8":
        _html_note("bytes do not match declared encoding UTF-8")
    return _damaged_utf8_or_windows_1252(raw)


def _read_html_source(path: Path) -> str:
    with path.open("rb") as stream:
        raw = stream.read(_MAX_INPUT_BYTES + 1)
    if len(raw) > _MAX_INPUT_BYTES:
        raise ValueError(f"{path.name}: HTML exceeds the {_MAX_INPUT_BYTES}-byte input limit")
    for bom, encoding in _HTML_BOMS:
        if raw.startswith(bom):
            if encoding not in _HTML_TEXT_ENCODINGS:
                raise ValueError(f"{path.name}: unsupported HTML byte order mark")
            body = raw[len(bom):]
            text = _strict(body, encoding)
            if text is None:
                if encoding == "utf-8":
                    _html_note("UTF-8 byte order mark over bytes that are not UTF-8")
                    text = _damaged_utf8_or_windows_1252(body)
                else:
                    _html_note("UTF-16 bytes damaged: invalid units replaced")
                    text = body.decode(encoding, errors="replace")
            # The window is bytes, decoded in the encoding of the BOM: a character count read up to 2 KB
            # of multi-byte UTF-8 (#1683).
            prefix = body[:_HTML_PRESCAN_BYTES].decode(encoding, errors="ignore")
            declared = _html_declared_encoding(_html_charset_labels(prefix))
            if declared and declared != encoding and not (encoding.startswith("utf-16") and declared == "utf-16"):
                _html_note("declaration does not match byte order mark")
            break
    else:
        declared = _html_declared_encoding(_html_charset_labels(raw[:_HTML_PRESCAN_BYTES].decode("latin-1")))
        if declared and declared.startswith("utf-16"):
            _html_note("UTF-16 declaration requires a byte order mark")
            declared = None
        text = _decode_html(raw, declared)
    # Match the previous read_text() universal newline handling.
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _read_html(path: Path) -> str:
    return html_to_text(_read_html_source(path))


# Byte order marks of the plain-text formats (#1652).  UTF-32 first: its little-endian mark
# starts with the UTF-16 one.
_TEXT_BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32-le"),
    (codecs.BOM_UTF32_BE, "utf-32-be"),
    (codecs.BOM_UTF8, "utf-8"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
)
# How much of a text file tells UTF-16 without a byte order mark from other bytes.
_TEXT_SNIFF_BYTES = 4096
_TEXT_CONTROL_RE = compile_pattern(r"[\x00-\x08\x0e-\x19\x1b-\x1f\x7f-\x9f]")   # not form feed, nor Ctrl-Z


def _bomless_utf16(raw: bytes) -> str | None:
    """The text of UTF-16 written without a byte order mark, or None.  Mostly ASCII text puts a
    zero byte on every other position; the decoded text must then hold no control character,
    so binary data with that pattern is not taken for text (#1652).  NULs at the end and a last
    odd byte (a file cut short) are left out."""
    sample = raw[:_TEXT_SNIFF_BYTES]
    pairs = len(sample) // 2
    if pairs == 0:
        return None
    if sample[1:2 * pairs:2].count(0) * 2 > pairs:
        encoding = "utf-16-le"
    elif sample[0:2 * pairs:2].count(0) * 2 > pairs:
        encoding = "utf-16-be"
    else:
        return None
    text = _strict(raw[:len(raw) // 2 * 2], encoding)
    if text is None or _TEXT_CONTROL_RE.search(text.rstrip("\x00")):
        return None
    if len(raw) % 2:
        _note_once(f"text encoding: last byte of {encoding} text left out")
    return text.rstrip("\x00")


def _text_note(reason: str) -> None:
    _note_once(f"text encoding: {reason}")


def _read_text(path: Path) -> str:
    """The text of a .txt or .md file.  A byte order mark or UTF-16 without one is decoded as
    such (#1652): Notepad writes UTF-16 by default, and read as UTF-8 it came out as NUL-laden text.
    Without one, the HTML rule applies (#1867): valid UTF-8, else damaged UTF-8, else Windows-1252."""
    raw = path.read_bytes()
    for bom, encoding in _TEXT_BOMS:
        if raw.startswith(bom):
            body = raw[len(bom):]
            text = _strict(body, encoding)
            if text is None and encoding == "utf-8":
                text = _damaged_utf8_or_windows_1252(body, _text_note)
            elif text is None:
                _note_once(f"text encoding: invalid {encoding} bytes replaced")
                text = body.decode(encoding, errors="replace")
            break
    else:
        text = _bomless_utf16(raw)
        if text is None:
            utf8 = _strict(raw, "utf-8")
            text = utf8 if utf8 is not None else _damaged_utf8_or_windows_1252(raw, _text_note)
    if "\x00" in text:
        _note_once("text encoding: NUL characters in the text, the encoding may be misread")
    # Match the previous read_text() universal newline handling.
    return text.replace("\r\n", "\n").replace("\r", "\n")


def chunk_text(text: str, max_chars: int = 3000, overlap: int = 400) -> list[str]:
    """
    Splits text into chunks for LLM processing with a sliding-window overlap.

    Chunking strategy (cascade):
    1. Paragraph boundaries (\\n\\n) — ideal for well-structured text
    2. Line boundaries (\\n)          — fallback for PDFs without double newlines
    3. Raw character slice            — final fallback for monolithic blobs

    The `overlap` parameter appends the last N characters of each chunk to the
    beginning of the next one, preventing named entities that straddle a chunk
    boundary from being silently dropped.  The LLM merge step de-duplicates any
    entity that appears in both the tail of chunk N and the head of chunk N+1.

    Args:
        text:      input text
        max_chars: maximum characters per chunk (before overlap is added)
        overlap:   characters from the end of chunk[i] prepended to chunk[i+1]

    Returns:
        List of non-empty text chunks
    """
    chunks, separator, joins = _cut(text, max_chars)
    return _apply_overlap(chunks, overlap, separator=separator, joins=joins)


def _cut(text: str, max_chars: int) -> tuple[list[str], str, list[str] | None]:
    """The chunks of `chunk_text` before the overlap, with the separator and the
    joins `_apply_overlap` takes."""
    # Choose separator based on text structure
    if text.count("\n\n") >= 3:
        units = text.split("\n\n")
        separator = "\n\n"
    elif text.count("\n") >= 3:
        units = text.split("\n")
        separator = "\n"
    else:
        # Monolithic blob — character slice only
        raw = [text[i:i + max_chars] for i in range(0, len(text), max_chars)]
        return raw, "", None

    chunks: list[str] = []
    # Per chunk: the text between it and the one before in the SOURCE.  A
    # slice of an oversized unit continues the slice before it with nothing in
    # between; joining the overlap with the document's separator put a
    # paragraph break inside whatever straddled the cut (#291).
    joins: list[str] = []
    current: list[str] = []
    current_len = 0

    for unit in units:
        unit = unit.strip()
        if not unit:
            continue
        if len(unit) > max_chars:
            if current:
                chunks.append(separator.join(current))
                joins.append(separator)
                current = []
                current_len = 0
            # Collect the raw slices separately — overlap is applied globally
            # at the end so these sub-chunks don't receive a double-overlap.
            for k, piece in enumerate(_slice_at_spaces(unit, max_chars)):
                chunks.append(piece)
                joins.append(separator if k == 0 else "")
            # Reset current so the next unit starts fresh (not appended after
            # an oversized unit that already filled the budget)
            current = []
            current_len = 0
            continue

        # The separator that joins this unit to the ones before it is part of the chunk.
        sep_len = len(separator) if current else 0
        if current_len + sep_len + len(unit) > max_chars and current:
            chunks.append(separator.join(current))
            joins.append(separator)
            current = [unit]
            current_len = len(unit)
        else:
            current.append(unit)
            current_len += sep_len + len(unit)

    if current:
        chunks.append(separator.join(current))
        joins.append(separator)

    return chunks, separator, joins


def chunk_offsets(text: str, max_chars: int = 3000, overlap: int = 400) -> list["array[int]"]:
    """For each chunk of `chunk_text(text, max_chars, overlap)`, the offset in `text`
    of each of its characters.

    Before the overlap is added, the chunks hold the text in order and leave out
    whitespace only.  Their positions are counted without it, not searched: a report
    that repeats the same lines has several places where a chunk could be found.  A
    whitespace character gets the offset of the character before it."""
    kept = array("I", (i for i, ch in enumerate(text) if not ch.isspace()))
    out: list[array[int]] = []
    end = 0                                 # of the chunk before, in `kept`
    bodies, separator, joins = _cut(text, max_chars)
    for body, chunk in zip(bodies, _apply_overlap(bodies, overlap, separator, joins), strict=True):
        end += sum(not ch.isspace() for ch in body)
        n = first = end - sum(not ch.isspace() for ch in chunk)
        offsets = array("I")
        for ch in chunk:
            if not ch.isspace():
                offsets.append(kept[n])
                n += 1
            elif offsets:
                offsets.append(offsets[-1])
            else:
                offsets.append(kept[first] if first < len(kept) else 0)
        out.append(offsets)
    return out


def _slice_at_spaces(unit: str, max_chars: int) -> list[str]:
    """`unit` cut into pieces of at most `max_chars`, each cut on a space when
    the second half of the window has one: a cut inside a token gave the
    extractor a URL's prefix as an IoC of its own (#291).  The space starts the
    next piece, so the pieces joined with "" are `unit` again."""
    pieces: list[str] = []
    i = 0
    while len(unit) - i > max_chars:
        cut = unit.rfind(" ", i + max_chars // 2, i + max_chars)
        end = cut if cut > i else i + max_chars
        pieces.append(unit[i:end])
        i = end
    pieces.append(unit[i:])
    return pieces


def _apply_overlap(chunks: list[str], overlap: int, separator: str = "\n\n",
                   joins: list[str] | None = None) -> list[str]:
    """
    Prepends the last `overlap` characters of chunk[i] to chunk[i+1].
    Tries to break at a natural newline boundary within the overlap window.
    `joins[i]`, when given, is what separates chunk i from chunk i-1 in the
    source ("" for two slices of one unit); `separator` otherwise.
    """
    if overlap <= 0 or len(chunks) <= 1:
        return chunks

    result = [chunks[0]]
    for i in range(1, len(chunks)):
        tail = chunks[i - 1][-overlap:]
        # Prefer breaking at a newline so the overlap starts at a sentence/line.
        # find() returns -1 when absent; >= 0 also handles a newline at index 0.
        nl = tail.find("\n")
        if nl >= 0:
            tail = tail[nl + 1:]
        join = joins[i] if joins is not None else separator
        result.append((tail + join + chunks[i]) if tail else chunks[i])
    return result

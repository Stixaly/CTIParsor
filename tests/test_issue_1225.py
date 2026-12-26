"""Issue #1225: WORKER_JOB_TIMEOUT applies during OCR, and OCR_MAX_PAGES caps a scan.

The OCR loop used to run over every page of a scanned PDF without ever consulting
the run's stop check, so a job's WORKER_JOB_TIMEOUT (cooperative, checked around
ingest()) never fired during OCR and a thousands-page scan held a worker for hours.
Now the loop consults a stop check between page batches (the worker passes its
hooks.check_timeout through ocr_timeout_check), and a scan of more than
OCR_MAX_PAGES pages is read only up to the cap, as an incomplete read (#994).

pdfplumber, pdf2image and Tesseract are replaced by fakes, so no binary is needed.
"""
from __future__ import annotations

import time
from types import SimpleNamespace

import pytest

from pipeline import stage1_ingestion as s1


class _Pdf:
    def __init__(self, pages: int):
        self.pages = [None] * pages

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _pdfplumber(monkeypatch, pages: int):
    monkeypatch.setattr(s1, "pdfplumber", SimpleNamespace(open=lambda path: _Pdf(pages)))


@pytest.fixture()
def ocr(monkeypatch):
    """A working OCR stack: each rasterised page reads as "ocr p<N>"."""
    monkeypatch.setenv("OCR_LANG", "eng")
    monkeypatch.delenv("OCR_MAX_PAGES", raising=False)
    monkeypatch.setattr(s1, "_ocr_langs_in_use", {})
    monkeypatch.setattr(s1, "_installed_cache", {})
    monkeypatch.setattr(s1, "_OCR_AVAILABLE", True)

    def convert_from_path(path, dpi, first_page, last_page):
        return [SimpleNamespace(label=f"p{n}", close=lambda: None)
                for n in range(first_page, last_page + 1)]

    monkeypatch.setattr(s1, "convert_from_path", convert_from_path, raising=False)
    monkeypatch.setattr(s1, "pytesseract", SimpleNamespace(
        image_to_string=lambda img, lang: f"ocr {img.label} [{lang}]",
        get_languages=lambda config="": ["eng"]), raising=False)


def test_a_slow_ocr_stops_at_the_deadline_instead_of_processing_every_page(monkeypatch, tmp_path, ocr):
    """A scanned PDF whose OCR is slow stops when the run's deadline passes
    (WORKER_JOB_TIMEOUT during OCR), instead of OCRing all 100 pages."""
    _pdfplumber(monkeypatch, pages=100)          # 10 batches of _OCR_BATCH_PAGES
    read: list[str] = []

    def slow(img, lang):
        time.sleep(0.02)                         # ~2 s for the whole document
        read.append(img.label)
        return f"ocr {img.label} [{lang}]"

    monkeypatch.setattr(s1.pytesseract, "image_to_string", slow)

    start = time.monotonic()
    checks: list[float] = []

    def check():
        # What _WorkerHooks.check_timeout does: monotone elapsed vs the job timeout.
        checks.append(time.monotonic())
        if time.monotonic() - start > 0.1:
            raise TimeoutError("Job timeout exceeded: 0.1s deadline passed")

    cm = getattr(s1, "ocr_timeout_check", None)
    if cm is None:
        # Base revision: the loop has no stop check at all — it reads every page
        # no matter how far past the deadline the run is.
        s1._read_pdf_ocr(tmp_path / "scan.pdf")
        assert len(read) < 100, "OCR ran past the deadline without stopping (#1225)"
        return
    with cm(check):
        with pytest.raises(TimeoutError, match="Job timeout exceeded"):
            s1._read_pdf_ocr(tmp_path / "scan.pdf")

    assert len(read) < 100            # stopped mid-document, not after 100 pages
    assert len(checks) >= 2           # consulted between batches and between pages


def test_a_timeout_raised_during_ocr_reaches_the_runner_as_a_timeout(monkeypatch, tmp_path, ocr):
    """ingest() must not report a job timeout as "unreadable or corrupt pdf":
    TimeoutError from the stop check crosses the corrupt-file wrapper untouched."""
    path = tmp_path / "scan.pdf"
    path.write_bytes(b"%PDF-1.4 fake")
    _pdfplumber(monkeypatch, pages=4)
    monkeypatch.setattr(s1, "_page_is_scanned", lambda page: True)   # whole document OCR

    def check():
        raise TimeoutError("Job timeout exceeded: 1801s > 1800s")

    cm = getattr(s1, "ocr_timeout_check", None)
    if cm is None:
        # Base revision: no stop check exists in the OCR loop, ingest() never raises.
        with pytest.raises(TimeoutError):
            s1.ingest(str(path))
        return
    with cm(check):
        with pytest.raises(TimeoutError, match="Job timeout exceeded"):
            s1.ingest(str(path))


def test_the_corrupt_file_wrapper_lets_run_stops_through(monkeypatch, tmp_path):
    """A run-stop raised inside a reader is not a corrupt file: TimeoutError and
    the worker's JobCancelled (run_stop) reach the caller as themselves."""
    path = tmp_path / "bad.pdf"
    path.write_bytes(b"x")

    def raises_timeout(p):
        raise TimeoutError("Job timeout exceeded: 1801s > 1800s")

    with pytest.raises(TimeoutError, match="Job timeout exceeded"):
        s1._read_corrupt_as_value_error(path, raises_timeout, "pdf")

    class Cancelled(RuntimeError):
        run_stop = True                      # api.worker.JobCancelled carries this

    def raises_cancelled(p):
        raise Cancelled("job cancelled")

    with pytest.raises(Cancelled, match="job cancelled"):
        s1._read_corrupt_as_value_error(path, raises_cancelled, "pdf")

    def raises_parser_error(p):
        raise RuntimeError("bad xref table")

    with pytest.raises(ValueError, match="unreadable or corrupt pdf"):
        s1._read_corrupt_as_value_error(path, raises_parser_error, "pdf")


def test_ocr_max_pages_caps_the_scan_and_notes_the_incomplete_read(monkeypatch, tmp_path, ocr):
    """Beyond OCR_MAX_PAGES the read stops cleanly: only the first pages are
    OCR'd, the rest counted as failed, and _note_incomplete records it (#994)."""
    _pdfplumber(monkeypatch, pages=10)
    monkeypatch.setenv("OCR_MAX_PAGES", "3")
    read: list[str] = []
    monkeypatch.setattr(s1.pytesseract, "image_to_string",
                        lambda img, lang: read.append(img.label) or f"ocr {img.label}")

    with s1.ocr_summary() as summary, s1.ingestion_record():
        text = s1._read_pdf_ocr(tmp_path / "scan.pdf")
        notes = s1.ingestion_notes()

    assert text == "ocr p1\nocr p2\nocr p3"
    assert read == ["p1", "p2", "p3"]                       # pages 4-10 never rasterised
    assert summary["pages"] == 3
    assert summary["pages_failed"] == 7
    assert summary["pages_total"] == 10
    assert any("OCR_MAX_PAGES=3" in note and "7 pages not read" in note for note in notes)


def test_the_default_cap_is_500_pages_and_zero_disables_it(monkeypatch, tmp_path, ocr):
    _pdfplumber(monkeypatch, pages=502)

    with s1.ocr_summary() as summary, s1.ingestion_record():
        text = s1._read_pdf_ocr(tmp_path / "scan.pdf")
        notes = s1.ingestion_notes()
    assert summary["pages"] == 500                          # default OCR_MAX_PAGES
    assert summary["pages_failed"] == 2
    assert summary["pages_total"] == 502
    assert any("OCR_MAX_PAGES=500" in note for note in notes)
    assert "ocr p500" in text and "ocr p501" not in text

    monkeypatch.setenv("OCR_MAX_PAGES", "0")                # 0 = no cap
    _pdfplumber(monkeypatch, pages=12)
    with s1.ocr_summary() as summary, s1.ingestion_record():
        text = s1._read_pdf_ocr(tmp_path / "scan.pdf")
        notes = s1.ingestion_notes()
    assert summary["pages"] == 12
    assert summary["pages_failed"] == 0
    assert notes == []


def test_the_orchestrator_wires_its_timeout_check_into_the_document_read(monkeypatch, tmp_path):
    """Run.ingest() passes hooks.check_timeout to the document read, so the OCR
    loop can stop the run (the worker's WORKER_JOB_TIMEOUT / cancel, #1225)."""
    from pipeline import orchestrator as orch

    path = tmp_path / "scan.pdf"
    path.write_bytes(b"%PDF-1.4 fake")

    class TimeoutHooks(orch.Hooks):
        def __init__(self):
            self.calls = 0

        def check_timeout(self):
            self.calls += 1
            if self.calls >= 2:
                raise TimeoutError("Job timeout exceeded: 1801s > 1800s")

    ambient: list = []

    def fake_ingest(file_path):
        var = getattr(s1, "_ocr_check_timeout", None)
        assert var is not None, "no stop check wired into the document read (#1225)"
        ambient.append(var.get())
        var.get()()               # what the OCR loop does between page batches
        return "scanned text"

    monkeypatch.setattr(s1, "ingest", fake_ingest)

    hooks = TimeoutHooks()
    run = orch._Run(orch.Document(file_path=str(path), original_filename="scan.pdf"),
                    orch.RunOptions(), hooks)
    with pytest.raises(TimeoutError, match="Job timeout exceeded"):
        run.ingest()

    assert ambient == [hooks.check_timeout]


# ── A PDF mixing text and scanned pages ──────────────────────────────────────

def _mixed(monkeypatch, scanned: int, text: int = 2) -> list[int]:
    """A PDF of `text` text pages then `scanned` scanned ones; returns the pages OCR'd."""
    pdf = _Pdf(0)
    pdf.pages = [SimpleNamespace(number=n) for n in range(1, text + scanned + 1)]
    monkeypatch.setattr(s1, "pdfplumber", SimpleNamespace(open=lambda path: pdf))
    monkeypatch.setattr(s1, "_page_is_scanned", lambda page: page.number > text)
    for page in pdf.pages:
        page.extract_text = lambda n=page.number: f"native p{n}"
    monkeypatch.setattr(s1, "_read_pdf_text", lambda path, page=None: page.extract_text())
    monkeypatch.setattr(s1, "_pdf_table_rows_by_page", lambda path, skip: {})
    read: list[int] = []
    monkeypatch.setattr(s1, "_ocr_page", lambda path, n: read.append(n) or f"ocr p{n}")
    return read


def test_ocr_max_pages_caps_the_scanned_pages_of_a_mixed_pdf(monkeypatch, tmp_path, ocr):
    read = _mixed(monkeypatch, scanned=5)
    monkeypatch.setenv("OCR_MAX_PAGES", "2")

    with s1.ocr_summary() as summary, s1.ingestion_record():
        text = s1._read_pdf(tmp_path / "mixed.pdf")
        notes = s1.ingestion_notes()

    assert read == [3, 4]               # the cap counts scanned pages, not text ones
    assert text.split("\n") == ["native p1", "native p2", "ocr p3", "ocr p4",
                                "native p5", "native p6", "native p7"]
    assert summary["pages_failed"] == 3
    assert summary["pages_total"] == 7
    assert notes == ["OCR stopped after 2 of 5 scanned pages (OCR_MAX_PAGES=2): "
                     "3 scanned pages not read"]


@pytest.mark.parametrize("cap", ["0", "5"])
def test_a_mixed_pdf_within_the_cap_has_every_scanned_page_ocrd(monkeypatch, tmp_path, ocr, cap):
    read = _mixed(monkeypatch, scanned=5)
    monkeypatch.setenv("OCR_MAX_PAGES", cap)

    with s1.ingestion_record():
        s1._read_pdf(tmp_path / "mixed.pdf")
        notes = s1.ingestion_notes()

    assert read == [3, 4, 5, 6, 7]
    assert notes == []

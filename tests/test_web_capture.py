# tests/test_web_capture.py
from pathlib import Path

import pytest

from pipeline import web_capture
from pipeline.web_capture import CaptureError, CaptureResult, suggest_filename, validate_url


@pytest.fixture(autouse=True)
def _capture_direct_allowed(monkeypatch):
    """The URL capture is refused without its egress proxy; these tests run it without one."""
    monkeypatch.setenv("CTIPARSOR_CAPTURE_ALLOW_DIRECT", "1")


def test_bare_domain_gets_https_prefix(monkeypatch):
    monkeypatch.setattr(web_capture, "_resolve_all", lambda h: ["93.184.216.34"])
    assert validate_url("example.com/a") == "https://example.com/a"


def test_fragment_is_stripped(monkeypatch):
    monkeypatch.setattr(web_capture, "_resolve_all", lambda h: ["93.184.216.34"])
    assert validate_url("https://example.com/a#frag") == "https://example.com/a"


def test_empty_path_becomes_slash(monkeypatch):
    monkeypatch.setattr(web_capture, "_resolve_all", lambda h: ["93.184.216.34"])
    assert validate_url("https://example.com") == "https://example.com/"


def test_rejects_file_scheme():
    with pytest.raises(CaptureError, match="scheme"):
        validate_url("file:///etc/passwd")


def test_rejects_javascript_scheme():
    with pytest.raises(CaptureError):
        validate_url("javascript:alert(1)")


def test_rejects_credentials_in_url():
    with pytest.raises(CaptureError, match="Credentials"):
        validate_url("https://user:pw@example.com/")


def test_rejects_localhost():
    with pytest.raises(CaptureError):
        validate_url("http://localhost:8000/")


def test_rejects_dot_internal_host():
    with pytest.raises(CaptureError):
        validate_url("https://api.internal/")


def test_rejects_loopback_literal():
    with pytest.raises(CaptureError):
        validate_url("http://127.0.0.1/")


@pytest.mark.parametrize(
    "url",
    [
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://172.16.0.1/",
        "http://169.254.169.254/",
        "http://100.64.0.1/",
        "http://100.100.100.200/",
        "http://[::1]/",
    ],
)
def test_rejects_private_literal(url):
    with pytest.raises(CaptureError):
        validate_url(url)


def test_rejects_disallowed_port():
    with pytest.raises(CaptureError, match="Port"):
        validate_url("https://example.com:11434/")


def test_rejects_when_any_resolved_ip_is_private(monkeypatch):
    monkeypatch.setattr(web_capture, "_resolve_all", lambda h: ["93.184.216.34", "10.1.2.3"])
    with pytest.raises(CaptureError):
        validate_url("https://evil.example/")


def test_rejects_ipv4_mapped_private_v6():
    with pytest.raises(CaptureError):
        validate_url("http://[::ffff:10.0.0.1]/")


def test_accepts_public_host(monkeypatch):
    monkeypatch.setattr(web_capture, "_resolve_all", lambda h: ["93.184.216.34"])
    url = "https://thedfirreport.com/2024/08/12/x/"
    assert validate_url(url) == url


def test_unresolvable_host_raises(monkeypatch):
    def fake_resolve(h):
        raise CaptureError("Cannot resolve host: nope")
    monkeypatch.setattr(web_capture, "_resolve_all", fake_resolve)
    with pytest.raises(CaptureError):
        validate_url("https://nope.invalid/")


def test_slugify_strips_accents_and_punctuation():
    assert (
        web_capture._slugify("Volt Typhoon : Living off the Land (2023) — Microsoft")
        == "volt-typhoon-living-off-the-land-2023-microsoft"
    )


def test_slugify_truncates():
    assert len(web_capture._slugify("a" * 200)) == 80


def test_slugify_empty_input():
    assert web_capture._slugify("···") == ""


def test_suggest_filename_falls_back_to_host():
    result = CaptureResult(
        pdf_path=Path("x.pdf"),
        final_url="https://thedfirreport.com/a/",
        title="",
        bytes_written=1,
        js_enabled=False,
        blocked_requests=0,
    )
    assert suggest_filename(result) == "thedfirreport-com.pdf"


def test_capture_without_playwright_raises(monkeypatch, tmp_path):
    monkeypatch.setattr(web_capture, "_PLAYWRIGHT_AVAILABLE", False)
    with pytest.raises(CaptureError, match="Playwright"):
        web_capture.capture_url_to_pdf("https://example.com/", tmp_path / "o.pdf")


def test_blank_render_is_rejected_with_a_javascript_hint(monkeypatch, tmp_path):
    """
    A client-rendered page yields a valid PDF that is a blank sheet.

    Locks the cert.gov.ua case: 200 OK, a 944-byte PDF, and zero extractable
    text. Only a zero-byte guard existed, so the job was created and five
    pipeline stages ran to build an empty bundle.
    """
    captured: dict[str, object] = {}

    class _FakePage:
        def goto(self, url, **kw):
            return _FakeResponse(url)

        def wait_for_load_state(self, *a, **kw):
            return None

        def emulate_media(self, **kw):
            return None

        def title(self):
            return "CERT-UA"

        def inner_text(self, selector):
            return "   "  # a nav shell and nothing else

        def pdf(self, **kw):
            captured["pdf_written"] = True

    class _FakeResponse:
        def __init__(self, url):
            self.url = url
            self.status = 200

    class _FakeContext:
        def set_default_timeout(self, *a):
            return None

        def route(self, *a):
            return None

        def new_page(self):
            return _FakePage()

    class _FakeBrowser:
        def new_context(self, **kw):
            return _FakeContext()

        def close(self):
            return None

    class _FakePlaywright:
        def __init__(self):
            self.chromium = self

        def launch(self, **kw):
            return _FakeBrowser()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(web_capture, "_PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(web_capture, "sync_playwright", lambda: _FakePlaywright(), raising=False)
    monkeypatch.setattr(web_capture, "_resolve_all", lambda host: ["93.184.216.34"])

    with pytest.raises(CaptureError) as exc:
        web_capture.capture_url_to_pdf("https://cert.example/article/1", tmp_path / "o.pdf")

    assert "rendered 3 characters" in str(exc.value)
    assert "JavaScript" in str(exc.value)
    # The blank page must be rejected before a PDF is ever written.
    assert "pdf_written" not in captured


def test_dns_pin_arg_is_none_for_a_literal_ip():
    """A literal IP needs no resolution, so there is nothing to pin."""
    assert web_capture._dns_pin_arg("93.184.216.34") is None


def test_dns_pin_arg_is_none_for_a_literal_ipv6():
    assert web_capture._dns_pin_arg("2001:db8::1") is None


def test_dns_pin_arg_pins_the_resolved_ipv4_address(monkeypatch):
    monkeypatch.setattr(web_capture, "_resolve_all", lambda host: ["93.184.216.34"])
    assert web_capture._dns_pin_arg("example.com") == "MAP example.com 93.184.216.34"


def test_dns_pin_arg_skips_ipv6_answers_to_find_an_ipv4_one(monkeypatch):
    """A host answering IPv6 first and IPv4 second still gets pinned to the v4 address."""
    monkeypatch.setattr(web_capture, "_resolve_all", lambda host: ["2001:db8::1", "93.184.216.34"])
    assert web_capture._dns_pin_arg("example.com") == "MAP example.com 93.184.216.34"


def test_dns_pin_arg_is_none_for_an_ipv6_only_answer(monkeypatch):
    """
    No IPv4 answer to pin to. Left unpinned rather than risk a malformed
    --host-resolver-rules flag — Chromium's IPv6 support for that flag is
    inconsistent across versions. `validate_url`'s public-address check still
    applies; only the connection-level pin is skipped for this case.
    """
    monkeypatch.setattr(web_capture, "_resolve_all", lambda host: ["2001:db8::1"])
    assert web_capture._dns_pin_arg("example.com") is None


def test_capture_pins_chromium_dns_resolution_to_the_validated_address(monkeypatch, tmp_path):
    """
    Locks the DNS-rebinding fix: `validate_url` proves the host resolves
    publicly at check time (via Python's own `socket.getaddrinfo`), but
    Chromium performs its own, independent resolution when `page.goto()`
    actually connects. Nothing tied those two resolutions together — an
    attacker's nameserver can answer publicly to the first query and privately
    (loopback, cloud metadata, a sibling container) to the second, and every
    check upstream would have passed while Chromium connects somewhere the
    policy meant to block. `capture_url_to_pdf` must launch Chromium with
    `--host-resolver-rules` pinning the navigated host to the exact address
    already validated, so this TOCTOU window cannot be used to reach a
    private address the policy already rejected once.
    """
    captured: dict[str, object] = {}

    class _FakeResponse:
        def __init__(self, url):
            self.url = url
            self.status = 200

    class _FakePage:
        def goto(self, url, **kw):
            return _FakeResponse(url)

        def wait_for_load_state(self, *a, **kw):
            return None

        def emulate_media(self, **kw):
            return None

        def title(self):
            return "Example"

        def inner_text(self, selector):
            return "x" * 500

        def evaluate(self, script):
            # _render_pdf's three preparation scripts all report "nothing to do";
            # the height probe (none of the three markers) reports a normal page.
            if "data-src" in script or "CODEISH" in script or "position" in script:
                return 0
            return 5000

        def pdf(self, **kw):
            Path(kw["path"]).write_bytes(b"%PDF-1.4 fake\n")

    class _FakeContext:
        def set_default_timeout(self, *a):
            return None

        def route(self, *a):
            return None

        def new_page(self):
            return _FakePage()

    class _FakeBrowser:
        def new_context(self, **kw):
            return _FakeContext()

        def close(self):
            return None

    class _FakePlaywright:
        def __init__(self):
            self.chromium = self

        def launch(self, **kw):
            captured["launch_kwargs"] = kw
            return _FakeBrowser()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(web_capture, "_PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(web_capture, "sync_playwright", lambda: _FakePlaywright(), raising=False)
    monkeypatch.setattr(web_capture, "_resolve_all", lambda host: ["93.184.216.34"])

    result = web_capture.capture_url_to_pdf("https://cert.example/article/1", tmp_path / "o.pdf")

    launch_args = captured["launch_kwargs"]["args"]
    assert "--host-resolver-rules=MAP cert.example 93.184.216.34" in launch_args
    assert result.bytes_written > 0


def test_capture_does_not_pin_dns_for_a_literal_ip_target(monkeypatch, tmp_path):
    """No hostname was resolved, so no --host-resolver-rules flag should appear."""
    captured: dict[str, object] = {}

    class _FakeResponse:
        def __init__(self, url):
            self.url = url
            self.status = 200

    class _FakePage:
        def goto(self, url, **kw):
            return _FakeResponse(url)

        def wait_for_load_state(self, *a, **kw):
            return None

        def emulate_media(self, **kw):
            return None

        def title(self):
            return "Example"

        def inner_text(self, selector):
            return "x" * 500

        def evaluate(self, script):
            if "data-src" in script or "CODEISH" in script or "position" in script:
                return 0
            return 5000

        def pdf(self, **kw):
            Path(kw["path"]).write_bytes(b"%PDF-1.4 fake\n")

    class _FakeContext:
        def set_default_timeout(self, *a):
            return None

        def route(self, *a):
            return None

        def new_page(self):
            return _FakePage()

    class _FakeBrowser:
        def new_context(self, **kw):
            return _FakeContext()

        def close(self):
            return None

    class _FakePlaywright:
        def __init__(self):
            self.chromium = self

        def launch(self, **kw):
            captured["launch_kwargs"] = kw
            return _FakeBrowser()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(web_capture, "_PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(web_capture, "sync_playwright", lambda: _FakePlaywright(), raising=False)

    web_capture.capture_url_to_pdf("http://93.184.216.34/article/1", tmp_path / "o.pdf")

    launch_args = captured["launch_kwargs"]["args"]
    assert not any(a.startswith("--host-resolver-rules") for a in launch_args)


def test_launch_hint_names_the_root_sandbox_conflict(monkeypatch):
    """
    Running as root with the sandbox on is its own failure, and its own fix.

    Chromium refuses to run as root while sandboxed.  Reported as a generic
    "could not start" it sends the reader to reinstall a browser that is already
    there, which is what happened in practice.
    """
    monkeypatch.setattr(web_capture.os, "geteuid", lambda: 0, raising=False)
    msg = web_capture._launch_hint(Exception("Failed to launch"), sandboxed=True)
    assert "running as root" in msg
    assert web_capture._UNSANDBOXED_ENV in msg
    assert "Underlying error: Failed to launch" in msg


def test_launch_hint_names_a_missing_browser(monkeypatch):
    monkeypatch.setattr(web_capture.os, "geteuid", lambda: 1000, raising=False)
    msg = web_capture._launch_hint(
        Exception("Executable doesn't exist at /root/.cache/ms-playwright/..."),
        sandboxed=True,
    )
    assert "not installed for the account" in msg
    assert "playwright install chromium" in msg


def test_launch_hint_always_carries_the_underlying_reason(monkeypatch):
    """The first version swallowed it, which is what made the report unactionable."""
    monkeypatch.setattr(web_capture.os, "geteuid", lambda: 1000, raising=False)
    msg = web_capture._launch_hint(Exception("libasound.so.2: cannot open"), sandboxed=False)
    assert "libasound.so.2" in msg
    assert "install-deps" in msg


def test_launch_hint_missing_browser_message_matches_the_startup_check(monkeypatch):
    """Locks the two messages together so they cannot drift apart independently."""
    monkeypatch.setattr(web_capture.os, "geteuid", lambda: 1000, raising=False)
    msg = web_capture._launch_hint(Exception("Executable doesn't exist at /x"), sandboxed=True)
    assert msg.startswith(web_capture._CHROMIUM_MISSING_HINT)


def test_launch_hint_empty_message_falls_back_to_the_type_name(monkeypatch):
    """#1232: an empty launch message used to raise IndexError inside the hint itself."""
    monkeypatch.setattr(web_capture.os, "geteuid", lambda: 1000, raising=False)
    msg = web_capture._launch_hint(Exception(""), sandboxed=True)
    assert "Underlying error: Exception" in msg
    msg = web_capture._launch_hint(Exception("  \n "), sandboxed=False)
    assert "Underlying error: Exception" in msg


def test_check_chromium_installed_reports_missing_playwright(monkeypatch):
    monkeypatch.setattr(web_capture, "_PLAYWRIGHT_AVAILABLE", False)
    result = web_capture.check_chromium_installed()
    assert "Playwright is not installed" in result
    assert "playwright install chromium" in result


def test_check_chromium_installed_is_fine_when_binary_exists(monkeypatch, tmp_path):
    binary_path = tmp_path / "chrome"
    binary_path.write_text("x")

    class _FakePlaywright:
        def __init__(self):
            self.chromium = self
            self.executable_path = str(binary_path)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(web_capture, "_PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(web_capture, "sync_playwright", lambda: _FakePlaywright(), raising=False)
    assert web_capture.check_chromium_installed() is None


def test_check_chromium_installed_reports_missing_binary(monkeypatch, tmp_path):
    missing_path = str(tmp_path / "does-not-exist")

    class _FakePlaywright:
        def __init__(self):
            self.chromium = self
            self.executable_path = missing_path

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(web_capture, "_PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(web_capture, "sync_playwright", lambda: _FakePlaywright(), raising=False)
    assert web_capture.check_chromium_installed() == web_capture._CHROMIUM_MISSING_HINT


def test_check_chromium_installed_accepts_the_headless_shell_alone(monkeypatch, tmp_path):
    # The image installs only the headless shell; Playwright still reports the
    # full build, absent, as `executable_path`.
    full = tmp_path / "chromium-1248" / "chrome-linux64" / "chrome"
    shell = (tmp_path / "chromium_headless_shell-1248" / "chrome-headless-shell-linux64"
             / "chrome-headless-shell")
    shell.parent.mkdir(parents=True)
    shell.write_text("x")

    class _FakePlaywright:
        def __init__(self):
            self.chromium = self
            self.executable_path = str(full)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(web_capture, "_PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(web_capture, "sync_playwright", lambda: _FakePlaywright(), raising=False)
    assert web_capture.check_chromium_installed() is None
    shell.unlink()
    assert web_capture.check_chromium_installed() == web_capture._CHROMIUM_MISSING_HINT


def test_the_image_installs_only_the_headless_shell():
    # The full Chrome for Testing build bundles Google's Widevine module, which
    # may not be redistributed (THIRD_PARTY_NOTICES.md); captures run headless.
    dockerfile = (Path(__file__).resolve().parent.parent / "Dockerfile").read_text(encoding="utf-8")
    installs = [line for line in dockerfile.splitlines()
                if "playwright install" in line and not line.lstrip().startswith("#")]
    assert installs
    assert all("--only-shell" in line for line in installs), installs


def test_check_chromium_installed_reports_a_probe_failure(monkeypatch):
    def _raise():
        raise RuntimeError("Executable doesn't exist")

    monkeypatch.setattr(web_capture, "_PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(web_capture, "sync_playwright", _raise, raising=False)
    result = web_capture.check_chromium_installed()
    assert "Could not verify" in result
    assert "RuntimeError" in result
class _FakePage:
    """Records what _render_pdf asks for, without a browser."""

    def __init__(self, height, *, evaluate_fails=False, unclip_fails=False,
                 eager_count=32, image_wait_fails=False):
        self._height = height
        self._evaluate_fails = evaluate_fails
        self._unclip_fails = unclip_fails
        self._eager_count = eager_count
        self._image_wait_fails = image_wait_fails
        self.pdf_kwargs = None
        self.unstick_calls = 0
        self.unclip_calls = 0
        self.eager_calls = 0
        self.waited_for_images = False

    def evaluate(self, script):
        if self._evaluate_fails:
            raise web_capture.PlaywrightError("evaluate blew up")
        # The three preparation scripts are told apart by what they look for.
        if "data-src" in script:
            self.eager_calls += 1
            return self._eager_count
        if "CODEISH" in script:
            if self._unclip_fails:
                raise web_capture.PlaywrightError("unclip blew up")
            self.unclip_calls += 1
            return 108
        if "position" in script:
            self.unstick_calls += 1
            return 12
        return self._height

    def wait_for_function(self, script, **kwargs):
        self.waited_for_images = True
        if self._image_wait_fails:
            raise web_capture.PlaywrightError("an image never completed")

    def pdf(self, **kwargs):
        self.pdf_kwargs = kwargs


def test_render_pdf_uses_one_tall_page_for_a_normal_document(tmp_path):
    page = _FakePage(5000)
    web_capture._render_pdf(page, tmp_path / "o.pdf")
    assert page.pdf_kwargs["height"] == "5000px"
    assert page.pdf_kwargs["width"] == "1280px"
    assert "format" not in page.pdf_kwargs
    assert page.pdf_kwargs["margin"]["top"] == "0"
    assert page.pdf_kwargs["margin"]["bottom"] == "0"
    assert page.pdf_kwargs["margin"]["left"] == "0"
    assert page.pdf_kwargs["margin"]["right"] == "0"


def test_render_pdf_caps_the_page_at_the_pdf_limit(tmp_path):
    page = _FakePage(20636)
    web_capture._render_pdf(page, tmp_path / "o.pdf")
    # 19,200px = 14,400pt = 200in, the largest page Acrobat reads.
    assert page.pdf_kwargs["height"] == "19200px"


def test_render_pdf_neutralises_pinned_elements_first(tmp_path):
    page = _FakePage(5000)
    web_capture._render_pdf(page, tmp_path / "o.pdf")
    assert page.unstick_calls == 1


def test_render_pdf_falls_back_to_a4_when_height_is_unmeasurable(tmp_path):
    page = _FakePage(0)
    web_capture._render_pdf(page, tmp_path / "o.pdf")
    assert page.pdf_kwargs["format"] == "A4"
    assert "height" not in page.pdf_kwargs


def test_render_pdf_falls_back_to_a4_when_evaluate_raises(tmp_path):
    page = _FakePage(5000, evaluate_fails=True)
    web_capture._render_pdf(page, tmp_path / "o.pdf")
    assert page.pdf_kwargs["format"] == "A4"


def test_render_pdf_expands_scrollers_before_printing(tmp_path):
    """
    A container that scrolls on screen is a container that is cut on paper.

    Locks the Google Cloud Threat Intelligence case: two <pre> blocks 952px and
    1071px wide inside a 739px column lost 22% and 31% of two command listings.
    Expanding them recovered 530 characters of code.
    """
    page = _FakePage(5000)
    web_capture._render_pdf(page, tmp_path / "o.pdf")
    assert page.unclip_calls == 1


def test_render_pdf_survives_an_unclip_that_throws(tmp_path):
    """A page that refuses the expansion still gets captured, just clipped."""
    page = _FakePage(5000, unclip_fails=True)
    web_capture._render_pdf(page, tmp_path / "o.pdf")
    assert page.pdf_kwargs is not None
    assert page.pdf_kwargs["height"] == "5000px"


def test_render_pdf_eager_loads_javascript_lazy_images(tmp_path):
    """
    Lazy-loaders park the real URL in data-src; with page scripts off nothing
    ever copies it into src, and the figure is absent from the archive.

    Locks the unit42 Aeternum report, which uses lozad.js: 31 of its 98 images
    had no src at all, and the capture embedded 11 distinct images, every one an
    icon or a logo. Making that copy here takes it to 32 distinct images, every
    one a figure of the report.
    """
    page = _FakePage(5000)
    web_capture._render_pdf(page, tmp_path / "o.pdf")
    assert page.eager_calls == 1
    # And they have to be waited for, or the sheet prints before they arrive.
    assert page.waited_for_images is True


def test_render_pdf_does_not_wait_when_there_is_nothing_to_eager_load(tmp_path):
    """A page with no lazy images must not pay the settle timeout."""
    page = _FakePage(5000, eager_count=0)
    web_capture._render_pdf(page, tmp_path / "o.pdf")
    assert page.waited_for_images is False
    assert page.pdf_kwargs is not None


def test_render_pdf_prints_even_if_an_image_never_completes(tmp_path):
    """One straggler must not cost the whole capture."""
    page = _FakePage(5000, image_wait_fails=True)
    web_capture._render_pdf(page, tmp_path / "o.pdf")
    assert page.pdf_kwargs is not None
    assert page.pdf_kwargs["height"] == "5000px"


def test_user_agent_claims_the_launched_browsers_real_version():
    """
    A hard-coded Chrome/125 UA on a newer Chromium is a fingerprint mismatch
    that sophos.com's bot filter answers with net::ERR_HTTP2_PROTOCOL_ERROR.
    """
    ua = web_capture._user_agent_for("141.0.7390.37")
    assert "Chrome/141.0.0.0" in ua
    assert "Headless" not in ua


def test_user_agent_falls_back_when_the_version_is_unknown():
    assert web_capture._user_agent_for("") == web_capture._USER_AGENT
    assert web_capture._user_agent_for("weird") == web_capture._USER_AGENT


def test_load_error_explains_a_bot_protection_refusal():
    exc = Exception("Page.goto: net::ERR_HTTP2_PROTOCOL_ERROR at https://www.sophos.com/x")
    msg = web_capture._load_error_message("https://www.sophos.com/x", exc)
    assert "ERR_HTTP2_PROTOCOL_ERROR" in msg
    assert "bot protection" in msg
    assert "Save as PDF" in msg


def test_load_error_leaves_other_failures_unannotated():
    exc = Exception("Page.goto: net::ERR_NAME_NOT_RESOLVED at https://nope.example/")
    msg = web_capture._load_error_message("https://nope.example/", exc)
    assert msg == f"Could not load https://nope.example/: {exc}"


@pytest.mark.parametrize("url", ["https://public.example\x00.internal/", "https://example.com/a\x00b"])
def test_a_nul_byte_is_refused_before_any_resolution(url, monkeypatch):
    # CVE-2026-116566: CPython < 3.16 truncates a getaddrinfo host at a NUL.
    monkeypatch.setattr(web_capture.socket, "getaddrinfo", lambda *a: pytest.fail("must not resolve"))
    with pytest.raises(CaptureError, match="NUL"):
        validate_url(url)
    web_capture._resolve_all.cache_clear()
    with pytest.raises(CaptureError, match="NUL"):
        web_capture._resolve_all("public.example\x00.internal")


# ── #1201: a response body must not be read past the cap in memory ──────────────

class _FakeResponse:
    """What the capture reads of a Playwright response: headers, status, and a body counted per read."""

    def __init__(self, status=200, headers=None, body=b""):
        self.status = status
        self.headers = {name.lower(): value for name, value in (headers or {}).items()}
        self._body = body
        self.body_reads = 0

    def body(self):
        self.body_reads += 1
        return self._body


@pytest.mark.parametrize("encoding", ["gzip", "br", "gzip, br"])
def test_an_encoded_response_without_content_length_is_refused_unread(encoding):
    """Content-Encoding with no Content-Length: nothing bounds the decoded body, so the
    response is refused before body() is ever called (#1201)."""
    response = _FakeResponse(200, {"Content-Encoding": encoding}, body=b"x" * 10)
    with pytest.raises(web_capture._ResponseTooLarge, match="content-encoding"):
        web_capture._refuse_encoded_response(response, max_bytes=1000)
    with pytest.raises(web_capture._ResponseTooLarge, match="content-encoding"):
        web_capture._read_bounded_body(response, max_bytes=1000)
    assert response.body_reads == 0


@pytest.mark.parametrize("headers", [
    {},
    {"Content-Encoding": "identity"},
    {"Content-Encoding": "gzip", "Content-Length": "23"},
])
def test_an_encoded_response_with_a_declared_length_is_not_refused_by_the_encoding_rule(headers):
    """A declared Content-Length bounds the bytes on the wire, so the encoding rule lets the
    response through to the size checks (#1201; the decoded size is the documented residual)."""
    response = _FakeResponse(200, headers, body=b"x" * 3)
    web_capture._refuse_encoded_response(response, max_bytes=1000)
    assert web_capture._read_bounded_body(response, max_bytes=1000) == b"x" * 3
    assert response.body_reads == 1


class _FakeRoute:
    """A route whose fetch() answers from a table and records the headers of each hop sent."""

    def __init__(self, answers):
        self.answers = answers
        self.sent: list[dict] = []

    def fetch(self, **kwargs):
        self.sent.append(kwargs)
        return self.answers.get(kwargs["url"], _FakeResponse(200, body=b"ok"))


class _FakeRequest:
    def __init__(self, url, headers):
        self.url = url
        self.method = "GET"
        self.headers = headers
        self.post_data_buffer = None


def test_every_fetch_asks_for_identity_encoding(monkeypatch):
    """The fetch sends accept-encoding: identity, overriding whatever the browser offered, so
    a compliant server sends no compression and a Content-Length means the real size (#1201)."""
    monkeypatch.setattr(web_capture, "validate_url", lambda raw_url: raw_url)
    route = _FakeRoute({"https://a.example/pic.png": _FakeResponse(200, {"Content-Length": "2"}, b"ok")})

    web_capture._fetch_following_redirects(
        route, _FakeRequest("https://a.example/pic.png", {"Accept-Encoding": "gzip, deflate, br", "Accept": "*/*"}),
        timeout_ms=1000, max_bytes=1000,
    )

    assert route.sent[0]["headers"]["accept-encoding"] == "identity"
    assert route.sent[0]["headers"]["Accept"] == "*/*"


def test_an_encoded_hop_without_content_length_is_refused_before_the_redirect_is_followed(monkeypatch):
    """The rule applies to every hop, not only the final response: a 302 answered gzip-chunked
    is refused without reading its body and its Location is never followed (#1201)."""
    monkeypatch.setattr(web_capture, "validate_url", lambda raw_url: raw_url)
    bomb = _FakeResponse(302, {"Location": "https://a.example/next", "Content-Encoding": "gzip"})
    route = _FakeRoute({"https://a.example/start": bomb})

    with pytest.raises(web_capture._ResponseTooLarge, match="content-encoding"):
        web_capture._fetch_following_redirects(
            route, _FakeRequest("https://a.example/start", {}), timeout_ms=1000, max_bytes=1000,
        )

    assert bomb.body_reads == 0
    assert len(route.sent) == 1

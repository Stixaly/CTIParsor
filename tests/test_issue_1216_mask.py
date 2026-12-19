"""#1216 point 3 — _mask_url also masks a token-shaped USERINFO when a password is present.

api/routes/settings.py masked only the password of a userinfo (`https://user:***@host`) and tested
_looks_like_token(user) only for a lone user.  `https://<token>:x-oauth-basic@host` — the shape a
GitHub/GitLab token takes in a remote URL — kept the token in clear text in responses.  Now the
user is masked too, with or without a password.
"""
from __future__ import annotations

from api.routes.settings import _mask_text, _mask_url

# Fake values only: the shapes of real tokens, not real ones.
GH_TOKEN = "ghp_" + "AbCdEf0123456789" * 2          # 36 chars after the prefix
GL_TOKEN = "glpat-" + "Zx9Qw8Er7Ty6" * 2
LONG_TOKEN = "k" + "aB3dEf6Gh8Ij1Lm4No7Pq0Rs"     # 30 token chars, no known prefix


def test_a_token_user_with_a_password_is_fully_masked():
    url = f"https://{GH_TOKEN}:x-oauth-basic@github.example/org/repo.git"
    masked = _mask_url(url)
    assert masked == "https://***:***@github.example/org/repo.git"
    assert GH_TOKEN not in masked and "x-oauth-basic" not in masked


def test_a_gitlab_token_user_with_a_password_is_fully_masked():
    assert _mask_url(f"https://{GL_TOKEN}:oauth2@gitlab.example/org/r.git") == \
        "https://***:***@gitlab.example/org/r.git"


def test_a_long_token_user_without_a_known_prefix_is_masked_with_a_password():
    assert _mask_url(f"https://{LONG_TOKEN}:pw@example.com/x.tgz") == "https://***:***@example.com/x.tgz"


def test_a_lone_token_user_is_still_masked():
    assert _mask_url(f"https://{GH_TOKEN}@github.example/org/r.git") == \
        "https://***@github.example/org/r.git"


def test_a_normal_user_keeps_its_name_when_a_password_is_masked():
    assert _mask_url("https://alice:secret@github.example/org/r.git") == \
        "https://alice:***@github.example/org/r.git"
    assert _mask_url("https://alice:ghp_NOT_A_USER@github.example/org/r.git") == \
        "https://alice:***@github.example/org/r.git"


def test_the_rest_of_the_url_is_kept_and_query_secrets_are_still_masked():
    url = f"https://{GH_TOKEN}:x-oauth-basic@github.example:8443/org/r.git?token=SECRET&ref=main#frag"
    assert _mask_url(url) == "https://***:***@github.example:8443/org/r.git?token=***&ref=main#frag"


def test_a_url_without_a_secret_is_unchanged():
    for url in ("https://github.example/org/r.git", "https://alice@github.example/org/r.git",
                "https://alice:@github.example/org/r.git", "", None):
        assert _mask_url(url) == url


def test_the_token_user_is_masked_inside_a_larger_message():
    text = f"clone failed for https://{GH_TOKEN}:x-oauth-basic@github.example/org/r.git now"
    masked = _mask_text(text)
    assert GH_TOKEN not in masked and "x-oauth-basic" not in masked
    assert masked.endswith(" now") and "***:***@github.example/org/r.git" in masked

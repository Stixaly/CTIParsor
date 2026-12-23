#!/usr/bin/env python3
"""Audit provenance, versions, integrity, staged archives, and offline rollbacks for CTI corpora (#1467).

Usage:
    python scripts/audit_cti_corpora.py inventory [--offline] [--json|--markdown]
    python scripts/audit_cti_corpora.py verify [--attack-only] [--allow-partial-corpora]
    python scripts/audit_cti_corpora.py check-updates [--offline] [--fail-on-error]
    python scripts/audit_cti_corpora.py stage-validate --archive FILE --name NAME --adapter suricata
    python scripts/audit_cti_corpora.py snapshot --name NAME --snapshot-dir DIR
    python scripts/audit_cti_corpora.py rollback --name NAME --target DIR --snapshot-dir DIR
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from pipeline.detection.provenance import (  # noqa: E402
    _load_registry_functions,
    audit_attack_tracks,
    audit_detection_corpora,
    check_corpus_updates,
    format_inventory_markdown,
    format_updates_markdown,
    rollback_corpus_offline,
    snapshot_validated_corpus,
    validate_staged_tarball,
)


def _write_summary(path_str: str | None, markdown: str) -> None:
    if not path_str:
        return
    summary_path = Path(path_str)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    with open(summary_path, "a", encoding="utf-8") as f:
        f.write(markdown)
        if not markdown.endswith("\n"):
            f.write("\n")


def _add_common_audit_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--repo-root", default=str(_ROOT), help="Repository root path")
    parser.add_argument("--config", default=None, help="Path to detection_corpora.yaml")
    parser.add_argument(
        "--include-private",
        action="store_true",
        help="Include private corpora (local operator use only; never use in CI/exports)",
    )
    parser.add_argument("--offline", action="store_true", help="Refuse all network access")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output")
    parser.add_argument("--markdown", action="store_true", help="Emit Markdown output")
    parser.add_argument("--summary-out", default=None, help="Append Markdown summary to this file")
    parser.add_argument("--attack-only", action="store_true", help="Audit ATT&CK tracks only")


def _cmd_inventory(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root)
    config_path = Path(args.config) if args.config else repo_root / "detection_corpora.yaml"
    tracks = audit_attack_tracks(repo_root)
    corpora_report = None if args.attack_only else audit_detection_corpora(
        config_path, include_private=args.include_private, repo_root=repo_root
    )

    markdown = format_inventory_markdown(tracks, corpora_report)
    _write_summary(args.summary_out, markdown)

    if args.as_json:
        payload = {
            "attack_tracks": [t.to_dict() for t in tracks],
            "corpora": corpora_report.to_dict() if corpora_report is not None else None,
        }
        print(json.dumps(payload, indent=2))
    elif args.markdown:
        print(markdown, end="")
    else:
        print(f"ATT&CK tracks ({len(tracks)}):")
        for t in tracks:
            print(
                f"  - {t.release} ({t.track}) [{t.status}] {t.directory} "
                f"({len(t.expected_files)} files, {t.license})"
            )
        if corpora_report is not None:
            print(
                f"Detection corpora ({corpora_report.summary['total_visible']} visible, "
                f"{corpora_report.private_redacted_count} private redacted):"
            )
            for c in corpora_report.corpora:
                issue_txt = f" — {'; '.join(c.issues)}" if c.issues else ""
                print(f"  - {c.name} ({c.adapter}/{c.source_type}) [{c.status}] {c.license}{issue_txt}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root)
    config_path = Path(args.config) if args.config else repo_root / "detection_corpora.yaml"
    tracks = audit_attack_tracks(repo_root)
    corpora_report = None if args.attack_only else audit_detection_corpora(
        config_path, include_private=args.include_private, repo_root=repo_root
    )

    markdown = format_inventory_markdown(tracks, corpora_report)
    _write_summary(args.summary_out, markdown)

    failures: list[str] = []
    for t in tracks:
        if t.status != "ok":
            failures.append(f"ATT&CK track {t.release} ({t.track}): {t.status}")

    if corpora_report is not None:
        for c in corpora_report.corpora:
            if c.status == "integrity_drift":
                failures.append(f"corpus {c.name}: integrity_drift")
            elif c.status == "partial_sync" and not args.allow_partial_corpora:
                failures.append(f"corpus {c.name}: partial_sync")

    if args.as_json:
        payload = {
            "ok": not failures,
            "failures": failures,
            "attack_tracks": [t.to_dict() for t in tracks],
            "corpora": corpora_report.to_dict() if corpora_report is not None else None,
        }
        print(json.dumps(payload, indent=2))
    elif args.markdown:
        print(markdown, end="")
    else:
        for t in tracks:
            print(f"[verify] ATT&CK {t.release} ({t.track}): {t.status}")
            for fname in t.missing_files:
                print(f"  ! missing: {fname}")
            for m in t.mismatched_files:
                print(f"  ! mismatch: {m['file']} expected={m['expected']} actual={m['actual']}")
        if corpora_report is not None:
            for c in corpora_report.corpora:
                if c.status in ("integrity_drift", "partial_sync"):
                    print(f"[verify] corpus {c.name}: {c.status} — {'; '.join(c.issues)}")
        if failures:
            print(f"[verify] FAILED ({len(failures)} issue(s))")
        else:
            print("[verify] OK")
    return 1 if failures else 0


def _cmd_check_updates(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root)
    config_path = Path(args.config) if args.config else repo_root / "detection_corpora.yaml"
    updates = check_corpus_updates(
        config_path,
        repo_root=repo_root,
        offline=args.offline,
        include_private=args.include_private,
        timeout=args.timeout,
    )
    markdown = format_updates_markdown(updates)
    _write_summary(args.summary_out, markdown)

    if args.as_json:
        print(json.dumps([u.to_dict() for u in updates], indent=2))
    elif args.markdown:
        print(markdown, end="")
    else:
        for u in updates:
            print(f"[updates] {u.name} ({u.source_type}): {u.status} — {u.detail}")

    if args.fail_on_error and any(u.status in ("unreachable", "blocked_remote") for u in updates):
        return 1
    return 0


def _cmd_stage_validate(args: argparse.Namespace) -> int:
    corpus = {
        "name": args.name,
        "adapter": args.adapter,
        "subdir": args.subdir or "",
        "license": args.license,
    }
    result = validate_staged_tarball(
        Path(args.archive),
        corpus,
        expected_sha256=args.expected_sha256,
        expected_md5=args.expected_md5,
    )
    if args.as_json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        tag = "OK" if result.valid else "REJECTED"
        print(f"[stage-validate] {result.corpus_name}: {tag} — {result.reason}")
    return 0 if result.valid else 1


def _cmd_snapshot(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root)
    config_path = Path(args.config) if args.config else repo_root / "detection_corpora.yaml"
    _, _, merged_fn = _load_registry_functions()
    corpus = next((c for c in merged_fn(config_path) if c.get("name") == args.name), None)
    if corpus is None:
        print(f"[snapshot] corpus {args.name!r} not found in {config_path}", file=sys.stderr)
        return 1
    try:
        snap_dir = snapshot_validated_corpus(corpus, Path(args.snapshot_dir), repo_root=repo_root)
    except (OSError, ValueError) as exc:
        print(f"[snapshot] failed: {exc}", file=sys.stderr)
        return 1
    if args.as_json:
        print(json.dumps({"ok": True, "snapshot_dir": str(snap_dir)}, indent=2))
    else:
        print(f"[snapshot] saved {args.name} -> {snap_dir}")
    return 0


def _cmd_rollback(args: argparse.Namespace) -> int:
    result = rollback_corpus_offline(
        args.name,
        Path(args.target),
        Path(args.snapshot_dir),
        snapshot_id=args.snapshot_id,
    )
    if args.as_json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        tag = "OK" if result.ok else "FAILED"
        print(f"[rollback] {result.corpus_name}: {tag} — {result.reason}")
        if result.ok:
            print(f"[rollback] rebuild command: {result.rebuild_command}")
    return 0 if result.ok else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Audit provenance, versions, and integrity of CTI corpora.")
    sub = ap.add_subparsers(dest="command", required=True)

    p_inv = sub.add_parser("inventory", help="List ATT&CK tracks and detection-rule corpora provenance.")
    _add_common_audit_args(p_inv)
    p_inv.set_defaults(func=_cmd_inventory)

    p_ver = sub.add_parser("verify", help="Verify integrity of ATT&CK tracks and detection-rule corpora.")
    _add_common_audit_args(p_ver)
    p_ver.add_argument(
        "--allow-partial-corpora",
        action="store_true",
        help="Do not fail on missing/uncloned detection-rule corpora (e.g. in a fresh checkout)",
    )
    p_ver.set_defaults(func=_cmd_verify)

    p_upd = sub.add_parser("check-updates", help="Check upstream corpus revisions read-only.")
    p_upd.add_argument("--repo-root", default=str(_ROOT), help="Repository root path")
    p_upd.add_argument("--config", default=None, help="Path to detection_corpora.yaml")
    p_upd.add_argument("--include-private", action="store_true", help="Include private corpora (local use only)")
    p_upd.add_argument("--offline", action="store_true", help="Refuse all network access")
    p_upd.add_argument("--timeout", type=int, default=15, help="Per-remote timeout in seconds")
    p_upd.add_argument("--fail-on-error", action="store_true", help="Exit 1 on unreachable or blocked remotes")
    p_upd.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output")
    p_upd.add_argument("--markdown", action="store_true", help="Emit Markdown output")
    p_upd.add_argument("--summary-out", default=None, help="Append Markdown summary to this file")
    p_upd.set_defaults(func=_cmd_check_updates)

    p_stage = sub.add_parser("stage-validate", help="Validate a tarball archive before activating it.")
    p_stage.add_argument("--archive", required=True, help="Path to tarball archive")
    p_stage.add_argument("--name", required=True, help="Corpus name")
    p_stage.add_argument("--adapter", required=True, choices=("sigma", "yara", "suricata"), help="Rule format adapter")
    p_stage.add_argument("--expected-sha256", default=None, help="Expected SHA-256 hex digest")
    p_stage.add_argument("--expected-md5", default=None, help="Expected MD5 hex digest")
    p_stage.add_argument("--subdir", default=None, help="Subdirectory inside archive containing rules")
    p_stage.add_argument("--license", default="unknown", help="License label carried on parsed rules")
    p_stage.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output")
    p_stage.set_defaults(func=_cmd_stage_validate)

    p_snap = sub.add_parser("snapshot", help="Save an offline validated snapshot of one corpus.")
    p_snap.add_argument("--name", required=True, help="Corpus name")
    p_snap.add_argument("--config", default=None, help="Path to detection_corpora.yaml")
    p_snap.add_argument("--snapshot-dir", required=True, help="Directory holding offline snapshots")
    p_snap.add_argument("--repo-root", default=str(_ROOT), help="Repository root path")
    p_snap.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output")
    p_snap.set_defaults(func=_cmd_snapshot)

    p_rb = sub.add_parser("rollback", help="Restore a validated offline snapshot of one corpus.")
    p_rb.add_argument("--name", required=True, help="Corpus name")
    p_rb.add_argument("--target", required=True, help="Target corpus directory")
    p_rb.add_argument("--snapshot-dir", required=True, help="Directory holding offline snapshots")
    p_rb.add_argument("--snapshot-id", default=None, help="Specific snapshot timestamp directory")
    p_rb.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output")
    p_rb.set_defaults(func=_cmd_rollback)

    args = ap.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

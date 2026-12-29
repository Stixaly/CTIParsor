"""Keep one validation block in every assistant's local instructions, identical everywhere.

    agent_rules.py check   --template FILE --root DIR [--root DIR ...]
    agent_rules.py install --template FILE --root DIR [--from DIR] [--dry-run]

The template is a Markdown text kept outside the repository (it names the
machine's paths).  Each target file gets it between two markers:

    <!-- validation:begin -->
    ...the template...
    <!-- validation:end -->

`install` puts the block where the markers are, or, the first time, in
place of the section a target names (TARGETS below), or at the end.  It
writes a backup (<file>.bak-validation-<time>) before any change, changes
nothing with --dry-run (it prints what it would do), and touches only the
block: everything else in the file stays byte for byte.  With --from, it
first copies the assistants' local files that the root lacks from another
checkout (never over an existing file) and resets the session handoff of a
new worktree.  `check` exits 1 when a target lacks the block or holds
another version of it (drift), 0 otherwise.  Running `install` twice
changes nothing the second time.

None of these files is tracked by git (AGENTS.md, .claude/, .codex/,
.opencode/ are local); this script never runs git.
"""
from __future__ import annotations

import argparse
import shutil
import sys
import time
from pathlib import Path

BEGIN = "<!-- validation:begin -->"
END = "<!-- validation:end -->"
# target, the heading of the section the block replaces the first time (None: append)
TARGETS: list[tuple[str, str | None]] = [
    (".claude/CLAUDE.md", "## GATE avant chaque PR"),
    ("AGENTS.md", "## GATE avant chaque PR"),
    (".opencode/skills/gate-validation/SKILL.md", None),
]
# local files a new worktree copies from the main checkout (never over an existing one)
LOCAL_FILES = ["AGENTS.md", ".claude/CLAUDE.md", ".claude/agents", ".claude/tools", ".codex",
               ".opencode/commands", ".opencode/skills", ".opencode/memory", ".opencode/opencode.json"]
HANDOFF = ".opencode/memory/current-work.md"


def block(template: str) -> str:
    return f"{BEGIN}\n{template.strip()}\n{END}\n"


def section_bounds(text: str, heading: str) -> tuple[int, int] | None:
    """Start and end offsets of the `heading` section (to the next heading of the same level)."""
    lines = text.splitlines(keepends=True)
    level = len(heading) - len(heading.lstrip("#"))
    start = None
    offset = 0
    for line in lines:
        if start is None and line.rstrip() == heading:
            start = offset
        elif start is not None and line.startswith("#") and len(line) - len(line.lstrip("#")) <= level:
            return start, offset
        offset += len(line)
    return (start, offset) if start is not None else None


def render(text: str, template: str, heading: str | None) -> str:
    new = block(template)
    if BEGIN in text and END in text:
        head, _, rest = text.partition(BEGIN)
        _, _, tail = rest.partition(END)
        return head + new.rstrip("\n") + tail
    bounds = section_bounds(text, heading) if heading else None
    if bounds and heading:
        start, end = bounds
        return text[:start] + heading + "\n\n" + new + "\n" + text[end:]
    return text.rstrip("\n") + "\n\n" + new


def current_block(text: str) -> str | None:
    if BEGIN not in text or END not in text:
        return None
    return text.partition(BEGIN)[2].partition(END)[0].strip()


def copy_missing(src_root: Path, root: Path, dry: bool) -> list[str]:
    done = []
    for rel in LOCAL_FILES:
        src, dst = src_root / rel, root / rel
        if not src.exists():
            continue
        if src.is_dir():
            for f in sorted(p for p in src.rglob("*") if p.is_file() and "__pycache__" not in p.parts):
                target = dst / f.relative_to(src)
                if not target.exists():
                    done.append(str(target.relative_to(root)))
                    if not dry:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(f, target)
        elif not dst.exists():
            done.append(rel)
            if not dry:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
    return done


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="One validation block in every assistant's instructions")
    ap.add_argument("cmd", choices=["check", "install"])
    ap.add_argument("--template", type=Path, required=True)
    ap.add_argument("--root", type=Path, action="append", required=True)
    ap.add_argument("--from", dest="src", type=Path)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    template = args.template.read_text(encoding="utf-8")
    want = template.strip()
    drift = 0
    for root in args.root:
        if args.cmd == "install" and args.src and args.src.resolve() != root.resolve():
            copied = copy_missing(args.src, root, args.dry_run)
            for rel in copied:
                print(f"{'would copy' if args.dry_run else 'copied'} {root / rel}")
            if f"{HANDOFF}" in copied or (any(c.startswith(".opencode/memory") for c in copied)):
                if not args.dry_run:
                    (root / HANDOFF).write_text("# Reprise de session\n\nAucune reprise enregistrée.\n",
                                                encoding="utf-8")
        for rel, heading in TARGETS:
            path = root / rel
            if not path.is_file():
                print(f"absent  {path}")
                continue
            with path.open(encoding="utf-8", newline="") as fh:
                text = fh.read()
            have = current_block(text.replace("\r\n", "\n"))
            if args.cmd == "check":
                state = "ok" if have == want else ("missing" if have is None else "drift")
                drift += state != "ok"
                print(f"{state:<7} {path}")
                continue
            crlf = "\r\n" in text
            new = render(text.replace("\r\n", "\n") if crlf else text, template, heading)
            if crlf:
                new = new.replace("\r\n", "\n").replace("\n", "\r\n")
            if new == text:
                print(f"same    {path}")
                continue
            if args.dry_run:
                print(f"would update {path}")
                continue
            backup = path.with_name(f"{path.name}.bak-validation-{time.strftime('%Y%m%d-%H%M%S')}")
            shutil.copy2(path, backup)
            path.write_text(new, encoding="utf-8", newline="")
            print(f"updated {path} (backup {backup.name})")
    return 1 if drift else 0


if __name__ == "__main__":
    sys.exit(main())

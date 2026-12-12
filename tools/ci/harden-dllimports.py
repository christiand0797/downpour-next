"""Pin every P/Invoke of a system DLL to the System32 search path.

A portable build is normally extracted into a user-writable folder, so the default
DLL search order (application directory first) lets a planted copy of a non-KnownDLL
such as pdh.dll, psapi.dll, tbs.dll or cfgmgr32.dll load in place of the system one.
``DefaultDllImportSearchPaths(DllImportSearchPath.System32)`` removes the application
directory from the search order for that import (analyzer rule CA5392).

Only imports whose DLL is a string literal are touched. A bundled native library such
as the YARA-X helper is resolved by its own ``NativeLibrary.SetDllImportResolver`` and
must keep the application-directory search order, so those declarations are left alone.

Usage: ``py -3 tools/ci/harden-dllimports.py [--check]``
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
ATTRIBUTE = "[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]"
# Files that spell the attribute fully qualified usually have no `using System.Runtime.InteropServices;`, so the pin
# added next to such an import is spelled the same way.
QUALIFIED_ATTRIBUTE = (
    "[System.Runtime.InteropServices.DefaultDllImportSearchPaths("
    "System.Runtime.InteropServices.DllImportSearchPath.System32)]"
)
PINNED = re.compile(r"^\[(?:System\.Runtime\.InteropServices\.)?DefaultDllImportSearchPaths")
QUALIFIER = r"(?P<qualifier>System\.Runtime\.InteropServices\.)?"
DLLIMPORT = re.compile(r"^(?P<indent>\s*)\[" + QUALIFIER + r"DllImport\(")
SYSTEM_LITERAL = re.compile(r'^\s*\[(?:System\.Runtime\.InteropServices\.)?DllImport\(\s*"')
MENTION = re.compile(r"\[(?:System\.Runtime\.InteropServices\.)?DllImport\(")


def targets() -> list[pathlib.Path]:
    return [
        path
        for path in sorted(ROOT.glob("src/**/*.cs"))
        if path.is_file() and MENTION.search(path.read_text(encoding="utf-8-sig"))
    ]


def attribute_end(lines: list[str], start: int) -> int:
    """Return the last line of a possibly multi-line [DllImport(...)] attribute."""
    cursor = start
    while ")]" not in lines[cursor]:
        cursor += 1
        if cursor >= len(lines):
            return start
    return cursor


def already_pinned(lines: list[str], start: int, end: int) -> bool:
    """A pin may sit before the [DllImport] attribute or between it and the declaration."""
    for cursor in range(start - 1, max(start - 4, -1), -1):
        text = lines[cursor].strip()
        if not text:
            continue
        if PINNED.match(text):
            return True
        break
    for cursor in range(end + 1, min(end + 4, len(lines))):
        text = lines[cursor].strip()
        if not text:
            continue
        return bool(PINNED.match(text))
    return False


def process(path: pathlib.Path, apply: bool) -> tuple[int, int, int]:
    raw = path.read_bytes()
    has_bom = raw.startswith(b"\xef\xbb\xbf")
    original = raw.decode("utf-8-sig")
    newline = "\r\n" if "\r\n" in original else "\n"
    lines = original.split(newline)
    added = present = skipped = 0
    out: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        match = DLLIMPORT.match(line)
        if not match:
            out.append(line)
            index += 1
            continue

        end = attribute_end(lines, index)
        if not SYSTEM_LITERAL.match(line):
            # Bundled library resolved by SetDllImportResolver: keep the default order.
            skipped += 1
            out.extend(lines[index : end + 1])
            index = end + 1
            continue

        if already_pinned(lines, index, end):
            present += 1
        else:
            attribute = QUALIFIED_ATTRIBUTE if match.group("qualifier") else ATTRIBUTE
            out.append(f"{match.group('indent')}{attribute}")
            added += 1
        out.extend(lines[index : end + 1])
        index = end + 1

    if apply and added:
        body = newline.join(out).encode("utf-8")
        path.write_bytes((b"\xef\xbb\xbf" + body) if has_bom else body)
    return added, present, skipped


def main() -> int:
    apply = "--check" not in sys.argv
    total_added = total_present = total_skipped = 0
    files = targets()
    for path in files:
        added, present, skipped = process(path, apply)
        total_added += added
        total_present += present
        total_skipped += skipped
        if skipped:
            print(f"left alone ({skipped} non-system import(s)): {path.relative_to(ROOT)}")
    verb = "added" if apply else "would add"
    print(
        f"files={len(files)} {verb}={total_added} already_pinned={total_present} "
        f"skipped={total_skipped}"
    )
    # --check is a gate: unpinned system imports are a finding, not a report.
    return 1 if (not apply and total_added) else 0


if __name__ == "__main__":
    raise SystemExit(main())

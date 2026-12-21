from __future__ import annotations

import csv
import gzip
import json
from pathlib import Path
from typing import List, Optional

from . import config as cfg_state
from .colours import C, color
from .constants import LOG_DIR
from .ui import err, info, ok, section

def _ask_export_path(default_name: str) -> Optional[Path]:
    """Interactively ask user where to save results."""
    section("Export Results")
    print(f"  {color('[1]', C.GREEN)} Save to default logs dir    {color(str(LOG_DIR), C.DIM)}")
    print(f"  {color('[2]', C.GREEN)} Save to current directory   {color(str(Path.cwd()), C.DIM)}")
    print(f"  {color('[3]', C.GREEN)} Enter custom path")
    print(f"  {color('[N]', C.RED)}   Skip export")
    print()
    choice = input(color("  [»] Choice: ", C.CYAN)).strip().upper()

    if choice == "N" or choice == "":
        return None
    elif choice == "1":
        return LOG_DIR / default_name
    elif choice == "2":
        return Path.cwd() / default_name
    elif choice == "3":
        raw = input(color("  [»] Enter full path (dir or file): ", C.CYAN)).strip()
        if not raw:
            return None
        p = Path(raw).expanduser()
        if p.is_dir():
            return p / default_name
        return p
    return None

def _ask_export_format() -> str:
    """Ask user which format(s) to export."""
    fmt = cfg_state.CFG.get("export_format", "json")
    print()
    print(f"  {color('[1]', C.GREEN)} JSON    — structured, machine-readable")
    print(f"  {color('[2]', C.GREEN)} CSV     — spreadsheet-compatible")
    print(f"  {color('[3]', C.GREEN)} Both    — JSON + CSV")
    print(f"  {color('[4]', C.GREEN)} Gzipped JSON — compressed archive")
    print()
    choice = input(color(f"  [»] Format [default: {fmt}]: ", C.CYAN)).strip()
    mapping = {"1": "json", "2": "csv", "3": "both", "4": "gzip"}
    return mapping.get(choice, fmt)

def export_json(data: dict, path: Path, compress: bool = False):
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        content = json.dumps(data, indent=2, default=str)
        if compress:
            gz_path = path.with_suffix(".json.gz")
            with gzip.open(gz_path, "wt", encoding="utf-8") as f:
                f.write(content)
            ok(f"JSON (gzip) saved: {gz_path}")
            return gz_path
        else:
            path.write_text(content)
            ok(f"JSON saved: {path}")
            return path
    except Exception as e:
        err(f"JSON export failed: {e}")
        return None

def export_csv(rows: List[dict], path: Path, fieldnames: List[str] = None):
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if not rows:
            err("No rows to export."); return None
        fields = fieldnames or list(rows[0].keys())
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)
        ok(f"CSV saved: {path}")
        return path
    except Exception as e:
        err(f"CSV export failed: {e}")
        return None

def do_export(data: dict, rows: List[dict], stem: str,
              csv_fields: List[str] = None):
    """Full interactive export flow."""
    fmt  = _ask_export_format()
    path = _ask_export_path(stem)
    if path is None:
        info("Export skipped.")
        return

    if fmt in ("json", "both"):
        export_json(data, path.with_suffix(".json"))
    if fmt == "gzip":
        export_json(data, path.with_suffix(".json"), compress=True)
    if fmt in ("csv", "both") and rows:
        export_csv(rows, path.with_suffix(".csv"), csv_fields)

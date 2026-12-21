from __future__ import annotations

import shutil
from pathlib import Path

from . import constants as const_state
from .baseline import compare_with_baseline, load_baseline, save_baseline
from .oui import is_vm_mac, lookup_oui
from .risk import arp_risk_score
from .ui import _line, banner, err, ok, print_header

def run_self_test() -> int:
    """Validate the detection engine fully offline in a /tmp sandbox.
    Returns process exit code (0 = all passed)."""
    import tempfile
    banner()
    print_header("OPoison Self-Test  (offline / sandboxed)")
    passed = failed = 0
    def check(name, cond):
        nonlocal passed, failed
        if cond:
            passed += 1; ok(name)
        else:
            failed += 1; err(name)

    # 1) OUI vendor lookup
    check("OUI lookup: VMware prefix", lookup_oui("00:50:56:aa:bb:cc") == "VMware")
    check("OUI lookup: unknown prefix returns ''", lookup_oui("de:ad:be:ef:00:01") == "")
    check("VM MAC detection", is_vm_mac("08:00:27:00:00:01") is True)

    # 2) Risk engine — gateway impersonation should score high
    ipmap = {"192.168.1.1": "aa:bb:cc:dd:ee:ff"}
    score, reasons = arp_risk_score(ipmap, "192.168.1.1",
                                    "11:22:33:44:55:66", "192.168.1.1")
    check(f"Gateway-spoof risk high (score={score})", score >= 60)
    check("Risk engine returns reasons", len(reasons) > 0)

    # 3) Baseline save/load round-trip in an isolated temp dir
    sandbox = Path(tempfile.mkdtemp(prefix="opoison_selftest_"))
    _orig = const_state.BASELINE_FILE
    try:
        const_state.BASELINE_FILE = sandbox / "baseline.json"
        devices = {"10.0.0.5": "aa:aa:aa:bb:bb:bb"}
        save_baseline(devices)
        loaded = load_baseline().get("devices", {})
        check("Baseline save/load round-trip", loaded == devices)
        issues = compare_with_baseline({"10.0.0.5": "ff:ff:ff:ff:ff:ff"})
        check("Baseline deviation detected", len(issues) == 1)
    finally:
        const_state.BASELINE_FILE = _orig
        try: shutil.rmtree(sandbox, ignore_errors=True)
        except Exception: pass

    print()
    _line()
    if failed == 0:
        ok(f"ALL {passed} CHECKS PASSED — detection engine healthy.")
        return 0
    err(f"{failed} FAILED, {passed} passed.")
    return 1

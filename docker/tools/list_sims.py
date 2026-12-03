#!/usr/bin/env python3
"""Lists the hour-long simulations of tests/sim/test_design_size.py (R10.5),
as a JSON list of names that `make test-sim SIM=<name>` accepts.

CI reads this to run each simulation as a job of its own, in parallel (R8.8),
so a simulation added to the test file is picked up with no list to keep in
step. Host-side, Python 3.9 or later, standard library only.
"""
from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent / "tests" / "sim" / "test_design_size.py"


def hour_long(source: str) -> list:
    """`Class.test_name` for every test of a class that runs only with
    GRANGE_SIM=long, that is, one decorated with skipUnless(LONG, ...)."""
    names = []
    for node in ast.parse(source).body:
        if not isinstance(node, ast.ClassDef):
            continue
        gated = any(isinstance(d, ast.Call) and getattr(d.func, "attr", "") == "skipUnless"
                    and d.args and getattr(d.args[0], "id", "") == "LONG" for d in node.decorator_list)
        if gated:
            names += [f"{node.name}.{f.name}" for f in node.body
                      if isinstance(f, ast.FunctionDef) and f.name.startswith("test_")]
    return names


def main() -> int:
    names = hour_long(SOURCE.read_text())
    if not names:
        print(f"no hour-long simulations found in {SOURCE}", file=sys.stderr)
        return 1
    print(json.dumps(names))
    return 0


if __name__ == "__main__":
    sys.exit(main())

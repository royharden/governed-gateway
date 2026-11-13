"""Restart proof for the shipped keyless bootstrap. Calls gateway.bootstrap, not a copy."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from gateway.bootstrap import assert_authority_lifetime, main

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
EXAMPLE = REPO / "fixtures" / "bootstrap" / "simulation.example.json"
PYTHON = os.environ.get("GG_PYTHON", sys.executable)
RUNTIME_BASE = Path(r"C:\agent-runtime\governed-gateway\journey-tests")


def _fresh_root() -> Path:
    RUNTIME_BASE.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix="run-", dir=RUNTIME_BASE))


def _run(root: Path, config: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC) + os.pathsep + env.get("PYTHONPATH", "")
    env["GATEWAY_RUNTIME_ROOT"] = str(root)
    return subprocess.run(
        [PYTHON, "-m", "gateway.bootstrap", "--config", str(config), "--initialize"],
        cwd=REPO, env=env, capture_output=True, text=True, check=False,
    )


class DurableRestartTest(unittest.TestCase):
    def test_shipped_example_lifetime_is_refused(self) -> None:
        raw = json.loads(EXAMPLE.read_bytes())
        created = datetime.fromisoformat(raw["created_utc"].replace("Z", "+00:00"))
        deadline = datetime.fromisoformat(raw["deadline_utc"].replace("Z", "+00:00"))
        self.assertEqual(deadline.isoformat(), "2026-10-26T00:00:00+00:00")
        with self.assertRaises(Exception) as caught:
            assert_authority_lifetime(created, deadline, datetime(2026, 11, 13, tzinfo=timezone.utc))
        self.assertEqual(getattr(caught.exception, "code").value, "stale_evidence")

        root = _fresh_root()
        config = root / "simulation.example.json"
        config.write_bytes(EXAMPLE.read_bytes())
        env = os.environ.copy()
        env["PYTHONPATH"] = str(SRC)
        previous = os.environ.get("GATEWAY_RUNTIME_ROOT")
        os.environ["GATEWAY_RUNTIME_ROOT"] = str(root)
        try:
            code = main(["--config", str(config), "--initialize"])
        finally:
            if previous is None:
                os.environ.pop("GATEWAY_RUNTIME_ROOT", None)
            else:
                os.environ["GATEWAY_RUNTIME_ROOT"] = previous
        self.assertEqual(code, 2)
        self.assertEqual(config.read_bytes(), EXAMPLE.read_bytes())
        self.assertFalse((root / "policy.sqlite3").exists())
        self.assertFalse((root / "simulation-identity.json").exists())

    def test_second_process_reads_the_same_sqlite_fact(self) -> None:
        root = _fresh_root()
        raw = json.loads(EXAMPLE.read_bytes())
        now = datetime.now(timezone.utc)
        raw["runtime_root"] = str(root)
        raw["authority_id"] = "sfconv-durable-journey-20261113"
        raw["created_utc"] = (now - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        raw["deadline_utc"] = (now + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        config = root / "journey.json"
        config.write_text(json.dumps(raw), encoding="utf-8")
        first = _run(root, config)
        second = _run(root, config)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(first.stdout, second.stdout)
        fact = json.loads(first.stdout)
        self.assertEqual(fact["stage"], "durable-fact")
        self.assertEqual(fact["authority_id"], raw["authority_id"])
        with sqlite3.connect(root / "policy.sqlite3") as connection:
            row = connection.execute(
                "SELECT authority_id, config_sha256 FROM runtime_bootstrap"
            ).fetchone()
        self.assertEqual([row[0], row[1]], [fact["authority_id"], fact["config_sha256"]])
        self.assertTrue((root / "accounting.sqlite3").exists())


if __name__ == "__main__":
    unittest.main()

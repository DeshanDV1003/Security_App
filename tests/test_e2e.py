"""End-to-end test: full pipeline against the real local vulnerable app."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.e2e_scan import main as e2e_main


def test_end_to_end_detects_all_classes():
    assert e2e_main() == 0

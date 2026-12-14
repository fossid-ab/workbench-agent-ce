"""Line ranges of snippet matches: from highlight blocks, then from local matched lines."""

import json
from pathlib import Path

import pytest

from workbench_agent.services.gate_results import snippets

FIXTURES = Path(__file__).parents[3] / "api" / "support" / "fixtures" / "2026.1.0"

# Ten lines of "line NN\n" (8 bytes each): line n starts at byte (n - 1) * 8.
TEXT = "".join(f"line {n:02}\n" for n in range(1, 11))


def _row(*blocks):
    highlight = {
        "local_highlight": {"blocks": [{"byte_range": {"begin": b, "end": e}} for b, e in blocks]}
    }
    return {"match_type": "partial", "highlighting": json.dumps(highlight)}


@pytest.fixture
def checkout(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.c").write_text(TEXT)
    return tmp_path


def test_merge_ranges():
    assert snippets.merge_ranges([(8, 9), (1, 2), (3, 4), (2, 3), (12, 12)]) == [
        (1, 4),
        (8, 9),
        (12, 12),
    ]


def test_highlight_blocks_become_lines(checkout):
    # bytes 16-31 are lines 3-4; bytes 56-63 are line 8
    ranges = snippets.ranges_from_highlighting(_row((16, 32), (56, 64)), str(checkout), "src/a.c")
    assert ranges == [(3, 4), (8, 8)]


def test_highlight_without_blocks_or_file(checkout):
    assert snippets.ranges_from_highlighting({"highlighting": None}, str(checkout), "src/a.c") == []
    assert (
        snippets.ranges_from_highlighting({"highlighting": "{bad"}, str(checkout), "src/a.c") == []
    )
    assert snippets.ranges_from_highlighting(_row((0, 8)), str(checkout), "src/missing.c") == []


def test_highlight_past_end_of_file_is_not_used(checkout):
    assert (
        snippets.ranges_from_highlighting(_row((0, 8), (70, 200)), str(checkout), "src/a.c") == []
    )


def test_paths_outside_the_checkout_are_not_read(checkout, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside") / "secret.c"
    outside.write_text(TEXT)
    rel = Path("..") / outside.parent.name / outside.name
    assert snippets.ranges_from_highlighting(_row((0, 8)), str(checkout), str(rel)) == []


def test_captured_2026_1_row_has_local_blocks(tmp_path):
    row = json.loads((FIXTURES / "files_get_fossid_results.json").read_text())["data"]["74"]
    (tmp_path / "f.c").write_bytes(b"x\n" * 1000)
    # local block is bytes 338-1173 of 2-byte lines: lines 170-587
    assert snippets.ranges_from_highlighting(row, str(tmp_path), "f.c") == [(170, 587)]


def test_matched_lines_use_local_file_only():
    data = {"local_file": {"10": "10", "11": "11", "14": "14"}, "mirror_file": {"1": "1"}}
    assert snippets.ranges_from_matched_lines(data) == [(10, 11), (14, 14)]


def test_matched_lines_never_fall_back_to_mirror_file():
    captured = json.loads((FIXTURES / "files_get_matched_lines.json").read_text())["data"]
    assert captured["local_file"] == [] and captured["mirror_file"]
    assert snippets.ranges_from_matched_lines(captured) == []
    assert snippets.ranges_from_matched_lines(None) == []

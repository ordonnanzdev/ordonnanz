"""Regression cases for stale widget processes and hidden app backups."""

from pathlib import Path
import tempfile
import unittest

from check_widget import CURRENT, EXECUTABLE, verify


class WidgetPathTests(unittest.TestCase):
    def test_live_process_must_belong_to_installed_app(self):
        with tempfile.TemporaryDirectory() as folder:
            old = "/Applications/.ordonnanz-previous-test.app" + EXECUTABLE
            verify(f" 501 {CURRENT}\n502 {old}", 501, Path(folder))
            for listing in ("", f"501 {old}", f"501 {CURRENT}\n501 {old}"):
                with self.assertRaises(SystemExit):
                    verify(listing, 501, Path(folder))

    def test_hidden_backups_can_register_again(self):
        for name in (".ordonnanz-previous-x.app", ".ordonnanz.previous-x.app",
                     ".ordonnanz-previous-x/ordonnanz.app"):
            with tempfile.TemporaryDirectory() as folder:
                widget = Path(folder) / name / EXECUTABLE[1:]
                widget.parent.mkdir(parents=True)
                widget.touch()
                with self.assertRaisesRegex(SystemExit, "legacy"):
                    verify(f"501 {CURRENT}", 501, Path(folder))

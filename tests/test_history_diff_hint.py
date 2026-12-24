"""The `diff` command suggested by `history` must compare the listed image."""
import contextlib
import io
import unittest
from unittest.mock import patch

import sbwatch as S


ROW = {"digest": "sha256:" + "a" * 64, "created": "2026-11-20T00:00:00Z",
       "version": "45.20261120.0", "inputhash": "i", "kernel": "k",
       "tags": [], "from_prev": None, "same_input_as_prev": False}


class TestHistoryDiffHint(unittest.TestCase):
    def hint(self, *argv):
        out = io.StringIO()
        with patch.object(S.Registry, "_token", return_value=None), \
                patch.object(S, "build_history", return_value=[dict(ROW)]), \
                contextlib.redirect_stdout(out):
            self.assertEqual(S.main(["history", *argv]), 0)
        return next(line.strip() for line in out.getvalue().splitlines()
                    if line.strip().startswith("sbwatch.py diff"))

    def test_default_image_needs_no_options(self):
        self.assertEqual(self.hint(), f"sbwatch.py diff {ROW['digest']} latest")

    def test_image_and_arch_are_repeated(self):
        self.assertEqual(
            self.hint("--image", "secureblue/kinoite-main-hardened:45", "--arch", "arm64"),
            "sbwatch.py diff --image secureblue/kinoite-main-hardened --arch arm64 "
            f"{ROW['digest']} 45")


if __name__ == "__main__":
    unittest.main()

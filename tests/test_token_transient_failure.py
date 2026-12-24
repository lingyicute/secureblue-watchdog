"""A passing outage must not leave the whole run without a pull token."""
import contextlib
import io
import unittest
import urllib.error
from unittest.mock import patch

import sbwatch as S


def http_error(code, challenge=False):
    headers = {"Www-Authenticate": 'Bearer realm="https://reg.example/token"'} if challenge else {}
    return urllib.error.HTTPError("https://reg.example/", code, "x", headers, None)


class TestTransientTokenFailure(unittest.TestCase):
    def tokens(self, *replies):
        reg = S.Registry("reg.example/ns/name")
        with patch.object(S._OPENER, "open", side_effect=list(replies)), \
                contextlib.redirect_stderr(io.StringIO()):
            return reg._token(), reg._token()

    def test_outage_is_retried(self):
        for failure in ((urllib.error.URLError("reset"),),
                        (http_error(503),),
                        (http_error(401, True), TimeoutError()),
                        (http_error(401, True), http_error(429))):
            with self.subTest(failure=failure):
                reply = io.BytesIO(b'{"token": "abc"}')
                self.assertEqual(self.tokens(*failure, http_error(401, True), reply), (None, "abc"))

    def test_refusal_is_remembered(self):
        # a third request would exhaust the replies and raise
        self.assertEqual(self.tokens(http_error(401, True), http_error(403)), (None, None))


if __name__ == "__main__":
    unittest.main()

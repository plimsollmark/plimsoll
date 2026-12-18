"""The request recorder on legacy httpx: the OpenAI SDK this environment pins (openai 2, which sends through httpx,
not httpx2), a chat completion and a file upload through ``rec.install(DefaultHttpxClient())`` to a local
fake service, then scanned by the tripwire. No call leaves this machine."""

from __future__ import annotations

import unittest

import openai

from tests._recorder_kit import OpenAIRecorded


class TestOpenAILegacyHttpxRecorded(OpenAIRecorded, unittest.TestCase):
    openai = openai
    http_client = staticmethod(openai.DefaultHttpxClient)
    library = "httpx"


if __name__ == "__main__":
    unittest.main()

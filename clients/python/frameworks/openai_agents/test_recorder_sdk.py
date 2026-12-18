"""The request recorder under the real OpenAI SDK (openai 3, httpx2): a chat completion and a file upload sent
through ``rec.install(DefaultHttpx2Client())`` to a local fake service, then scanned by the tripwire. No
call leaves this machine. frameworks/crewai runs the same calls through openai 2 and legacy httpx."""

from __future__ import annotations

import unittest

import openai

from tests._recorder_kit import OpenAIRecorded


class TestOpenAISDKRecorded(OpenAIRecorded, unittest.TestCase):
    openai = openai
    http_client = staticmethod(openai.DefaultHttpx2Client)
    library = "httpx2"


if __name__ == "__main__":
    unittest.main()

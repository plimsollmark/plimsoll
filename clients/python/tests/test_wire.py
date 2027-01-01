"""Connect error answers, their two hand-decoded details, and the JSON reader."""

from __future__ import annotations

import base64
import json
import math
import os
import struct
import tracemalloc
import unittest

from plimsoll_client import (
    AtCapacityError,
    CheckpointMismatchError,
    DisabledError,
    InsufficientIsolationError,
    InvalidRequestError,
    MalformedResponseError,
    PlimsollError,
    ProtocolMismatchError,
    SessionEndedError,
    SoftwareMismatchError,
    StaleOwnerError,
    UnsupportedError,
)
from plimsoll_client._tables import CHECKPOINT_MISMATCH_TEXT
from plimsoll_client._wire import INT32, INT64, Msg, b64decode, b64decode_field, decode_enum_and_string, error_from_wire, loads


def bound_error(status: int, body: bytes, mark: "str | None" = None) -> PlimsollError:
    return error_from_wire(status, body, bound=True, mark=mark)


def unpadded(b: bytes) -> str:
    # Connect writes detail values as unpadded standard base64.
    return base64.b64encode(b).decode().rstrip("=")


def not_dispatched(reason: int) -> dict:
    return {"type": "plimsoll.v1.NotDispatched", "value": unpadded(bytes([0x08, reason])), "debug": {"reason": reason}}


def session_ended(reason: int, detail: str) -> dict:
    d = detail.encode()
    return {"type": "plimsoll.v1.SessionEnded", "value": unpadded(bytes([0x08, reason, 0x12, len(d)]) + d)}


def answer(code: str, *details: dict, message: str = "refused") -> bytes:
    return json.dumps({"code": code, "message": message, "details": list(details)}).encode()


class Details(unittest.TestCase):
    def test_enum_and_string(self) -> None:
        self.assertEqual(decode_enum_and_string(b""), (0, ""))
        self.assertEqual(decode_enum_and_string(bytes([0x08, 5])), (5, ""))
        self.assertEqual(decode_enum_and_string(bytes([0x08, 3, 0x12, 2]) + b"hi"), (3, "hi"))
        # Unknown fields of every wire type are skipped, as protobuf skips them.
        extra = bytes([0x18, 0x96, 0x01]) + bytes([0x21]) + b"\x00" * 8 + bytes([0x2D]) + b"\x00" * 4 + bytes([0x32, 1]) + b"x"
        self.assertEqual(decode_enum_and_string(extra + bytes([0x08, 2])), (2, ""))
        # A negative enum is a ten-byte varint; it is an int32.
        self.assertEqual(decode_enum_and_string(bytes([0x08] + [0xFF] * 9 + [0x01])), (-1, ""))

    def test_malformed_details_refuse(self) -> None:
        for name, b in {
            "truncated varint": bytes([0x08, 0x80]),
            "overrun": bytes([0x12, 5]) + b"ab",
            "field 1 length-delimited": bytes([0x0A, 1]) + b"x",
            "field 2 varint": bytes([0x10, 1]),
            "field 1 fixed": bytes([0x0D]) + b"\x00" * 4,
            "group": bytes([0x1B]),
            "field 0": bytes([0x00, 1]),
            "not UTF-8": bytes([0x12, 1, 0xFF]),
            "eleven-byte varint": bytes([0x08] + [0xFF] * 10 + [0x01]),
        }.items():
            with self.subTest(name), self.assertRaises((ValueError, UnicodeDecodeError)):
                decode_enum_and_string(b)

    def test_base64_forms(self) -> None:
        for s in ("aGk=", "aGk", "_-8=", "_-8", "/+8="):
            with self.subTest(s):
                b64decode(s)
        self.assertEqual(b64decode("_-8"), b"\xff\xef")
        self.assertEqual(b64decode("/+8"), b"\xff\xef")
        for s in ("a", "a$bc", "ab c"):
            with self.subTest(s), self.assertRaises(ValueError):
                b64decode(s)

    def test_a_large_bytes_field_is_read_in_memory_its_size(self) -> None:
        # A bytes field is the guest's to fill: an 8 MiB artifact is about 11 million base64
        # characters. The check before 2026-12-15 matched them with a repeated group of four,
        # whose regex state peaked at about 370 MB; the reader now peaks near 34 MB (a few
        # copies of the field). The ceiling of 80 MB leaves room and stays far under the old peak.
        data = os.urandom(8 << 20)
        for name, s in (
            ("standard, padded", base64.b64encode(data).decode()),
            ("URL-safe, unpadded", base64.urlsafe_b64encode(data).decode().rstrip("=")),
        ):
            with self.subTest(name):
                tracemalloc.start()
                try:
                    got = b64decode_field(s)
                    peak = tracemalloc.get_traced_memory()[1]
                finally:
                    tracemalloc.stop()
                self.assertEqual(got, data)
                self.assertLess(peak, 80 << 20, f"reading {len(s)} base64 characters peaked at {peak} bytes")
        # Refused as before, at that size too: a pad inside, a character of the other alphabet.
        s = base64.b64encode(data).decode()
        for bad in (s[:1000] + "=" + s[1001:], s[:-8] + "-" + s[-7:]):
            with self.assertRaises(ValueError):
                b64decode_field(bad)


class Errors(unittest.TestCase):
    def test_refusals_are_restored_with_their_reason(self) -> None:
        cases = [
            ("invalid_argument", 1, InvalidRequestError, "request"),
            ("unauthenticated", 2, PlimsollError, "permission"),
            ("unimplemented", 3, ProtocolMismatchError, "protocol"),
            ("unimplemented", 4, UnsupportedError, "unsupported"),
            ("failed_precondition", 5, InsufficientIsolationError, "isolation"),
            ("resource_exhausted", 6, AtCapacityError, "capacity"),
            ("resource_exhausted", 1, InvalidRequestError, "request"),
            ("failed_precondition", 7, SoftwareMismatchError, "environment"),
            ("failed_precondition", 4, DisabledError, "unsupported"),
            ("failed_precondition", 99, DisabledError, "unknown"),
        ]
        for code, reason, cls, name in cases:
            with self.subTest(code=code, reason=reason):
                e = bound_error(400, answer(code, not_dispatched(reason)))
                self.assertIs(type(e), cls)
                self.assertEqual(e.code, code)
                self.assertEqual(e.not_dispatched, name)
                self.assertEqual(e.http_status, 400)

    def test_stale_and_mismatch_map_to_their_errors(self) -> None:
        # The daemon's ownership refusals (protocol 6): a stale generation on a run,
        # close or attach, and an attach whose checkpoint is not the head. Neither is a
        # provider that refuses to run anything.
        stale = bound_error(400, answer("failed_precondition", not_dispatched(2), message="session ownership generation is stale"))
        self.assertIs(type(stale), StaleOwnerError)
        self.assertEqual(stale.not_dispatched, "permission")
        mismatch = bound_error(400, answer("failed_precondition", not_dispatched(1), message=CHECKPOINT_MISMATCH_TEXT))
        self.assertIs(type(mismatch), CheckpointMismatchError)
        self.assertEqual(mismatch.not_dispatched, "request")
        # Reason request with any other text is not a mismatch.
        self.assertIs(type(bound_error(400, answer("failed_precondition", not_dispatched(1)))), DisabledError)
        # An unbound answer's mark is not this call's, so it names no owner change.
        self.assertIs(type(error_from_wire(400, answer("failed_precondition", not_dispatched(2)), bound=False)), DisabledError)

    def test_an_unmarked_error_never_claims_nothing_ran(self) -> None:
        for body in (
            answer("internal"),
            answer("unimplemented"),
            answer("failed_precondition", {"type": "plimsoll.v1.NotDispatched", "value": "!!"}),
            answer("failed_precondition", {"type": "plimsoll.v1.NotDispatched", "value": unpadded(bytes([0x0A, 0]))}),
            answer("invalid_argument", {"type": "plimsoll.v1.Other", "value": unpadded(bytes([0x08, 1]))}),
            b"not json",
            b"",
        ):
            with self.subTest(body=body):
                self.assertIsNone(bound_error(500, body).not_dispatched)

    def test_session_end(self) -> None:
        e = bound_error(400, answer("failed_precondition", not_dispatched(1), session_ended(3, "over budget")))
        self.assertIsInstance(e, SessionEndedError)
        assert isinstance(e, SessionEndedError)
        self.assertEqual((e.reason, e.detail, e.not_dispatched), ("disk_exceeded", "over budget", "request"))
        # Other codes keep their own class, as the Go client's switch does.
        self.assertIs(type(bound_error(400, answer("invalid_argument", session_ended(2, "")))), InvalidRequestError)
        self.assertIsInstance(bound_error(404, answer("not_found", session_ended(2, ""))), SessionEndedError)
        # A session's end beside canceled or deadline_exceeded is kept, the code with it
        # (finding release-89; the daemon's mapSandboxErr writes such an answer).
        for code, status in (("canceled", 499), ("deadline_exceeded", 504)):
            e = bound_error(status, answer(code, session_ended(2, "")))
            assert isinstance(e, SessionEndedError)
            self.assertEqual((e.code, e.reason, e.not_dispatched), (code, "expired", None))
        # An end a newer daemon has and this client does not is still an end.
        e = bound_error(400, answer("failed_precondition", not_dispatched(1), session_ended(99, "")))
        assert isinstance(e, SessionEndedError)
        self.assertEqual(e.reason, "unknown")
        # So is an unspecified one (0): the detail itself says the session ended, never
        # "open", as the Go and TypeScript clients read it (review B8, 2026-10-23).
        e = bound_error(400, answer("failed_precondition", session_ended(0, "")))
        assert isinstance(e, SessionEndedError)
        self.assertEqual(e.reason, "unknown")

    def test_header_mark_when_no_detail(self) -> None:
        # The daemon's own refusals before the handler (a malformed body, a 404) carry
        # no detail; their header says nothing ran.
        e = bound_error(400, answer("invalid_argument"), mark="request")
        self.assertIs(type(e), InvalidRequestError)
        self.assertEqual(e.not_dispatched, "request")
        self.assertEqual(bound_error(404, b"404 page not found", mark="unsupported").not_dispatched, "unsupported")
        # A detail outranks the header; an unknown name marks nothing.
        self.assertEqual(bound_error(401, answer("unauthenticated", not_dispatched(2)), mark="request").not_dispatched, "permission")
        self.assertIsNone(bound_error(400, answer("invalid_argument"), mark="maybe").not_dispatched)
        self.assertIsNone(bound_error(400, answer("invalid_argument"), mark="unknown").not_dispatched)

    def test_an_unbound_answer_states_nothing(self) -> None:
        # Another request's answer: its mark, session end and header mark are not this call's.
        body = answer("failed_precondition", not_dispatched(5), session_ended(3, "over budget"))
        e = error_from_wire(400, body, bound=False, mark="request")
        self.assertIs(type(e), DisabledError)
        self.assertIsNone(e.not_dispatched)
        self.assertIsNone(e.unanswered)
        self.assertTrue(e.answer_not_bound)
        self.assertEqual(e.code, "failed_precondition")
        self.assertIn("Plimsoll-Request-Id", e.message)
        self.assertFalse(bound_error(400, body).answer_not_bound)

    def test_type_url_prefix_is_accepted(self) -> None:
        d = not_dispatched(6)
        d["type"] = "type.googleapis.com/" + d["type"]
        self.assertEqual(bound_error(429, answer("resource_exhausted", d)).not_dispatched, "capacity")

    def test_http_status_without_a_connect_body(self) -> None:
        for status, code in ((400, "internal"), (401, "unauthenticated"), (403, "permission_denied"), (404, "unimplemented"),
                             (429, "unavailable"), (503, "unavailable"), (500, "unknown"), (302, "unknown")):
            with self.subTest(status):
                self.assertEqual(bound_error(status, b"<html>").code, code)
        self.assertEqual(bound_error(500, answer("no_such_code")).code, "unknown")


class Reader(unittest.TestCase):
    def test_negative_zero_survives_parsing(self) -> None:
        v = loads(b'{"outputs":[-0,0,1e+21,-1.5,"NaN","Infinity"]}')
        out = Msg(v, "m").get_floats("outputs")
        self.assertEqual(struct.pack(">d", out[0]), struct.pack(">d", -0.0))
        self.assertEqual(struct.pack(">d", out[1]), struct.pack(">d", 0.0))
        self.assertEqual(out[2], 1e21)
        self.assertTrue(math.isnan(out[4]) and math.isinf(out[5]))

    def test_strict_json(self) -> None:
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}', b"\xff"):
            with self.subTest(bad), self.assertRaises(ValueError):
                loads(bad)

    def test_types_are_checked(self) -> None:
        m = Msg({"n": "12", "big": "9223372036854775807", "f": 1.0, "b": True, "s": 5, "neg0": -0.0}, "m")
        self.assertEqual(m.get_int("n", INT32), 12)
        self.assertEqual(m.get_int("big", INT64), (1 << 63) - 1)
        self.assertEqual(m.get_int("f", INT32), 1)
        self.assertEqual(m.get_int("neg0", INT32), 0)
        self.assertEqual(m.get_int("absent", INT32), 0)
        for name, f in {
            "out of range": lambda: m.get_int("big", INT32),
            "bool as int": lambda: m.get_int("b", INT32),
            "a float past 2**53": lambda: Msg(loads(b'{"n":9007199254740993.0}'), "x").get_int("n", INT64),
            "int as str": lambda: m.get_str("s"),
            "int as bool": lambda: m.get_bool("s"),
            "not base64": lambda: Msg({"x": "%%"}, "m").get_bytes("x"),
            "unknown enum": lambda: Msg({"x": "PROJECT_OUTCOME_NEW"}, "m").get_enum("x", {}),
            "not an object": lambda: Msg([], "m"),
        }.items():
            with self.subTest(name), self.assertRaises(MalformedResponseError):
                f()


class UnknownSessionEndTest(unittest.TestCase):
    def test_a_newer_daemons_end_name_is_unknown_not_malformed(self) -> None:
        from plimsoll_client._wire import SESSION_ENDS

        m = Msg({"ended": "SESSION_END_FROM_A_NEWER_DAEMON"}, "m")
        self.assertEqual(m.get_enum("ended", SESSION_ENDS, unknown=-1), -1)
        with self.assertRaises(MalformedResponseError):
            m.get_enum("ended", SESSION_ENDS)  # a field a digest covers stays strict


class OwnerDigestTest(unittest.TestCase):
    def test_the_golden_vector_every_client_shares(self) -> None:
        # The same vector is in client/session_test.go and the TypeScript suite.
        from plimsoll_client.client import _owner_digest

        self.assertEqual(
            _owner_digest("golden-token-0123456789abcdefghijklmnop", "alice@example.com"),
            "a7305a43c4fad079f2784707cb25f3deee16b1c4d7da700ee664f5657084f80b",
        )
        self.assertEqual(_owner_digest(None, "alice@example.com"), "b261355cb5012097b8b4ca487cfe786bf9a7fcbc616c9c2fc38469a1c3e5bc8e")
        # Past HMAC's 64-byte block, where a raw key would be replaced by the
        # token_sha256 the clients file stores.
        self.assertEqual(_owner_digest("x" * 96, "alice@example.com"), "8ba693de695d11b0bc31a1f6d91c883f07cceca84910df18d7fbb918ee799c8f")



if __name__ == "__main__":
    unittest.main()


class FileScopesTest(unittest.TestCase):
    """The scopes a session states (OpenSessionResponse.file_scopes): names or numbers, each
    once, in the enum's order; a value this client does not know is left out, never refused."""

    def test_a_statement_reads_as_its_words(self) -> None:
        from plimsoll_client._tables import FILES_SCOPE_NAMES, FILES_SCOPES

        def read(v: object) -> tuple:
            return Msg({"fileScopes": v}, "m").get_enum_set("fileScopes", FILES_SCOPES, FILES_SCOPE_NAMES)

        self.assertEqual(Msg({}, "m").get_enum_set("fileScopes", FILES_SCOPES, FILES_SCOPE_NAMES), ())
        self.assertEqual(read(["FILES_SCOPE_SANDBOX"]), ("sandbox",))
        self.assertEqual(read(["FILES_SCOPE_SANDBOX", "FILES_SCOPE_WORK", 2]), ("work", "sandbox"))
        self.assertEqual(read(["FILES_SCOPE_UNSPECIFIED", "FILES_SCOPE_LATER", 7, 0]), ())
        with self.assertRaises(MalformedResponseError):
            Msg({"cpus": 10**400}, "m").get_float("cpus")
        for bad in (["FILES_SCOPE_WORK", True], [1.5], "FILES_SCOPE_WORK"):
            with self.assertRaises(MalformedResponseError, msg=bad):
                read(bad)

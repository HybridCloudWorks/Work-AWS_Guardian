import io
import json
import unittest
from datetime import datetime, timezone

from ccg.audit import (
    AuditWriteError,
    FailClosedAuditSink,
    JsonLineAuditSink,
    MultiplexAuditSink,
    redact_details,
    redact_text,
)
from ccg.contracts import AuditEvent
from ccg.ports import AuditSink
from ccg.testing import RecordingAuditSink

NOW = datetime(2026, 9, 15, 12, 0, tzinfo=timezone.utc)


def event(**overrides) -> AuditEvent:
    params = {
        "event_id": "evt-1",
        "event_type": "remediation.execution",
        "actor": "admin",
        "request_id": "req-1",
        "correlation_id": "corr-1",
        "outcome": "APPLIED",
        "occurred_at": NOW,
        "details": {"tool": "s3_encryption_enablement"},
    }
    params.update(overrides)
    return AuditEvent(**params)


class ExplodingSink(AuditSink):
    def record(self, event: AuditEvent) -> None:
        raise OSError("disk full")


class RedactionTests(unittest.TestCase):
    def test_sensitive_keys_are_redacted(self) -> None:
        details = {
            "SecretAccessKey": "AKIA-super-secret",
            "session_token": "tok-123",
            "audio_blob": "base64...",
            "nested": {"password": "hunter2", "safe": "keep"},
            "safe_field": "visible",
        }
        redacted = redact_details(details)
        self.assertEqual(redacted["SecretAccessKey"], "[REDACTED]")
        self.assertEqual(redacted["session_token"], "[REDACTED]")
        self.assertEqual(redacted["audio_blob"], "[REDACTED]")
        self.assertEqual(redacted["nested"]["password"], "[REDACTED]")
        self.assertEqual(redacted["nested"]["safe"], "keep")
        self.assertEqual(redacted["safe_field"], "visible")

    def test_jsonline_sink_redacts_on_write(self) -> None:
        stream = io.StringIO()
        JsonLineAuditSink(stream).record(event(details={"token": "leak", "tool": "tagging"}))
        written = json.loads(stream.getvalue())
        self.assertEqual(written["details"]["token"], "[REDACTED]")
        self.assertEqual(written["details"]["tool"], "tagging")

    def test_access_key_id_is_preserved_but_secret_halves_redacted(self) -> None:
        # M7: AccessKeyId is a non-secret identifier operators need; the secret
        # halves must still redact.
        details = {
            "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",  # pragma: allowlist secret
            "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",  # pragma: allowlist secret
            "SessionToken": "tok",  # pragma: allowlist secret
            "outcome": "rotated",
        }
        redacted = redact_details(details)
        self.assertEqual(redacted["AccessKeyId"], "AKIAIOSFODNN7EXAMPLE")
        self.assertEqual(redacted["SecretAccessKey"], "[REDACTED]")
        self.assertEqual(redacted["SessionToken"], "[REDACTED]")
        self.assertEqual(redacted["outcome"], "rotated")

    def test_list_elements_recurse_with_parent_key_context(self) -> None:
        # Dicts inside lists apply their own key rules; scalars under a
        # sensitive parent key are redacted wholesale (M7).
        details = {
            "notes": [{"token": "abc", "safe": "keep"}, {"safe": "also-keep"}],
            "session_tokens": ["t-1", "t-2"],
            "plain_list": ["visible-1", {"inner": "visible-2"}],
        }
        redacted = redact_details(details)
        self.assertEqual(redacted["notes"][0]["token"], "[REDACTED]")
        self.assertEqual(redacted["notes"][0]["safe"], "keep")
        self.assertEqual(redacted["notes"][1]["safe"], "also-keep")
        self.assertEqual(redacted["session_tokens"], "[REDACTED]")
        self.assertEqual(redacted["plain_list"][0], "visible-1")
        self.assertEqual(redacted["plain_list"][1]["inner"], "visible-2")

    def test_redact_text_masks_pem_and_jwt_shapes(self) -> None:
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIICXQIBAAKBgQ\n-----END RSA PRIVATE KEY-----"
        jwt = (
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjY2ctZGVtbyJ9."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c"
        )
        bearer = "Authorization: Bearer abc123"
        for sample in (pem, jwt, bearer):
            self.assertNotIn(sample, redact_text(f"prefix {sample} suffix"))
        kept = redact_text("finding s3-encryption-missing remains visible")
        self.assertEqual(kept, "finding s3-encryption-missing remains visible")


class ValueLevelRedactionTests(unittest.TestCase):
    def test_free_text_assignments_are_fully_redacted(self) -> None:
        for text, secret in (
            ("Authorization: Bearer opaque123", "opaque123"),
            ("password is hunter2", "hunter2"),
            ("token=abc999", "abc999"),
        ):
            with self.subTest(text=text):
                out = redact_text(f"call failed: {text} end")
                self.assertNotIn(secret, out)
                self.assertNotIn("Bearer", out)
                self.assertIn("[REDACTED]", out)

    def test_ordinary_operational_strings_are_not_over_redacted(self) -> None:
        for text in ("permit set is inactive", "tool execution failed", "s3-encryption-missing"):
            self.assertEqual(redact_text(text), text)
            self.assertEqual(redact_details({"msg": text})["msg"], text)

    def test_new_sensitive_keys_are_redacted(self) -> None:
        details = {
            "x-api-key": "k1",
            "passwd": "p",
            "db_pwd": "p",
            "Bearer": "b",
            "request_signature": "s",
            "session_id": "sid",
            "connection_string": "Server=x;Password=y",
            "tool": "keep",
        }
        redacted = redact_details(details)
        for key in details:
            expected = "keep" if key == "tool" else "[REDACTED]"
            self.assertEqual(redacted[key], expected, key)

    def test_string_values_are_value_redacted_including_nested(self) -> None:
        details = {
            "error": "upstream said password is hunter2",
            "items": [
                {"note": "Authorization: Bearer opaque123", "token": "t"},
                "plain",
                ["token=zzz111"],
            ],
            "deep": {"msgs": [{"m": "secret: s3cr3t"}]},
        }
        redacted = redact_details(details)
        rendered = json.dumps(redacted)
        for leaked in ("hunter2", "opaque123", "zzz111", "s3cr3t"):
            self.assertNotIn(leaked, rendered)
        self.assertEqual(redacted["items"][0]["token"], "[REDACTED]")
        self.assertEqual(redacted["items"][1], "plain")

    def test_jsonline_sink_redacts_string_values(self) -> None:
        stream = io.StringIO()
        JsonLineAuditSink(stream).record(
            event(details={"error": "Authorization: Bearer opaque123", "tool": "tagging"})
        )
        self.assertNotIn("opaque123", stream.getvalue())
        self.assertEqual(json.loads(stream.getvalue())["details"]["tool"], "tagging")


class RequiredFieldsAndDeterminismTests(unittest.TestCase):
    def test_required_correlation_and_timestamp_fields_present(self) -> None:
        stream = io.StringIO()
        JsonLineAuditSink(stream).record(event())
        record = json.loads(stream.getvalue())
        for key in ("event_id", "event_type", "actor", "request_id", "correlation_id", "outcome", "occurred_at"):
            self.assertIn(key, record)
        self.assertTrue(record["occurred_at"].endswith("+00:00"))

    def test_json_is_deterministic(self) -> None:
        self.assertEqual(event().to_json(), event().to_json())


class FailClosedTests(unittest.TestCase):
    def test_storage_failure_raises_and_is_not_dropped(self) -> None:
        sink = FailClosedAuditSink(ExplodingSink())
        with self.assertRaises(AuditWriteError):
            sink.record(event())
        self.assertEqual(len(sink.dead_letter), 1)  # captured, not lost

    def test_healthy_sink_passes_through(self) -> None:
        recording = RecordingAuditSink()
        sink = FailClosedAuditSink(recording)
        sink.record(event())
        self.assertEqual(len(recording.events), 1)
        self.assertEqual(sink.dead_letter, [])


class MultiplexTests(unittest.TestCase):
    def test_fans_out_to_all_sinks(self) -> None:
        a, b = RecordingAuditSink(), RecordingAuditSink()
        MultiplexAuditSink(a, b).record(event())
        self.assertEqual(len(a.events), 1)
        self.assertEqual(len(b.events), 1)

    def test_one_failure_does_not_mask_and_others_still_written(self) -> None:
        healthy = RecordingAuditSink()
        mux = MultiplexAuditSink(healthy, ExplodingSink())
        with self.assertRaises(AuditWriteError):
            mux.record(event())
        self.assertEqual(len(healthy.events), 1)  # healthy sink still received it

    def test_requires_at_least_one_sink(self) -> None:
        with self.assertRaises(ValueError):
            MultiplexAuditSink()


if __name__ == "__main__":
    unittest.main()

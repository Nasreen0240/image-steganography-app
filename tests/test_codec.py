"""Unit tests for the LSB steganography codec and SQLite log repository."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import numpy as np

from stego.codec import CapacityError, LSBImageCodec, PayloadNotFoundError
from stego.database import StegoLogRepository


class TestLSBImageCodec(unittest.TestCase):
    def setUp(self) -> None:
        self.codec = LSBImageCodec()
        self.cover = np.full((64, 64, 3), 128, dtype=np.uint8)

    def test_encode_decode_roundtrip(self) -> None:
        secret = "Confidential Python LSB message — Bengaluru 2026"
        stego_img, encode_ms = self.codec.encode(self.cover, secret)
        recovered, decode_ms = self.codec.decode(stego_img)

        self.assertEqual(recovered, secret)
        self.assertGreaterEqual(encode_ms, 0.0)
        self.assertGreaterEqual(decode_ms, 0.0)

    def test_passphrase_protection(self) -> None:
        secret = "Protected payload"
        stego_img, _ = self.codec.encode(self.cover, secret, passphrase="correct-horse")

        recovered, _ = self.codec.decode(stego_img, passphrase="correct-horse")
        self.assertEqual(recovered, secret)

        with self.assertRaises(PayloadNotFoundError):
            self.codec.decode(stego_img, passphrase="wrong-password")

    def test_capacity_error_for_oversized_payload(self) -> None:
        tiny_cover = np.zeros((4, 4, 3), dtype=np.uint8)
        with self.assertRaises(CapacityError):
            self.codec.encode(tiny_cover, "This message exceeds a 4x4 image capacity.")

    def test_decode_without_header_raises(self) -> None:
        with self.assertRaises(PayloadNotFoundError):
            self.codec.decode(self.cover)


class TestStegoLogRepository(unittest.TestCase):
    def test_record_and_aggregate_queries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            repo = StegoLogRepository(Path(tmp_dir) / "test_logs.db")
            repo.record_operation("encode", "sample.png", 42, 1500, 3.5)
            repo.record_operation("decode", "sample_encoded.png", 42, 1500, 2.5)

            logs = repo.recent_logs()
            stats = repo.summary_stats()

            self.assertEqual(len(logs), 2)
            self.assertEqual(stats["total_operations"], 2)
            self.assertEqual(stats["encode_count"], 1)
            self.assertEqual(stats["decode_count"], 1)
            self.assertEqual(stats["total_bytes_processed"], 84)


if __name__ == "__main__":
    unittest.main()

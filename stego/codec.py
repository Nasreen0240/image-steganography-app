"""LSB image steganography codec implemented with OOP, generators, decorators, and NumPy."""

from __future__ import annotations

import functools
import hashlib
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator
from typing import TypeVar

import numpy as np

T = TypeVar("T")


class SteganographyError(Exception):
    """Base exception for steganography encoding and decoding errors."""


class CapacityError(SteganographyError):
    """Raised when the cover image cannot hold the requested payload."""


class PayloadNotFoundError(SteganographyError):
    """Raised when no valid hidden payload header is found or decoding fails."""


def timed_operation(func: Callable[..., T]) -> Callable[..., tuple[T, float]]:
    """Measure execution duration in milliseconds and return (result, duration_ms)."""

    @functools.wraps(func)
    def wrapper(*args: object, **kwargs: object) -> tuple[T, float]:
        start = time.perf_counter()
        result = func(*args, **kwargs)
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return result, elapsed_ms

    return wrapper


def _keystream_bytes(passphrase: str, length: int) -> Iterator[int]:
    """Yield deterministic keystream bytes derived from a passphrase via SHA-256."""
    counter = 0
    produced = 0
    secret = passphrase.encode("utf-8")
    while produced < length:
        digest = hashlib.sha256(secret + counter.to_bytes(4, "big")).digest()
        for byte in digest:
            if produced >= length:
                break
            yield byte
            produced += 1
        counter += 1


def _apply_passphrase(data: bytes, passphrase: str) -> bytes:
    """XOR-transform payload bytes when a non-empty passphrase is supplied."""
    if not passphrase:
        return data
    return bytes(b ^ k for b, k in zip(data, _keystream_bytes(passphrase, len(data))))


class BaseStegoCodec(ABC):
    """Abstract base class defining the steganography codec interface."""

    MAGIC_HEADER = b"STG1"
    HEADER_BYTES = 8  # 4-byte magic + 4-byte big-endian payload length

    @abstractmethod
    def capacity_bytes(self, image_array: np.ndarray) -> int:
        """Return the maximum payload size in bytes for the given image array."""

    @abstractmethod
    def encode(
        self, image_array: np.ndarray, message: str, passphrase: str = ""
    ) -> tuple[np.ndarray, float]:
        """Embed a UTF-8 message into an image array and return (stego_array, duration_ms)."""

    @abstractmethod
    def decode(self, image_array: np.ndarray, passphrase: str = "") -> tuple[str, float]:
        """Extract a hidden UTF-8 message from an image array and return (message, duration_ms)."""


class LSBImageCodec(BaseStegoCodec):
    """Least Significant Bit (LSB) steganography codec over RGB pixel channels."""

    @staticmethod
    def _validate_image(image_array: np.ndarray) -> np.ndarray:
        """Ensure the image is an 8-bit RGB or RGBA NumPy array."""
        if not isinstance(image_array, np.ndarray):
            raise SteganographyError("Image data must be a NumPy array.")
        if image_array.ndim != 3 or image_array.shape[2] not in (3, 4):
            raise SteganographyError("Image must have shape (height, width, 3) or (height, width, 4).")
        if image_array.dtype != np.uint8:
            return image_array.astype(np.uint8)
        return image_array

    def capacity_bytes(self, image_array: np.ndarray) -> int:
        """Return maximum usable UTF-8 message capacity in bytes across RGB channels."""
        arr = self._validate_image(image_array)
        total_rgb_channels = arr.shape[0] * arr.shape[1] * 3
        usable = (total_rgb_channels // 8) - self.HEADER_BYTES
        return max(0, usable)

    @timed_operation
    def encode(
        self, image_array: np.ndarray, message: str, passphrase: str = ""
    ) -> np.ndarray:
        """Embed UTF-8 message into the LSBs of the cover image's RGB channels."""
        if not message:
            raise SteganographyError("Message cannot be empty.")

        arr = self._validate_image(image_array)
        raw_payload = message.encode("utf-8")
        transformed = _apply_passphrase(raw_payload, passphrase)

        max_bytes = self.capacity_bytes(arr)
        if len(transformed) > max_bytes:
            raise CapacityError(
                f"Message requires {len(transformed)} bytes, but image capacity is {max_bytes} bytes."
            )

        packet = self.MAGIC_HEADER + len(transformed).to_bytes(4, "big") + transformed
        bits = np.unpackbits(np.frombuffer(packet, dtype=np.uint8))

        output = arr.copy()
        flat_rgb = output[:, :, :3].reshape(-1)
        flat_rgb[: bits.size] = (flat_rgb[: bits.size] & np.uint8(0xFE)) | bits
        return output

    @timed_operation
    def decode(self, image_array: np.ndarray, passphrase: str = "") -> str:
        """Extract hidden UTF-8 message from the LSBs of the stego image's RGB channels."""
        arr = self._validate_image(image_array)
        flat_rgb = arr[:, :, :3].reshape(-1)

        header_bits_len = self.HEADER_BYTES * 8
        if flat_rgb.size < header_bits_len:
            raise PayloadNotFoundError("Image is too small to contain a steganography header.")

        header_bits = (flat_rgb[:header_bits_len] & np.uint8(1)).astype(np.uint8)
        header_bytes = np.packbits(header_bits).tobytes()

        if header_bytes[:4] != self.MAGIC_HEADER:
            raise PayloadNotFoundError("No hidden steganography payload found in this image.")

        payload_len = int.from_bytes(header_bytes[4:8], "big")
        total_bits_needed = header_bits_len + (payload_len * 8)
        if payload_len <= 0 or total_bits_needed > flat_rgb.size:
            raise PayloadNotFoundError("Corrupted payload length in steganography header.")

        payload_bits = (flat_rgb[header_bits_len:total_bits_needed] & np.uint8(1)).astype(np.uint8)
        payload_bytes = np.packbits(payload_bits).tobytes()
        restored = _apply_passphrase(payload_bytes, passphrase)

        try:
            return restored.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PayloadNotFoundError(
                "Could not decode UTF-8 message. Verify the passphrase is correct."
            ) from exc

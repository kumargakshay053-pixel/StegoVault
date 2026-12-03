"""
pytest tests for stegovault.py

Covers:
  - hide / extract round-trip (ASCII and Unicode)
  - wrong password raises the generic error
  - image without hidden data raises the generic error
  - message too long raises ValueError
  - capacity_bytes returns a positive value for a valid image
"""
import io
import struct

import pytest
from PIL import Image

import stegovault as sv

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
_GENERIC_ERR = "Could not extract a message. Check the password and image."


def _make_image_buf(width: int = 200, height: int = 200) -> io.BytesIO:
    """Return a BytesIO holding a freshly generated RGB PNG image."""
    buf = io.BytesIO()
    Image.new("RGB", (width, height), color=(30, 60, 120)).save(buf, format="PNG")
    buf.seek(0)
    return buf


# ---------------------------------------------------------------------------
# Round-trip tests
# ---------------------------------------------------------------------------
class TestRoundTrip:
    def test_ascii_message(self):
        """Basic ASCII message hides and extracts correctly."""
        message  = "Hello, StegoVault!"
        password = "TestPass1"
        src = _make_image_buf()
        dst = io.BytesIO()

        sv.hide(src, dst, message, password)
        dst.seek(0)

        result = sv.extract(dst, password)
        assert result == message

    def test_unicode_message(self):
        """Unicode message (Hindi + emoji) survives the round-trip."""
        message  = "हिन्दी 🔐 secret"
        password = "Unicode9x"
        src = _make_image_buf()
        dst = io.BytesIO()

        sv.hide(src, dst, message, password)
        dst.seek(0)

        assert sv.extract(dst, password) == message

    def test_long_message_fills_image(self):
        """A message close to capacity still round-trips."""
        cap = sv.capacity_bytes(_make_image_buf(300, 300))
        # Use 90 % of capacity so we're safely under the limit
        message  = "X" * int(cap * 0.9)
        password = "LongMsg1"
        src = _make_image_buf(300, 300)
        dst = io.BytesIO()

        sv.hide(src, dst, message, password)
        dst.seek(0)

        assert sv.extract(dst, password) == message

    def test_deterministic_given_same_key(self):
        """Two hides with the same password produce different outputs (random
        salt/nonce), but both extract to the same message."""
        message  = "Determinism check"
        password = "DetPass9"
        dst1, dst2 = io.BytesIO(), io.BytesIO()

        sv.hide(_make_image_buf(), dst1, message, password)
        sv.hide(_make_image_buf(), dst2, message, password)

        dst1.seek(0); dst2.seek(0)
        # Both must extract correctly …
        assert sv.extract(dst1, password) == message
        assert sv.extract(dst2, password) == message
        # … and the raw bytes must differ (different salts/nonces)
        dst1.seek(0); dst2.seek(0)
        assert dst1.read() != dst2.read()


# ---------------------------------------------------------------------------
# Wrong password
# ---------------------------------------------------------------------------
class TestWrongPassword:
    def test_wrong_password_raises_generic_error(self):
        """extract() with the wrong password raises ValueError with the
        generic message (not 'wrong password' or any internal detail)."""
        dst = io.BytesIO()
        sv.hide(_make_image_buf(), dst, "secret", "CorrectPass1")
        dst.seek(0)

        with pytest.raises(ValueError, match=_GENERIC_ERR):
            sv.extract(dst, "WrongPass1")

    def test_error_message_does_not_leak_detail(self):
        """The exception text must not reveal internal implementation words
        like 'token', 'AES', 'nonce', 'GCM', or 'InvalidTag'."""
        dst = io.BytesIO()
        sv.hide(_make_image_buf(), dst, "secret", "CorrectPass1")
        dst.seek(0)

        with pytest.raises(ValueError) as exc_info:
            sv.extract(dst, "WrongPass99")

        msg = str(exc_info.value).lower()
        # "password" is acceptable in a user-facing hint; block only internals
        for forbidden in ("token", "aes", "nonce", "gcm", "invalidtag", "traceback"):
            assert forbidden not in msg, f"Error leaks internal detail: {forbidden!r}"


# ---------------------------------------------------------------------------
# Image without hidden data
# ---------------------------------------------------------------------------
class TestNoHiddenData:
    def test_clean_image_raises_generic_error(self):
        """extract() on an image that has never had data hidden in it must
        raise the same generic ValueError as a wrong-password attempt."""
        clean = _make_image_buf()

        with pytest.raises(ValueError, match=_GENERIC_ERR):
            sv.extract(clean, "AnyPass1")

    def test_error_is_indistinguishable_from_wrong_password(self):
        """The error message for 'no data' and 'wrong password' must be
        identical so an attacker cannot distinguish the two cases."""
        # Wrong password on a stego image
        dst = io.BytesIO()
        sv.hide(_make_image_buf(), dst, "msg", "CorrectPass1")
        dst.seek(0)
        with pytest.raises(ValueError) as wrong_pw_exc:
            sv.extract(dst, "WrongPass1")

        # Clean image
        with pytest.raises(ValueError) as no_data_exc:
            sv.extract(_make_image_buf(), "AnyPass1")

        assert str(wrong_pw_exc.value) == str(no_data_exc.value)


# ---------------------------------------------------------------------------
# Message too long
# ---------------------------------------------------------------------------
class TestMessageTooLong:
    def test_too_long_raises_value_error(self):
        """Hiding a message that exceeds the image capacity raises ValueError."""
        # A 10×10 image can store almost nothing; a 10 000-char message won't fit.
        tiny = _make_image_buf(10, 10)
        with pytest.raises(ValueError, match="too long"):
            sv.hide(tiny, io.BytesIO(), "A" * 10_000, "TestPass1")


# ---------------------------------------------------------------------------
# capacity_bytes
# ---------------------------------------------------------------------------
class TestCapacity:
    def test_capacity_positive(self):
        """capacity_bytes must return a positive integer for a valid image."""
        assert sv.capacity_bytes(_make_image_buf()) > 0

    def test_larger_image_has_more_capacity(self):
        """A 400×400 image must have more capacity than a 100×100 image."""
        small = sv.capacity_bytes(_make_image_buf(100, 100))
        large = sv.capacity_bytes(_make_image_buf(400, 400))
        assert large > small

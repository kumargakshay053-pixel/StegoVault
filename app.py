"""StegoVault Web - Flask backend. Run: python app.py  ->  http://127.0.0.1:5000"""
import io
import logging
import os

from flask import Flask, jsonify, render_template, request, send_file
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_talisman import Talisman
from PIL import Image

import stegovault as sv

# Prevent decompression-bomb attacks: refuse images whose uncompressed pixel
# count exceeds 25 million (≈ 5000×5000 at 1 byte/channel before RGB expand).
# Pillow raises DecompressionBombError / DecompressionBombWarning above this.
Image.MAX_IMAGE_PIXELS = 25_000_000

_ALLOWED_FORMATS = {"PNG", "JPEG", "BMP"}

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB upload limit

logger = logging.getLogger(__name__)

# ------------------------------------------------------------------
# Security headers via Flask-Talisman
# ------------------------------------------------------------------
# force_https: off by default for local dev; set FORCE_HTTPS=1 in production.
_force_https = os.environ.get("FORCE_HTTPS", "0") == "1"

# Content-Security-Policy
# The template uses only:
#   • an inline <style> block        → style-src 'unsafe-inline'
#   • an inline <script> block       → script-src 'unsafe-inline'
#   • URL.createObjectURL() blobs    → img-src blob:
#   • fetch() to same-origin APIs    → connect-src 'self'
# No external fonts, CDN scripts, iframes, or form targets are used.
_csp = {
    "default-src": "'self'",
    "style-src":   "'self' 'unsafe-inline'",
    "script-src":  "'self' 'unsafe-inline'",
    "img-src":     "'self' blob: data:",
    "connect-src": "'self'",
    "object-src":  "'none'",
    "base-uri":    "'self'",
    "form-action": "'self'",
}

Talisman(
    app,
    force_https=_force_https,
    strict_transport_security=_force_https,     # HSTS only meaningful over HTTPS
    content_security_policy=_csp,
    frame_options="DENY",                       # X-Frame-Options: DENY
    x_content_type_options=True,                # X-Content-Type-Options: nosniff
    referrer_policy="strict-origin-when-cross-origin",
    session_cookie_secure=_force_https,
)

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[],
    storage_uri="memory://",
)


@app.errorhandler(429)
def rate_limited(_):
    return jsonify(error="Too many attempts. Please wait and try again."), 429


def _validate_password(password: str):
    """Raise ValueError if password fails strength requirements."""
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters.")
    if not any(c.isalpha() for c in password):
        raise ValueError("Password must contain at least one letter.")
    if not any(c.isdigit() for c in password):
        raise ValueError("Password must contain at least one number.")


def _image_from_request() -> io.BytesIO:
    """
    Read the uploaded file, verify it is a real PNG/JPEG/BMP image using
    Pillow (not the filename extension), and return a BytesIO ready for use.

    Raises ValueError with a safe, user-visible message on any bad input.
    All other exceptions propagate to the route handler which logs them and
    returns a generic error to the client.
    """
    f = request.files.get("image")
    if not f or not f.filename:
        raise ValueError("Please choose an image first.")

    data = f.read()
    buf  = io.BytesIO(data)
    try:
        # Image.open() is lazy; call verify() to actually parse the header.
        # We re-open afterwards because verify() leaves the file unusable.
        probe = Image.open(io.BytesIO(data))
        probe.verify()                          # raises on corrupt / non-image data
        fmt = probe.format                      # detected by Pillow, not the filename
    except Exception:
        raise ValueError("Uploaded file is not a valid PNG, JPEG or BMP image.")

    if fmt not in _ALLOWED_FORMATS:
        raise ValueError(
            f"Unsupported image format '{fmt}'. Please upload a PNG, JPEG or BMP."
        )

    buf.seek(0)
    return buf


@app.errorhandler(413)
def too_big(_):
    return jsonify(error="Image is too large (max 16 MB)."), 413


@app.route("/")
def index():
    return render_template("index.html")


def _safe_error(ex: Exception) -> tuple:
    """
    Convert an exception into a (json_response, status) tuple.

    - ValueError whose message we authored is passed through as-is (it is
      already safe and user-readable).
    - Every other exception is logged server-side; the client receives only a
      generic message so internal details are never leaked.
    """
    if isinstance(ex, ValueError):
        return jsonify(error=str(ex)), 400
    logger.exception("Unhandled error in request handler")
    return jsonify(error="An unexpected error occurred. Please try again."), 500


@app.post("/api/capacity")
def capacity():
    try:
        return jsonify(bytes=max(sv.capacity_bytes(_image_from_request()) - 60, 0))
    except Exception as ex:
        return _safe_error(ex)


@app.post("/api/hide")
@limiter.limit("20 per minute")
def hide():
    try:
        message = request.form.get("message", "")
        password = request.form.get("password", "")
        if not message or not password:
            raise ValueError("Message and password are both required.")
        _validate_password(password)
        out = io.BytesIO()
        sv.hide(_image_from_request(), out, message, password)
        out.seek(0)
        return send_file(out, mimetype="image/png", as_attachment=True,
                         download_name="stegovault_output.png")
    except Exception as ex:
        return _safe_error(ex)


@app.post("/api/extract")
@limiter.limit("5 per minute")
def extract():
    try:
        password = request.form.get("password", "")
        if not password:
            raise ValueError("Password is required.")
        return jsonify(message=sv.extract(_image_from_request(), password))
    except Exception as ex:
        return _safe_error(ex)


if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5000)), debug=False)

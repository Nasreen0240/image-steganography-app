"""Flask web application for LSB Image Steganography."""

from __future__ import annotations

import io
import os
from pathlib import Path

import numpy as np
from flask import Flask, render_template, request, send_file
from PIL import Image, UnidentifiedImageError
from werkzeug.utils import secure_filename

from stego.codec import LSBImageCodec, SteganographyError
from stego.database import StegoLogRepository

ALLOWED_EXTENSIONS = {".png", ".bmp"}


def _load_image_array(file_bytes: bytes, filename: str) -> np.ndarray:
    """Validate uploaded image format and convert it to an RGB/RGBA NumPy array."""
    suffix = Path(filename).suffix.lower()
    if suffix not in ALLOWED_EXTENSIONS:
        raise SteganographyError("Only lossless PNG or BMP images are supported.")

    try:
        with Image.open(io.BytesIO(file_bytes)) as img:
            mode = "RGBA" if "A" in img.getbands() else "RGB"
            converted = img.convert(mode)
            return np.asarray(converted, dtype=np.uint8)
    except UnidentifiedImageError as exc:
        raise SteganographyError("Uploaded file is not a valid image.") from exc


def create_app(db_path: str | Path | None = None) -> Flask:
    """Create and configure the Flask steganography application."""
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB upload cap

    resolved_db = db_path or os.environ.get("STEGO_DB_PATH", "stego_history.db")
    repo = StegoLogRepository(resolved_db)
    codec = LSBImageCodec()

    def render_home(**context: object) -> str:
        return render_template(
            "index.html",
            logs=repo.recent_logs(limit=10),
            stats=repo.summary_stats(),
            **context,
        )

    @app.get("/")
    def index() -> str:
        return render_home()

    @app.post("/encode")
    def encode_route():
        upload = request.files.get("image")
        message = request.form.get("message", "")
        passphrase = request.form.get("passphrase", "")

        if upload is None or not upload.filename:
            return render_home(error_message="Please select a PNG or BMP cover image."), 400

        safe_name = secure_filename(upload.filename) or "image.png"
        try:
            image_array = _load_image_array(upload.read(), safe_name)
            capacity = codec.capacity_bytes(image_array)
            stego_array, duration_ms = codec.encode(image_array, message, passphrase)
            repo.record_operation(
                operation="encode",
                filename=safe_name,
                message_bytes=len(message.encode("utf-8")),
                capacity_bytes=capacity,
                duration_ms=duration_ms,
            )
        except SteganographyError as exc:
            return render_home(error_message=str(exc)), 400

        out_buffer = io.BytesIO()
        Image.fromarray(stego_array).save(out_buffer, format="PNG")
        out_buffer.seek(0)
        stem = Path(safe_name).stem
        return send_file(
            out_buffer,
            mimetype="image/png",
            as_attachment=True,
            download_name=f"{stem}_encoded.png",
        )

    @app.post("/decode")
    def decode_route():
        upload = request.files.get("image")
        passphrase = request.form.get("passphrase", "")

        if upload is None or not upload.filename:
            return render_home(error_message="Please select an encoded PNG or BMP image."), 400

        safe_name = secure_filename(upload.filename) or "image.png"
        try:
            image_array = _load_image_array(upload.read(), safe_name)
            capacity = codec.capacity_bytes(image_array)
            decoded_text, duration_ms = codec.decode(image_array, passphrase)
            repo.record_operation(
                operation="decode",
                filename=safe_name,
                message_bytes=len(decoded_text.encode("utf-8")),
                capacity_bytes=capacity,
                duration_ms=duration_ms,
            )
        except SteganographyError as exc:
            return render_home(error_message=str(exc)), 400

        return render_home(
            decoded_message=decoded_text,
            success_message=f"Decoded {len(decoded_text.encode('utf-8'))} bytes in {duration_ms} ms.",
        )

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=True)

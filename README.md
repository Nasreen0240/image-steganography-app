# Image Steganography Web App & CLI

A modular **Least Significant Bit (LSB)** image steganography web application and Python toolkit for embedding and extracting UTF-8 messages inside lossless PNG images.

> **Project Note:** Newly built Python/Flask implementation demonstrating Object-Oriented Programming, NumPy pixel-array bit manipulation, Flask + Jinja templating, and SQLite relational logging.

---

## Features

- **Lossless LSB Steganography:** Embeds a magic header (`STG1`), 32-bit payload length, and UTF-8 message bits into the least significant bits of RGB channels using **NumPy**.
- **Optional Passphrase Protection:** Derives a SHA-256 keystream via a Python generator to obfuscate payload bytes before embedding.
- **Flask + Jinja Web UI:** Upload a PNG/BMP image to encode a secret message and download the resulting lossless PNG, or upload an encoded PNG to extract its hidden text.
- **SQLite Audit History & Analytics:** Normalized two-table schema (`operation_types` and `stego_logs`) using primary keys, foreign keys, `JOIN` queries, and aggregate functions (`COUNT`, `AVG`, `SUM`).
- **Pythonic Architecture:** Demonstrates abstract base classes, method overriding, custom exceptions, `@timed_operation` decorator, and generator-based keystream byte production.

---

## Tech Stack

- **Backend:** Python, Flask, Jinja
- **Image & Array Processing:** NumPy, Pillow (image I/O)
- **Database:** SQLite
- **Frontend:** HTML, CSS

---

## Project Structure

```text
image-steganography-app/
├── app.py                  # Flask application routes
├── stego/
│   ├── __init__.py
│   ├── codec.py            # OOP BaseStegoCodec & LSBImageCodec (NumPy)
│   └── database.py         # SQLite schema, joins, and aggregate stats
├── templates/
│   └── index.html          # Jinja web interface
├── static/
│   └── styles.css          # Responsive styling
├── tests/
│   └── test_codec.py       # Unit tests for codec & SQLite repository
├── requirements.txt
└── README.md
```

---

## Local Setup & Usage

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate

pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

### Running Tests

```bash
python -m unittest discover -s tests -v
```

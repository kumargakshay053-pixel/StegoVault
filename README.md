# StegoVault Web

Password-protected image steganography as a website. A secret message is
encrypted with **AES-256-GCM** (key derived with **scrypt**) and hidden in the
least significant bits of an image's pixels at **pseudo-random positions**
derived from the password, so the modified pixels are indistinguishable from
noise without the key.

## Run

```bash
pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000>

## Files

| File | Purpose |
|---|---|
| `app.py` | Flask server and API (`/api/hide`, `/api/extract`, `/api/capacity`) |
| `stegovault.py` | Core hide/extract/encryption logic; also works as a CLI |
| `templates/index.html` | Single-page UI (dark theme, no external dependencies) |
| `tests/test_stegovault.py` | pytest test suite |
| `requirements.txt` | Pinned dependency versions |
| `Procfile` | Deployment start command (`gunicorn app:app`) |

## Security Features

### 1 · AES-256-GCM authenticated encryption
Messages are encrypted with AES-256-GCM before being hidden. GCM is an
*authenticated* encryption mode — any tampering with the ciphertext causes
decryption to fail. The 256-bit key is unique per message.

### 2 · scrypt key derivation (memory-hard)
The encryption key is derived from the password using **scrypt**
(N=2¹⁷, r=8, p=1), which requires ≈128 MB RAM per guess. This makes
GPU/ASIC brute-force attacks orders of magnitude more expensive than the
previous PBKDF2 scheme.

### 3 · Pseudo-random pixel order (key-seeded shuffle)
Instead of writing bits sequentially from pixel 0, all pixel-channel
positions are shuffled using a Fisher-Yates shuffle seeded with
`HMAC-SHA256(key, salt)`. The hiding positions are secret — an attacker
without the password cannot locate which pixels were modified, and standard
LSB steganalysis tools (e.g. StegExpose) cannot detect the message.

### 4 · No plaintext markers or lengths in the image
The old format stored a readable `SVLT` magic marker and a plaintext length
field. The new format stores:
- a 16-byte random **scrypt salt** (looks like noise) at sequential positions
- the ciphertext byte-count and ciphertext at **shuffled** positions (opaque
  without the key)

The message length is stored *inside* the GCM ciphertext, never in plaintext.

### 5 · Generic error message for all extraction failures
Both "wrong password" and "image without hidden data" raise the same error:
> *Could not extract a message. Check the password and image.*

This prevents an attacker from learning whether a given image carries a
message.

### 6 · Password strength validation
`/api/hide` enforces a minimum-8-character password that must contain at
least one letter and one number. The UI shows a live **Weak / Medium / Strong**
indicator as the user types.

### 7 · Rate limiting (Flask-Limiter)
- `/api/hide` — 20 requests per minute per IP
- `/api/extract` — 5 requests per minute per IP

Limits exceeded return HTTP 429 with a JSON error message.

### 8 · Upload validation and decompression-bomb protection
Uploaded files are verified with Pillow (not by filename extension). Only
real PNG, JPEG, and BMP images are accepted. `Image.MAX_IMAGE_PIXELS` is
capped at 25 million pixels to prevent decompression-bomb attacks.

### 9 · Security headers (Flask-Talisman)
Every response includes:

| Header | Value |
|---|---|
| `Content-Security-Policy` | Restricts all sources to `'self'`; allows only the page's own inline `<style>` and `<script>` |
| `X-Frame-Options` | `DENY` |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |

### 10 · Localhost-only server by default
`app.py` binds to `127.0.0.1` by default (not `0.0.0.0`). Override with:
```bash
HOST=0.0.0.0 python app.py
```
HTTPS redirect (`force_https`) is off locally; enable it for production:
```bash
FORCE_HTTPS=1 gunicorn app:app
```

### 11 · No raw exception text to clients
Only `ValueError` messages authored by the application are returned to the
client. All other exceptions are logged server-side; the client receives only
*"An unexpected error occurred. Please try again."*

---

## Limitations

- **PNG output only.** The image must be saved and shared as PNG. Any lossy
  re-encoding (JPEG, WebP) destroys the hidden LSBs and makes extraction
  impossible.

- **JPG/WhatsApp/Messenger compression destroys data.** If the output PNG is
  sent through a messaging app that re-compresses images (WhatsApp, Messenger,
  Telegram compressed mode, most social networks), the hidden data is
  permanently lost. Use file-sharing services that preserve the original bytes
  (e.g. cloud drives, email attachments).

- **The server processes the message.** Encryption and hiding happen on the
  server, not in the browser. The plaintext message and password are
  transmitted over the network to the Flask process. For local use this is
  fine (`127.0.0.1`); for a public deployment ensure HTTPS is enforced
  (`FORCE_HTTPS=1`) and trust the server operator.

- **Capacity scales with image size.** A 200×200 image holds about 14 000
  characters. Very short messages may require a larger cover image. The UI
  displays the available capacity after an image is selected.

- **Pseudo-random spread is seeded with HMAC, not a CSPRNG.** The pixel
  shuffle uses Python's `random.Random` (Mersenne Twister) seeded with an
  HMAC-SHA256 value. This provides statistical unpredictability but is not
  cryptographically secure for position selection. A future version could use
  `secrets`-based selection for stronger guarantees.

---

## Running the tests

```bash
python -m pytest tests/ -v
```

## Security audit

Install `pip-audit` and scan all installed packages for known CVEs:

```bash
pip install pip-audit
pip-audit -r requirements.txt
```

`pip-audit` queries the [OSV](https://osv.dev) database and reports any
package version with a published vulnerability. Run it again after
`pip install --upgrade -r requirements.txt` to verify upgrades resolve
findings.

## Deploy (IBM Cloud / any host)

The `Procfile` starts the app with gunicorn:

```
web: gunicorn app:app
```

Set `FORCE_HTTPS=1` as an environment variable on the host so that all HTTP
traffic is redirected to HTTPS and HSTS is activated.

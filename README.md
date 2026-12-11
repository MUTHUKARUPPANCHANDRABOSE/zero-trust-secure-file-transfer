# Adaptive Zero-Trust Secure File Transfer System

A beginner-friendly educational Flask application demonstrating:
- TLS/HTTPS transport encryption (local self-signed certificate for development)
- Password login plus TOTP multi-factor authentication
- Per-request authorization based on file owner, selected recipient, and admin role
- Adaptive access policy: confidential files require a fresh, file-specific MFA step-up
- SHA-256 integrity verification before a file is sent
- SQLite audit logging for successful and denied actions

## Important limitations

This is a **student prototype**, not production-ready security software. It does not encrypt files at rest, provide enterprise account recovery, implement rate limiting, or use a hardware-backed secret store. The local self-signed TLS certificate triggers a browser warning and is for testing only. For real deployment, use a trusted TLS certificate, secure cookie settings, CSRF protection, rate limiting, a production WSGI server, secret management, encrypted backups, and security review. Never expose the development server directly to the internet.

## 1. Requirements

- Python 3.10 or newer
- VS Code (recommended)
- An authenticator app that supports TOTP
- A modern browser

## 2. Install and run (Windows PowerShell)

Open PowerShell in this project folder:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If PowerShell blocks activation, use Command Prompt and run:
```bat
.venv\Scripts\activate.bat
```

## 3. Create a local TLS certificate

If OpenSSL is installed:
```powershell
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 365 -subj "/CN=localhost"
```

If OpenSSL is not installed, you can first run HTTP for local testing, but use HTTPS for demonstrating TLS. Do not use a self-signed certificate as a production certificate.

## 4. Start the app

Set a development secret key, then run:
```powershell
$env:SECRET_KEY = "replace-this-with-a-long-random-development-secret"
python app.py
```

Open `https://127.0.0.1:5000` if the certificate exists; otherwise the app prints that it is using HTTP for local setup. Your browser may show a certificate warning for the self-signed development certificate.

## 5. Demonstration steps

1. Register user Alice. Copy the displayed TOTP secret into an authenticator app, then enter the current six-digit code.
2. Log out and log back in with Alice's password and a current TOTP code.
3. Upload a small `.txt` or `.pdf` file as `public` or `internal`.
4. Register a second user Bob in a separate browser/private window.
5. Alice can upload a file and select Bob as recipient. Bob should be able to download it after login and MFA.
6. Upload a `confidential` file shared with Bob. When Bob downloads it, the app asks for a fresh TOTP code (step-up MFA).
7. Try downloading a file as a user who is not its owner, recipient, or an admin. The request should be denied.
8. Check the SHA-256 value displayed in the file listing. On download, the app recomputes the hash and blocks the download if the stored file does not match the saved hash.
9. Admin audit page is available only to a user whose role is `admin`. For a local classroom demo, role promotion should be done directly in SQLite by the project developer, never through a public registration form.

## 6. Promote a test account to admin (local demo only)

Stop the server, open a Python shell in the project folder:
```powershell
python
```
Then:
```python
import sqlite3
con = sqlite3.connect("app.db")
con.execute("UPDATE users SET role='admin' WHERE username=?", ("your_username",))
con.commit()
con.close()
exit()
```
Restart the server and log in again. Do not expose role changes to ordinary users.

## 7. Module mapping

| Module | Code location | Purpose |
|---|---|---|
| Registration and password hashing | `/register` in `app.py` | Stores password hashes, not plaintext passwords |
| MFA enrollment and login | `/enroll-mfa`, `/verify-mfa` | TOTP authenticator factor |
| TLS | `app.run(... ssl_context=...)` | Encrypts browser-server traffic during local HTTPS testing |
| File upload | `/upload` | Validates extension, applies size limit, calculates SHA-256 |
| Zero-trust access | `file_access_allowed()` and `/download/<id>` | Checks access on every file request |
| Adaptive policy | confidential-file branch in `/download/<id>` | Requires recent step-up MFA for sensitive files |
| Integrity | SHA-256 in upload and download | Compares file hash before sending |
| Audit | `audit()` and `/audit` | Records successful and denied security events |

## 8. What SHA-256 does

At upload, the program calculates:
`SHA256(file_bytes)` and stores the resulting hexadecimal digest in SQLite.
At download, it reads the stored file and calculates SHA-256 again. If the new digest differs from the saved digest, the application refuses to send the file. This detects unexpected changes after upload. SHA-256 is a hash, not encryption; TLS protects the transfer channel.

## 9. Suggested review explanation

“The uploader authenticates with a password and TOTP code. The file is sent over HTTPS, its SHA-256 digest is saved, and access is granted only to the owner, the selected recipient, or an administrator. For confidential files, the system requests a fresh MFA code. Before download, the server recomputes the digest and blocks the transfer if integrity verification fails. Security events are recorded in audit logs.”

## 10. Before presenting

- Use only sample files and test accounts.
- Do not upload personal or confidential information.
- Show the browser using `https://` for the TLS demonstration.
- Explain that the certificate is self-signed and used only for local testing.
- Describe the prototype's limitations honestly; do not claim it is production-ready.

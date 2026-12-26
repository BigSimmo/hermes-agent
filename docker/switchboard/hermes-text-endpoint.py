"""Loopback-only HTTP endpoint for hermes-cloud's text-only answer (standard library only).

POST /answer with up to 4 KB of UTF-8 text. It answers only while the root-owned kill-switch file
/etc/hermes-text/enabled exists (checked before and after each answer),
and only when the request carries a valid Cloudflare Access JWT (RS256) whose audience, issuer
and service-token client ID match the configuration. One answer runs at a time.
Status: 200 answered, 403 not allowed, 404 wrong path, 413 too large, 429 busy or limited,
503 switched off or not configured, 502 failed.

Config (environment, set in the s6 service): ACCESS_TEAM_DOMAIN (for example
josh.cloudflareaccess.com), ACCESS_AUD (the Access application's AUD tag), ACCESS_CLIENT_ID
(the service token's client ID, not its secret). Missing config fails closed with 503.
"""

import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
PORT = 8765
MAX_BODY = 4096
ANSWER_TIMEOUT = 60
# Root-owned, so the hermes user (and its agent) can't switch the endpoint on or change its code.
ENABLED_FILE = Path("/etc/hermes-text/enabled")
HERMES_HOME = "/opt/data"
PYTHON = "/opt/hermes/.venv/bin/python"
ANSWER_SCRIPT = str(Path(__file__).with_name("hermes-cloud-answer.py"))
CLOCK_SKEW = 60
CERT_TTL = 600
# SHA-256 DigestInfo prefix for RSASSA-PKCS1-v1_5 (RFC 8017 section 9.2).
SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def b64url(data):
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def rsa_verify(n, e, message, signature):
    k = (n.bit_length() + 7) // 8
    s = int.from_bytes(signature, "big")
    if len(signature) != k or s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    digest = SHA256_PREFIX + hashlib.sha256(message).digest()
    expected = b"\x00\x01" + b"\xff" * (k - len(digest) - 3) + b"\x00" + digest
    return len(expected) == k and em == expected


class Keys:
    """Access signing keys, refetched at most every CERT_TTL seconds."""

    def __init__(self, team_domain, fetch=None, now=time.time):
        self.url = f"https://{team_domain}/cdn-cgi/access/certs"
        self.fetch = fetch or self._fetch
        self.now = now
        self.keys = {}
        self.at = None
        self.lock = threading.Lock()

    def _fetch(self, url):
        with urllib.request.urlopen(url, timeout=10) as response:
            return json.load(response)

    def get(self, kid):
        # One fetch at a time, and at most one attempt every 30 s, even when a fetch fails.
        with self.lock:
            stale = self.at is None or self.now() - self.at > CERT_TTL
            if stale or (kid not in self.keys and self.now() - self.at >= 30):
                self.at = self.now()
                try:
                    data = self.fetch(self.url)
                    self.keys = {
                        k["kid"]: (int.from_bytes(b64url(k["n"]), "big"), int.from_bytes(b64url(k["e"]), "big"))
                        for k in data.get("keys", [])
                        if k.get("kty") == "RSA" and isinstance(k.get("kid"), str)
                    }
                except Exception:
                    if stale:
                        self.keys = {}
        return self.keys.get(kid)


def check_jwt(token, keys, team_domain, aud, client_id, now=time.time):
    try:
        head_b64, body_b64, sig_b64 = token.split(".")
        head = json.loads(b64url(head_b64))
        claims = json.loads(b64url(body_b64))
        if head.get("alg") != "RS256":
            return False
        key = keys.get(head.get("kid"))
        if not key or not rsa_verify(key[0], key[1], f"{head_b64}.{body_b64}".encode(), b64url(sig_b64)):
            return False
        t = now()
        audiences = claims.get("aud")
        audiences = audiences if isinstance(audiences, list) else [audiences]
        return (
            aud in audiences
            and claims.get("iss") == f"https://{team_domain}"
            and isinstance(claims.get("exp"), (int, float)) and claims["exp"] > t - CLOCK_SKEW
            and claims.get("nbf", 0) <= t + CLOCK_SKEW
            and claims.get("common_name") == client_id
        )
    except Exception:
        return False


def run_answer(text, python=PYTHON, script=ANSWER_SCRIPT, timeout=ANSWER_TIMEOUT):
    try:
        done = subprocess.run(
            [python, "-I", "-B", "-X", "utf8", script], input=text.encode(), capture_output=True,
            check=False, timeout=timeout, cwd="/", env={"PATH": "/usr/bin:/bin", "HOME": HERMES_HOME, "HERMES_HOME": HERMES_HOME},
        )
    except subprocess.TimeoutExpired:
        return 502, None
    if done.returncode == 75:
        return 429, None
    if done.returncode != 0:
        return 502, None
    try:
        result = json.loads(done.stdout.decode())
    except ValueError:
        return 502, None
    if set(result) != {"text", "tools"} or result["tools"] != [] or not isinstance(result["text"], str):
        return 502, None
    return 200, result


def make_handler(config, keys, answer=run_answer, enabled=lambda: ENABLED_FILE.is_file()):
    busy = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        server_version = "hermes-text"
        timeout = 10  # a slow or idle client can't hold a connection open
        sys_version = ""

        def log_message(self, *args):  # no request logging: bodies and headers stay out of logs
            pass

        def reply(self, status, body=None):
            data = json.dumps(body).encode() if body is not None else b""
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self.reply(404)

        def do_POST(self):
            if self.path != "/answer":
                return self.reply(404)
            if not enabled() or not all(config.get(k) for k in ("team_domain", "aud", "client_id")):
                return self.reply(503)
            token = self.headers.get("Cf-Access-Jwt-Assertion", "")
            if not check_jwt(token, keys, config["team_domain"], config["aud"], config["client_id"]):
                return self.reply(403)
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self.reply(411)
            if length <= 0 or length > MAX_BODY:
                return self.reply(413)
            try:
                text = self.rfile.read(length).decode("utf-8")
            except UnicodeDecodeError:
                return self.reply(400)
            if not text.strip():
                return self.reply(400)
            if not busy.acquire(blocking=False):
                return self.reply(429)
            try:
                if not enabled():
                    return self.reply(503)
                status, result = answer(text)
                if not enabled():
                    status, result = 503, None
            finally:
                busy.release()
            self.reply(status, result)

    return Handler


def main():
    config = {
        "team_domain": os.environ.get("ACCESS_TEAM_DOMAIN", ""),
        "aud": os.environ.get("ACCESS_AUD", ""),
        "client_id": os.environ.get("ACCESS_CLIENT_ID", ""),
    }
    keys = Keys(config["team_domain"]) if config["team_domain"] else Keys("invalid.invalid", fetch=lambda url: {})
    ThreadingHTTPServer((HOST, PORT), make_handler(config, keys)).serve_forever()


if __name__ == "__main__":
    sys.exit(main())

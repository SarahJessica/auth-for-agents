"""Shared helpers for the auth-for-agents notebooks.

Nothing in here is specific to one topic: settings, a tiny web server for the
callback page, printing requests neatly, and decoding JWTs.
"""

import base64
import functools
import http.server
import json
import os
import socketserver
import threading
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path

from dotenv import find_dotenv, load_dotenv

# ---------------------------------------------------------------------------
# Settings (the client secret comes from the .env file at the repo root)
# ---------------------------------------------------------------------------
load_dotenv(find_dotenv(usecwd=True))

KEYCLOAK = "http://localhost:8080/realms/demo/protocol/openid-connect"
CLIENT_ID = "demo-web-app"
CLIENT_SECRET = os.environ.get("KEYCLOAK_CLIENT_SECRET", "")
REDIRECT_URI = "http://localhost:3000/"

WEB_DIR = Path(__file__).parent / "web"


def check_setup():
    """Check the secret is loaded and Keycloak is running."""
    if not CLIENT_SECRET:
        print("No client secret found. Copy .env.example to .env and paste in the secret.")
        return
    try:
        urllib.request.urlopen("http://localhost:8080/realms/demo", timeout=5)
        print("Keycloak is running and the client secret is loaded.")
    except Exception:
        print("Keycloak isn't answering. Start the container in Docker Desktop, "
              "wait 20 seconds, and run this again.")


# ---------------------------------------------------------------------------
# The callback page: a tiny web server on localhost:3000
# It only SHOWS the page. It does not pass the code to the notebook.
# ---------------------------------------------------------------------------
_server = None


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def start_callback_page():
    """Serve the friendly 'Alice is signed in' page on localhost:3000."""
    global _server
    if _server is not None:
        print("Callback page already running on http://localhost:3000/")
        return
    http.server.ThreadingHTTPServer.allow_reuse_address = True
    handler = functools.partial(_QuietHandler, directory=str(WEB_DIR))
    _server = http.server.ThreadingHTTPServer(("localhost", 3000), handler)
    threading.Thread(target=_server.serve_forever, daemon=True).start()
    print("Callback page running on http://localhost:3000/")


# ---------------------------------------------------------------------------
# Browser
# ---------------------------------------------------------------------------
def open_in_chrome(url):
    try:
        webbrowser.get('open -a "Google Chrome" %s').open(url)
    except Exception:
        webbrowser.open(url)


# ---------------------------------------------------------------------------
# Printing
# ---------------------------------------------------------------------------
def line():
    print("-" * 64)


def show_auth_request(params):
    """Print the authorization request one parameter per line."""
    line()
    print("GET /realms/demo/protocol/openid-connect/auth")
    print("Host: localhost:8080")
    print()
    for k, v in params.items():
        print(f"  {k:<22} {v}")
    line()


def show_response(status, data):
    line()
    print("HTTP status:", status)
    print(json.dumps(data, indent=2))
    line()


# ---------------------------------------------------------------------------
# Token request (RFC 6749 4.1.3, RFC 7636 4.5)
# ---------------------------------------------------------------------------
def basic_auth_header():
    raw = f"{CLIENT_ID}:{CLIENT_SECRET}".encode()
    return "Basic " + base64.b64encode(raw).decode()


def token_request(code, verifier=None):
    """Print the full token request, send it, and return (status, response)."""
    body = {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT_URI}
    if verifier:
        body["code_verifier"] = verifier

    line()
    print("POST /realms/demo/protocol/openid-connect/token")
    print("Host: localhost:8080")
    print("Content-Type: application/x-www-form-urlencoded")
    print("Authorization: Basic <base64 of client_id:client_secret>")
    print()
    for k in ["grant_type", "code", "redirect_uri"]:
        print(f"  {k:<14} {body[k]}")
    print(f"  {'code_verifier':<14} {verifier if verifier else '(missing)'}")
    line()

    req = urllib.request.Request(
        f"{KEYCLOAK}/token",
        data=urllib.parse.urlencode(body).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 "Authorization": basic_auth_header()},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


# ---------------------------------------------------------------------------
# JWTs
# ---------------------------------------------------------------------------
def decode_jwt_payload(token):
    """Read a JWT's claims. This does NOT check the signature."""
    payload = token.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))

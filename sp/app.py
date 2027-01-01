import base64
import logging
import secrets
import threading
import time
import xml.etree.ElementTree as ET

from flask import Flask, Response, abort, redirect, render_template_string, request, session
from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT
from saml2.client import Saml2Client
from saml2.metadata import entity_descriptor
from saml2.xmldsig import DIGEST_SHA256, SIG_RSA_SHA256

import saml_config

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("sp")

app = Flask(__name__)
# SameSite=Lax works because sp.example.com and idp.example.com are the same "site".
app.config.update(SECRET_KEY=secrets.token_bytes(32), SESSION_COOKIE_NAME="sp_session",
                  SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Lax")
client = Saml2Client(config=saml_config.load())

SERVICES = {"service1": "Service A", "service2": "Service B"}
# AuthnRequest ID -> (service, browser token, expiry). One-time use, so replays fail.
pending = {}
lock = threading.Lock()

PAGE = """<!doctype html><title>{{ title }}</title>
<h1>{{ title }}</h1>
<p>Authenticated user: <b>{{ user.name_id }}</b></p>
<table border="1" cellpadding="6"><tr><th>Attribute</th><th>Value</th></tr>
{% for k, v in user.attributes.items() %}<tr><td>{{ k }}</td><td>{{ v|join(', ') }}</td></tr>{% endfor %}
</table>
<p>Assertion ID: <code>{{ user.assertion_id }}</code></p>
<p><a href="/service1">Service A</a> | <a href="/service2">Service B</a> | <a href="/logout">Log out of SP</a></p>"""


@app.after_request
def headers(resp):
    resp.headers["Strict-Transport-Security"] = "max-age=300"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def start_login(service):
    """SP-initiated SSO: signed AuthnRequest over HTTP-Redirect."""
    browser = session.setdefault("browser", secrets.token_urlsafe(16))
    req_id, info = client.prepare_for_authenticate(
        entityid=saml_config.IDP_ID, relay_state=service,
        binding=BINDING_HTTP_REDIRECT, response_binding=BINDING_HTTP_POST,
        sign=True, sigalg=SIG_RSA_SHA256, digest_alg=DIGEST_SHA256)
    with lock:
        now = time.time()
        for k in [k for k, v in pending.items() if v[2] < now]:
            del pending[k]
        pending[req_id] = (service, browser, now + 300)
    log.info("Sending signed AuthnRequest %s for %s", req_id, service)
    return redirect(dict(info["headers"])["Location"], code=302)


@app.get("/")
def index():
    return '<h1>Service Provider</h1><a href="/service1">Service A</a> | <a href="/service2">Service B</a>'


@app.get("/<any(service1, service2):service>")
def protected(service):
    # Each service keeps its own session, so opening the second one makes a new
    # SAML round trip that the IdP answers without asking for a password.
    user = session.get(service)
    if not user or user["expires"] < time.time():
        return start_login(service)
    return render_template_string(PAGE, title=SERVICES[service], user=user)


@app.post("/acs")
def acs():
    raw = request.form.get("SAMLResponse")
    if not raw:
        abort(400, "No SAMLResponse")
    try:
        root = ET.fromstring(base64.b64decode(raw))
        ns = {"saml": "urn:oasis:names:tc:SAML:2.0:assertion"}
        if root.find("saml:Assertion", ns) is not None or len(root.findall("saml:EncryptedAssertion", ns)) != 1:
            raise ValueError("Exactly one encrypted (and no plaintext) assertion required")
        if root.get("Destination") != saml_config.ACS_URL:
            raise ValueError("Wrong Destination")
        with lock:
            outstanding = {k: v[0] for k, v in pending.items()
                           if v[1] == session.get("browser") and v[2] > time.time()}
        # Decrypts, then checks signatures (IdP metadata cert), InResponseTo,
        # audience and NotBefore / NotOnOrAfter.
        authn = client.parse_authn_request_response(raw, BINDING_HTTP_POST, outstanding)
        if authn is None:
            raise ValueError("Response could not be validated")
        if authn.issuer() != saml_config.IDP_ID or authn.assertion.issuer.text != saml_config.IDP_ID:
            raise ValueError("Unexpected issuer")
        with lock:
            entry = pending.pop(authn.in_response_to, None)
        if entry is None or entry[1] != session.get("browser"):
            raise ValueError("Unknown or already used request ID")
    except Exception as exc:
        log.warning("Rejected SAML Response: %r", exc)
        abort(403, "SAML Response rejected")

    service = entry[0]  # from our own store, not from RelayState
    session[service] = {
        "name_id": authn.name_id.text,
        "attributes": authn.ava,
        "assertion_id": authn.assertion.id,
        "expires": time.time() + 900,
    }
    log.info("Accepted assertion %s for %s -> %s", authn.assertion.id, authn.name_id.text, service)
    return redirect(f"/{service}", code=303)


@app.get("/logout")
def logout():
    session.clear()
    return ('Logged out of the SP. <a href="/service1">Sign in again</a> | '
            '<a href="https://idp.example.com/logout">Also log out of the IdP</a>')


@app.get("/metadata")
def metadata():
    return Response(str(entity_descriptor(saml_config.load(with_partner=False))),
                    mimetype="application/samlmetadata+xml")

import base64
import json
import logging
import secrets
import time

from flask import Flask, Response, abort, redirect, render_template_string, request, session
from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT
from saml2.authn_context import PASSWORDPROTECTEDTRANSPORT
from saml2.metadata import entity_descriptor
from saml2.saml import NAMEID_FORMAT_UNSPECIFIED, NameID
from saml2.server import Server
from saml2.sigver import get_pem_wrapped_unwrapped, make_temp, pre_encryption_part
from saml2.xmldsig import DIGEST_SHA256, SIG_RSA_SHA256
from werkzeug.security import check_password_hash

import saml_config

AES256_GCM = "http://www.w3.org/2009/xmlenc11#aes256-gcm"


class AesServer(Server):
    """pysaml2 encrypts with 3DES by default; use AES-256-GCM instead.
    The certificate still comes from the SP's metadata (use="encryption")."""

    def _encrypt_assertion(self, encrypt_cert, sp_entity_id, response, node_xpath=None):
        certs = self.metadata.certs(sp_entity_id, "any", "encryption")
        if not certs:
            raise ValueError("SP metadata has no encryption certificate")
        name, cert = certs[0]
        wrapped, unwrapped = get_pem_wrapped_unwrapped(cert)
        tmp = make_temp(wrapped.encode("ascii"), decode=False)
        template = pre_encryption_part(msg_enc=AES256_GCM, key_name=name, encrypt_cert=unwrapped)
        return self.sec.encrypt_assertion(response, tmp.name, template,
                                          key_type="aes-256", node_xpath=node_xpath)


logging.basicConfig(level=logging.INFO)
log = logging.getLogger("idp")

app = Flask(__name__)
app.config.update(SECRET_KEY=secrets.token_bytes(32), SESSION_COOKIE_NAME="idp_session",
                  SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Lax")

idp = AesServer(config=saml_config.load())
with open(f"{saml_config.DATA}/users.json") as f:
    USERS = json.load(f)

LOGIN_PAGE = """<!doctype html><title>IdP login</title>
<h1>Identity Provider</h1><p>Sign in to continue to <b>{{ sp }}</b></p>
{% if error %}<p style="color:red">{{ error }}</p>{% endif %}
<form method="post" action="/login">
<input type="hidden" name="csrf" value="{{ csrf }}">
<p><label>Username <input name="username" required autofocus></label></p>
<p><label>Password <input name="password" type="password" required></label></p>
<button>Sign in</button></form>"""

POST_PAGE = """<!doctype html><title>Returning to service</title>
<body onload="document.forms[0].submit()">
<form method="post" action="{{ acs }}">
<input type="hidden" name="SAMLResponse" value="{{ response }}">
<input type="hidden" name="RelayState" value="{{ relay }}">
<noscript><button>Continue</button></noscript></form>"""


@app.after_request
def headers(resp):
    resp.headers["Strict-Transport-Security"] = "max-age=300"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Frame-Options"] = "DENY"
    return resp


def check_authn_request(params):
    """Parse an HTTP-Redirect AuthnRequest and verify its signature
    against the signing certificate in the SP's metadata."""
    for key in ("SAMLRequest", "SigAlg", "Signature"):
        if key not in params:
            abort(400, f"Unsigned or incomplete request: missing {key}")
    if params["SigAlg"] != SIG_RSA_SHA256:
        abort(400, "Signature algorithm not allowed")
    try:
        # want_authn_requests_signed=True: pysaml2 verifies the redirect signature
        # with the signing certificate from the SP's metadata.
        msg = idp.parse_authn_request(
            params["SAMLRequest"], BINDING_HTTP_REDIRECT, relay_state=params.get("RelayState"),
            sigalg=params["SigAlg"], signature=params["Signature"]).message
        issuer = msg.issuer.text
    except Exception as exc:
        log.warning("Rejected AuthnRequest: %r", exc)
        abort(400, "Invalid signature, invalid request or unknown SP")
    log.info("Verified signed AuthnRequest %s from %s", msg.id, issuer)
    return msg


def issue_response(params, username, authn_instant):
    msg = check_authn_request(params)
    # ACS URL and binding are resolved from the SP's metadata, not trusted blindly.
    args = idp.response_args(msg, [BINDING_HTTP_POST])
    binding = args.pop("binding")
    user = USERS[username]
    identity = {"uid": username, "mail": user["mail"],
                "displayName": user["displayName"], "eduPersonAffiliation": user["role"]}
    xml = idp.create_authn_response(
        identity, userid=username,
        name_id=NameID(format=NAMEID_FORMAT_UNSPECIFIED, text=username),
        authn={"class_ref": PASSWORDPROTECTEDTRANSPORT, "authn_auth": saml_config.ENTITY_ID,
               "authn_instant": authn_instant},
        sign_assertion=True, sign_response=True, encrypt_assertion=True,
        sign_alg=SIG_RSA_SHA256, digest_alg=DIGEST_SHA256, **args)
    log.info("Issued signed + encrypted assertion for %s to %s", username, args["sp_entity_id"])
    return render_template_string(POST_PAGE, acs=args["destination"],
                                  response=base64.b64encode(str(xml).encode()).decode(),
                                  relay=params.get("RelayState", ""))


@app.get("/sso")
def sso():
    params = request.args.to_dict()
    msg = check_authn_request(params)
    if "user" in session and msg.force_authn != "true":
        log.info("Existing IdP session for %s: no login needed (SSO)", session["user"])
        return issue_response(params, session["user"], session["authn_instant"])
    session["pending"] = params
    session["csrf"] = secrets.token_urlsafe(32)
    return render_template_string(LOGIN_PAGE, sp=msg.issuer.text, csrf=session["csrf"], error=None)


@app.post("/login")
def login():
    params = session.get("pending")
    token = session.get("csrf", "")
    if not params or not secrets.compare_digest(request.form.get("csrf", "").encode(), token.encode()):
        abort(400, "Login expired. Open the service again.")
    username = request.form.get("username", "")
    user = USERS.get(username)
    if not user or not check_password_hash(user["password"], request.form.get("password", "")):
        log.warning("Failed login for %r", username)
        msg = check_authn_request(params)
        return render_template_string(LOGIN_PAGE, sp=msg.issuer.text, csrf=token,
                                      error="Wrong username or password"), 401
    session.clear()
    session["user"] = username
    session["authn_instant"] = int(time.time())
    return issue_response(params, username, session["authn_instant"])


@app.get("/logout")
def logout():
    session.clear()
    return "Logged out of the IdP. (SP sessions are separate: visit https://sp.example.com/logout)"


@app.get("/metadata")
def metadata():
    return Response(str(entity_descriptor(saml_config.load(with_partner=False))),
                    mimetype="application/samlmetadata+xml")


@app.get("/")
def index():
    who = session.get("user")
    return f"SAML 2.0 Identity Provider. {'Signed in.' if who else 'Not signed in.'}"

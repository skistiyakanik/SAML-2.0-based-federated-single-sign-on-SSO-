import os

from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT
from saml2.config import IdPConfig
from saml2.saml import NAME_FORMAT_URI
from saml2.xmldsig import DIGEST_SHA256, SIG_RSA_SHA256

DATA = os.environ.get("DATA_DIR", "/data")
ENTITY_ID = "https://idp.example.com"
SSO_URL = f"{ENTITY_ID}/sso"


def load(with_partner=True):
    conf = {
        "entityid": ENTITY_ID,
        "xmlsec_binary": "/usr/bin/xmlsec1",
        # SAML signing key (NOT the TLS key)
        "key_file": f"{DATA}/keys/saml-sign.key",
        "cert_file": f"{DATA}/keys/saml-sign.crt",
        "signing_algorithm": SIG_RSA_SHA256,
        "digest_algorithm": DIGEST_SHA256,
        "service": {"idp": {
            "endpoints": {"single_sign_on_service": [(SSO_URL, BINDING_HTTP_REDIRECT)]},
            "want_authn_requests_signed": True,
            "policy": {"default": {
                "lifetime": {"minutes": 5},
                "name_form": NAME_FORMAT_URI,
            }},
        }},
    }
    if with_partner:
        conf["metadata"] = {"local": [f"{DATA}/partner/sp-metadata.xml"]}
    return IdPConfig().load(conf)

import os

from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT
from saml2.config import SPConfig
from saml2.xmldsig import DIGEST_SHA256, SIG_RSA_SHA256

DATA = os.environ.get("DATA_DIR", "/data")
ENTITY_ID = "https://sp.example.com"
ACS_URL = f"{ENTITY_ID}/acs"
IDP_ID = "https://idp.example.com"


def load(with_partner=True):
    conf = {
        "entityid": ENTITY_ID,
        "xmlsec_binary": "/usr/bin/xmlsec1",
        # SAML signing key (NOT the TLS key)
        "key_file": f"{DATA}/keys/saml-sign.key",
        "cert_file": f"{DATA}/keys/saml-sign.crt",
        # SAML decryption key (separate from signing and TLS)
        "encryption_keypairs": [{"key_file": f"{DATA}/keys/saml-enc.key",
                                 "cert_file": f"{DATA}/keys/saml-enc.crt"}],
        "signing_algorithm": SIG_RSA_SHA256,
        "digest_algorithm": DIGEST_SHA256,
        "accepted_time_diff": 60,
        "service": {"sp": {
            "endpoints": {"assertion_consumer_service": [(ACS_URL, BINDING_HTTP_POST)]},
            "authn_requests_signed": True,
            "want_assertions_signed": True,
            "want_response_signed": True,
            "allow_unsolicited": False,
        }},
    }
    if with_partner:
        conf["metadata"] = {"local": [f"{DATA}/partner/idp-metadata.xml"]}
    return SPConfig().load(conf)

"""End-to-end and negative tests against the running deployment.
Usage: python3 scripts/test_flow.py   (from the repository root)"""
import base64
import html
import re
import sys
import zlib
from urllib.parse import parse_qs, urlencode, urlsplit

import requests

CA = "runtime/ca/ca.crt"
SP, IDP = "https://sp.example.com", "https://idp.example.com"
failed = 0


def check(name, ok):
    global failed
    failed += not ok
    print(("PASS " if ok else "FAIL ") + name)


def new():
    s = requests.Session()
    s.trust_env = False
    s.verify = CA
    return s


def field(page, name):
    return html.unescape(re.search(f'name="{name}" value="([^"]*)"', page).group(1))


def get(s, url):
    return s.get(url, allow_redirects=False)


def login(s, service="service1", password="Anik@12345"):
    r = get(s, f"{SP}/{service}")
    page = s.get(r.headers["Location"]).text
    return r, s.post(f"{IDP}/login", data={"csrf": field(page, "csrf"), "username": "istiyak",
                                           "password": password})


def post_acs(s, value, relay):
    return s.post(f"{SP}/acs", data={"SAMLResponse": value, "RelayState": relay}, allow_redirects=False)


for host in ("idp", "sp"):
    r = new().get(f"http://{host}.example.com/x", allow_redirects=False)
    check(f"{host}: HTTP redirects to HTTPS", r.status_code == 301 and r.headers["Location"].startswith("https://"))

for svc in ("service1", "service2"):
    r = get(new(), f"{SP}/{svc}")
    check(f"{svc}: unauthenticated user is sent to IdP", r.status_code == 302 and r.headers["Location"].startswith(f"{IDP}/sso?"))

s = new()
start, bad = login(s, password="wrong")
check("Wrong password rejected", bad.status_code == 401)

q = parse_qs(urlsplit(start.headers["Location"]).query)
xml = zlib.decompress(base64.b64decode(q["SAMLRequest"][0]), -15).decode()
check("AuthnRequest is signed with RSA-SHA256", "Signature" in q and q["SigAlg"][0].endswith("rsa-sha256"))

tampered = {k: v[0] for k, v in q.items()}
tampered["RelayState"] = "service2"
check("Tampered AuthnRequest rejected", get(new(), f"{IDP}/sso?{urlencode(tampered)}").status_code == 400)
unsigned = {k: v for k, v in tampered.items() if k not in ("Signature", "SigAlg")}
check("Unsigned AuthnRequest rejected", get(new(), f"{IDP}/sso?{urlencode(unsigned)}").status_code == 400)

s = new()
_, done = login(s)
resp, relay = field(done.text, "SAMLResponse"), field(done.text, "RelayState")
decoded = base64.b64decode(resp).decode()
check("Assertion is encrypted (AES-256-GCM, RSA-OAEP)", "EncryptedAssertion" in decoded and "aes256-gcm" in decoded and "rsa-oaep" in decoded)
check("No user data visible in the Response", "istiyak" not in decoded.lower())
check("Response from another browser rejected", post_acs(new(), resp, relay).status_code == 403)
altered = re.sub(r'IssueInstant="(\d{4})', 'IssueInstant="1999', decoded, count=1)
check("Modified Response rejected", post_acs(s, base64.b64encode(altered.encode()).decode(), relay).status_code == 403)
r = post_acs(s, resp, relay)
check("Valid Response accepted", r.status_code == 303)
page_a = s.get(f"{SP}/service1").text
check("Service A shows identity and attributes", "Service A" in page_a and "istiyak@example.com" in page_a)
check("Replayed Response rejected", post_acs(s, resp, relay).status_code == 403)

r = get(s, f"{SP}/service2")
sso = s.get(r.headers["Location"]).text
check("Service B: IdP asks for no password (SSO)", 'name="password"' not in sso and 'name="SAMLResponse"' in sso)
post_acs(s, field(sso, "SAMLResponse"), field(sso, "RelayState"))
page_b = s.get(f"{SP}/service2").text
check("Service B shows identity", "Service B" in page_b and "istiyak@example.com" in page_b)

print("\nAll tests passed" if not failed else f"\n{failed} test(s) failed")
sys.exit(bool(failed))

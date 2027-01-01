# CSE722 Project 2: SAML 2.0 Federated SSO

IdP `https://idp.example.com` and SP `https://sp.example.com` (Flask + pysaml2), with
signed AuthnRequests, signed and AES-256-GCM encrypted assertions, and two protected services.

## Requirements
Tested on Kali Linux with Docker and Docker Compose, plus `openssl` and `python3-requests`.
Ports 80 and 443 must be free on 127.0.0.2 and 127.0.0.3.

    sudo apt install docker.io docker-compose openssl python3-requests
    sudo usermod -aG docker $USER      # then log out and in again

## Setup and run
1. Host names:

       echo '127.0.0.2 idp.example.com
       127.0.0.3 sp.example.com' | sudo tee -a /etc/hosts

2. Generate keys, users and metadata, and exchange the metadata:

       chmod +x scripts/*.sh
       ./scripts/setup.sh

3. Start: `docker compose up`
4. Trust `runtime/ca/ca.crt` in the browser.
   Firefox: Settings > Certificates > View Certificates > Authorities > Import.
   Chrome: chrome://settings/certificates > Authorities > Import.
5. Open https://sp.example.com/service1, sign in, then open https://sp.example.com/service2.

Test accounts (demo only):

| Username | Password | Role |
|---|---|---|
| `istiyak` | `Anik@12345` | student |
| `nisha` | `Nisha@12345` | student |
| `sadek` | `Sadek@12345` | faculty |

## Automated tests
With the servers running: `python3 scripts/test_flow.py`

## Keys
| File in `runtime/<idp or sp>/keys/` | Purpose |
|---|---|
| `tls.key`, `tls.crt` | HTTPS only, issued by the private CA |
| `saml-sign.key`, `saml-sign.crt` | IdP: signs Response and Assertion. SP: signs AuthnRequest |
| `saml-enc.key`, `saml-enc.crt` (SP only) | SP decrypts the assertion |

`runtime/` holds private keys and is git-ignored. Never commit it.
After regenerating keys (`./scripts/setup.sh --force`), restart with `docker compose restart`.

## Capturing evidence
- Install SAML-tracer, clear it, then log in from a fresh private window.
- Wireshark: capture on `lo` (Loopback), display filter `ip.addr == 127.0.0.2 || ip.addr == 127.0.0.3`.
  Restart the browser first so that full TLS handshakes are captured.

## Troubleshooting
- `docker compose logs -f` shows why a request or response was rejected.
- "Login expired" after a restart: open the service again (session keys are in memory).

## References
- pysaml2: https://pysaml2.readthedocs.io/
- Flask: https://flask.palletsprojects.com/
- OASIS SAML 2.0 Core, Bindings, Profiles and Metadata specifications
- Code help from Claude (Anthropic).

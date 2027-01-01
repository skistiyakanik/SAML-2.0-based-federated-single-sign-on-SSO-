"""Writes the IdP user store with salted password hashes (demo accounts)."""
import json
import sys

from werkzeug.security import generate_password_hash

USERS = [("istiyak", "Anik@12345", "istiyak@example.com", "SK Istiyak Anik", "student"),
         ("nisha", "Nisha@12345", "nisha@example.com", "SK Nisha", "student"),
         ("sadek", "Sadek@12345", "sadek@example.com", "Md Sadek Ferdous", "faculty")]

with open(sys.argv[1], "w") as f:
    json.dump({u: {"password": generate_password_hash(p), "mail": m, "displayName": n, "role": r}
               for u, p, m, n, r in USERS}, f, indent=2)

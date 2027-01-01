"""Usage: DATA_DIR=... PYTHONPATH=<idp|sp> make_metadata.py OUTPUT.xml"""
import sys

from saml2.metadata import entity_descriptor

import saml_config

with open(sys.argv[1], "w") as f:
    f.write(str(entity_descriptor(saml_config.load(with_partner=False))))

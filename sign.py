"""Keys and update lists for Sparkle, which only installs an update that was signed with our private key.

    python desktop/sign.py key                                  prints a new private key and its public key
    python desktop/sign.py public                               the public key of UPDATE_KEY
    python desktop/sign.py feed <file> <version> <address> [notes]   the update list for a version, signed with UPDATE_KEY
"""
import base64
import os
import sys
from email.utils import formatdate
from pathlib import Path
from xml.sax.saxutils import escape

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

RAW = serialization.Encoding.Raw


def public(key: Ed25519PrivateKey) -> str:
    return base64.b64encode(key.public_key().public_bytes(RAW, serialization.PublicFormat.Raw)).decode()


def mine() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(base64.b64decode(os.environ["UPDATE_KEY"]))


if sys.argv[1] == "key":
    new = Ed25519PrivateKey.generate()
    print(base64.b64encode(new.private_bytes(RAW, serialization.PrivateFormat.Raw, serialization.NoEncryption())).decode(), public(new))
elif sys.argv[1] == "public":
    print(public(mine()))
else:
    file, version, address, *notes = sys.argv[2:]
    data = Path(file).read_bytes()
    signature = base64.b64encode(mine().sign(data)).decode()
    print(f"""<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle"><channel><title>CompanyBrain</title><item>
  <title>CompanyBrain {version}</title><pubDate>{formatdate()}</pubDate>
  <sparkle:version>{version}</sparkle:version><sparkle:shortVersionString>{version}</sparkle:shortVersionString>
  <sparkle:minimumSystemVersion>14.0</sparkle:minimumSystemVersion>
  <description>{escape(notes[0] if notes else "Improvements and fixes.")}</description>
  <enclosure url="{escape(address)}" length="{len(data)}" type="application/octet-stream" sparkle:edSignature="{signature}"/>
</item></channel></rss>""")

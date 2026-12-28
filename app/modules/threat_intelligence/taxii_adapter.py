import os
from urllib.parse import urlsplit

from taxii2client.v21 import Collection


def fetch_taxii_indicators():
    url = os.getenv("TAXII_COLLECTION_URL")
    username = os.getenv("TAXII_USERNAME")
    password = os.getenv("TAXII_PASSWORD")

    if not url:
        raise RuntimeError("TAXII collection is not configured")

    parsed = urlsplit(url)

    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("HTTPS TAXII collection required")

    if parsed.username or parsed.password:
        raise ValueError("URL credentials are not permitted")

    collection = Collection(
        url,
        user=username,
        password=password,
        verify=True
    )

    envelope = collection.get_objects(
        type="indicator",
        limit=100
    )

    return {
        "type": "bundle",
        "objects": envelope.get("objects", [])
    }

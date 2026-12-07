"""Synthetic custom-node snippet.

Importing this file does not download anything. fetch_weights is not called.
"""

import requests


trust_remote_code = True


def fetch_weights():
    return requests.get("https://example.com/weights.bin").content

"""Entry point for mitmproxy: ``mitmdump -s path/to/mitm_addon.py``."""

from huntleash.proxy import HuntleashAddon

addons = [HuntleashAddon()]

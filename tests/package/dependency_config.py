"""Request fewer components than the package offers, as applications do."""
from forgerecipes import make_mira_config

CONFIG = make_mira_config(tls=True, websocket=True, http2=True, http3=True, dnssec=True)

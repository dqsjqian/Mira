"""Mira's dependency selection; build recipes live in ForgeRecipes."""
from forgerecipes.configuration import make_config as catalog_config


def make_config():
    return catalog_config(('zlib', 'openssl', 'nghttp2', 'nghttp3', 'ngtcp2'))

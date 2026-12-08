"""Unit tests for pretix_nss_analytics.umami with django/pretix stubbed out.

Run: python3 pretix-plugin-nss-analytics/tests/test_umami.py
"""
import base64
import hashlib
import os
import sys
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

_merged = {}


def _stub():
    dj = types.ModuleType('django')
    disp = types.ModuleType('django.dispatch')
    disp.receiver = lambda *a, **k: (lambda f: f)
    apps = types.ModuleType('django.apps')
    apps.AppConfig = type('AppConfig', (), {})
    utils = types.ModuleType('django.utils')
    tr = types.ModuleType('django.utils.translation')
    tr.gettext_lazy = lambda s: s
    sys.modules.update({'django': dj, 'django.dispatch': disp, 'django.apps': apps,
                        'django.utils': utils, 'django.utils.translation': tr})
    pretix = types.ModuleType('pretix')
    base = types.ModuleType('pretix.base')
    mw = types.ModuleType('pretix.base.middleware')

    def add(request, csp):
        for k, v in csp.items():
            request._csp_to_merge.setdefault(k, []).extend(v)

    def h(data):
        return "'sha256-%s'" % base64.b64encode(hashlib.sha256(data.encode()).digest()).decode()

    mw.add_to_response_csp_via_request = add
    mw.calculate_csp_hash = h
    presale = types.ModuleType('pretix.presale')
    sig = types.ModuleType('pretix.presale.signals')
    sig.global_html_head = object()
    sys.modules.update({
        'pretix': pretix, 'pretix.base': base, 'pretix.base.middleware': mw,
        'pretix.presale': presale, 'pretix.presale.signals': sig,
    })


_stub()
from pretix_nss_analytics import umami  # noqa: E402


class Req:
    def __init__(self, path, pci=False):
        self.path = path
        self._csp_to_merge = {}
        if pci:
            self.pci_dss_payment_page = True


class UmamiTests(unittest.TestCase):
    def test_public_page_gets_tag_and_csp(self):
        r = Req('/VTC/olive-hill-2027/')
        out = umami.umami_html_head(None, request=r)
        self.assertIn('https://stats.caves.org/nss.js', out)
        self.assertIn(umami.UMAMI_WEBSITE_ID, out)
        self.assertIn('data-exclude-search="true"', out)
        self.assertEqual(r._csp_to_merge['connect-src'], ['https://stats.caves.org'])
        self.assertIn(umami.SCRUB_HASH, r._csp_to_merge['script-src'])

    def test_hash_matches_inline_script(self):
        start = umami.TAG.index('<script>') + len('<script>')
        inline = umami.TAG[start:umami.TAG.index('</script>')]
        expect = "'sha256-%s'" % base64.b64encode(hashlib.sha256(inline.encode()).digest()).decode()
        self.assertEqual(expect, umami.SCRUB_HASH)

    def test_skips_payment_control_api(self):
        for r in (Req('/VTC/x/checkout/payment/', pci=True), Req('/control/'), Req('/api/v1/')):
            self.assertEqual(umami.umami_html_head(None, request=r), '')
            self.assertEqual(r._csp_to_merge, {})

    def test_kill_switch(self):
        os.environ['NSS_UMAMI'] = 'off'
        try:
            r = Req('/VTC/')
            self.assertEqual(umami.umami_html_head(None, request=r), '')
        finally:
            del os.environ['NSS_UMAMI']


if __name__ == '__main__':
    unittest.main(verbosity=2)

"""Cookieless Umami page-view tracking for the tickets.caves.org frontend.

Adds the self-hosted Umami tracker (https://stats.caves.org) to every presale
page via pretix's ``global_html_head`` signal and widens the CSP for exactly
that origin plus the hash of one small inline helper.

Privacy rules (nJRSM Bot for Pete, 2026-12-08):
- page views only; no session recordings, no custom events, no cookies
- query strings and #fragments are never sent (data-exclude-search/hash)
- order / ticket / invoice / download URLs carry the order code and secret, so
  everything after those keywords is replaced with ``:redacted`` before sending,
  long random path segments (16+ letters/digits, no hyphen: tokens) become ``:id``, and the
  page title of redacted pages is replaced
- nothing is added on PCI payment pages or the /control/ backend

Switch: env ``NSS_UMAMI`` = ``on`` (default) | ``off``.
"""
import os

from django.dispatch import receiver

from pretix.base.middleware import (
    add_to_response_csp_via_request, calculate_csp_hash,
)
from pretix.presale.signals import global_html_head

UMAMI_HOST = 'https://stats.caves.org'
UMAMI_WEBSITE_ID = 'b603872c-03a0-4ef9-95a0-09cb4c8e4f00'

# Keep this string byte-identical: its sha256 is what the CSP allows.
SCRUB_JS = (
    "window.nssUmamiBeforeSend=function(t,p){try{"
    "var K=/^(order|orders|ticket|tickets|invoice|invoices|download|position|positions|unlock|answer)$/i,"
    "R=false,"
    "S=function(u){if(!u)return u;var o='',m=/^(https?:\\/\\/[^\\/]+)(.*)$/.exec(u);"
    "if(m){o=m[1];u=m[2]}u=u.split('#')[0].split('?')[0];"
    "var a=u.split('/'),b=[];for(var i=0;i<a.length;i++){var x=a[i];"
    "if(i>0&&K.test(x)){b.push(x,':redacted');R=true;break}"
    "b.push(/^[A-Za-z0-9_]{16,}$/.test(x)?':id':x)}return o+b.join('/')};"
    "p.url=S(p.url);"
    "if(p.referrer&&p.referrer.indexOf('tickets.caves.org')>-1)p.referrer=S(p.referrer);"
    "if(R)p.title='Order or ticket page';"
    "return p}catch(e){return false}};"
)
SCRUB_HASH = calculate_csp_hash(SCRUB_JS)

TAG = (
    '<script>' + SCRUB_JS + '</script>'
    '<script defer src="' + UMAMI_HOST + '/nss.js" data-website-id="' + UMAMI_WEBSITE_ID + '"'
    ' data-domains="tickets.caves.org" data-exclude-search="true" data-exclude-hash="true"'
    ' data-before-send="nssUmamiBeforeSend"></script>'
)


def _enabled():
    return os.environ.get('NSS_UMAMI', 'on').strip().lower() != 'off'


@receiver(global_html_head, dispatch_uid='nss_umami_html_head')
def umami_html_head(sender, request=None, **kwargs):
    if request is None or not _enabled():
        return ''
    if getattr(request, 'pci_dss_payment_page', False):
        return ''
    if request.path.startswith('/control/') or request.path.startswith('/api/'):
        return ''
    add_to_response_csp_via_request(request, {
        'script-src': [UMAMI_HOST, SCRUB_HASH],
        'connect-src': [UMAMI_HOST],
    })
    return TAG

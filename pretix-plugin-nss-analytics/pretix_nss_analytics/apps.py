from django.apps import AppConfig
from django.utils.translation import gettext_lazy as _


class NssAnalyticsApp(AppConfig):
    name = 'pretix_nss_analytics'
    verbose_name = _("NSS Analytics (Umami)")

    class PretixPluginMeta:
        name = _("NSS Analytics (Umami)")
        author = "NSS"
        version = "1.0.0"
        category = "INTEGRATION"
        # Works site-wide through a global signal; nothing to switch on per event.
        visible = False
        description = _(
            "Adds cookieless Umami page-view tracking (stats.caves.org) to every "
            "public page. Order and ticket links are redacted before sending. "
            "Disable with NSS_UMAMI=off."
        )

    def ready(self):
        from . import umami  # NOQA

"""
The Watch of an OSINT watch.

changedetection.io uses the `Watch` of a processor's package for the watches of that processor
(processors.get_custom_watch_obj_for_processor). Here it only changes what the watch is called.
"""

from urllib.parse import urlparse

from changedetectionio.model.Watch import model as BaseWatch


def target_host(url):
    """The host a URL points at, the way it reads best in a list: "example.com".

    Only the host: no scheme, path, or user and password of the URL, and no port either. The scan is
    of the whole host (DNS, WHOIS, mail, SSH ...), a port in the URL is one detail of it.
    '' when there is no host in it.
    """
    try:
        parsed = urlparse(str(url or '').strip())
        host = parsed.hostname or ''
    except ValueError:
        # Not a URL that can be taken apart ("http://[bad")
        return ''
    if not host:
        return ''
    if ':' in host:
        # An IPv6 address, with its brackets as in the URL
        host = f'[{host}]'
    return host


class Watch(BaseWatch):
    """An OSINT watch is about a host, not a page: it is called by its host.

    The title given in the edit form still wins. The <title> of a page is not used, the report is
    not a page (a watch that had another processor before can still have one stored).
    """

    @property
    def label(self):
        return self.get('title') or target_host(self.link) or self.link

    @property
    def list_label(self):
        # The same in the watch list and the RSS feeds, whatever "use page title in list" is set to
        return self.label

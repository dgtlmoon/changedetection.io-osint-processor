"""
An OSINT watch is called by the host it is about, or by the title given to it.

    pytest tests/
"""

import pytest

from changedetectionio_osint.watch import target_host


@pytest.mark.parametrize('url, host', [
    ('https://changedetection.io/CHANGELOG.txt', 'changedetection.io'),
    ('https://news.ycombinator.com/', 'news.ycombinator.com'),
    ('http://127.0.0.1', '127.0.0.1'),
    ('HTTPS://Example.COM/Path?q=1#top', 'example.com'),
    # A port that is not the scheme's own is part of what is scanned
    ('https://example.com:8443/', 'example.com:8443'),
    ('https://example.com:443/', 'example.com'),
    ('http://example.com:80/', 'example.com'),
    ('http://example.com:443/', 'example.com:443'),
    # Never the user and password of a URL
    ('https://user:s3cret@example.com/private', 'example.com'),
    ('https://[2001:db8::1]:8443/', '[2001:db8::1]:8443'),
    ('https://[2001:db8::1]/', '[2001:db8::1]'),
    # Nothing to call it by
    ('', ''), (None, ''), ('not a url', ''), ('https://', ''), ('http://[bad', ''), ('http://example.com:port/', ''),
])
def test_target_host(url, host):
    assert target_host(url) == host


def make_watch(tmp_path, **values):
    """A watch as changedetection.io makes one for this processor."""
    from changedetectionio import processors

    watch_class = processors.get_custom_watch_obj_for_processor('osint_recon')
    datastore = {'settings': {'application': {'ui': {'use_page_title_in_list': True}}}}
    return watch_class(datastore_path=str(tmp_path), __datastore=datastore, default={'processor': 'osint_recon', **values})


def test_changedetection_uses_this_watch_for_the_processor(tmp_path):
    from changedetectionio_osint.watch import Watch

    assert type(make_watch(tmp_path, url='https://example.com/')) is Watch


def test_the_watch_is_called_by_its_host(tmp_path):
    watch = make_watch(tmp_path, url='https://changedetection.io/CHANGELOG.txt')
    assert watch.label == 'changedetection.io'
    assert watch.list_label == 'changedetection.io'


def test_a_page_title_is_not_used(tmp_path):
    # Stored when the watch had another processor, or by an older version
    watch = make_watch(tmp_path, url='https://news.ycombinator.com/', page_title='Hacker News')
    assert watch.label == 'news.ycombinator.com'
    assert watch.list_label == 'news.ycombinator.com'


def test_the_title_of_the_edit_form_wins(tmp_path):
    watch = make_watch(tmp_path, url='https://news.ycombinator.com/', page_title='Hacker News', title='HN infrastructure')
    assert watch.label == 'HN infrastructure'
    assert watch.list_label == 'HN infrastructure'


def test_a_url_without_a_host_is_called_by_its_link(tmp_path):
    watch = make_watch(tmp_path, url='https://')
    assert watch.label == watch.link

"""
OSINT Reconnaissance Processor for changedetection.io

Uses the osint PyPI package for comprehensive reconnaissance.
"""

# Translation marker for extraction
def _(x): return x
processor_description = _('OSINT Reconnaissance (DNS, WHOIS, SSL, Ports)')
name = _('OSINT Reconnaissance')
description = _('Comprehensive reconnaissance using OSINT tools (DNS, WHOIS, SSL certificates, port scanning)')
processor_weight = -50  # Show before text_json_diff
list_badge_text = "OSINT"
del _

# Processor capabilities (defaults to False unless specified)
supports_visual_selector = False
supports_browser_steps = False
supports_text_filters_and_triggers = True
supports_text_filters_and_triggers_elements = False
supports_request_type = False



def __getattr__(attribute):
    # `Watch`, the Watch class changedetection.io uses for the watches of this processor (it looks for
    # that name in this package). Imported when asked for, not with the package: the package is
    # imported while changedetection.io loads its plugins, before its own model can be.
    if attribute == 'Watch':
        from .watch import Watch
        return Watch
    raise AttributeError(f"module {__name__!r} has no attribute {attribute!r}")

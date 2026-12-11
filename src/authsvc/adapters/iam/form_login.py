"""Parse and submit the actual Keycloak login form; never invent a callback."""

from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from authsvc.core.errors import ConfigError


class _LoginForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.action = None
        self.inputs = {}
        self.inside = False

    def handle_starttag(self, tag, attrs):
        data = dict(attrs)
        if tag == "form" and data.get("id") == "kc-form-login":
            self.inside = True
            self.action = data.get("action")
        if self.inside and tag == "input" and data.get("type") == "hidden" and data.get("name"):
            self.inputs[data["name"]] = data.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self.inside = False


def login_form(html, source_url):
    parser = _LoginForm()
    parser.feed(html)
    if not parser.action:
        raise ConfigError("IAM did not return the supported login form.")
    action = urljoin(source_url, parser.action)
    first = urlsplit(source_url)
    target = urlsplit(action)
    if (
        (first.scheme, first.hostname, first.port) != (target.scheme, target.hostname, target.port)
        or target.username
        or target.password
    ):
        raise ConfigError("IAM login form action left the bound origin.")
    return action, parser.inputs

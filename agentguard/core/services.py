"""Bounded loopback clients and no-redirect HTTP helpers."""
import json
from urllib.parse import urlsplit
from urllib import request as urllib_request
from urllib.error import HTTPError


class NoRedirectHandler(urllib_request.HTTPRedirectHandler):
    """Refuse HTTP redirects so callers only reach the explicitly authorized host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def build_no_redirect_opener():
    """Return a stdlib urllib opener with system proxies and redirects disabled."""
    return urllib_request.build_opener(urllib_request.ProxyHandler({}), NoRedirectHandler())


def http_request_json(
    url,
    *,
    headers=None,
    data=None,
    timeout=15,
    max_bytes=16 * 1024 * 1024,
    error_prefix='Local service HTTP',
    limit_message='Service response limit exceeded',
):
    """Issue a bounded HTTP JSON request with proxies and redirects disabled."""
    req = urllib_request.Request(url, data=data, headers=headers or {})
    try:
        with build_no_redirect_opener().open(req, timeout=timeout) as response:
            raw = response.read(max_bytes + 1)
    except HTTPError as exc:
        code = exc.code
        exc.close()
        raise RuntimeError(f'{error_prefix} {code}') from None
    if len(raw) > max_bytes:
        raise ValueError(limit_message)
    return json.loads(raw)


class LocalServiceClient:
    def __init__(self, base, token=None, *, token_header='Authorization'):
        url = urlsplit(base)
        if (url.scheme != 'http' or url.hostname not in ('127.0.0.1', 'localhost', '::1')
                or url.username or url.password or url.query or url.fragment
                or url.path not in ('', '/') or not url.port):
            raise ValueError('Explicit loopback service address required')
        self.base, self.token, self.token_header = base.rstrip('/'), token, token_header

    def request(self, path, data=None):
        if not path.startswith('/') or path.startswith('//'):
            raise ValueError('Service-relative path required')
        headers = {'Content-Type': 'application/json'}
        if self.token:
            headers[self.token_header] = ('Bearer ' if self.token_header == 'Authorization' else '') + self.token
        return http_request_json(
            self.base + path,
            headers=headers,
            data=None if data is None else json.dumps(data).encode(),
            timeout=5,
        )


def evaluation_client():
    import os
    from pathlib import Path
    token = os.environ.get('AGENTGUARD_EVAL_TOKEN')
    path = os.environ.get('AGENTGUARD_EVAL_TOKEN_FILE')
    if not token and path:
        try:
            token = Path(path).read_text(encoding='utf-8').strip()
        except OSError:
            pass
    return LocalServiceClient(os.environ.get('AGENTGUARD_EVAL_URL', 'http://127.0.0.1:8510'),
        token, token_header='X-Bench-Token')


def console_environment(environment, settings):
    """The presentation process receives UI/operator tokens, never model keys."""
    result = dict(environment)
    for name in ('AGENTGUARD_HOST_TOKEN', settings['agent']['api_key_env'], settings['guard']['api_key_env']):
        result.pop(name, None)
    return result

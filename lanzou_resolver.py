"""Resolve a password-protected Lanzou download without fetching the archive.

Deliberately independent of DLR startup (including src/__init__.py).
The supported subset is literal jQuery AJAX requests, not arbitrary JS.
Unknown page structures or destinations fail closed.
"""
import json
import re
from html.parser import HTMLParser
from urllib.parse import unquote, urljoin, urlsplit

import requests

SHARE_URL = "https://wweb.lanzouv.com/iHAc22ly3r3g"
SHARE_HOST = "wweb.lanzouv.com"
API_HOST = "apifile2.woozooo.com"
DOWNLOAD_HOSTS = frozenset({"developer4.lanrar.com"})
EXPECTED_FILENAME = "ffmpeg_latest_build_20250124.zip"
TIMEOUT = (15, 30)
MAX_PAGE = 512 * 1024
MAX_JSON = 64 * 1024

HEADERS = {
    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8,en-GB;q=0.7,en-US;q=0.6",
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36 Edg/121.0.0.0"
    ),
}

_IDENTIFIER = r"[A-Za-z_$][A-Za-z0-9_$]*"
_STRING = r"""'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*" """
_STRING = _STRING.rstrip()
_COMMENTS = re.compile(r"(" + _STRING + r")|//[^\r\n]*|/\*[\s\S]*?\*/")
_BRACES = re.compile(_STRING + r"|[{}]")
_AJAX = re.compile(r"\$\s*\.\s*ajax\s*\(\s*\{")


class LanzouError(RuntimeError):
    """A deliberately token-free diagnostic error."""


class _InlineScripts(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.scripts = []
        self.active = False

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            self.active = not any(key == "src" for key, _ in attrs)

    def handle_endtag(self, tag):
        if tag == "script":
            self.active = False

    def handle_data(self, data):
        if self.active:
            self.scripts.append(data)


def _strip_comments(script):
    return _COMMENTS.sub(lambda m: m.group(1) or " ", script)


def _object_at(script, start):
    depth = 0
    for match in _BRACES.finditer(script, start):
        token = match.group()
        if token == "{":
            depth += 1
        elif token == "}":
            depth -= 1
            if depth == 0:
                return script[start + 1:match.start()]
    raise LanzouError("Unclosed JavaScript object")


def _https_parts(url, hosts):
    try:
        parts = urlsplit(url)
        if (not isinstance(url, str) or
                any(c.isspace() or ord(c) < 32 or c == "\\" for c in url) or
                parts.scheme != "https" or parts.hostname not in hosts or
                parts.username is not None or parts.password is not None or
                parts.port not in (None, 443) or parts.fragment):
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise LanzouError("Unapproved HTTPS destination") from None
    return parts


def _validate_share(url):
    parts = _https_parts(url, {SHARE_HOST})
    if not re.fullmatch(r"/[A-Za-z0-9]+", parts.path) or parts.query:
        raise LanzouError("Unexpected Lanzou share address")


def _api_url(page_url, literal):
    endpoint = urljoin(page_url, literal)
    parts = _https_parts(endpoint, {SHARE_HOST, API_HOST})
    old = (parts.hostname == SHARE_HOST and parts.path == "/ajaxm.php"
           and not parts.query)
    new = (parts.hostname == API_HOST and parts.path == "/ajaxfile.php"
           and re.fullmatch(r"file=[0-9]+", parts.query))
    if not (old or new):
        raise LanzouError("Unrecognised Lanzou API endpoint")
    return endpoint


def parse_download_request(html, page_url=SHARE_URL):
    """Return (API URL, signature); never evaluate JavaScript."""
    _validate_share(page_url)
    parser = _InlineScripts()
    parser.feed(html)
    candidates = []
    for raw in parser.scripts:
        script = _strip_comments(raw)
        for ajax in _AJAX.finditer(script):
            block = _object_at(script, ajax.end() - 1)
            # Only recognise the literal AJAX data object with downprocess.
            for data in re.finditer(r"\bdata\s*:\s*\{([^{}]*)\}", block):
                mapping = data.group(1)
                if not re.search(r"""(?:^|,)\s*['"]?action['"]?\s*:\s*(['"])downprocess\1\s*(?:,|$)""", mapping):
                    continue
                sign = re.search(
                    r"""(?:^|,)\s*['"]?sign['"]?\s*:\s*(""" + _IDENTIFIER + r")\s*(?:,|$)",
                    mapping,
                )
                endpoint = re.search(r"""\burl\s*:\s*(['"])([^'"\r\n]+)\1""", block)
                method = re.search(r"""\b(?:type|method)\s*:\s*(['"])post\1""", block, re.I)
                if not sign or not endpoint or not method:
                    raise LanzouError("Unsupported download request structure")
                # Empty initial declarations are ignored; ambiguity is rejected.
                variable = re.escape(sign.group(1))
                assignments = re.findall(
                    r"(?<![\w$])(?:var|let|const)\s+" + variable +
                    r"""\s*=\s*(['"])([A-Za-z0-9_+=/-]+)\1\s*;""",
                    script[:ajax.start()],
                )
                values = {value for _, value in assignments}
                if len(values) != 1:
                    raise LanzouError("Missing or ambiguous download signature")
                candidates.append((_api_url(page_url, endpoint.group(2)), values.pop()))
    if len(candidates) != 1:
        raise LanzouError("Missing or ambiguous Lanzou download request")
    return candidates[0]


def _read_response(response, maximum, content_types):
    if response.status_code != 200:
        raise LanzouError("Unexpected HTTP status: " + str(response.status_code))
    kind = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
    if kind not in content_types:
        raise LanzouError("Unexpected HTTP content type")
    chunks = bytearray()
    for chunk in response.iter_content(chunk_size=8192):
        chunks.extend(chunk)
        if len(chunks) > maximum:
            raise LanzouError("HTTP response exceeds diagnostic limit")
    try:
        return chunks.decode("utf-8-sig")
    except UnicodeError:
        raise LanzouError("Invalid UTF-8 response") from None


def _download_url(payload, expected_filename):
    if not isinstance(payload, dict) or str(payload.get("zt")) != "1":
        raise LanzouError("Lanzou did not return a successful result")
    if payload.get("inf") != expected_filename:
        raise LanzouError("Unexpected archive filename")
    origin = payload.get("dom")
    parts = _https_parts(origin, DOWNLOAD_HOSTS)
    if parts.path not in ("", "/") or parts.query:
        raise LanzouError("Unexpected download origin")
    token = payload.get("url")
    if not isinstance(token, str) or not token or len(token) > 8192:
        raise LanzouError("Missing or invalid download path")
    # Lanzou also returns opaque signed queries (e.g. "?token"), not
    # just relative paths. Keep the original encoding and query intact.
    path, separator, query = token.partition("?")
    if path:
        if (not re.fullmatch(r"[A-Za-z0-9_./%+=~-]+", path)
                or re.search(r"%(?![0-9A-Fa-f]{2})", path)
                or not re.fullmatch(r"[A-Za-z0-9_./+=~-]+", unquote(path))
                or any(p in ("", ".", "..") for p in unquote(path).split("/"))):
            raise LanzouError("Unexpected download path")
    elif not separator:
        raise LanzouError("Unexpected download path")
    if separator:
        # The observed format is one opaque token, not a parameter map.
        # A slash in its value is not a filesystem/path separator.
        if (not re.fullmatch(r"[A-Za-z0-9_./%+=~-]+", query)
                or re.search(r"%(?![0-9A-Fa-f]{2})", query)
                or not re.fullmatch(r"[A-Za-z0-9_./+=~-]+", unquote(query))):
            raise LanzouError("Unexpected signed download query")
    return origin.rstrip("/") + "/file/" + token


def resolve_lanzou_download_link(
        url=SHARE_URL, password="eots", expected_filename=EXPECTED_FILENAME,
        *, session=None):
    """Resolve only. No archive GET, redirects, extraction or execution.

    The returned signed URL is sensitive and must not be logged.
    """
    _validate_share(url)
    owns_session = session is None
    session = requests.Session() if owns_session else session
    try:
        with session.get(url, headers=HEADERS, timeout=TIMEOUT,
                         stream=True, allow_redirects=False) as response:
            html = _read_response(response, MAX_PAGE, {"text/html"})
        endpoint, signature = parse_download_request(html, url)
        origin = "https://" + SHARE_HOST
        headers = dict(HEADERS, Origin=origin, Referer=url)
        with session.post(
            endpoint, headers=headers, timeout=TIMEOUT,
            stream=True, allow_redirects=False,
            data={"action": "downprocess", "sign": signature,
                  "kd": "1", "p": password or ""},
        ) as response:
            body = _read_response(response, MAX_JSON, {"text/json", "application/json"})
        try:
            payload = json.loads(body)
        except ValueError:
            raise LanzouError("Invalid Lanzou JSON response") from None
        return _download_url(payload, expected_filename)
    except requests.RequestException:
        raise LanzouError("Lanzou HTTP request failed") from None
    finally:
        if owns_session:
            session.close()


if __name__ == "__main__":
    try:
        resolved = resolve_lanzou_download_link()
        print("Lanzou link resolution: PASS")
        print("Expected archive:", EXPECTED_FILENAME)
        print("Download host:", urlsplit(resolved).hostname)
        print("Archive not requested; signed URL not displayed.")
    except LanzouError as exc:
        print("Lanzou link resolution: FAIL:", exc)
        raise SystemExit(1)

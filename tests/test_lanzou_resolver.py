"""Offline regression tests. No real network or recorder startup.

python -m unittest discover -s tests -p test_lanzou_resolver.py -v
"""
import json
import unittest
from unittest.mock import MagicMock

import requests

from lanzou_resolver import (
    EXPECTED_FILENAME, SHARE_URL, MAX_PAGE, LanzouError,
    parse_download_request, resolve_lanzou_download_link,
)

API = "https://apifile2.woozooo.com/ajaxfile.php?file=219989236"
HOST = "https://developer4.lanrar.com"
# Synthetic token, not a captured live signature.
SIGN = "synthetic_123-abc"
NEW = """
<html><script>
function down_p(){
    var isngis = '';
    var isngis = 'synthetic_123-abc';
    // var isngis = 'commented_decoy';
    /* $.ajax({type:'post', url:'https://evil.example/api',
       data:{action:'downprocess',sign:decoy}}); */
    $.ajax({
        type : 'post',
        url : 'https://apifile2.woozooo.com/ajaxfile.php?file=219989236',////
        //data : { 'action':'downprocess','sign':wrong,'kd':1,'p':pwd },
        data : { 'action':'downprocess','sign':isngis,'kd':kdns,'p':pwd, },
        success:function(msg){
            if(msg.zt == '1'){
                $("#downajax").html("<a href="+msg.dom+"/file/"+msg.url+">");
            }
        }
    });
}
</script></html>
"""
OLD = """
<script>
var skdklds = 'synthetic_123-abc';
$.ajax({type:"post",url:"/ajaxm.php",
    data:{action:"downprocess",sign:skdklds,p:pwd,kd:1}});
</script>
"""


def response(body, content_type="text/html", status=200):
    obj = MagicMock()
    obj.__enter__.return_value = obj
    obj.status_code = status
    obj.headers = {"Content-Type": content_type}
    obj.iter_content.return_value = [body.encode("utf-8")]
    return obj


def session_for(html=NEW, payload=None):
    if payload is None:
        payload = {"zt": 1, "inf": EXPECTED_FILENAME,
                   "dom": HOST, "url": "synthetic/path-123"}
    session = MagicMock()
    session.get.return_value = response(html)
    session.post.return_value = response(json.dumps(payload), "text/json;charset=utf-8")
    return session


class LanzouResolverTests(unittest.TestCase):
    def test_current_page_and_commented_decoys(self):
        self.assertEqual(parse_download_request(NEW), (API, SIGN))

    def test_renamed_variable_and_file_id(self):
        html = NEW.replace("isngis", "renamed_$42").replace("219989236", "123456")
        self.assertEqual(parse_download_request(html),
                         (API.replace("219989236", "123456"), SIGN))

    def test_synthetic_old_page(self):
        self.assertEqual(parse_download_request(OLD),
                         ("https://wweb.lanzouv.com/ajaxm.php", SIGN))

    def test_empty_signature(self):
        with self.assertRaises(LanzouError):
            parse_download_request(NEW.replace(SIGN, ""))

    def test_ambiguous_signature(self):
        html = NEW.replace("var isngis = '';", "var isngis = 'other';")
        with self.assertRaises(LanzouError):
            parse_download_request(html)

    def test_missing_request(self):
        with self.assertRaises(LanzouError):
            parse_download_request("<html>Access denied</html>")

    def test_ambiguous_requests(self):
        with self.assertRaises(LanzouError):
            parse_download_request(NEW + NEW)

    def test_untrusted_api_never_posted(self):
        for endpoint in ("https://evil.example/ajaxfile.php?file=1",
                         "https://apifile2.woozooo.com.evil.example/ajaxfile.php?file=1",
                         "http://apifile2.woozooo.com/ajaxfile.php?file=1",
                         "https://apifile2.woozooo.com:444/ajaxfile.php?file=1"):
            with self.subTest(endpoint=endpoint):
                session = session_for(NEW.replace(API, endpoint))
                with self.assertRaises(LanzouError):
                    resolve_lanzou_download_link(session=session)
                session.post.assert_not_called()

    def test_resolution_stops_before_archive_get(self):
        session = session_for()
        resolved = resolve_lanzou_download_link(session=session)
        self.assertEqual(resolved, HOST + "/file/synthetic/path-123")
        session.get.assert_called_once()
        self.assertEqual(session.get.call_args.args[0], SHARE_URL)
        session.post.assert_called_once()
        self.assertEqual(session.post.call_args.args[0], API)
        self.assertEqual(session.post.call_args.kwargs["data"]["sign"], SIGN)
        for call in (session.get.call_args, session.post.call_args):
            self.assertFalse(call.kwargs["allow_redirects"])
            self.assertTrue(call.kwargs["stream"])
            self.assertIn("timeout", call.kwargs)

    def test_query_only_signed_download_url(self):
        token = "?syntheticA/B%2Bcd=="
        session = session_for(payload={"zt": 1, "inf": EXPECTED_FILENAME,
                                       "dom": HOST, "url": token})
        self.assertEqual(resolve_lanzou_download_link(session=session),
                         HOST + "/file/" + token)
        session.get.assert_called_once()

    def test_path_with_signed_query(self):
        token = "synthetic/path?opaque/Token%2Fabc+123="
        session = session_for(payload={"zt": 1, "inf": EXPECTED_FILENAME,
                                       "dom": HOST, "url": token})
        self.assertEqual(resolve_lanzou_download_link(session=session),
                         HOST + "/file/" + token)
        session.get.assert_called_once()

    def test_invalid_signed_query_or_path(self):
        for token in ("?", "?abc#fragment", "?abc?def", "?abc&def",
                      "?abc%ZZ", "?abc%00", "?abc%0a", "?abc%5c",
                      "?abc%23", "?abc%252f", "a/../b?token",
                      "a/%2e%2e/b?token", "%2fexternal?token",
                      "a/%5c?token", "a/%00?token", "a/%252e?token",
                      "//external?token", "?abc def"):
            with self.subTest(token=token):
                session = session_for(payload={
                    "zt": 1, "inf": EXPECTED_FILENAME,
                    "dom": HOST, "url": token})
                with self.assertRaises(LanzouError):
                    resolve_lanzou_download_link(session=session)
                session.get.assert_called_once()

    def test_bad_api_payload(self):
        baseline = {"zt": 1, "inf": EXPECTED_FILENAME,
                    "dom": HOST, "url": "synthetic/path"}
        for override in (
            {"zt": 0}, {"inf": "other.zip"}, {"dom": "https://evil.example"},
            {"dom": "http://developer4.lanrar.com"},
            {"url": "../evil"}, {"url": "%2e%2e/evil"}, {"url": "//evil.example"},
            {"url": ""}, {"dom": None},
        ):
            with self.subTest(override=override):
                session = session_for(payload=dict(baseline, **override))
                with self.assertRaises(LanzouError):
                    resolve_lanzou_download_link(session=session)
                session.get.assert_called_once()

    def test_invalid_json(self):
        session = session_for()
        session.post.return_value = response("not JSON", "application/json")
        with self.assertRaisesRegex(LanzouError, "Invalid Lanzou JSON"):
            resolve_lanzou_download_link(session=session)

    def test_redirect_refused(self):
        for method in ("get", "post"):
            session = session_for()
            getattr(session, method).return_value = response("", status=302)
            with self.assertRaisesRegex(LanzouError, "302"):
                resolve_lanzou_download_link(session=session)
            session.get.assert_called_once()

    def test_oversized_page(self):
        session = session_for()
        session.get.return_value = response("x" * (MAX_PAGE + 1))
        with self.assertRaisesRegex(LanzouError, "exceeds"):
            resolve_lanzou_download_link(session=session)
        session.post.assert_not_called()

    def test_non_html_response(self):
        session = session_for()
        session.get.return_value = response("not HTML", "application/zip")
        with self.assertRaisesRegex(LanzouError, "content type"):
            resolve_lanzou_download_link(session=session)
        session.post.assert_not_called()

    def test_network_exception_does_not_expose_tokens(self):
        session = session_for()
        session.get.side_effect = requests.Timeout("secret signed URL")
        with self.assertRaises(LanzouError) as caught:
            resolve_lanzou_download_link(session=session)
        self.assertNotIn("secret", str(caught.exception))

    def test_untrusted_share_never_requested(self):
        session = session_for()
        with self.assertRaises(LanzouError):
            resolve_lanzou_download_link("https://evil.example/a", session=session)
        session.get.assert_not_called()


if __name__ == "__main__":
    unittest.main()

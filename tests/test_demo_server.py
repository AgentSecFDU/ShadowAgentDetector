import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest.mock import patch

from shadow_agent_detector import demo_server


# 本地回环请求不走环境变量里的 HTTP 代理
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class DemoServerTest(unittest.TestCase):
    def setUp(self):
        demo_server.EVENTS.clear()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), demo_server.Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def _post(self, body, token=None):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(self.url + "/v1/agent-detections", json.dumps(body).encode(), headers)
        return _OPENER.open(request, timeout=5).status

    def test_events_are_bounded(self):
        for index in range(demo_server.MAX_EVENTS + 5):
            demo_server.EVENTS.append({"i": index})
        self.assertEqual(len(demo_server.EVENTS), demo_server.MAX_EVENTS)
        self.assertEqual(demo_server.EVENTS[0]["i"], 5)

    def test_post_and_list(self):
        self.assertEqual(self._post({"event_type": "x"}), 204)
        with _OPENER.open(self.url + "/events", timeout=5) as response:
            self.assertEqual(json.loads(response.read()), [{"event_type": "x"}])

    def test_token_is_enforced_when_configured(self):
        with patch.object(demo_server, "TOKEN", "secret"):
            with self.assertRaises(urllib.error.HTTPError) as error:
                self._post({"event_type": "x"}, token="wrong")
            self.assertEqual(error.exception.code, 401)
            self.assertEqual(self._post({"event_type": "x"}, token="secret"), 204)

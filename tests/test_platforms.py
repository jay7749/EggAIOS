# SPDX-License-Identifier: Apache-2.0
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
import unittest
from unittest.mock import patch

from egg.platforms import LocalOllama, _chat_ollama_port


class LocalOllamaTests(unittest.TestCase):
    def test_model_probe_and_chat_use_one_explicit_loopback_port(self):
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def respond(self, body):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(body).encode() + b"\n")

            def do_GET(self):
                requests.append((self.path, None))
                data = {"/api/version":{"version":"test"},
                        "/api/tags":{"models":[{"name":"remote:cloud"},{"name":"local-model"}]}}
                self.respond(data[self.path])

            def do_POST(self):
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                requests.append((self.path, data["model"]))
                replies = {"/api/show":{"capabilities":["completion"]},
                           "/api/chat":{"message":{"content":"local response"},"done":True}}
                self.respond(replies[self.path])

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            service = threading.Thread(target=server.serve_forever)
            service.start()
            try:
                with patch.dict(os.environ, {"EGG_OLLAMA_PORT": str(server.server_port)}):
                    local = LocalOllama(_chat_ollama_port())
                answer = local.run("fixture", ".", threading.Event(), 5, lambda _:None)
                self.assertTrue(answer["ok"])
                self.assertEqual(answer["text"], "local response")
                self.assertEqual(requests, [("/api/version", None), ("/api/tags", None),
                                            ("/api/show", "local-model"), ("/api/chat", "local-model")])
            finally:
                server.shutdown()
                service.join(timeout=5)

    def test_invalid_override_never_falls_back_to_the_shared_service(self):
        with (patch.dict(os.environ, {"EGG_OLLAMA_PORT":"127.0.0.1:11434"}),
              patch("egg.platforms.http.client.HTTPConnection") as connect):
            local = LocalOllama(_chat_ollama_port())
            result = local.run("fixture", ".", threading.Event(), 5, lambda _:None)
        self.assertEqual(result["error"], "unavailable")
        connect.assert_not_called()

    def test_default_port_is_preserved(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(_chat_ollama_port(), 11434)
        self.assertEqual(LocalOllama().port, 11434)

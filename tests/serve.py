"""Local HTTP server for resource encryption browser tests."""

from http.server import (
    SimpleHTTPRequestHandler,
    ThreadingHTTPServer,
)
from pathlib import Path
from functools import partial


class TestRequestHandler(SimpleHTTPRequestHandler):

    def end_headers(self):
        self.send_header(
            "Cross-Origin-Opener-Policy",
            "same-origin",
        )

        self.send_header(
            "Cross-Origin-Embedder-Policy",
            "require-corp",
        )

        super().end_headers()


def main():
    root = Path(__file__).resolve().parent.parent

    handler = partial(
        TestRequestHandler,
        directory=str(root),
    )

    with ThreadingHTTPServer(
        ("127.0.0.1", 8765),
        handler,
    ) as server:
        print(
            "Resource encryption test server: "
            "http://127.0.0.1:8765"
        )

        server.serve_forever()


if __name__ == "__main__":
    main()

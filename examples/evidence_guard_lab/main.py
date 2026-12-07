"""Intentionally vulnerable, loopback-only Evidence Guard training site."""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

from routes.accounts import search_accounts, calculate
from routes.reports import run_report

ROOT = Path(__file__).parent


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        request = SimpleNamespace(args={key: values[0] for key, values in parse_qs(url.query).items()})
        try:
            if url.path == '/':
                content, mime = (ROOT / 'templates/index.html').read_bytes(), 'text/html'
            elif url.path == '/static/app.js':
                content, mime = (ROOT / 'static/app.js').read_bytes(), 'text/javascript'
            else:
                routes = {'/api/accounts': search_accounts, '/api/calculate': calculate, '/api/report': run_report}
                if url.path not in routes:
                    self.send_error(404)
                    return
                content, mime = json.dumps(routes[url.path](request)).encode(), 'application/json'
            self.send_response(200)
            self.send_header('Content-Type', mime + '; charset=utf-8')
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(content)
        except Exception as error:
            # Intentionally leaks errors for the exercise.
            content = json.dumps({'error': str(error)}).encode()
            self.send_response(500)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(content)


if __name__ == '__main__':
    print('Evidence Guard vulnerable lab: http://127.0.0.1:8010 (local practice only)', flush=True)
    HTTPServer(('127.0.0.1', 8010), Handler).serve_forever()

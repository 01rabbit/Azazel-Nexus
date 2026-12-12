"""Field console HTTP server (prototype): 127.0.0.1:8450 only.

    python3 -I tools/field_console/server.py

Views: the Field COP screens and the linked loop (read only), network role
assignment (changes host networking as root) and the M.I.O. route (writes the
route file the advice prototype reads). There is no operator login: anyone who can reach
loopback on the tablet can use it. That is below the Zero Trust baseline and
acceptable only for this prototype (see docs/dominion/field-console.md).

Defences that are in place: loopback bind; the Host header must name
127.0.0.1:8450 or localhost:8450 (DNS rebinding); state changes are POST with
a JSON body, a per-process random token in a header, and a matching Origin
when one is sent; a strict Content-Security-Policy; nothing loaded from
outside. Request bodies (which may carry a Wi-Fi passphrase) are never logged.
"""

from __future__ import annotations

import argparse
import hmac
import json
import secrets
import sys
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:  # `python3 -I` does not add the script's directory
    sys.path.insert(0, str(HERE))

import console_state  # noqa: E402
import dashboard  # noqa: E402
import mioroute  # noqa: E402
import netroles  # noqa: E402
import recommission  # noqa: E402

HOST = "127.0.0.1"
PORT = 8450
ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
ALLOWED_ORIGINS = {f"http://{h}" for h in ALLOWED_HOSTS}
TOKEN_HEADER = "X-Field-Console-Token"
MAX_BODY = 16 * 1024
STATIC = HERE / "static"
STATIC_FILES = {"app.css": "text/css; charset=utf-8", "app.js": "text/javascript; charset=utf-8",
                "cop.css": "text/css; charset=utf-8", "cop.js": "text/javascript; charset=utf-8",
                "labels.json": "application/json; charset=utf-8", "mark.png": "image/png"}
CSP = ("default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
       "base-uri 'none'; form-action 'none'")
TOKEN = secrets.token_urlsafe(32)
#: One network change at a time.
NET_LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    server_version = "azazel-field-console"
    sys_version = ""
    env = netroles.Env()
    dash = dashboard.Dashboard()

    def log_message(self, fmt, *args):  # request line and status only; never a body
        sys.stderr.write("field-console: %s %s\n" % (self.address_string(), fmt % args))

    def _headers(self, status: int, ctype: str, length: int) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _send(self, status: int, body: bytes, ctype: str) -> None:
        self._headers(status, ctype, len(body))
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, value) -> None:
        self._send(status, json.dumps(value, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    def _host_ok(self) -> bool:
        if self.headers.get("Host", "") in ALLOWED_HOSTS:
            return True
        self._json(HTTPStatus.MISDIRECTED_REQUEST, {"error": "この宛先名では使えません。"})
        return False

    def do_GET(self):
        if not self._host_ok():
            return
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            page = (STATIC / "index.html").read_text(encoding="utf-8").replace("__CSRF_TOKEN__", TOKEN)
            self._send(HTTPStatus.OK, page.encode("utf-8"), "text/html; charset=utf-8")
        elif path.startswith("/static/") and path[len("/static/"):] in STATIC_FILES:
            name = path[len("/static/"):]
            self._send(HTTPStatus.OK, (STATIC / name).read_bytes(), STATIC_FILES[name])
        elif path == "/api/state":
            self._json(HTTPStatus.OK, console_state.collect())
        elif path == "/api/advice":
            # The newest M.I.O. advice record only (a file read), for the SOC screen.
            # Also the cheap reads the dashboard's loop picture needs (no status run).
            self._json(HTTPStatus.OK, {"advice": console_state.latest_advice(),
                                       "loop": console_state.loop_light(),
                                       "mio_route": mioroute.read_current()})
        elif path == "/api/dashboard":
            status, body = self.dash.document()
            self._send(status, body, "application/json; charset=utf-8")
        elif path == "/api/net":
            self._json(HTTPStatus.OK, netroles.overview(self.env))
        elif path == "/api/users":
            self._json(HTTPStatus.OK, console_state.users_light())
        elif path == "/api/recommission":
            self._json(HTTPStatus.OK, recommission.overview())
        elif path == "/api/mio-route":
            body = mioroute.overview()
            body["trial"] = mioroute.trial_state()
            self._json(HTTPStatus.OK, body)
        else:
            self._json(HTTPStatus.NOT_FOUND, {"error": "見つかりません。"})

    do_HEAD = do_GET

    def _body(self):
        """The JSON body of a state-changing request, or None after a refusal."""
        if not self._host_ok():
            return None
        token = self.headers.get(TOKEN_HEADER, "")
        if not hmac.compare_digest(token.encode(), TOKEN.encode()):
            self._json(HTTPStatus.FORBIDDEN, {"error": "画面を読み込み直してください（トークンが合いません）。"})
            return None
        origin = self.headers.get("Origin")
        if origin is not None and origin not in ALLOWED_ORIGINS:
            self._json(HTTPStatus.FORBIDDEN, {"error": "この画面以外からの操作は受け付けません。"})
            return None
        if self.headers.get_content_type() != "application/json":
            self._json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "JSON で送ってください。"})
            return None
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            self._json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "送られた内容が大きすぎます。"})
            return None
        try:
            value = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            value = None
        if not isinstance(value, dict):
            self._json(HTTPStatus.BAD_REQUEST, {"error": "送られた内容が読めません。"})
            return None
        return value

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path not in ("/api/net/plan", "/api/net/apply", "/api/net/confirm", "/api/net/rollback",
                        "/api/mio-route", "/api/mio-trial", "/api/recommission/start", "/api/ap/join", "/api/users", "/api/service/restart"):
            if self._host_ok():
                self._json(HTTPStatus.NOT_FOUND, {"error": "見つかりません。"})
            return
        body = self._body()
        if body is None:
            return
        if not NET_LOCK.acquire(blocking=False):
            self._json(HTTPStatus.CONFLICT, {"error": "別の変更を処理中です。少し待ってください。"})
            return
        try:
            if path == "/api/mio-route":
                self._json(HTTPStatus.OK, mioroute.write(body))
            elif path == "/api/mio-trial":
                self._json(HTTPStatus.OK, mioroute.trial_start())
            elif path == "/api/service/restart":
                self._json(HTTPStatus.OK, console_state.restart_service(str(body.get("unit", ""))))
            elif path == "/api/users":
                import usershape
                try:
                    config = usershape.update(usershape.load(), usershape.leases(), body)
                except usershape.Refused as exc:
                    self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                usershape.save(config)
                usershape.reconcile(force=True)
                errors = list(usershape.LAST_ERRORS)
                view = console_state.users_light()
                view["applied"] = not errors
                if errors:
                    view["error"] = "設定は保存しましたが、帯域の反映に失敗しました：" + errors[0]
                self._json(HTTPStatus.OK, view)
            elif path == "/api/ap/join":
                self._json(HTTPStatus.OK, console_state.ap_join())
            elif path == "/api/recommission/start":
                if netroles.pending(self.env):
                    raise netroles.NetRolesError("経路の変更がまだ確定していません。先に確定してください。")
                mode = body.get("mode", "full")
                if mode not in recommission.MODES:
                    self._json(HTTPStatus.BAD_REQUEST, {"error": "種類が正しくありません。"})
                    return
                try:
                    self._json(HTTPStatus.OK, recommission.start(mode))
                except RuntimeError as exc:
                    self._json(HTTPStatus.CONFLICT, {"error": str(exc)})
            elif path == "/api/net/plan":
                plan = netroles.plan_from_request(self.env, body)
                self._json(HTTPStatus.OK, plan.public(self.env))
            elif path == "/api/net/apply":
                plan = netroles.plan_from_request(self.env, body)
                if plan.errors:
                    self._json(HTTPStatus.UNPROCESSABLE_ENTITY, plan.public(self.env))
                    return
                result = netroles.apply(self.env, plan)
                self._json(HTTPStatus.OK, {"plan": plan.public(self.env), "result": result})
            elif path == "/api/net/confirm":
                self._json(HTTPStatus.OK, netroles.confirm(self.env))
            else:
                self._json(HTTPStatus.OK, netroles.rollback(self.env))
        except (netroles.NetRolesError, mioroute.RouteError) as exc:
            self._json(HTTPStatus.CONFLICT, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001 - name the type only; a message could carry input
            self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"処理に失敗しました（{type(exc).__name__}）。"})
        finally:
            NET_LOCK.release()
            body.clear()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="field-console")
    parser.add_argument("--nexus-python", default=dashboard.NEXUS_PYTHON,
                        help="the interpreter that has azazel_nexus installed")
    parser.add_argument("--nexus-path", action="append", default=[],
                        help="a source tree to import azazel_nexus from (demo on a workstation)")
    parser.add_argument("--fixture", type=Path, default=None,
                        help="show a saved status read model on the dashboard (demo; the page says so)")
    parser.add_argument("--port", type=int, default=PORT,
                        help="loopback port (demo on a workstation; the unit uses 8450)")
    args = parser.parse_args(argv)
    global ALLOWED_HOSTS, ALLOWED_ORIGINS
    ALLOWED_HOSTS = {f"127.0.0.1:{args.port}", f"localhost:{args.port}"}
    ALLOWED_ORIGINS = {f"http://{h}" for h in ALLOWED_HOSTS}
    Handler.dash = dashboard.Dashboard(python=args.nexus_python, paths=args.nexus_path,
                                       fixture=args.fixture)
    server = ThreadingHTTPServer((HOST, args.port), Handler)
    server.daemon_threads = True
    sys.stderr.write(f"field-console: http://{HOST}:{args.port}/\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())

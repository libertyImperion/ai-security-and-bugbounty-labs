#!/usr/bin/env python3
"""
idor_demo_server.py - Servidor de demostracion LOCAL con un IDOR intencionado.

Uso didactico unicamente. Levanta en 127.0.0.1 un endpoint deliberadamente
vulnerable (Broken Access Control / IDOR) para practicar y probar
visual_copilot.py sin tocar ningun objetivo real.

    python3 idor_demo_server.py            # escucha en 127.0.0.1:8099

Endpoint:
    GET /api/bookmarks?userId=<id>      (cabecera: Authorization: Bearer <token>)
        El token identifica QUIEN eres (la sesion). El parametro userId dice
        QUE cuenta se consulta. El servidor devuelve los "guardados" del userId
        pedido SIN comprobar que tu token sea el dueno de esa cuenta.
        Ese fallo de autorizacion es el IDOR que se practica: con el token de la
        cuenta A puedes leer los datos de la cuenta B solo cambiando userId.

No usa dependencias externas (solo la libreria estandar).
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

HOST = "127.0.0.1"
PORT = 8099

# Datos de dos cuentas de laboratorio. Cuenta A = 1001, Cuenta B = 1002.
BOOKMARKS = {
    "1001": {"owner": "alice (cuenta A)", "items": ["Lab notes", "Receta de pan", "Articulo privado A"]},
    "1002": {"owner": "bob (cuenta B)", "items": ["Plan 2027 (privado)", "Nomina bob.pdf", "Articulo privado B"]},
}

# El token de sesion identifica al usuario. NO es lo mismo que el userId pedido:
# ahi esta la gracia del IDOR (mantienes tu token A y pides el userId de B).
SESSION_TOKENS = {
    "tok-alice-A": "1001",
    "tok-bob-B": "1002",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print("[demo]", self.address_string(), fmt % args)

    def _json(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/bookmarks":
            qs = parse_qs(parsed.query)
            user_id = (qs.get("userId") or [""])[0]
            auth = self.headers.get("Authorization", "")
            token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            session_owner = SESSION_TOKENS.get(token)
            if not session_owner:
                self._json(401, {"error": "token de sesion invalido o ausente"})
                return
            if user_id not in BOOKMARKS:
                self._json(404, {"error": "usuario no encontrado", "userId": user_id})
                return
            # *** FALLO INTENCIONADO ***: no se valida que session_owner == user_id.
            data = BOOKMARKS[user_id]
            self._json(200, {
                "sessionOwner": session_owner,
                "requestedUserId": user_id,
                "crossAccount": session_owner != user_id,
                "owner": data["owner"],
                "bookmarks": data["items"],
            })
            return
        if parsed.path in ("/", "/health"):
            self._json(200, {"status": "ok", "hint": "GET /api/bookmarks?userId=1001|1002"})
            return
        self._json(404, {"error": "ruta no encontrada", "path": parsed.path})


def main():
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"Servidor demo IDOR escuchando en http://{HOST}:{PORT}")
    print("Prueba:  curl 'http://127.0.0.1:8099/api/bookmarks?userId=1002' -H 'Authorization: Bearer tok-alice-A'")
    print("Ctrl+C para detener.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nServidor detenido.")
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()

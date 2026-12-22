#!/usr/bin/env python3
"""
visual_copilot.py - Agente Visual Local (Modo Caligrafia)  v1.0.0

Copiloto LOCAL para practicar pruebas de control de acceso (IDOR / Broken
Access Control) de forma lenta, visible y SIEMPRE con confirmacion humana.

Que hace
--------
1. Lee una peticion HTTP exportada (p. ej. desde Caido) desde un fichero.
2. Prepara una variante cambiando el identificador de "cuenta A" por el de
   "cuenta B" (sustitucion mecanica y verificable), y pide a tu modelo local
   Ollama (qwen2.5-coder:14b por defecto) una narracion en lenguaje claro de
   que cambia y que mirar en la respuesta.
3. Abre Chromium con Playwright en modo visible y en camara lenta
   (headless=False, slow_mo=1500), enrutando por tu proxy de Caido
   (127.0.0.1:8080) para que quede registrado.
4. SE DETIENE SIEMPRE antes de enviar nada y te muestra la peticion exacta.
   Solo envia cuando TU pulsas ENTER. Ctrl+C cancela sin enviar.
5. Muestra el codigo de estado y un extracto de la respuesta, con la leyenda
   de interpretacion (200 con datos de otra cuenta = posible IDOR a validar
   manualmente; 401/403/404 = acceso protegido).

Filosofia de seguridad
-----------------------
* Solo objetivos LOCALES por defecto: 127.0.0.1, localhost, ::1 y *.test.
  Para cualquier otro host hace falta --i-have-authorization Y teclear el
  host completo cuando se te pida. Nunca hay objetivos reales codificados.
* Una sola peticion por ejecucion. Sin escaneres, sin bucles, sin ruido.
* El humano siempre tiene el freno (ENTER) y la IA solo asiste; nada se
  envia ni se "confirma" de forma automatica.

Uso tipico
----------
    # 1) En una terminal: levanta el laboratorio local
    python3 samples/idor_demo_server.py

    # 2) En otra terminal: practica contra el, sin proxy
    python3 visual_copilot.py \
        --request samples/idor_demo_request.txt \
        --scheme http --from-id 1001 --to-id 1002 --no-proxy

    # Uso real (solo en objetivos autorizados y en scope), via Caido:
    python3 visual_copilot.py --request peticion_exportada.txt \
        --from-id <ID_A> --to-id <ID_B>
"""
from __future__ import annotations

import argparse
import difflib
import ipaddress
import json
import sys
import textwrap
import urllib.request
from urllib.parse import urlsplit

DEFAULT_PROXY = "http://127.0.0.1:8080"          # Caido / Burp
DEFAULT_OLLAMA = "http://127.0.0.1:11434"
DEFAULT_MODEL = "qwen2.5-coder:14b"

LOCAL_SUFFIXES = (".test",)
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "0.0.0.0"}


# --------------------------------------------------------------------------- #
# Utilidades de consola
# --------------------------------------------------------------------------- #
def rule(char="-", width=72):
    print(char * width)


def banner(title):
    rule("=")
    print(f"  {title}")
    rule("=")


# --------------------------------------------------------------------------- #
# Parseo de la peticion HTTP exportada
# --------------------------------------------------------------------------- #
class HttpRequest:
    def __init__(self, method, target, http_version, headers, body):
        self.method = method
        self.target = target          # lo que va en la linea de peticion
        self.http_version = http_version
        self.headers = headers        # lista de (clave, valor) conservando orden
        self.body = body              # str

    @property
    def host(self):
        for k, v in self.headers:
            if k.lower() == "host":
                return v.strip()
        # Si el target es una URL absoluta, saca el host de ahi.
        sp = urlsplit(self.target)
        return sp.netloc or ""

    def header_get(self, name):
        for k, v in self.headers:
            if k.lower() == name.lower():
                return v
        return None

    def full_url(self, scheme):
        sp = urlsplit(self.target)
        if sp.scheme and sp.netloc:
            return self.target                      # ya es URL absoluta
        host = self.host
        path = self.target if self.target.startswith("/") else "/" + self.target
        return f"{scheme}://{host}{path}"

    def raw(self):
        lines = [f"{self.method} {self.target} {self.http_version}"]
        for k, v in self.headers:
            lines.append(f"{k}: {v}")
        text = "\r\n".join(lines) + "\r\n\r\n"
        if self.body:
            text += self.body
        return text

    def clone(self):
        return HttpRequest(self.method, self.target, self.http_version,
                           [list(h) for h in self.headers], self.body)


def parse_request_file(path) -> HttpRequest:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        content = fh.read()
    # Separar cabeceras y cuerpo por la primera linea en blanco.
    norm = content.replace("\r\n", "\n")
    if "\n\n" in norm:
        head, body = norm.split("\n\n", 1)
    else:
        head, body = norm, ""
    head_lines = [ln for ln in head.split("\n") if ln.strip() != ""]
    if not head_lines:
        raise ValueError("El fichero de peticion esta vacio.")
    request_line = head_lines[0].split()
    if len(request_line) < 2:
        raise ValueError(f"Linea de peticion no valida: {head_lines[0]!r}")
    method = request_line[0]
    target = request_line[1]
    http_version = request_line[2] if len(request_line) > 2 else "HTTP/1.1"
    headers = []
    for ln in head_lines[1:]:
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        headers.append([k.strip(), v.strip()])
    return HttpRequest(method, target, http_version, headers, body)


# --------------------------------------------------------------------------- #
# Sustitucion mecanica A -> B
# --------------------------------------------------------------------------- #
def swap_identifier(req: HttpRequest, from_id: str, to_id: str):
    """Devuelve (nueva_peticion, n_sustituciones). Sustituye en target, cabeceras y cuerpo."""
    count = 0
    new = req.clone()

    def sub(text):
        nonlocal count
        if not text or from_id not in text:
            return text
        n = text.count(from_id)
        count += n
        return text.replace(from_id, to_id)

    new.target = sub(new.target)
    for h in new.headers:
        h[1] = sub(h[1])
    new.body = sub(new.body)
    return new, count


def unified_diff(before: str, after: str) -> str:
    diff = difflib.unified_diff(
        before.splitlines(), after.splitlines(),
        fromfile="PETICION ORIGINAL (cuenta A)",
        tofile="PETICION MODIFICADA (cuenta B)",
        lineterm="",
    )
    return "\n".join(diff)


# --------------------------------------------------------------------------- #
# Narracion con Ollama (rol asesor, nunca decide por ti)
# --------------------------------------------------------------------------- #
def ollama_narrate(base_url, model, original_raw, modified_raw, from_id, to_id, verdict_url):
    prompt = textwrap.dedent(f"""\
        Eres un mentor de seguridad web. Explica en espanol, en 4-6 lineas y en
        lenguaje claro para un principiante, que diferencia hay entre estas dos
        peticiones HTTP y como se interpreta la respuesta para una prueba de
        IDOR / Broken Access Control. Se conciso. No incluyas codigo.

        Se ha sustituido el identificador "{from_id}" (cuenta A) por "{to_id}"
        (cuenta B). La peticion se enviara con la sesion de la cuenta A a:
        {verdict_url}

        PETICION ORIGINAL:
        {original_raw}

        PETICION MODIFICADA:
        {modified_raw}

        Recuerda al final, en una linea, que un 200 con datos de la otra cuenta
        hay que VALIDARLO manualmente antes de reportar (nada de falsos positivos).
    """)
    payload = json.dumps({
        "model": model,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0.2},
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}/api/generate", data=payload,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return (data.get("response") or "").strip()
    except Exception as exc:  # noqa: BLE001
        return f"(No se pudo obtener la narracion de Ollama: {exc})"


# --------------------------------------------------------------------------- #
# Guardas de alcance (scope)
# --------------------------------------------------------------------------- #
def host_is_local(host: str) -> bool:
    h = host.split(":")[0].strip().lower()
    if h in LOCAL_HOSTS:
        return True
    if any(h.endswith(suf) for suf in LOCAL_SUFFIXES):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def enforce_scope(host: str, authorized: bool):
    if host_is_local(host):
        return
    if not authorized:
        print()
        print("!! El objetivo NO es local:", host)
        print("   Por seguridad, solo se permiten 127.0.0.1 / localhost / ::1 / *.test")
        print("   sin autorizacion explicita.")
        print("   Si tienes permiso (programa en scope), relanza con --i-have-authorization.")
        sys.exit(2)
    # Doble confirmacion tecleando el host.
    print()
    print(f"!! Vas a actuar contra un host NO local: {host}")
    print("   Confirma que esta DENTRO DEL SCOPE de un programa que te autoriza.")
    typed = input(f"   Teclea exactamente el host para continuar [{host}]: ").strip()
    if typed != host:
        print("   El host no coincide. Cancelado.")
        sys.exit(2)


# --------------------------------------------------------------------------- #
# Vista en el navegador (Playwright) + envio con freno ENTER
# --------------------------------------------------------------------------- #
def build_summary_html(original_raw, modified_raw, diff_text, url, narration):
    def esc(s):
        return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
    return f"""<!doctype html><html lang="es"><head><meta charset="utf-8">
<title>Agente Visual Local - Modo Caligrafia</title>
<style>
 body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#0f1117;color:#e6e6e6}}
 header{{padding:16px 24px;background:#1b2130;border-bottom:1px solid #2a3243}}
 h1{{font-size:18px;margin:0}} .sub{{color:#9aa4b2;font-size:13px;margin-top:4px}}
 .wrap{{display:flex;gap:16px;padding:20px 24px;flex-wrap:wrap}}
 .card{{flex:1;min-width:320px;background:#161b26;border:1px solid #2a3243;border-radius:10px;padding:14px}}
 .card h2{{font-size:13px;text-transform:uppercase;letter-spacing:.05em;color:#8ab4ff;margin:0 0 8px}}
 pre{{white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,Menlo,monospace;font-size:12px;line-height:1.5;margin:0}}
 .add{{color:#7ee787}} .del{{color:#ff7b72}} .url{{color:#f2cc60}}
 .note{{padding:14px 24px;color:#c9d1d9;font-size:14px;line-height:1.6;border-top:1px solid #2a3243;background:#12161f}}
 .stop{{padding:14px 24px;background:#3d1d1d;color:#ffb3b3;font-weight:600;border-top:1px solid #5a2a2a}}
</style></head><body>
<header><h1>Agente Visual Local - Modo Caligrafia</h1>
<div class="sub">Destino: <span class="url">{esc(url)}</span> &middot; una sola peticion &middot; espera tu ENTER</div></header>
<div class="wrap">
 <div class="card"><h2>Peticion original (cuenta A)</h2><pre>{esc(original_raw)}</pre></div>
 <div class="card"><h2>Peticion modificada (cuenta B)</h2><pre>{esc(modified_raw)}</pre></div>
</div>
<div class="note"><strong>Narracion del mentor (Ollama):</strong><br>{esc(narration).replace(chr(10),'<br>')}</div>
<div class="stop">FRENO DE SEGURIDAD: nada se ha enviado todavia. Vuelve a la terminal y pulsa ENTER para enviar, o Ctrl+C para cancelar.</div>
</body></html>"""


def run(req_mod: HttpRequest, url: str, method: str, proxy: str | None,
        slow_mo: int, summary_html: str, dry_run: bool):
    from playwright.sync_api import sync_playwright

    launch_kwargs = {"headless": False, "slow_mo": slow_mo}
    if proxy:
        launch_kwargs["proxy"] = {"server": proxy}

    with sync_playwright() as p:
        browser = p.chromium.launch(**launch_kwargs)
        context = browser.new_context(ignore_https_errors=True)
        page = context.new_page()
        page.set_content(summary_html)
        page.wait_for_timeout(600)  # deja ver la pantalla antes del prompt

        print()
        banner("REVISION ANTES DE ENVIAR")
        print(f"  Metodo : {method}")
        print(f"  URL    : {url}")
        if proxy:
            print(f"  Proxy  : {proxy}")
        else:
            print("  Proxy  : (desactivado)")
        rule()
        print(req_mod.raw())
        rule()

        if dry_run:
            print(">> Modo --dry-run: no se envia nada. Fin de la simulacion.")
            input("   Pulsa ENTER para cerrar el navegador...")
            browser.close()
            return

        print("FRENO: revisa la peticion de arriba.")
        try:
            input(">> Pulsa ENTER para ENVIAR esta unica peticion (Ctrl+C para cancelar): ")
        except KeyboardInterrupt:
            print("\n   Cancelado por el usuario. No se ha enviado nada.")
            browser.close()
            return

        # Cabeceras para el envio (sin Host; Playwright lo gestiona).
        headers = {}
        for k, v in req_mod.headers:
            if k.lower() in ("host", "content-length"):
                continue
            headers[k] = v

        api = context.request
        print("\n   Enviando...")
        try:
            kwargs = {"headers": headers, "timeout": 20000, "ignore_https_errors": True}
            if method.upper() in ("POST", "PUT", "PATCH") and req_mod.body:
                kwargs["data"] = req_mod.body
            resp = api.fetch(url, method=method, **kwargs)
            status = resp.status
            body_text = resp.text()
        except Exception as exc:  # noqa: BLE001
            print(f"   Error de red: {exc}")
            input("   Pulsa ENTER para cerrar el navegador...")
            browser.close()
            return

        rule("=")
        print(f"  RESPUESTA: HTTP {status}")
        rule("=")
        extract = body_text[:1200]
        print(extract + ("\n... (recortado)" if len(body_text) > 1200 else ""))
        rule()
        print(interpret(status))
        # Mostrar tambien la respuesta en el navegador.
        try:
            page.set_content(
                "<pre style='font-family:ui-monospace,Menlo,monospace;"
                "white-space:pre-wrap;padding:20px;background:#0f1117;color:#e6e6e6'>"
                f"HTTP {status}\n\n{body_text[:4000]}</pre>"
            )
        except Exception:
            pass
        input("\n   Pulsa ENTER para cerrar el navegador...")
        browser.close()


def interpret(status: int) -> str:
    if status == 200:
        return ("  LECTURA: 200 OK. Si el cuerpo muestra datos de la OTRA cuenta,\n"
                "  es un posible IDOR. VALIDALO manualmente (compara con lo que ve\n"
                "  realmente la cuenta B) antes de redactar nada. Nada de falsos positivos.")
    if status in (401, 403):
        return f"  LECTURA: {status}. Acceso denegado: el control de autorizacion parece correcto aqui."
    if status == 404:
        return "  LECTURA: 404. Recurso no encontrado para ese identificador (no concluyente)."
    return f"  LECTURA: {status}. Resultado no concluyente; revisa cabeceras y cuerpo."


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Agente Visual Local (Modo Caligrafia): prueba de IDOR lenta, visible y con freno ENTER.",
    )
    ap.add_argument("--request", required=True, help="Fichero con la peticion HTTP exportada (p. ej. de Caido).")
    ap.add_argument("--from-id", required=True, help="Identificador de la cuenta A (el que aparece en la peticion).")
    ap.add_argument("--to-id", required=True, help="Identificador de la cuenta B (con el que se sustituye).")
    ap.add_argument("--scheme", default="https", choices=["http", "https"], help="Esquema si la peticion trae solo la ruta (def: https).")
    ap.add_argument("--proxy", default=DEFAULT_PROXY, help=f"Proxy de intercepcion (def: {DEFAULT_PROXY}).")
    ap.add_argument("--no-proxy", action="store_true", help="Enviar sin proxy (util para el laboratorio local).")
    ap.add_argument("--slow-mo", type=int, default=1500, help="Camara lenta de Playwright en ms (def: 1500).")
    ap.add_argument("--ollama-url", default=DEFAULT_OLLAMA, help=f"URL de Ollama (def: {DEFAULT_OLLAMA}).")
    ap.add_argument("--model", default=DEFAULT_MODEL, help=f"Modelo local (def: {DEFAULT_MODEL}).")
    ap.add_argument("--no-ollama", action="store_true", help="Omitir la narracion de Ollama.")
    ap.add_argument("--dry-run", action="store_true", help="Mostrar y abrir el navegador pero NO enviar nunca.")
    ap.add_argument("--i-have-authorization", action="store_true",
                    help="Afirmar que el objetivo NO local esta en scope y autorizado (pide confirmar el host).")
    args = ap.parse_args(argv)

    banner("Agente Visual Local - Modo Caligrafia  v1.0.0")
    print("Local por defecto. Una sola peticion. Tu tienes el freno (ENTER).\n")

    original = parse_request_file(args.request)
    host = urlsplit(original.full_url(args.scheme)).netloc

    enforce_scope(host, args.i_have_authorization)

    modified, n = swap_identifier(original, args.from_id, args.to_id)
    if n == 0:
        print(f"!! Aviso: el identificador {args.from_id!r} no aparece en la peticion.")
        print("   Revisa --from-id. No se ha cambiado nada; nada que enviar con sentido.")
        sys.exit(1)

    # La URL a enviar se construye desde la peticion MODIFICADA (el userId puede
    # vivir en la query), no desde la original.
    url = modified.full_url(args.scheme)

    print(f"Sustituciones de {args.from_id!r} -> {args.to_id!r}: {n}\n")
    print(unified_diff(original.raw(), modified.raw()))
    print()

    if args.no_ollama:
        narration = "(Narracion de Ollama omitida con --no-ollama.)"
    else:
        print(f"Consultando a Ollama ({args.model}) para la narracion... (puede tardar unos segundos)")
        narration = ollama_narrate(args.ollama_url, args.model, original.raw(),
                                    modified.raw(), args.from_id, args.to_id, url)
    print()
    banner("NARRACION DEL MENTOR")
    print(narration)

    summary = build_summary_html(original.raw(), modified.raw(),
                                 unified_diff(original.raw(), modified.raw()),
                                 url, narration)
    proxy = None if args.no_proxy else args.proxy
    run(modified, url, original.method, proxy, args.slow_mo, summary, args.dry_run)


if __name__ == "__main__":
    main()

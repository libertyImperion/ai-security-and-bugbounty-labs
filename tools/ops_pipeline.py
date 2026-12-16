#!/usr/bin/env python3
"""
ops_pipeline.py - Orquestador LOCAL para triaje de bug bounty.

Se ejecuta DESPUES de que tu exportes el trafico desde Caido. NUNCA toca la web
ni envia trafico a ningun objetivo: solo procesa archivos locales ya exportados
y llama a la herramienta vecina ``ai_triage.py`` como subproceso. ai_triage es
quien (y el unico que) habla con Ollama en loopback. Este script en si no abre
ningun socket de red.

Uso previsto
------------
    python3 -I tools/ops_pipeline.py <carpeta_o_archivo_export_caido> [opciones]

Pasos
-----
A. Triaje y evolucion (local)
   - Entrada: una carpeta (procesa todos los archivos de dentro, recursivo) o un
     archivo suelto exportado de Caido (texto plano de peticiones/respuestas
     HTTP, JSON o JS).
   - Si un archivo de trafico contiene varias peticiones HTTP, las separa en
     bloques. Filtra y prioriza las peticiones "interesantes" (ver
     ``interesting_score``) y descarta el ruido evidente (imagenes, css,
     fuentes, multimedia, analitica...).
   - Para cada peticion interesante ejecuta, en serie:
         python3 -I tools/ai_triage.py <archivo> --evolve --no-stream
     con el mismo interprete y ruta relativa al repo, y captura la salida. Si
     Ollama esta caido o hay timeout, lo registra y sigue con el resto.

B. Informe PDF ejecutivo (visual, en espanol natural)
   - Con los hallazgos del paso A genera UN informe por ejecucion, estilo
     diapositivas: portada con fecha, resumen ejecutivo con el numero de
     hallazgos por severidad y una "diapositiva" por hallazgo con (a) que pasa,
     (b) por que podria ser un fallo pagable, (c) que prueba exacta autorizar en
     Caido Replay, y (d) severidad estimada.
   - Genera primero un HTML autocontenido (CSS embebido, apto para A4) y lo
     convierte a PDF con Google Chrome headless. Si Chrome no esta o el PDF sale
     a <1 KB, conserva el HTML como respaldo y avisa por stdout.
   - Guarda HTML y PDF en ``~/bugbounty-reports-privados/`` (FUERA del repo), con
     nombre ``informe-AAAAMMDD-HHMMSS.{html,pdf}``.

--learn
   Anade UNA tecnica/patron nueva, en formato GENERAL (sin datos privados del
   objetivo), a ``tools/knowledge_base.json`` respetando su esquema real. Valida
   que el JSON siga siendo valido, que no haya ``id`` duplicado y que cada
   indicador compile como regex, criba datos privados (hosts reales, correos,
   IPs, tokens) y actualiza el campo ``updated`` a la fecha de hoy. No hace
   commit ni push: eso lo decides tu aparte.

Solo biblioteca estandar de Python. Ejecutable con ``python3 -I``.
"""

import argparse
import datetime as _dt
import html
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

__version__ = "1.1.0"

# --- Rutas base, calculadas desde la ubicacion real del script --------------
TOOLS_DIR = Path(__file__).resolve().parent            # .../repo/tools
REPO_ROOT = TOOLS_DIR.parent                           # .../repo
AI_TRIAGE = TOOLS_DIR / "ai_triage.py"
DEFAULT_KB = TOOLS_DIR / "knowledge_base.json"
DEFAULT_REPORTS_DIR = Path("~/bugbounty-reports-privados").expanduser()
DEFAULT_MODEL = "qwen2.5-coder:7b"
# Modelo "pesado" para el debate evolutivo (ai_triage --evolve). Mas lento pero
# menos ruidoso que el 7b; usa --fast para forzar el 7b en equipos con poca RAM.
DEFAULT_HEAVY_MODEL = "qwen2.5-coder:14b"
DEFAULT_TRIAGE_TIMEOUT = 600          # segundos por peticion (como ai_triage)

# Rutas candidatas de Google Chrome en macOS (y algun alias de linea de comando)
CHROME_CANDIDATES = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
]

# Linea de peticion HTTP: sirve para separar un export con varias peticiones.
METHOD_LINE = re.compile(
    r"(?m)^(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s+(\S+)\s+HTTP/\d")

# --------------------------------------------------------------------------
# Filtrado: que considera "ruido" y que considera "interesante".
# --------------------------------------------------------------------------
# Extensiones que son ruido evidente: recursos estaticos, imagenes, fuentes,
# multimedia. No contienen superficie de API que valga la pena triar.
NOISE_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".avif",
    ".css", ".scss", ".less",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp4", ".webm", ".mp3", ".wav", ".avi", ".mov",
    ".pdf", ".zip", ".gz", ".map",
}

# Nombres/rutas que delatan telemetria o analitica (ruido aunque sean .js/.json)
ANALYTICS_HINTS = re.compile(
    r"(?i)(google-analytics|googletagmanager|gtag\(|/collect\?|hotjar|"
    r"doubleclick|segment\.io|mixpanel|sentry\.io|facebook\.com/tr|"
    r"analytics\.js|fullstory)")

# Senales POSITIVAS de que un archivo/peticion tiene superficie interesante.
# Cada patron suma puntos. El umbral es bajo a proposito: ante la duda, triamos.
INTEREST_SIGNALS = [
    # (peso, regex, motivo legible)
    (3, METHOD_LINE, "peticion HTTP"),
    (3, re.compile(r"(?i)content-type:\s*application/(?:json|[^\s;]*\+json|graphql)"),
        "cuerpo/respuesta JSON"),
    (3, re.compile(r"(?i)/(?:api|graphql|rest|rpc)\b"), "ruta de API (/api, /graphql)"),
    (2, re.compile(r"(?i)/v\d+/"), "ruta versionada (/v1/, /v2/)"),
    (2, re.compile(r"(?i)\b(?:user|account|order|invoice|customer|profile|"
                   r"conversation|chat|tenant|org|subscription|file)_?id\b"),
        "campo de identificador (user_id, account_id...)"),
    (2, re.compile(r"/\d{1,12}(?:[/?\".]|$)"), "identificador numerico en la ruta"),
    (2, re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                   r"[0-9a-f]{4}-[0-9a-f]{12}\b"), "UUID"),
    (2, re.compile(r"(?i)\"(?:id|user|account|email|role|is_?admin|token|"
                   r"subscription)\"\s*:"), "campo JSON sensible"),
    (2, re.compile(r"(?i)\b(?:fetch|axios|xmlhttprequest|\.ajax)\b"),
        "llamada HTTP en JS"),
    (2, re.compile(r"(?i)\b(?:assistant|chatbot|prompt|system_prompt|"
                   r"completions?|rag_sources|tool_calls?)\b"),
        "superficie de LLM/chatbot"),
    (3, re.compile(r"(?i)(?:bearer\s+[\w.\-]+|sk_live_|pk_live_|pk_test_|"
                   r"sk_test_|api[_-]?key|client_secret|authorization:)"),
        "posible secreto o token"),
    (1, re.compile(r"(?i)/(?:admin|internal|debug|staging|private)\b"),
        "ruta interna/admin"),
]
INTEREST_THRESHOLD = 3            # puntos minimos para triar una peticion
MAX_SCAN_BYTES = 4_000_000        # no leemos archivos gigantes enteros


# --------------------------------------------------------------------------
# PASO A: recoleccion, troceado, filtrado y triaje
# --------------------------------------------------------------------------
def gather_source_files(target: Path) -> list[Path]:
    """Un archivo, o todos los archivos (recursivo, sin ocultos) de una carpeta."""
    if target.is_file():
        return [target]
    if target.is_dir():
        return [p for p in sorted(target.rglob("*"))
                if p.is_file() and not p.name.startswith(".")]
    sys.exit(f"[error] La entrada no existe: {target}")


def read_text_safely(path: Path) -> str:
    try:
        with path.open("rb") as fh:
            return fh.read(MAX_SCAN_BYTES).decode("utf-8", errors="replace")
    except OSError:
        return ""


def split_requests(content: str) -> list[str]:
    """Separa un export en bloques de peticion. Un solo bloque si hay 0 o 1
    linea de peticion HTTP (caso de un JS, un JSON o una unica peticion)."""
    starts = [m.start() for m in METHOD_LINE.finditer(content)]
    if len(starts) <= 1:
        return [content]
    starts.append(len(content))
    return [content[starts[i]:starts[i + 1]].strip()
            for i in range(len(starts) - 1)]


def block_label(block: str, source: str, idx: int, total: int) -> str:
    m = METHOD_LINE.search(block)
    if m:
        base = f"{m.group(1)} {m.group(2)}"
    else:
        base = source
    return base if total == 1 else f"{source} [{idx}/{total}] {base}"


def interesting_score(suffix: str, content: str) -> tuple[int, list[str]]:
    """Heuristica de prioridad. Devuelve (puntos, motivos).

    Se considera "interesante" (puntos >= INTEREST_THRESHOLD) lo que parece una
    peticion/respuesta de API o un bundle de JS con superficie de ataque: JSON,
    rutas /api o /graphql, identificadores numericos o UUID, campos tipo
    id/user/account/subscription, llamadas fetch, superficie de LLM o posibles
    secretos. Se descarta como ruido lo que casi todo el mundo ignora: imagenes,
    css, fuentes, multimedia y archivos de analitica."""
    reasons: list[str] = []
    if suffix.lower() in NOISE_EXTENSIONS:
        return 0, [f"recurso estatico ({suffix})"]
    if not content.strip():
        return 0, ["vacio o ilegible"]
    analytics = bool(ANALYTICS_HINTS.search(content))
    score = 0
    for weight, rx, label in INTEREST_SIGNALS:
        if rx.search(content):
            score += weight
            reasons.append(label)
    if analytics and score < 5:
        return 0, ["parece telemetria/analitica"]
    return score, reasons


def run_triage_on_file(path: Path, model: str, kb: Path, timeout: int) -> dict:
    """Ejecuta ai_triage.py --evolve --no-stream sobre un archivo local.

    Devuelve dict con status ('ok'|'error'|'timeout'), raw (stdout), error y,
    si status=='ok', la lista de tests parseados."""
    cmd = [
        sys.executable, "-I", str(AI_TRIAGE),
        str(path), "--evolve", "--no-stream",
        "--model", model, "--kb", str(kb), "--timeout", str(timeout),
    ]
    try:
        proc = subprocess.run(
            cmd, cwd=str(REPO_ROOT), capture_output=True, text=True,
            timeout=timeout + 60)
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "raw": "", "error":
                f"ai_triage no termino en {timeout + 60}s", "tests": []}
    except OSError as exc:
        return {"status": "error", "raw": "",
                "error": f"no se pudo lanzar ai_triage: {exc}", "tests": []}

    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "").strip().splitlines()
        detail = next((l for l in reversed(msg) if l.strip()), "sin detalle")
        return {"status": "error", "raw": proc.stdout, "error": detail, "tests": []}
    return {"status": "ok", "raw": proc.stdout, "error": "",
            "tests": parse_triage_output(proc.stdout)}


def parse_triage_output(stdout: str) -> list[dict]:
    """Extrae los hallazgos del bloque '## Top N manual tests' que imprime
    format_tests() en ai_triage.py."""
    tests: list[dict] = []
    idx = stdout.find("## Top")
    block = stdout[idx:] if idx != -1 else stdout
    cur: dict | None = None
    collecting_steps = False
    for line in block.splitlines():
        s = line.strip()
        m = re.match(r"^###\s+\d+\.\s+(.*)$", s)
        if m:
            if cur:
                tests.append(cur)
            cur = {"title": m.group(1).strip(), "technique": "", "evidence": "",
                   "evidence_warning": False, "why_it_pays": "", "steps": [],
                   "vulnerable_if": "", "not_vulnerable_if": ""}
            collecting_steps = False
            continue
        if cur is None:
            continue
        if s.startswith("- Technique:"):
            cur["technique"] = s[len("- Technique:"):].strip(); collecting_steps = False
        elif s.startswith("- Evidence:"):
            ev = s[len("- Evidence:"):].strip()
            if "[WARNING:" in ev:
                cur["evidence_warning"] = True
                ev = ev.split("[WARNING:")[0].strip()
            cur["evidence"] = ev; collecting_steps = False
        elif s.startswith("- Why it pays:"):
            cur["why_it_pays"] = s[len("- Why it pays:"):].strip(); collecting_steps = False
        elif s.startswith("- Steps:"):
            collecting_steps = True
        elif s.startswith("- Vulnerable if:"):
            cur["vulnerable_if"] = s[len("- Vulnerable if:"):].strip(); collecting_steps = False
        elif s.startswith("- Not vulnerable if:"):
            cur["not_vulnerable_if"] = s[len("- Not vulnerable if:"):].strip(); collecting_steps = False
        elif collecting_steps and s:
            cur["steps"].append(re.sub(r"^\d+[.)]\s*", "", s))
    if cur:
        tests.append(cur)
    return tests


# Severidad estimada a partir de la tecnica (el modelo no la devuelve).
SEVERITY = {
    "critico": {"label": "Critico",   "icon": "\U0001F534", "rank": 4, "cls": "crit"},
    "alto":    {"label": "Alto",      "icon": "\U0001F7E0", "rank": 3, "cls": "high"},
    "medio":   {"label": "Medio",     "icon": "\U0001F7E1", "rank": 2, "cls": "med"},
    "bajo":    {"label": "Bajo/Info", "icon": "\U0001F535", "rank": 1, "cls": "low"},
}


def estimate_severity(test: dict) -> str:
    """Clave de SEVERITY a partir de la tecnica, la evidencia y el impacto."""
    tech = (test.get("technique") or "").lower()
    blob = f"{tech} {test.get('evidence','')} {test.get('why_it_pays','')}".lower()
    if any(k in tech for k in ("access", "idor", "agency", "agencia")):
        sev = "alto"
    elif any(k in tech for k in ("prompt injection", "injection", "inyeccion")):
        sev = "medio"
    elif any(k in tech for k in ("unicode", "encoding", "evasion")):
        sev = "bajo"
    else:
        sev = "medio"
    # Escalada por datos sensibles o acciones de dinero.
    if re.search(r"(invoice|payment|refund|account|admin|ssn|card|transfer|"
                 r"factura|pago|cuenta|tarjeta)", blob):
        if sev == "alto":
            sev = "critico"
        elif sev == "medio" and re.search(r"(refund|transfer|payment|admin)", blob):
            sev = "alto"
    return sev


# --------------------------------------------------------------------------
# PASO B: informe HTML + PDF
# --------------------------------------------------------------------------
def build_html(results: list[dict], generated_at: _dt.datetime) -> str:
    """HTML autocontenido, estilo diapositivas ejecutivas, apto para A4."""
    findings = []
    for res in results:
        if res["triage"]["status"] == "ok":
            for t in res["triage"]["tests"]:
                findings.append((res["label"], t, estimate_severity(t)))
    findings.sort(key=lambda f: SEVERITY[f[2]]["rank"], reverse=True)

    counts = {k: 0 for k in SEVERITY}
    for _, _, sev in findings:
        counts[sev] += 1

    fecha = generated_at.strftime("%d/%m/%Y %H:%M")
    esc = html.escape

    summary_cards = "".join(
        f'<div class="count {SEVERITY[k]["cls"]}"><div class="n">{counts[k]}</div>'
        f'<div class="l">{SEVERITY[k]["icon"]} {SEVERITY[k]["label"]}</div></div>'
        for k in ("critico", "alto", "medio", "bajo"))

    file_rows = []
    for res in results:
        st = res["triage"]["status"]
        estado = {"ok": f'{len(res["triage"]["tests"])} hallazgo(s)',
                  "skipped": "descartado (ruido)", "timeout": "timeout",
                  "error": "error"}.get(st, st)
        motivo = res.get("note", "") or res["triage"].get("error", "")
        file_rows.append(f"<tr><td>{esc(res['label'])}</td><td>{esc(estado)}</td>"
                         f"<td class='muted'>{esc(motivo)}</td></tr>")
    files_table = "\n".join(file_rows)

    slides = []
    for i, (fname, t, sev) in enumerate(findings, 1):
        s = SEVERITY[sev]
        steps_html = "".join(f"<li>{esc(x)}</li>" for x in t["steps"]) or "<li>(sin pasos)</li>"
        warn = ('<span class="warn"> evidencia no hallada literalmente, verificar</span>'
                if t.get("evidence_warning") else "")
        slides.append(f"""
  <section class="slide">
    <div class="slide-head">
      <span class="badge {s['cls']}">{s['icon']} {esc(s['label'])}</span>
      <span class="num">Hallazgo {i} de {len(findings)}</span>
    </div>
    <h2>{esc(t['title'])}</h2>
    <p class="src">Peticion: <code>{esc(fname)}</code> &middot; Tecnica: {esc(t['technique'] or 'n/d')}</p>
    <div class="row"><div class="k">\U0001F50E Que pasa</div>
      <div class="v">{esc(t['title'])}<br><span class="ev">Evidencia:
        <code>{esc(t['evidence'] or 'n/d')}</code>{warn}</span></div></div>
    <div class="row"><div class="k">\U0001F4B8 Por que podria pagar</div>
      <div class="v">{esc(t['why_it_pays'] or 'n/d')}</div></div>
    <div class="row"><div class="k">✅ Que autorizas (prueba exacta en Caido Replay)</div>
      <div class="v"><ol>{steps_html}</ol>
      <p class="sig"><b>Vulnerable si:</b> {esc(t['vulnerable_if'] or 'n/d')}<br>
      <b>No vulnerable si:</b> {esc(t['not_vulnerable_if'] or 'n/d')}</p></div></div>
  </section>""")

    if not findings:
        slides.append("""
  <section class="slide"><h2>Sin hallazgos en esta ejecucion</h2>
  <p>No se generaron pruebas manuales. Revisa la tabla de archivos: puede que
  todo fuera ruido, o que el modelo local (Ollama) no respondiera.</p></section>""")

    slides_html = "\n".join(slides)

    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<title>Informe de triaje bug bounty - {fecha}</title>
<style>
  @page {{ size: A4; margin: 14mm; }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
         color: #1b1f24; margin: 0; line-height: 1.5; }}
  code {{ font-family: "SF Mono", Menlo, Consolas, monospace; font-size: .85em;
         background: #f0f2f5; padding: 1px 5px; border-radius: 4px; word-break: break-all; }}
  .cover {{ padding: 40px; min-height: 240mm; display: flex; flex-direction: column;
           justify-content: center; background: linear-gradient(135deg,#0f2b46,#1d4e79);
           color: #fff; page-break-after: always; }}
  .cover h1 {{ font-size: 40px; margin: 0 0 8px; }}
  .cover .sub {{ font-size: 18px; opacity: .85; margin-bottom: 36px; }}
  .cover .meta {{ font-size: 14px; opacity: .8; }}
  .counts {{ display: flex; gap: 14px; margin: 24px 0 8px; flex-wrap: wrap; }}
  .count {{ flex: 1; min-width: 110px; border-radius: 12px; padding: 16px;
           text-align: center; background: rgba(255,255,255,.12); }}
  .count .n {{ font-size: 34px; font-weight: 700; }}
  .count .l {{ font-size: 13px; opacity: .9; }}
  .count.crit {{ background: rgba(220,53,69,.35); }}
  .count.high {{ background: rgba(253,126,20,.35); }}
  .count.med  {{ background: rgba(255,193,7,.30); }}
  .count.low  {{ background: rgba(13,110,253,.30); }}
  .wrap {{ padding: 0 40px 40px; }}
  h2 {{ font-size: 22px; margin: 4px 0 6px; }}
  .slide {{ page-break-before: always; padding-top: 10px; }}
  .slide-head {{ display: flex; justify-content: space-between; align-items: center;
               margin-bottom: 4px; }}
  .num {{ color: #6b7682; font-size: 12px; }}
  .badge {{ font-size: 13px; font-weight: 700; color: #fff; padding: 4px 12px;
           border-radius: 999px; }}
  .badge.crit {{ background: #dc3545; }} .badge.high {{ background: #fd7e14; }}
  .badge.med  {{ background: #c79400; }} .badge.low  {{ background: #0d6efd; }}
  .src {{ color: #6b7682; font-size: 12.5px; margin: 0 0 14px; }}
  .row {{ display: flex; gap: 14px; margin-bottom: 12px; border: 1px solid #e6e9ee;
         border-radius: 10px; overflow: hidden; }}
  .row .k {{ flex: 0 0 190px; background: #f5f7fa; padding: 12px 14px;
           font-weight: 600; font-size: 13.5px; }}
  .row .v {{ flex: 1; padding: 12px 14px; font-size: 14px; }}
  .row .v ol {{ margin: 4px 0 4px 18px; padding: 0; }}
  .row .v li {{ margin-bottom: 4px; }}
  .ev {{ color: #495057; font-size: 12.5px; }}
  .sig {{ background: #f8f9fb; border-radius: 8px; padding: 8px 10px; margin: 8px 0 0;
         font-size: 13px; }}
  .warn {{ color: #b02a37; font-weight: 600; font-size: 12px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }}
  th, td {{ text-align: left; padding: 7px 10px; border-bottom: 1px solid #e6e9ee; }}
  th {{ background: #f5f7fa; }}
  .muted {{ color: #6b7682; }}
  .files {{ page-break-before: always; padding-top: 10px; }}
  .note {{ color: #6b7682; font-size: 12px; margin-top: 18px; }}
</style></head>
<body>
  <div class="cover">
    <h1>Informe de triaje bug bounty</h1>
    <div class="sub">Pruebas manuales propuestas para autorizar en Caido Replay</div>
    <div class="counts">{summary_cards}</div>
    <div class="meta">Generado el {fecha} &middot; {len(findings)} hallazgo(s) a partir
      de {len(results)} entrada(s) &middot; 100% local, sin trafico al objetivo</div>
  </div>
  <div class="wrap">
    {slides_html}
    <section class="files"><h2>Entradas procesadas</h2>
      <table><tr><th>Peticion / archivo</th><th>Resultado</th><th>Detalle</th></tr>
      {files_table}</table>
      <p class="note">Las pruebas las decide y ejecuta el humano, con sus propias
      cuentas de prueba y dentro del scope del programa. Este informe solo propone;
      nada se ha probado contra ningun objetivo.</p>
    </section>
  </div>
</body></html>
"""


def find_chrome() -> str | None:
    for cand in CHROME_CANDIDATES:
        if Path(cand).is_file():
            return cand
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chrome"):
        found = shutil.which(name)
        if found:
            return found
    return None


def html_to_pdf(html_path: Path, pdf_path: Path) -> tuple[bool, str]:
    """Convierte el HTML a PDF con Chrome headless. Devuelve (ok, mensaje)."""
    chrome = find_chrome()
    if not chrome:
        return False, "no se encontro Google Chrome; se conserva solo el HTML"
    cmd = [chrome, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
           f"--print-to-pdf={pdf_path}", f"file://{html_path}"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    except subprocess.TimeoutExpired:
        return False, "Chrome headless tardo demasiado; se conserva el HTML"
    except OSError as exc:
        return False, f"no se pudo lanzar Chrome ({exc}); se conserva el HTML"
    if not pdf_path.is_file() or pdf_path.stat().st_size <= 1024:
        tail = (proc.stderr or "").strip().splitlines()[-1:] or [""]
        return False, f"el PDF salio a <1KB; se conserva el HTML. {tail[0]}"
    return True, f"PDF generado con Chrome ({pdf_path.stat().st_size} bytes)"


# --------------------------------------------------------------------------
# --learn: anadir una tecnica al knowledge_base.json
# --------------------------------------------------------------------------
# Cribado de privacidad: el repo es PUBLICO, asi que una tecnica no puede llevar
# datos del objetivo. Estos patrones se buscan en los campos escritos a mano.
PRIVATE_PATTERNS = {
    "correo": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "IPv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "token tipo JWT/Bearer": re.compile(r"(?i)\b(?:bearer\s+)?eyJ[A-Za-z0-9_-]{6,}"),
    "URL con host real": re.compile(
        r"https?://(?!(?:localhost|127\.0\.0\.1)\b)[^\s/]+"),
}
# Hosts seguros de mencionar (placeholders / dominios reservados).
HOST_WHITELIST = re.compile(
    r"(?i)\b(?:example|test|invalid|localhost|acme|foo|bar|target)\b")


def screen_private(label: str, text: str, offenders: list[str]) -> None:
    for name, pat in PRIVATE_PATTERNS.items():
        for m in pat.finditer(text):
            hit = m.group(0)
            if name == "URL con host real" and HOST_WHITELIST.search(hit):
                continue
            offenders.append(f"{label}: posible {name} -> '{hit}'")


def _prompt(label: str, required: bool = True) -> str:
    while True:
        try:
            val = input(f"{label}: ").strip()
        except EOFError:
            val = ""
        if val or not required:
            return val
        print("  (obligatorio)")


def _prompt_list(label: str, required: bool = True) -> list[str]:
    print(f"{label} (una por linea, linea vacia para terminar):")
    items: list[str] = []
    while True:
        try:
            line = input("  - ").strip()
        except EOFError:
            line = ""
        if not line:
            if items or not required:
                return items
            print("  (al menos una)")
            continue
        items.append(line)


def learn_mode(args) -> None:
    kb_path = Path(args.kb).expanduser()
    try:
        data = json.loads(kb_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        sys.exit(f"[error] No se pudo leer el knowledge base {kb_path}: {exc}")
    techniques = data.get("techniques")
    if not isinstance(techniques, list):
        sys.exit("[error] El knowledge base no tiene una lista 'techniques'.")
    existing_ids = {t.get("id") for t in techniques}

    interactive = sys.stdin.isatty() and not args.id
    if interactive:
        print("== Anadir tecnica (formato GENERAL, sin datos privados del objetivo) ==")
        tid = _prompt("id (unico, p. ej. 'mass-assignment')")
        name = _prompt("name (nombre corto)")
        category = _prompt("category (p. ej. 'OWASP A01:2021 ...')")
        confidence = _prompt("confidence ('practiced' o 'proven')", required=False) or "practiced"
        learned_from = _prompt("learned_from (ruta del write-up)", required=False)
        description = _prompt("description (que es la tecnica)")
        indicators = _prompt_list("indicators (regex de Python)")
        test_ideas = _prompt_list("test_ideas")
        common_defenses = _prompt_list("common_defenses")
    else:
        missing = [f for f in ("id", "name", "category", "description")
                   if not getattr(args, f)]
        if missing or not args.indicator or not args.test_idea or not args.common_defense:
            sys.exit("[error] --learn no interactivo necesita al menos: --id --name "
                     "--category --description y uno o mas --indicator, --test-idea y "
                     "--common-defense. (O ejecutalo en una terminal para el modo guiado.)")
        tid, name, category = args.id, args.name, args.category
        confidence = args.confidence or "practiced"
        learned_from = args.learned_from or ""
        description = args.description
        indicators, test_ideas, common_defenses = (
            args.indicator, args.test_idea, args.common_defense)

    # Validaciones
    if tid in existing_ids:
        sys.exit(f"[error] Ya existe una tecnica con id '{tid}'. Elige otro.")
    bad = []
    for pat in indicators:
        try:
            re.compile(pat)
        except re.error as exc:
            bad.append(f"  {pat!r}: {exc}")
    if bad:
        sys.exit("[error] Indicadores que no compilan como regex:\n" + "\n".join(bad))

    # Cribado de privacidad en los campos de texto libre (no en los regex).
    offenders: list[str] = []
    screen_private("name", name, offenders)
    screen_private("category", category, offenders)
    screen_private("description", description, offenders)
    for i, t in enumerate(test_ideas, 1):
        screen_private(f"test_idea {i}", t, offenders)
    for i, d in enumerate(common_defenses, 1):
        screen_private(f"common_defense {i}", d, offenders)
    if offenders:
        print("[error] No se guardo nada: parece haber datos privados del objetivo.",
              file=sys.stderr)
        for o in offenders:
            print(f"  - {o}", file=sys.stderr)
        print("\n  El repo es PUBLICO: describe la tecnica en general, sin hosts, "
              "correos, IPs ni tokens. Usa placeholders como <ACCOUNT_B_ID> o "
              "example.test.", file=sys.stderr)
        sys.exit(1)

    entry = {
        "id": tid, "name": name, "category": category, "confidence": confidence,
        "learned_from": learned_from, "description": description,
        "indicators": indicators, "test_ideas": test_ideas,
        "common_defenses": common_defenses,
    }
    new_data = dict(data)
    new_data["updated"] = _dt.date.today().isoformat()
    new_data["techniques"] = techniques + [entry]

    serialized = json.dumps(new_data, indent=2, ensure_ascii=False) + "\n"
    try:
        json.loads(serialized)        # confirma que sigue siendo JSON valido
    except ValueError as exc:
        sys.exit(f"[error] El resultado no seria JSON valido: {exc}")
    kb_path.write_text(serialized, encoding="utf-8")
    print(f"[ok] Tecnica '{tid}' anadida a {kb_path} ({len(new_data['techniques'])} en total).")
    print(f"[ok] Campo 'updated' actualizado a {new_data['updated']}.")
    print("[nota] No se ha hecho commit ni push: eso lo decides tu aparte.")


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ops_pipeline.py",
        description=("Orquestador LOCAL de triaje para bug bounty. Procesa trafico "
                     "ya exportado de Caido (carpeta o archivo), lo pasa por "
                     "ai_triage.py --evolve y genera un informe PDF ejecutivo. "
                     "100% local: no envia trafico a ningun objetivo."),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("input", nargs="?",
                   help="carpeta o archivo exportado de Caido a procesar")
    p.add_argument("--reports-dir", default=str(DEFAULT_REPORTS_DIR),
                   help=f"carpeta privada donde guardar HTML/PDF (def. {DEFAULT_REPORTS_DIR})")
    p.add_argument("--kb", default=str(DEFAULT_KB),
                   help=f"knowledge base para --evolve (def. {DEFAULT_KB})")
    p.add_argument("--model", default=DEFAULT_MODEL,
                   help=f"modelo ligero de Ollama para tareas rapidas (def. {DEFAULT_MODEL})")
    p.add_argument("--heavy-model", dest="heavy_model", default=DEFAULT_HEAVY_MODEL,
                   help=("modelo pesado para el debate evolutivo ai_triage --evolve "
                         f"(def. {DEFAULT_HEAVY_MODEL})"))
    p.add_argument("--fast", action="store_true",
                   help="usa el modelo ligero tambien en el debate (menos RAM, mas ruido)")
    p.add_argument("--timeout", type=int, default=DEFAULT_TRIAGE_TIMEOUT,
                   help=f"segundos por peticion para ai_triage (def. {DEFAULT_TRIAGE_TIMEOUT})")
    p.add_argument("--max-requests", type=int, default=10,
                   help="maximo de peticiones interesantes a triar por ejecucion (def. 10)")
    p.add_argument("--only-triage", action="store_true",
                   help="solo el paso A (triaje); no genera HTML ni PDF")
    p.add_argument("--html-only", action="store_true",
                   help="genera el HTML pero no lo convierte a PDF")
    p.add_argument("--learn", action="store_true",
                   help="anade una tecnica nueva al knowledge base y termina")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    g = p.add_argument_group("campos para --learn no interactivo")
    g.add_argument("--id")
    g.add_argument("--name")
    g.add_argument("--category")
    g.add_argument("--confidence")
    g.add_argument("--learned-from", dest="learned_from")
    g.add_argument("--description")
    g.add_argument("--indicator", action="append", default=[], help="regex indicador (repetible)")
    g.add_argument("--test-idea", dest="test_idea", action="append", default=[],
                   help="idea de prueba (repetible)")
    g.add_argument("--common-defense", dest="common_defense", action="append", default=[],
                   help="defensa comun (repetible)")
    return p


def main() -> None:
    args = build_parser().parse_args()

    if args.learn:
        learn_mode(args)
        return

    if not args.input:
        sys.exit("[error] Falta la entrada: una carpeta o un archivo exportado de "
                 "Caido. Usa --help, o --learn para anadir una tecnica.")
    if not AI_TRIAGE.is_file():
        sys.exit(f"[error] No encuentro ai_triage.py en {AI_TRIAGE}.")
    kb = Path(args.kb).expanduser()
    if not kb.is_file():
        sys.exit(f"[error] No encuentro el knowledge base en {kb}.")

    target = Path(args.input).expanduser()
    source_files = gather_source_files(target)
    if not source_files:
        sys.exit(f"[error] No hay archivos que procesar en {target}.")

    debate_model = args.model if args.fast else args.heavy_model
    rule = "=" * 72
    print(rule)
    print(f"OPS PIPELINE v{__version__}  |  debate: {debate_model}  |  100% local")
    print(f"Entrada: {target}  ({len(source_files)} archivo(s))")
    print(rule)

    # PASO A: trocear, filtrar y triar ----------------------------------------
    results: list[dict] = []
    triaged_count = 0
    ollama_down = False
    with tempfile.TemporaryDirectory(prefix="ops_pipeline_") as tmp:
        tmp_dir = Path(tmp)
        for src in source_files:
            src_name = str(src.relative_to(target)) if target.is_dir() else src.name
            content = read_text_safely(src)
            blocks = split_requests(content)
            total = len(blocks)
            for idx, block in enumerate(blocks, 1):
                label = block_label(block, src_name, idx, total)
                score, reasons = interesting_score(src.suffix, block)
                if score < INTEREST_THRESHOLD:
                    note = reasons[0] if reasons else "sin senales de API"
                    print(f"[skip] {label}  (ruido: {note})")
                    results.append({"label": label, "note": f"descartado: {note}",
                                    "triage": {"status": "skipped", "tests": [], "error": ""}})
                    continue
                if triaged_count >= args.max_requests:
                    print(f"[skip] {label}  (limite --max-requests={args.max_requests} alcanzado)")
                    results.append({"label": label,
                                    "note": "no triado: limite --max-requests",
                                    "triage": {"status": "skipped", "tests": [], "error": ""}})
                    continue

                # ai_triage lee un archivo: si el bloque es el archivo entero,
                # pasamos el original; si viene de un troceado, escribimos temp.
                if total == 1 and block == content:
                    triage_path = src
                else:
                    safe = re.sub(r"[^\w.-]+", "_", f"{src.stem}_{idx}")[:60] or f"bloque_{idx}"
                    triage_path = tmp_dir / f"{safe}.txt"
                    triage_path.write_text(block, encoding="utf-8")

                print(f"[triaje] {label}  (score {score}: {', '.join(reasons[:3])})")
                triaged_count += 1
                triage = run_triage_on_file(triage_path, debate_model, kb, args.timeout)
                if triage["status"] == "ok":
                    print(f"   -> {len(triage['tests'])} prueba(s) propuesta(s)")
                elif triage["status"] == "timeout":
                    print(f"   -> timeout: {triage['error']}")
                else:
                    print(f"   -> error: {triage['error']}")
                    if re.search(r"(?i)ollama|cannot reach|did not answer", triage["error"]):
                        ollama_down = True
                results.append({"label": label, "note": "", "triage": triage})

    n_findings = sum(len(r["triage"]["tests"]) for r in results
                     if r["triage"]["status"] == "ok")
    print(rule)
    print(f"Paso A listo: {triaged_count} peticion(es) triada(s), {n_findings} hallazgo(s).")
    if ollama_down:
        print("[aviso] Parece que Ollama no respondio en alguna. Comprueba que esta "
              "arrancado (ollama serve) y que el modelo esta descargado.")

    if args.only_triage:
        for r in results:
            if r["triage"]["status"] == "ok" and r["triage"]["tests"]:
                print(f"\n--- {r['label']} ---")
                raw = r["triage"]["raw"]
                print(raw.split("## Top", 1)[-1].strip() if "## Top" in raw else raw)
        print(rule)
        print("Modo --only-triage: no se genero informe.")
        return

    # PASO B: informe ----------------------------------------------------------
    reports_dir = Path(args.reports_dir).expanduser()
    try:
        reports_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        sys.exit(f"[error] No se pudo crear la carpeta de informes {reports_dir}: {exc}")

    now = _dt.datetime.now()
    stamp = now.strftime("%Y%m%d-%H%M%S")
    html_path = reports_dir / f"informe-{stamp}.html"
    pdf_path = reports_dir / f"informe-{stamp}.pdf"
    html_path.write_text(build_html(results, now), encoding="utf-8")
    print(f"[ok] HTML: {html_path}")

    if args.html_only:
        print(rule)
        print("Modo --html-only: no se convirtio a PDF.")
        return

    ok, msg = html_to_pdf(html_path, pdf_path)
    print(f"[{'ok' if ok else 'aviso'}] {msg}")
    print(rule)
    print(f"Informe PDF listo: {pdf_path}" if ok
          else f"Informe HTML listo (sin PDF): {html_path}")
    print("Recuerda: todo es local y solo propone pruebas. Las ejecutas tu, con tus "
          "cuentas de prueba y dentro del scope.")


if __name__ == "__main__":
    main()

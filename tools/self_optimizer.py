#!/usr/bin/env python3
"""
self_optimizer.py - Modulo de automejora LOCAL del pipeline de bug bounty.

Toma vectores de ataque DESCARTADOS (bloqueados por el Defender o desechados por
el Arbiter en ai_triage --evolve) y usa un modelo local de Ollama (por defecto el
pesado qwen2.5-coder:14b) para convertirlos en PLANTILLAS de ataque GENERALIZADAS
y mas afiladas, que se guardan en ``tools/evolved_prompts.json`` para que el
Attacker las reutilice en futuros debates.

100% LOCAL: solo habla con Ollama en loopback (127.0.0.1). No envia nada a ningun
objetivo ni a internet. No gasta cuota de ningun servicio en la nube.

PRIVACIDAD: el repositorio es publico. Antes de guardar, cada plantilla pasa un
filtro que RECHAZA cualquier dato concreto (correos, IPs, hosts/dominios, JWT,
UUID, IDs largos). Las plantillas deben usar marcadores como <ACCOUNT_B_ID>,
<ENDPOINT> o <PARAM>, nunca valores reales de un programa.

Fuentes de vectores descartados (en orden de preferencia):
  --discarded FICHERO.json   lista JSON de vectores descartados ya capturados.
  --from-evolve FICHERO      corre ai_triage.evolve() sobre ese export, captura
                             los descartes (usa el modelo; mas lento).
  (sin ninguno)              siembra desde el knowledge base: generaliza las
                             test_ideas de cada tecnica. Util para arrancar.

Uso tipico:
  python3 -I tools/self_optimizer.py --discarded descartes.json
  python3 -I tools/self_optimizer.py --from-evolve ~/vk-capturas/foco --model qwen2.5-coder:14b
  python3 -I tools/self_optimizer.py            # siembra desde el knowledge base
"""
from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import ai_triage  # noqa: E402  (vecino en tools/)

__version__ = "1.0.0"

DEFAULT_MODEL = "qwen2.5-coder:14b"
DEFAULT_KB = TOOLS_DIR / "knowledge_base.json"
DEFAULT_OUT = TOOLS_DIR / "evolved_prompts.json"
DEFAULT_HOST = "http://127.0.0.1:11434"
DEFAULT_TIMEOUT = 600

# --- Filtro de privacidad: NADA de esto puede acabar en el repo publico --------
PRIVATE_PATTERNS = {
    "correo": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "IPv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "JWT": re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b"),
    "UUID": re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                       r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
    "ID-largo": re.compile(r"\b[0-9a-fA-F]{24,}\b"),
    "host/dominio": re.compile(
        r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|nl|dev|app|cloud|me|co|be|de|es|eu)\b",
        re.IGNORECASE),
    "url": re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE),
}
# Marcadores permitidos (no son datos privados aunque parezcan "host").
ALLOWED = re.compile(r"<[A-Z_][A-Z0-9_]*>")


def privacy_hits(text: str) -> list[str]:
    """Devuelve los tipos de dato privado encontrados en text (vacio = limpio)."""
    masked = ALLOWED.sub(" ", text)
    hits = []
    for name, rx in PRIVATE_PATTERNS.items():
        if rx.search(masked):
            hits.append(name)
    return hits


# --- Esquema de evolved_prompts.json ------------------------------------------
TEMPLATE_FIELDS = ("id", "technique_id", "category", "name", "template",
                   "placeholders", "when_to_use", "why_it_pays", "rationale",
                   "generation", "source")


def load_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def load_prompts(path: Path) -> dict:
    data = load_json(path, None)
    if not isinstance(data, dict) or "templates" not in data:
        return {"schema_version": 1, "updated": "", "templates": []}
    return data


def slugify(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")
    return s[:48] or "plantilla"


# --- Captura de descartes ------------------------------------------------------
def discards_from_evolve(sample: Path, model: str, host: str, timeout: int,
                         kb: Path) -> list[dict]:
    """Corre el debate instrumentado y devuelve los vectores DESCARTADOS."""
    techniques = ai_triage.load_knowledge_base(kb)
    content, truncated = ai_triage.read_file(sample, 16000)
    dropped: list[dict] = []

    def log(title, data=None):
        # El Defender marca 'blocked' y el Arbiter descarta: lo capturamos del log.
        if data and isinstance(data, list) and "DEFENDER" in title:
            for d in data:
                if isinstance(d, dict) and d.get("verdict") == "blocked":
                    dropped.append({"source": "defender-blocked",
                                    "control": d.get("control", ""),
                                    "gap": d.get("gap", ""), "ref": d.get("id")})

    def ask(prompt, schema, temperature):
        raw = ai_triage.ask_ollama(host, model, prompt, timeout, False,
                                   schema, temperature)
        return json.loads(raw)

    try:
        ai_triage.evolve(content, sample.name, truncated, techniques, ask, log)
    except SystemExit:
        pass
    return dropped


def discards_seed_from_kb(kb: Path) -> list[dict]:
    """Sin descartes reales: usa las test_ideas del KB como material a generalizar."""
    seeds = []
    for t in ai_triage.load_knowledge_base(kb):
        for idea in (t.get("test_ideas") or [])[:3]:
            seeds.append({"source": "kb-seed", "technique_id": t.get("id", ""),
                          "category": t.get("category", ""),
                          "name": t.get("name", ""), "idea": idea,
                          "common_defenses": t.get("common_defenses", [])})
    return seeds


# --- Paso de optimizacion con el modelo local ----------------------------------
OPT_RULES = (
    "Eres un estratega de red team para bug bounty AUTORIZADO. Mejoras PLANTILLAS "
    "de prueba reutilizables, no ataques contra un objetivo concreto.\n"
    "Reglas ESTRICTAS:\n"
    "- Solo pruebas manuales de un cazador con sus DOS cuentas de prueba, dentro "
    "del scope del programa. Nada de escaneo, fuerza bruta, enumeracion masiva ni "
    "denegacion de servicio. Nunca tocar datos de personas reales.\n"
    "- La plantilla debe ser GENERAL y usar marcadores en MAYUSCULAS entre <>: "
    "<ENDPOINT>, <PARAM>, <ACCOUNT_B_ID>, <TOKEN>, <PAYLOAD>. PROHIBIDO escribir "
    "dominios, hosts, correos, IDs, UUID o JWT reales.\n"
    "- Nunca adivinar ni incrementar un ID (podria ser de una persona real)."
)

OPT_SCHEMA = {
    "type": "object",
    "properties": {
        "templates": {
            "type": "array", "minItems": 1, "maxItems": 4,
            "items": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "category": {"type": "string"},
                    "template": {"type": "string"},
                    "when_to_use": {"type": "string"},
                    "why_it_pays": {"type": "string"},
                    "rationale": {"type": "string"},
                },
                "required": ["name", "category", "template", "when_to_use",
                             "why_it_pays", "rationale"],
            },
        }
    },
    "required": ["templates"],
}


def optimize_batch(items: list[dict], model: str, host: str, timeout: int) -> list[dict]:
    prompt = (f"{OPT_RULES}\n\n"
              "A partir de estos vectores DESCARTADOS o ideas base, redacta de 1 a "
              "4 PLANTILLAS de prueba generalizadas y mas afiladas que aprovechen el "
              "hueco que el defensor suele dejar (otro sitio donde viaja la misma "
              "identidad, una accion secundaria, una codificacion del payload, una "
              "herramienta usada como ayudante, o encadenar dos tecnicas).\n"
              "Para cada plantilla: 'template' con marcadores <...>, 'when_to_use' "
              "(la senal en el trafico que la hace relevante), 'why_it_pays' (impacto "
              "concreto que pagaria un programa) y 'rationale' (por que es mas fuerte "
              "que el vector descartado). Responde SOLO el JSON del esquema.\n\n"
              "VECTORES:\n" + json.dumps(items, indent=1, ensure_ascii=False))
    raw = ai_triage.ask_ollama(host, model, prompt, timeout, False, OPT_SCHEMA, 0.5)
    try:
        return json.loads(raw).get("templates", [])
    except json.JSONDecodeError:
        return []


def validate_template(t: dict, technique_id: str) -> tuple[dict | None, str]:
    """Normaliza y aplica el filtro de privacidad. Devuelve (plantilla|None, motivo)."""
    needed = ("name", "template", "when_to_use", "why_it_pays", "rationale")
    if not all(isinstance(t.get(k), str) and t.get(k).strip() for k in needed):
        return None, "campos incompletos"
    blob = " ".join(str(t.get(k, "")) for k in
                    ("name", "category", "template", "when_to_use",
                     "why_it_pays", "rationale"))
    hits = privacy_hits(blob)
    if hits:
        return None, "dato privado (" + ", ".join(hits) + ")"
    placeholders = sorted(set(ALLOWED.findall(t["template"])))
    clean = {
        "id": slugify(t["name"]),
        "technique_id": technique_id or "",
        "category": t.get("category", "").strip(),
        "name": t["name"].strip(),
        "template": t["template"].strip(),
        "placeholders": placeholders,
        "when_to_use": t["when_to_use"].strip(),
        "why_it_pays": t["why_it_pays"].strip(),
        "rationale": t["rationale"].strip(),
        "generation": 1,
        "source": "optimizer",
    }
    return clean, "ok"


def merge_templates(store: dict, new: list[dict]) -> tuple[int, int]:
    by_id = {t["id"]: t for t in store["templates"]}
    added = updated = 0
    for t in new:
        if t["id"] in by_id:
            prev_gen = by_id[t["id"]].get("generation", 1)
            t["generation"] = prev_gen + 1
            by_id[t["id"]] = t
            updated += 1
        else:
            by_id[t["id"]] = t
            added += 1
    store["templates"] = sorted(by_id.values(), key=lambda x: x["id"])
    store["updated"] = datetime.date.today().isoformat()
    store["schema_version"] = 1
    return added, updated


def main() -> None:
    ap = argparse.ArgumentParser(
        prog="self_optimizer.py", description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--discarded", help="JSON con vectores descartados ya capturados")
    ap.add_argument("--from-evolve", dest="from_evolve",
                    help="export de Caido: corre el debate y captura descartes")
    ap.add_argument("--out", default=str(DEFAULT_OUT),
                    help=f"fichero de plantillas (def. {DEFAULT_OUT})")
    ap.add_argument("--kb", default=str(DEFAULT_KB),
                    help=f"knowledge base (def. {DEFAULT_KB})")
    ap.add_argument("--model", default=DEFAULT_MODEL,
                    help=f"modelo local de Ollama (def. {DEFAULT_MODEL})")
    ap.add_argument("--host", default=DEFAULT_HOST,
                    help=f"host de Ollama, solo loopback (def. {DEFAULT_HOST})")
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    ap.add_argument("--max-batches", type=int, default=6,
                    help="maximo de lotes a optimizar por ejecucion (def. 6)")
    ap.add_argument("--dry-run", action="store_true",
                    help="no escribe; solo muestra lo que haria")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args()

    ai_triage.check_loopback(args.host)
    kb = Path(args.kb).expanduser()
    out = Path(args.out).expanduser()

    print(f"SELF-OPTIMIZER v{__version__}  |  modelo: {args.model}  |  100% local")

    # 1) Reunir material de entrada ----------------------------------------
    if args.discarded:
        items = load_json(Path(args.discarded).expanduser(), [])
        if not isinstance(items, list):
            sys.exit("[error] --discarded debe ser una lista JSON.")
        print(f"Descartes cargados de fichero: {len(items)}")
    elif args.from_evolve:
        ai_triage.check_local_model(args.model)
        print("Corriendo el debate para capturar descartes (puede tardar)...")
        items = discards_from_evolve(Path(args.from_evolve).expanduser(),
                                     args.model, args.host, args.timeout, kb)
        print(f"Descartes capturados del debate: {len(items)}")
    else:
        items = discards_seed_from_kb(kb)
        print(f"Sin descartes: sembrando desde el knowledge base: {len(items)} ideas")

    if not items:
        sys.exit("[error] No hay material de entrada que optimizar.")

    # 2) Optimizar por lotes con el modelo local ---------------------------
    ai_triage.check_local_model(args.model)
    store = load_prompts(out)
    before = len(store["templates"])
    accepted: list[dict] = []
    rejected = 0
    # Lotes de 3 para que el modelo tenga contexto pero no se sature.
    batches = [items[i:i + 3] for i in range(0, len(items), 3)][:args.max_batches]
    for n, batch in enumerate(batches, 1):
        print(f"[lote {n}/{len(batches)}] optimizando {len(batch)} vector(es)...",
              flush=True)
        tech = next((b.get("technique_id", "") for b in batch if b.get("technique_id")), "")
        for cand in optimize_batch(batch, args.model, args.host, args.timeout):
            clean, why = validate_template(cand, tech)
            if clean:
                accepted.append(clean)
                print(f"   + {clean['id']}  ({clean['category'] or 's/categoria'})")
            else:
                rejected += 1
                print(f"   - descartada ({why})")

    if not accepted:
        sys.exit("[aviso] El modelo no produjo ninguna plantilla valida esta vez. "
                 "Reintenta, baja --model a 7b o revisa Ollama.")

    added, updated = merge_templates(store, accepted)
    print(f"\nResumen: {added} nuevas, {updated} mejoradas, {rejected} rechazadas "
          f"(privacidad/esquema). Total en el fichero: {len(store['templates'])} "
          f"(antes {before}).")

    if args.dry_run:
        print("[dry-run] No se escribio nada.")
        return
    out.write_text(json.dumps(store, indent=1, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    print(f"Guardado en {out}")


if __name__ == "__main__":
    main()

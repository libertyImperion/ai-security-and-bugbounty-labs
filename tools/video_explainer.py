#!/usr/bin/env python3
"""
video_explainer.py - Generador LOCAL de video-clase narrado (macOS).

Convierte un guion de diapositivas (JSON) en un MP4 narrado estilo "profesor
cercano", 100% en local y sin internet:
  - diapositivas HTML -> PNG con qlmanage (Quick Look, integrado en macOS)
  - voz en espanol con `say` (voz Monica por defecto) -> AIFF
  - montaje de imagen + audio y union con ffmpeg

No envia nada a ningun objetivo ni a la nube. Pensado para convertir un informe
privado de bug bounty en una clase didactica guardada FUERA del repo publico
(por defecto en ~/bugbounty-reports-privados/).

Formato del guion (JSON):
{
  "voice": "Monica",            # voz de `say` (opcional)
  "rate": 180,                   # palabras/min (opcional)
  "background": "#0b1021",       # color de fondo (opcional)
  "slides": [
    {"kicker": "...", "title": "...", "bullets": ["...", "..."],
     "note": "...", "narration": "lo que dira la voz en esta slide"}
  ]
}

Uso:
  python3 -I tools/video_explainer.py guion.json --out ~/bugbounty-reports-privados/clase.mp4
"""
from __future__ import annotations

import argparse
import html
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

__version__ = "1.0.0"

DEFAULT_OUT = Path.home() / "bugbounty-reports-privados" / "clase.mp4"
DEFAULT_VOICE = "Monica"      # 'Monica' = Mónica (es_ES); `say -v '?'` lista mas
DEFAULT_RATE = 180
DEFAULT_BG = "#0b1021"
SIZE = 1200                   # lienzo cuadrado (qlmanage genera cuadrado)

SLIDE_CSS = """
html,body{{margin:0;padding:0}}
.card{{width:{size}px;height:{size}px;background:{bg};color:#e8ecf4;
 font-family:-apple-system,Helvetica,Arial,sans-serif;box-sizing:border-box;padding:90px}}
.kicker{{color:#5ac8fa;font-size:30px;letter-spacing:3px;text-transform:uppercase;font-weight:700}}
h1{{font-size:68px;line-height:1.12;margin:22px 0 40px}}
ul{{margin:0;padding:0;list-style:none}}
li{{font-size:38px;line-height:1.45;margin:0 0 24px;padding-left:46px;position:relative}}
li:before{{content:"\\25B8";color:#5ac8fa;position:absolute;left:0}}
.note{{margin-top:30px;font-size:34px;color:#bcd;line-height:1.4}}
.foot{{position:absolute;bottom:70px;color:#7a86a3;font-size:26px}}
"""


def esc(s: str) -> str:
    return html.escape(str(s or ""), quote=False)


def slide_html(slide: dict, bg: str) -> str:
    kicker = esc(slide.get("kicker", "Misión Bug Bounty · Clase"))
    title = esc(slide.get("title", ""))
    bullets = "".join(f"<li>{esc(b)}</li>" for b in slide.get("bullets", []))
    ul = f"<ul>{bullets}</ul>" if bullets else ""
    note = f'<div class="note">{esc(slide["note"])}</div>' if slide.get("note") else ""
    foot = esc(slide.get("foot", "Laboratorio autorizado · cuentas de prueba propias"))
    css = SLIDE_CSS.format(size=SIZE, bg=bg)
    return (f"<!doctype html><html><head><meta charset='utf-8'><style>{css}</style>"
            f"</head><body><div class='card'><div class='kicker'>{kicker}</div>"
            f"<h1>{title}</h1>{ul}{note}<div class='foot'>{foot}</div></div></body></html>")


def need(tool: str) -> str:
    path = shutil.which(tool)
    if not path:
        sys.exit(f"[error] Falta '{tool}' en el PATH. Es necesario para el video.")
    return path


def render_png(html_text: str, work: Path, idx: int) -> Path:
    src = work / f"slide{idx}.html"
    src.write_text(html_text, encoding="utf-8")
    subprocess.run(["qlmanage", "-t", "-s", str(SIZE), "-o", str(work), str(src)],
                   capture_output=True)
    png = work / f"slide{idx}.html.png"
    if not png.is_file():
        sys.exit(f"[error] qlmanage no genero PNG para la slide {idx}.")
    return png


def narrate(text: str, voice: str, rate: int, work: Path, idx: int) -> Path:
    txt = work / f"narr{idx}.txt"
    txt.write_text(text, encoding="utf-8")
    aiff = work / f"narr{idx}.aiff"
    r = subprocess.run(["say", "-v", voice, "-r", str(rate),
                        "-f", str(txt), "-o", str(aiff)], capture_output=True, text=True)
    if r.returncode != 0 or not aiff.is_file():
        sys.exit(f"[error] `say` fallo en la slide {idx}: {r.stderr.strip()[:200]}. "
                 f"Prueba otra voz con `say -v '?'`.")
    return aiff


def audio_duration(aiff: Path) -> float:
    r = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration",
                        "-of", "default=nk=1:nw=1", str(aiff)],
                       capture_output=True, text=True)
    try:
        return float(r.stdout.strip())
    except ValueError:
        return 4.0


def make_segment(png: Path, aiff: Path, work: Path, idx: int) -> Path:
    dur = audio_duration(aiff) + 0.9      # pequena cola tras la voz
    seg = work / f"seg{idx}.mp4"
    vf = (f"scale={SIZE}:{SIZE}:force_original_aspect_ratio=decrease,"
          f"pad={SIZE}:{SIZE}:(ow-iw)/2:(oh-ih)/2,setsar=1,format=yuv420p")
    cmd = ["ffmpeg", "-y", "-loglevel", "error",
           "-loop", "1", "-i", str(png), "-i", str(aiff),
           "-t", f"{dur:.2f}", "-af", "apad",
           "-vf", vf, "-r", "25",
           "-c:v", "libx264", "-tune", "stillimage", "-preset", "medium",
           "-c:a", "aac", "-b:a", "160k", str(seg)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0 or not seg.is_file():
        sys.exit(f"[error] ffmpeg fallo montando la slide {idx}: {r.stderr.strip()[-300:]}")
    return seg


def concat(segments: list[Path], out: Path, work: Path) -> None:
    lst = work / "list.txt"
    lst.write_text("".join(f"file '{s}'\n" for s in segments), encoding="utf-8")
    out.parent.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat",
                        "-safe", "0", "-i", str(lst), "-c", "copy", str(out)],
                       capture_output=True, text=True)
    if r.returncode != 0 or not out.is_file():
        # fallback: recodificar al unir
        r = subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat",
                            "-safe", "0", "-i", str(lst),
                            "-c:v", "libx264", "-pix_fmt", "yuv420p",
                            "-c:a", "aac", "-b:a", "160k", str(out)],
                           capture_output=True, text=True)
        if r.returncode != 0 or not out.is_file():
            sys.exit(f"[error] ffmpeg no pudo unir los segmentos: {r.stderr.strip()[-300:]}")


def main() -> None:
    ap = argparse.ArgumentParser(
        prog="video_explainer.py", description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("guion", help="fichero JSON con el guion de diapositivas")
    ap.add_argument("--out", default=str(DEFAULT_OUT),
                    help=f"MP4 de salida (def. {DEFAULT_OUT})")
    ap.add_argument("--voice", default=None, help="voz de `say` (def. del guion o Monica)")
    ap.add_argument("--rate", type=int, default=None, help="palabras/min (def. 180)")
    ap.add_argument("--keep", action="store_true", help="no borrar los temporales")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args()

    for tool in ("qlmanage", "say", "ffmpeg", "ffprobe"):
        need(tool)

    data = json.loads(Path(args.guion).expanduser().read_text(encoding="utf-8"))
    slides = data.get("slides") or []
    if not slides:
        sys.exit("[error] El guion no tiene 'slides'.")
    voice = args.voice or data.get("voice") or DEFAULT_VOICE
    rate = args.rate or data.get("rate") or DEFAULT_RATE
    bg = data.get("background") or DEFAULT_BG
    out = Path(args.out).expanduser()

    print(f"VIDEO-EXPLAINER v{__version__}  |  voz: {voice}  |  {len(slides)} slides  |  100% local")
    work = Path(tempfile.mkdtemp(prefix="videoclase_"))
    try:
        segments = []
        for i, slide in enumerate(slides, 1):
            narr = slide.get("narration") or slide.get("title") or ""
            print(f"[slide {i}/{len(slides)}] render + voz + montaje...", flush=True)
            png = render_png(slide_html(slide, bg), work, i)
            aiff = narrate(narr, voice, rate, work, i)
            segments.append(make_segment(png, aiff, work, i))
        print("[union] concatenando segmentos...", flush=True)
        concat(segments, out, work)
    finally:
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
        else:
            print(f"[keep] temporales en {work}")

    size_mb = out.stat().st_size / 1e6
    dur = audio_duration(out) if out.is_file() else 0
    print(f"\nListo: {out}  ({size_mb:.1f} MB, ~{dur:.0f}s)")


if __name__ == "__main__":
    main()

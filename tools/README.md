# Tools

## ai_triage.py

Local, human-in-the-loop triage assistant. It reads one local file (an HTTP request or response exported from Caido, a JSON API response, a JavaScript bundle) and asks a local LLM, served by Ollama, to highlight attack surface worth testing by hand.

Current version: **1.1.0**

It has two modes:

- **Default**: one pass that maps the attack surface of the file.
- **`--evolve`**: three roles (attacker, defender, arbiter) debate the file using a local knowledge base, and only the 3 best manual tests are reported.

### Safety model

- The script never contacts the target application. It does not send requests, crawl or scan anything. It only reads the file passed on the command line.
- The only network connection it opens is to the Ollama API. Any `--host` that is not loopback (`localhost`, `127.0.0.1`, `::1`) is refused, as are Ollama `cloud` models, which would forward the prompt to a remote server. Proxy settings (`HTTP_PROXY`, system proxy) are ignored and redirects are not followed, so file contents never leave the workstation.
- The model output is a list of suggestions. Every finding must be verified manually, and testing must stay within the published scope of the program.
- File contents are framed as data in the prompt, and the model is told to ignore instructions found inside them, to reduce the effect of prompt injection from analysed files. A small local model can still be influenced, so treat the output as untrusted.

### Requirements

- Python 3.9 or later. Standard library only (`urllib`), no packages to install.
- [Ollama](https://ollama.com) running locally on the default port `11434`.
- The model downloaded:

```bash
ollama pull qwen2.5-coder:7b
```

Check that Ollama is up and the model is present:

```bash
curl -s http://localhost:11434/api/tags
```

### Usage

From the repository root:

```bash
python3 tools/ai_triage.py archivo.txt
```

Options:

| Option | Default | Description |
|---|---|---|
| `file` | (required) | Local file to analyse |
| `--model` | `qwen2.5-coder:7b` | Ollama model name |
| `--host` | `http://localhost:11434` | Ollama URL, loopback only |
| `--max-chars` | `24000` | Truncate larger files to this many characters (the report says when the input was truncated) |
| `--timeout` | `600` | Seconds to wait for the model |
| `--evolve` | off | Run the three-role debate and report only the 3 best manual tests |
| `--kb` | `tools/knowledge_base.json` | Knowledge base used by `--evolve` |
| `-v`, `--verbose` | off | With `--evolve`, print the internal debate to stderr |
| `--no-stream` | off | Print the answer only when complete instead of token by token |
| `-o`, `--output` | none | Also save the report to a Markdown file |

Examples:

```bash
python3 tools/ai_triage.py tools/samples/sample_request.txt
python3 tools/ai_triage.py tools/samples/sample_app.js -o reports/app_js_triage.md
```

To export input from Caido: in HTTP History or Replay, open the request, copy the raw request (and the response if relevant) and save it to a `.txt` file. For JavaScript, save the file served by the application.

On an Apple M1 Pro with 16 GB RAM, a short request takes roughly 20 to 40 seconds.

### Evolve mode

```bash
python3 tools/ai_triage.py --evolve tools/samples/sample_request.txt
python3 tools/ai_triage.py --evolve -v archivo.txt -o reports/tests.md
```

The script first checks which techniques of the knowledge base have indicators in the file. Then it runs two generations of debate, six calls to the local model in total:

| Role | What it does |
|---|---|
| Attacker (red team) | Crosses the file with the knowledge base and proposes attack hypotheses, each with a string quoted from the file |
| Defender (AppSec / guardrails) | Simulates the control that would stop each attack (WAF, session or ownership check, AI filter, tool permission), its gap and a verdict |
| Arbiter (bug bounty strategist) | Generation 1: discards weak attacks and mutates the survivors, which feed the next attacker. Generation 2: picks the final 3 manual tests |

Two checks are done in code, not by the model. Hypotheses whose evidence is not in the file are dropped when others remain, and attacks judged `blocked` are discarded when at least 3 others remain. In the final report, evidence that is not literally in the file carries a warning.

Expect about 2 to 2.5 minutes for a short file on an Apple M1 Pro with 16 GB RAM. The result varies between runs.

Limits to keep in mind: the defender's verdicts are guesses about a typical deployment, not facts about the target, and a 7B model can propose weak or wrong tests. `<ACCOUNT_B_ID>` in a test means an object that belongs to your own second test account. Never replace it with a guessed ID.

### Knowledge base

`knowledge_base.json` is the memory of the evolve mode. It is a plain local file: the script reads it and never modifies it. It grows when a technique is mastered in a lab or a real finding is resolved, by adding an entry by hand or with an assistant.

| Field | Meaning |
|---|---|
| `id` | Unique identifier |
| `name`, `category`, `description` | What the technique is and its OWASP category |
| `confidence` | `practiced` (solved in a lab) or `proven` (accepted in a real program). Informative only |
| `learned_from` | Write-up where it was learned |
| `indicators` | Python regular expressions that suggest the technique applies to a file |
| `test_ideas` | Manual test patterns the attacker can build on |
| `common_defenses` | Controls the defender can use |

Current techniques: IDOR in histories and APIs, direct prompt injection, indirect prompt injection, filter evasion through Unicode encoding, and excessive agency in tool calls.

If no indicator matches, all techniques are used. An invalid file stops the script with an error.

**This repository is public.** Entries must describe the general technique only. Never include program names, real hosts, IDs, tokens or details of a report that is not authorised for disclosure.

### Detection modules

These modules are used by the default mode.

The prompt is assembled from the `DETECTION_MODULES` list in `ai_triage.py`. Each module produces one section of the report.

| ID | Module | Looks for |
|---|---|---|
| A | IDOR / Broken Access Control | Object and identity references that can be tampered with: numeric or sequential IDs, UUIDs, usernames, emails, role flags, tenant IDs |
| B | Hidden endpoints, API keys and internal routes | API paths, GraphQL operations, admin, debug or staging routes, feature flags, storage buckets, hardcoded secrets |
| C | LLM / chatbot attack surface | Prompt fields, client-side system prompts, conversation IDs, tool or function definitions, RAG sources, mapped to the OWASP Top 10 for LLM Applications |
| D | Manual tests for Caido | Step-by-step tests for Replay or Automate using the tester's own accounts, prioritised by impact; no DoS, brute force or scanning |

The report ends with a summary of the three tests to run first.

### Extending the tool

The detection modules grow with the vulnerability classes covered in this portfolio. To add one:

1. Append a dictionary with `id`, `title` and `instructions` to `DETECTION_MODULES` in `ai_triage.py`.
2. Add a row to the table above and a line to the changelog below.
3. Add the technique to `knowledge_base.json`, so that `--evolve` can use it.
4. Add or update a sample file in `tools/samples/` that exercises the new module, and run the tool against it.

### Samples

`tools/samples/` contains synthetic files, built for testing, that use the reserved `.test` domain. They are not real traffic.

### Changelog

- **1.1.0**: `--evolve` mode (attacker, defender and arbiter, two generations, 3 final manual tests) and `knowledge_base.json` with five techniques. Ollama calls now ignore proxies and redirects, and `cloud` models are refused.
- **1.0.0**: First release. Modules A (IDOR / Broken Access Control), B (hidden endpoints, secrets and internal routes), C (LLM / chatbot attack surface) and D (manual Caido tests). Loopback-only enforcement, truncation of large files, streaming output and optional Markdown report.

---

## ops_pipeline.py

A **100% local** orchestrator built on top of `ai_triage.py`. You run it **after you have exported traffic from Caido by hand**; it triages that traffic with the evolve debate and turns the result into a clean, visual executive report (HTML + PDF) you read before deciding anything.

Current version: **1.0.0**. Standard library only, like `ai_triage.py`; runnable with `python3 -I`.

### Safety model (same non-negotiable rules as `ai_triage.py`)

- **It never sends traffic to the target and never touches the target web.** It only reads the files you pass on the command line. All capturing is done by you, by hand, in Caido.
- `ops_pipeline.py` itself **opens no network sockets**. It calls `ai_triage.py` as a subprocess, and `ai_triage.py` is the only thing that talks to Ollama, on loopback only, so file contents never leave the machine.
- It is a **report generator only**. It does not run, and cannot run, any exploitation test.
- Reports are written **outside the repository**, in `~/bugbounty-reports-privados/`, because they may name the real target. That folder is in `.gitignore`, so it can never be committed by accident.

### What it does

**Paso A — Triaje y evolución.** Input is either a **folder** (every file inside, recursively) or a **single file** exported from Caido (raw HTTP request/response text, JSON, or JS). If a traffic file holds several HTTP requests, it splits them into blocks. It then keeps only the **interesting** ones and drops obvious noise. A request/block is "interesting" when it looks like API/JSON attack surface: a JSON content-type or body, `/api/` or `/graphql` paths, versioned paths, numeric IDs or UUIDs, fields like `user_id`/`account_id`/`subscription`, `fetch`/XHR calls in JS, LLM/chatbot surface, or possible secrets/tokens. Noise (images, CSS, fonts, multimedia, analytics scripts) is discarded. For each interesting request it runs, **in series**:

```
python3 -I tools/ai_triage.py <archivo> --evolve --no-stream --model qwen2.5-coder:7b
```

If Ollama is down or a request times out, it logs it and moves on to the rest.

**Paso B — Informe ejecutivo en PDF.** From the Paso A findings it builds **one** report per run: a self-contained, print-ready A4 HTML (embedded CSS, one slide per finding with page breaks) and then a PDF. Each report has a cover with the date and an executive summary counting findings by severity (🔴 Crítico, 🟠 Alto, 🟡 Medio, 🔵 Bajo/Info), and one slide per finding with: **qué pasa** in one line, **por qué podría pagar**, the exact **prueba a autorizar en Caido Replay** (steps + vulnerable/no-vulnerable signal), and the **estimated severity**. A closing table lists every file processed, skipped, or failed.

The HTML is converted to PDF with **Google Chrome headless**:

```
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --headless=new \
  --disable-gpu --no-pdf-header-footer --print-to-pdf="<salida.pdf>" "file://<ruta_html>"
```

If Chrome is not found, or the resulting PDF is under 1 KB, the HTML is kept as a fallback and the tool says so. Severity is an **estimate** derived from the technique and the evidence (the model does not rank it), not the program's rating.

### Where reports go

`~/bugbounty-reports-privados/` (created on first run, **outside the repo**), named `informe-AAAAMMDD-HHMMSS.html` and `informe-AAAAMMDD-HHMMSS.pdf`.

### Usage

```bash
# Full flow on a single Caido export
python3 -I tools/ops_pipeline.py ~/vk-capturas/captura.txt

# A whole folder of exports
python3 -I tools/ops_pipeline.py ~/vk-capturas/

# Triage only (no report), to read the raw findings on stdout
python3 -I tools/ops_pipeline.py captura.txt --only-triage

# Build and check the HTML layout without converting to PDF
python3 -I tools/ops_pipeline.py captura.txt --html-only
```

| Option | Default | Description |
|---|---|---|
| `input` | (required unless `--learn`) | Folder or single Caido export already saved to disk |
| `--reports-dir` | `~/bugbounty-reports-privados` | Private folder for HTML/PDF (outside the repo) |
| `--kb` | `tools/knowledge_base.json` | Knowledge base used by `--evolve` |
| `--model` | `qwen2.5-coder:7b` | Ollama model passed through to `ai_triage.py` |
| `--timeout` | `600` | Seconds per request for `ai_triage.py` |
| `--max-requests` | `10` | Max interesting requests to triage per run |
| `--only-triage` | off | Run Paso A only; print findings, skip HTML/PDF |
| `--html-only` | off | Generate the HTML but do not convert to PDF |
| `--learn` | off | Add one technique to the knowledge base and exit |

On an Apple M1 Pro with 16 GB RAM, expect about 2 to 2.5 minutes **per request block** (six local-model calls each).

### `--learn` — feedback into the knowledge base

When a technique is mastered or a finding is resolved, record the **general** pattern so `--evolve` gets smarter, without ever writing private target data to this public repo. It follows the real `knowledge_base.json` schema (`id`, `name`, `category`, `confidence`, `learned_from`, `description`, `indicators`, `test_ideas`, `common_defenses`):

```bash
python3 -I tools/ops_pipeline.py --learn \
  --id "mass-assignment" \
  --name "Mass assignment" \
  --category "OWASP API06:2023 ..." \
  --description "El servidor vincula campos del cuerpo JSON a atributos del objeto sin lista blanca." \
  --indicator '(?i)"(?:role|is_?admin|verified|owner|tenant)"\s*:' \
  --test-idea "Anadir un campo privilegiado al cuerpo JSON y ver si el servidor lo acepta." \
  --common-defense "Lista blanca de campos aceptados por el servidor"
```

Run in a terminal with no arguments (`--learn` alone) for a guided, interactive prompt. `--indicator`, `--test-idea` and `--common-defense` are repeatable. Before anything is written, the entry is:

1. **Schema-checked**: every indicator must compile as a regex, and the `id` must be unique.
2. **Screened for private data**: the free-text fields are refused if they contain an email, an IPv4, a JWT/Bearer token, or a real host/URL. Placeholders (`example.test`, `<ACCOUNT_B_ID>`) are allowed.

If it passes, the entry is appended, the `updated` date is bumped to today, and the whole file is re-serialised as valid JSON before saving. It **does not** commit or push: that is your decision. (During analysis the knowledge base is only ever *read*; `--learn` is the one path that writes to it, and only after validation.)

### Changelog — ops_pipeline.py

- **1.1.0** — the heavy `--evolve` debate now runs on a larger local model by
  default (`--heavy-model`, `qwen2.5-coder:14b`), which is slower but far less
  noisy than the 7b. Use `--fast` to force the light `--model` (7b) on machines
  with little RAM. The lighter model stays available for quick tasks.

---

## self_optimizer.py

Local **self-improvement** module. It takes attack vectors the debate **threw
away** (blocked by the defender, dropped by the arbiter) and uses the local
heavy model to turn them into sharper, **generalised** attack *templates* stored
in `tools/evolved_prompts.json`, so the attacker can reuse them in later runs.

- **100 % local**: talks only to Ollama on loopback. No target, no cloud, no
  weekly-quota spend.
- **Privacy guard**: the repo is public, so every candidate template is refused
  if it contains an email, IPv4, host/domain, URL, JWT, UUID or long id.
  Templates must use placeholders (`<ENDPOINT>`, `<PARAM>`, `<ACCOUNT_B_ID>`,
  `<TOKEN>`, `<PAYLOAD>`).

```bash
# Optimise from a file of discarded vectors
python3 -I tools/self_optimizer.py --discarded descartes.json
# Capture discards by running the debate on a Caido export (slower)
python3 -I tools/self_optimizer.py --from-evolve ~/vk-capturas/foco --model qwen2.5-coder:14b
# No discards yet? Seed generalised templates from the knowledge base
python3 -I tools/self_optimizer.py
```

`evolved_prompts.json` schema: `{schema_version, updated, templates:[{id,
technique_id, category, name, template, placeholders, when_to_use, why_it_pays,
rationale, generation, source}]}`. Re-running bumps a template's `generation`.
It **does not** commit or push.

---

## video_explainer.py

Turns a slide script (JSON) into a **narrated MP4 class**, 100 % locally on
macOS, so a private finding becomes a teaching video:

- Slides: HTML → PNG with **qlmanage** (Quick Look, built into macOS).
- Voice: Spanish via **`say`** (voice `Monica` by default) → AIFF.
- Assembly: image + audio per slide, concatenated with **ffmpeg**.

No browser, no internet, no cloud TTS. Keep the output **outside** the public
repo (defaults under `~/bugbounty-reports-privados/`).

```bash
python3 -I tools/video_explainer.py guion.json \
  --out ~/bugbounty-reports-privados/clase.mp4 --voice Monica
```

Script format: `{voice, rate, background, slides:[{kicker, title, bullets[],
note, narration}]}`. Each slide is a 1200×1200 frame; `narration` is read aloud.

---

## visual_copilot.py

**Agente Visual Local (Modo Caligrafía)** — a slow, visible, human-braked
copilot for practising access-control tests (IDOR / Broken Access Control).

Current version: **1.0.0**

Given one HTTP request exported from Caido, it prepares a variant that swaps the
*account A* identifier for the *account B* identifier, opens Chromium **headed**
and in **slow motion** (`headless=False`, `slow_mo=1500`) routed through your
Caido proxy (`127.0.0.1:8080`), and **always stops before sending**. Nothing
leaves your machine until *you* press ENTER; Ctrl+C cancels. A local LLM
(Ollama, `qwen2.5-coder:14b` by default) narrates, in plain language, what
changes and how to read the response — in an advisory role only.

### Safety model

- **Local by default.** Only `127.0.0.1`, `localhost`, `::1` and `*.test` are
  allowed. Any other host requires `--i-have-authorization` *and* typing the
  full host to confirm it is in scope. No real target is ever hard-coded.
- **One request per run.** No scanners, no loops, no noise.
- **The human has the brake.** The exact request is printed and the tool blocks
  on ENTER before a single byte is sent. The AI only assists; it never sends or
  "confirms" anything on its own.
- **No AI false positives.** The substitution is mechanical and shown as a diff;
  a `200` with another account's data is flagged as a *possible* IDOR **to be
  validated by hand** before anything is written up.

### Requirements

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install playwright && python -m playwright install chromium
ollama pull qwen2.5-coder:14b   # optional; --no-ollama skips narration
```

### Practise locally first (included lab)

A deliberately vulnerable demo server and a sample request live under
`tools/samples/`. The server never touches the network beyond loopback.

```bash
# Terminal 1 — the local lab (intentional IDOR)
python3 tools/samples/idor_demo_server.py

# Terminal 2 — drive the copilot against it, no proxy needed
python3 tools/visual_copilot.py \
    --request tools/samples/idor_demo_request.txt \
    --scheme http --from-id 1001 --to-id 1002 --no-proxy
```

Account A's session token (`tok-alice-A`) requesting `userId=1002` returns
account B's private bookmarks (`crossAccount: true`) — the IDOR, confirmed in a
safe sandbox.

### Real use (authorised, in-scope targets only)

```bash
python3 tools/visual_copilot.py --request exported_request.txt \
    --from-id <ID_A> --to-id <ID_B>        # routes through Caido on :8080
```

Useful flags: `--dry-run` (show and open the browser but never send),
`--no-proxy`, `--slow-mo <ms>`, `--no-ollama`, `--scheme http|https`.

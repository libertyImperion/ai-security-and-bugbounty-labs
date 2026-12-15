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

A local orchestrator built on top of `ai_triage.py`. It takes one file of traffic that **you have already exported from Caido by hand**, triages it with the evolve debate, and turns the result into a clean executive PDF you can read before deciding anything.

Current version: **1.0.0**

### Safety model (same non-negotiable rules as `ai_triage.py`)

- **It never sends traffic to the target and never touches the target web.** It only reads the file you pass on the command line. All capturing is done by you, manually, in Caido, from your browser.
- The only network connection it opens is to the **local** Ollama API (loopback-only, enforced by `ai_triage.py`), so file contents never leave the machine.
- It is a **report generator only**. It does not run, and cannot run, any exploitation test.
- Reports are written **outside the repository**, in `~/bugbounty-reports-privados/`, because they may name the real target. That folder is in `.gitignore` so it can never be committed by accident.

### What it does

**Paso A — Triaje y evolución.** It splits the Caido export into request blocks, keeps only the interesting **API / JSON** ones (POST/PUT/PATCH/DELETE, `/api/`, `/graphql`, `application/json`, JSON bodies; static-asset GETs are dropped), and runs the `ai_triage.py --evolve` debate (local Ollama model) on each, up to `--max-requests`.

**Paso B — Informe ejecutivo en PDF.** It turns the 3 final manual tests of each block into a slide-style PDF in plain Spanish:

- A cover with the date, source file, model, an estimated-severity legend (ALTA / MEDIA / BAJA) and a text flow diagram of the whole workflow.
- One "slide" per finding: severity badge, *qué pasa* in plain words, *por qué podría pagar*, the evidence quoted from the traffic (with a warning if it is not literally in the file), the manual steps for Caido Replay, the *vulnerable / no vulnerable* signal, and a highlighted **action to authorise** (`AUTORIZO PRUEBA N`).
- A closing safety reminder.

### Authorisation protocol (traffic light) — a human process rule

The pipeline stops at the PDF. **No modified or critical test is ever run in Caido Replay — nor are you ever asked to run one — before you have read the PDF and replied with an explicit `AUTORIZO PRUEBA N`.** The script cannot and does not enforce this technically; it is *your* gate, and every PDF states it on each finding. In practice:

1. You capture traffic by hand in Caido (two test accounts, in-scope areas only).
2. `ops_pipeline.py` triages it locally and writes the private PDF.
3. You read the PDF.
4. 🟢 You reply `AUTORIZO PRUEBA N` → that single test may be run by hand in Replay. 🔴 No reply → nothing is touched.

Testing stays within the program's published scope, with your own test accounts, within the rate limit, and never uses automated scanners.

### Requirements

- Everything `ai_triage.py` needs (local Ollama + model), plus **fpdf2** for the PDF. Install it once in an isolated virtual environment so the system Python is untouched:

```bash
cd ~/ai-security-and-bugbounty-labs
uv venv tools/.venv
uv pip install --python tools/.venv/bin/python fpdf2
```

`tools/.venv/` is in `.gitignore` and is not committed.

### Usage

```bash
# Full flow: triage the export and write the private PDF
tools/.venv/bin/python tools/ops_pipeline.py ~/vk-capturas/captura.txt

# See the internal debate, and limit how many requests are analysed
tools/.venv/bin/python tools/ops_pipeline.py captura.txt -v --max-requests 2

# Build and check the PDF layout without calling the model
tools/.venv/bin/python tools/ops_pipeline.py captura.txt --no-ai
```

| Option | Default | Description |
|---|---|---|
| `file` | (required unless `--learn`) | Caido export already saved to disk |
| `--max-requests` | `3` | Max request blocks from the file to analyse |
| `--out-dir` | `~/bugbounty-reports-privados` | Private folder for the PDF (outside the repo) |
| `--no-ai` | off | Skip the model and use a sample finding, to test the PDF |
| `--model`, `--host`, `--kb`, `--max-chars`, `--timeout`, `-v` | same as `ai_triage.py` | |

On an Apple M1 Pro with 16 GB RAM, expect about 2 to 2.5 minutes per request block.

### `--learn` — validated feedback into the knowledge base

When an authorised test is confirmed to work, record the **general** technique so `--evolve` gets smarter, without ever writing private target data to this public repo:

```bash
tools/.venv/bin/python tools/ops_pipeline.py --learn \
  --name "Mass assignment via campo oculto" \
  --category "OWASP A01:2021 Broken Access Control" \
  --description "El cliente envia un campo de rol o permiso que el servidor acepta sin validar contra una lista blanca." \
  --indicator '(?i)"(?:role|is_?admin|permission|grant|scope)"\s*:' \
  --test-idea "Anadir un campo de rol o permiso a la peticion JSON y ver si el servidor lo acepta." \
  --defense "Lista blanca de campos editables; ignorar campos de rol enviados por el cliente."
```

`--indicator`, `--test-idea` and `--defense` are repeatable. Any field left out is asked for on the terminal. `--confidence` is `proven` by default (use `practiced` for a lab). Before anything is written, the entry is:

1. **Schema-checked**: every `--indicator` must compile as a regex, the `id` (auto-derived from the name, or `--id`) must be unique, and at least one indicator, test idea and defense are required.
2. **Screened for private data**: the free-text fields are refused if they contain an email, an IPv4, a JWT/Bearer token, a host or domain, a real-looking long numeric ID, or a concrete UUID. Placeholders (`example.test`, `<ACCOUNT_B_ID>`) and OWASP category years are allowed. Regex `--indicator` fields are exempt from the number/host checks, since those legitimately appear in patterns.

If it passes, the entry is appended, the file's `updated` date is bumped, and the whole base is re-validated before it is saved. The script then reminds you to document the change in this README and commit. (It only ever *reads* `knowledge_base.json` during analysis; `--learn` is the one path that writes to it, and only after validation.)

# Tools

## ai_triage.py

Local, human-in-the-loop triage assistant. It reads one local file (an HTTP request or response exported from Caido, a JSON API response, a JavaScript bundle) and asks a local LLM, served by Ollama, to highlight attack surface worth testing by hand.

Current version: **1.0.0**

### Safety model

- The script never contacts the target application. It does not send requests, crawl or scan anything. It only reads the file passed on the command line.
- The only network connection it opens is to the Ollama API. Any `--host` that is not loopback (`localhost`, `127.0.0.1`, `::1`) is refused, so file contents never leave the workstation.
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
| `--no-stream` | off | Print the answer only when complete instead of token by token |
| `-o`, `--output` | none | Also save the report to a Markdown file |

Examples:

```bash
python3 tools/ai_triage.py tools/samples/sample_request.txt
python3 tools/ai_triage.py tools/samples/sample_app.js -o reports/app_js_triage.md
```

To export input from Caido: in HTTP History or Replay, open the request, copy the raw request (and the response if relevant) and save it to a `.txt` file. For JavaScript, save the file served by the application.

On an Apple M1 Pro with 16 GB RAM, a short request takes roughly 20 to 40 seconds.

### Detection modules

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
3. Add or update a sample file in `tools/samples/` that exercises the new module, and run the tool against it.

### Samples

`tools/samples/` contains synthetic files, built for testing, that use the reserved `.test` domain. They are not real traffic.

### Changelog

- **1.0.0**: First release. Modules A (IDOR / Broken Access Control), B (hidden endpoints, secrets and internal routes), C (LLM / chatbot attack surface) and D (manual Caido tests). Loopback-only enforcement, truncation of large files, streaming output and optional Markdown report.

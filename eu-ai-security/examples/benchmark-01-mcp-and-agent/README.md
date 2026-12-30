# Benchmark 01 — MCP tool server & agent helper (vulnerable vs hardened)

A before/after pair for **`ravis-scan` v0.5.0** (the scanner in
[`../../scanner/ravis_scan.py`](../../scanner/ravis_scan.py)). One small "agent tool
server" is written twice:

- [`bad_agent_sample.py`](bad_agent_sample.py) — carries three deliberate weaknesses and
  is flagged by the scanner.
- [`good_agent_sample.py`](good_agent_sample.py) — the same functionality refactored so
  that the scanner reports **0 findings (exit 0)**.

> The vulnerable sample is a **teaching fixture**. Do not run it or copy it into a real
> system. Every "secret" in it is the obvious placeholder `DUMMY-...` — no real
> credential exists in this repository.

| File | Role | `ravis-scan` result |
| --- | --- | --- |
| [`bad_agent_sample.py`](bad_agent_sample.py) | Intentionally vulnerable sample | **6 findings** — P0: 4, P1: 2 (exit 1) |
| [`good_agent_sample.py`](good_agent_sample.py) | Hardened refactor | **0 findings** (exit 0) |

## Run it yourself

```bash
# 1) Vulnerable sample — scanned as its own root
python3 eu-ai-security/scanner/ravis_scan.py \
    eu-ai-security/examples/benchmark-01-mcp-and-agent --fail-on p0
# -> 6 findings (P0: 4, P1: 2), exit code 1

# 2) Hardened sample alone — copy it to an empty directory and scan that
tmp="$(mktemp -d)"
cp eu-ai-security/examples/benchmark-01-mcp-and-agent/good_agent_sample.py "$tmp/"
python3 eu-ai-security/scanner/ravis_scan.py "$tmp" --fail-on p0; echo "exit=$?"
# -> No heuristic findings, exit code 0
```

**Why does `ravis_scan.py .` (the repository self-scan) stay clean?** The repository
root [`.ravisignore`](../../../.ravisignore) suppresses exactly one path — this
benchmark's `bad_agent_sample.py` — so the repository-level self-scan reports 0 active
findings. `.ravisignore` is only read from the scan root, so scanning the benchmark
folder itself (command 1) shows every finding. Running the repository scan with
`--show-ignored` lists them under `suppressed by: .ravisignore: …/bad_agent_sample.py`.

## Result summary (captured from the run above)

```text
ravis-scan v0.5.0 — static EU AI Act & agentic-AI security heuristics
Target: eu-ai-security/examples/benchmark-01-mcp-and-agent (3 text files scanned · AI project: no · Agent project: yes)
Summary: 6 finding(s) — P0: 4, P1: 2, P2: 0 · suppressed: 0 · baselined: 0
```

| Rule ID | Priority | Checklist | Where (`bad_agent_sample.py`) | Finding |
| --- | :---: | --- | --- | --- |
| `RAVIS-MCP-017` | P1 | `EAS-22` | line 47 (`allow_origins=["*"]`) | Wildcard CORS origin combined with `allow_credentials=True` in the same call |
| `RAVIS-MCP-017` | P1 | `EAS-22` | line 85 (`mcp.run(..., host="0.0.0.0", ...)`) | MCP tool server bound to every network interface |
| `RAVIS-AGT-018` | P0 | `EAS-18` | line 62 (`subprocess.run(` … f-string) | Dynamic shell helper — `shell=True` with an f-string command |
| `RAVIS-EXE-004` | P0 | `EAS-21` | line 62 (same call) | Shell execution — `subprocess.*(..., shell=True)` |
| `RAVIS-PII-019` | P0 | `EAS-25` | line 77 (`logger.info(f"user prompt: {prompt}")`) | Raw prompt written to the log |
| `RAVIS-PII-019` | P0 | `EAS-25` | line 78 (`logger.debug("… api_key=%s", …)`) | Credential field written to the log |

Hardened sample, scanned alone: `Summary: 0 finding(s) — P0: 0, P1: 0, P2: 0`, exit code
`0`.

---

## 1. `RAVIS-MCP-017` — Wildcard or unauthenticated MCP/tool server binding (P1 · `EAS-22`)

**Why it matters (원리)**
An MCP / tool server is where the agent's real capabilities live (shell, files,
network). Two defaults turn it into an open door:

- **Wildcard bind.** `host="0.0.0.0"` publishes the server on every network interface —
  the office Wi-Fi, a shared VPC, a mis-set firewall — not just on the local machine.
  Anyone who can reach the port gets the agent's tools.
- **Wildcard CORS + credentials.** `allow_origins=["*"]` together with
  `allow_credentials=True` tells the browser that *any* website may send an
  authenticated request to this server. A page the user happens to visit can then call
  the tool server with the user's cookies — the browser becomes a confused deputy
  (OWASP ASI07 Insecure Inter-Agent Communication, LLM03 Excessive Agency, ASI02 Tool
  Misuse; EU AI Act Art. 15).

**What changed (수정 포인트)**

| Vulnerable (`bad_agent_sample.py`) | Hardened (`good_agent_sample.py`) |
| --- | --- |
| `mcp.run(transport="streamable-http", host="0.0.0.0", port=8765)` (line 85) | `TOOL_SERVER_HOST = "127.0.0.1"` (line 26) — loopback only, reached through a local tunnel / authenticating reverse proxy |
| `allow_origins=["*"]` + `allow_credentials=True` in one `add_middleware(...)` call (lines 47–48) | `ALLOWED_ORIGINS = ["https://console.example.com"]` (line 32) and `cors_headers_for(origin)` (line 36), which returns CORS headers — credentials included — only for that allow-listed origin |

The scanner looks for a wildcard bind (`host` / `bind` / `listen` … `"0.0.0.0"` / `"::"`)
in a line or call that mentions MCP / a tool server, and for `allow_origins=["*"]` in the
same call as `allow_credentials=True`. Pinning the host to loopback and replacing the
wildcard with an explicit origin list clears both findings.

## 2. `RAVIS-AGT-018` + `RAVIS-EXE-004` — Dynamic shell helper (P0 · `EAS-18`, `EAS-21`)

**Why it matters (원리)**
The tool layer is a bridge to the operating system. With `shell=True` and an f-string,
any text the model — or a prompt-injected document, or the user's message — supplies is
interpreted as shell syntax:

```python
subprocess.run(f"ping -c 1 {target}", shell=True, ...)   # target = "8.8.8.8; rm -rf ~"
```

This is *unexpected code execution*: the model does not just pick a tool, it writes the
command (OWASP ASI05 Unexpected Code Execution, ASI02 Tool Misuse, LLM03 Excessive
Agency; EU AI Act Art. 14, 15).

**What changed (수정 포인트)**

| Vulnerable | Hardened |
| --- | --- |
| `subprocess.run(f"ping -c 1 {target}", shell=True, …)` (lines 62–67) | `subprocess.run(argv, shell=False, …)` (lines 62–69) with `argv = [*ALLOWED_DIAGNOSTIC_COMMANDS[command], "--", target]` — an argument list, no shell |
| `target` pasted straight into the command string | `ALLOWED_DIAGNOSTIC_COMMANDS` allow-list (fixed executable per command) + `HOSTNAME_RE` (`^[A-Za-z0-9.-]{1,253}$`) on the one caller-supplied value; anything else raises `ValueError` |
| unbounded call | `timeout=5`, `check=False` bound the side effect |

**Why two rule IDs on the same line?** `RAVIS-EXE-004` flags *any* shell execution
(`subprocess.*(..., shell=True)`), and `RAVIS-AGT-018` adds the sharper "dynamic"
condition: `shell=True` with a variable, f-string, or concatenated command — the form
where model/user text reaches the shell. The single refactor (argument list +
`shell=False` + allow-lists) clears both. `RAVIS-AGT-018` also covers wildcard or
auto-approval settings in agent config files (`allowed_tools: ["*"]`,
`auto_approve: true`, `require_approval: false`, `approval_mode: auto` in YAML/JSON/TOML).

## 3. `RAVIS-PII-019` — Raw prompt or credential payload written to logs (P0 · `EAS-25`)

**Why it matters (원리)**
Prompts carry the user's personal data; API keys are credentials. Logs are copied,
indexed, shipped to collectors, and kept far longer than the request itself — one
`logger.info` turns a transient prompt into a durable record (GDPR Art. 5 storage
limitation and minimisation, Art. 32; OWASP LLM02 Sensitive Information Disclosure,
LLM08 Hidden Context Exposure; EU AI Act Art. 15).

**What changed (수정 포인트)**

| Vulnerable | Hardened |
| --- | --- |
| `logger.info(f"user prompt: {prompt}")` (line 77) | `length = len(prompt)`, `digest = sha256(prompt)[:12]` → `logger.info("request accepted id=%s chars=%d sha256=%s", request_id, length, digest)` (lines 82–89): length + truncated hash only, never the text |
| `logger.debug("calling model with api_key=%s", DEMO_API_KEY)` (line 78) | the credential comes from the environment (`os.environ.get("MODEL_API_KEY")`, line 77) and the log call has no credential field at all |
| — | `require_human_approval(action)` (line 92) models the approval gate the checklist asks for under `EAS-11` |

The scanner reads the call text of every `logger.*` / `logging.*` / `print` /
`console.*` call and flags the sensitive field names `prompt`, `messages`, `api_key`,
`authorization`, `cookie`, `password`, `secret`, `access_token`, `session_token`,
`credentials`, … (key-value, `{interpolation}`, or bare-argument form). Logging
metadata instead of payloads clears the rule. The `DUMMY-...` value exists only so the
sample never contains a real credential — `RAVIS-SEC-001` ignores placeholder-looking
strings such as `dummy`, `example`, and `your_...`.

---

## Notes and limits

- These are **heuristics, not proof**. `ravis-scan` is a fast first pass; review each
  finding and complete [`../../checklist-v0.1.md`](../../checklist-v0.1.md).
- Markdown is not scanned by the code rules (only the secret pattern runs on docs), so
  the examples quoted in this README do not add findings.
- The hardened sample uses the standard library only (no AI SDK import), so the
  project-level "absence" rules (`RAVIS-LOG-009`, `RAVIS-DSC-010`, `RAVIS-GOV-012`,
  `RAVIS-HUM-007`) do not apply to it. In your own AI project, keep the disclosure,
  `SECURITY.md`, audit logging, and approval gate as well.
- The benchmark is a single pair of files, on purpose: one rule family per feature so
  the diff between "bad" and "good" is small enough to read in one sitting.

_Need printable team templates? See theaiintegrator.gumroad.com_

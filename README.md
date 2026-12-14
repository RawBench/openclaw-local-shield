# openclaw-local-shield (MIT)

Zero-dependency Python doctor and safe config generator for running **OpenClaw + Ollama** locally inside a hardened Docker container (`$0` cloud API cost, zero host socket exposure, native `/api/chat` tool calling, and `32K–64K` context retention).

## Quick start (4 commands)

```powershell
ollama pull gemma4:12b
$env:OLLAMA_CONTEXT_LENGTH = "65536"   # set permanently in User Environment Variables + restart Ollama
python openclaw_doctor.py init --dir ./openclaw-local
python openclaw_doctor.py audit --dir ./openclaw-local --html-out openclaw_shield_report.html
```

Then start the hardened gateway:

```powershell
cd openclaw-local
docker compose up -d
```

Open `http://127.0.0.1:18789` in your browser.

## What `openclaw_doctor.py` checks

1. **Gateway binding (`127.0.0.1:18789:18789`)** — blocks accidental `0.0.0.0` LAN/WAN exposure.
2. **No Docker socket escape** — flags `/var/run/docker.sock` mounts.
3. **Workspace-only volume scope** — flags wide `~`, `$HOME`, `C:\Users`, `/root`, or `/` mounts.
4. **Container hardening** — verifies `cap_drop: ALL` and `no-new-privileges:true`.
5. **Ollama provider schema (`openclaw.json`)** — catches capital `baseURL` typo, trailing `/v1` tool-call breaker, missing `apiKey`, and `localhost` container trap.
6. **Context & state health** — checks `contextWindow >= 32768`, local heartbeat pinning (`$0/mo` cloud spend), and SQLite `.wal` bloat.

## Commands

- `python openclaw_doctor.py init --dir ./openclaw-local [--model gemma4:12b]`
- `python openclaw_doctor.py audit --dir ./openclaw-local [--html-out report.html] [--json-out audit.json]`
- `python openclaw_doctor.py test-tools --model gemma4:12b`

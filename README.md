# ADAPTIX

**Adaptive Penetration-Test Agent** — agen pentest otonom berbasis LangGraph + LiteLLM. Satu perintah, satu target terotorisasi: agen merencanakan, mengeksekusi tool, memverifikasi bukti, dan menulis laporan dengan token ledger lengkap.

Tiga cara menjalankan, semuanya memakai engine yang sama:

| Mode | Perintah | Deskripsi |
|------|----------|-----------|
| **Command (CLI)** | `adaptix --target ...` / `python -m src.adaptix.main ...` | Non-interaktif, cocok untuk scripting & CI |
| **TUI (terminal)** | `adaptix` tanpa argumen | Layar curses: live token meter, temuan, resume run |
| **GUI (web lokal)** | `adaptix-web` | Dashboard Flask di `http://127.0.0.1:8420`, login/register, satu run aktif |

---

## 1. Clone & Setup

```bash
git clone https://github.com/maliefrasyahermawan-del/ADAPTIX.git
cd ADAPTIX

# virtualenv + install (Python >= 3.11)
python3 -m venv .venv
source .venv/bin/activate
pip install -e .

# opsional, sesuai kebutuhan:
#   pip install -e ".[test]"   # pytest
#   pip install -e ".[web]"    # GUI Flask
#   pip install -e ".[dev]"    # langgraph-cli (langgraph dev)
#   pip install -e ".[scan]"   # bandit + semgrep untuk code audit
```

> Setelah `pip install -e .`, entry point `adaptix` dan `adaptix-web` tersedia di `.venv/bin/`.

## 2. Konfigurasi

Salin `.env.example` menjadi `.env` — semua mode (CLI, TUI, GUI) membacanya otomatis saat startup; environment variable asli selalu menang.

```bash
cp .env.example .env
nano .env
```

Minimal tiga baris provider (prefix model menentukan provider via LiteLLM):

```dotenv
# default: Ollama lokal (gratis, tanpa API key)
ADAPTIX_LLM_MODEL=ollama_chat/qwen3:14b

# contoh provider hosted:
# ADAPTIX_LLM_MODEL=openai/gpt-4o-mini
# ADAPTIX_API_BASE=https://api.openai.com/v1
# ADAPTIX_API_KEY=sk-...

# budget run (finite number atau "unlimited")
ADAPTIX_TIME_BUDGET=1800
ADAPTIX_TOOL_CALL_BUDGET=20
ADAPTIX_TOKEN_BUDGET=600000
```

Variabel lain yang relevan: `ADAPTIX_MODEL_CONTEXT_TOKENS`, `ADAPTIX_LLM_TIMEOUT`, `ADAPTIX_REASONING_EFFORT`, `ADAPTIX_NATIVE_JSON`, `ADAPTIX_WEB_HOST` / `ADAPTIX_WEB_PORT` (default `127.0.0.1:8420`), dan `LANGSMITH_*` untuk tracing.

**Selalu preflight provider sebelum run panjang:**

```bash
adaptix --check-model          # atau: python -m src.adaptix.main --check-model
# atau preflight + run sekaligus:
./scripts/use-provider.sh --verify-only
```

Hasil `PASS` berarti model bisa menjawab keputusan planner yang valid — baru lanjut jalankan asesmen.

---

## 3. Menjalankan ADAPTIX

### Mode 1 — Command (CLI)

```bash
adaptix --target http://127.0.0.1:3000 \
  --instruction "Uji akses kontrol dan injeksi pada target lab" \
  --time-budget 3600 --tool-call-budget 60
```

Ekuivalen tanpa install (tanpa entry point):

```bash
python -m src.adaptix.main --target http://127.0.0.1:3000 --instruction "..."
```

Flag penting:

```
--target          host/IP/CIDR/domain (repeatable)     --run-id        identitas run untuk replay/resume
--instruction     tujuan riset natural-language        --resume        lanjutkan run yang berhenti di checkpoint
--check-model     preflight provider                   --check-tools   dump registry tool
--model           LiteLLM model string                 --assessment    template Nuclei vulnerability-assessment
--no-baseline     matikan discovery deterministik      --no-scanner    matikan fase Nuclei
--no-report-model render laporan tanpa narasi model    --wordlist      profil wordlist (common, raft-small-dirs, api, backup)
```

Bantuan lengkap: `adaptix --help`.

### Mode 2 — TUI (layar terminal)

```bash
adaptix            # tanpa argumen + TTY → layar interaktif
```

Layar curses: header target/model/status, temuan per blok (severity, CWE, endpoint, payload, sebab/perbaikan), token meter live dari ledger provider, dan prompt `adaptix>`.

Command di dalam TUI:

```
Enter              mulai run dengan baris yang diketik sebagai tujuan
/target URL        set target lab
/model ID          ganti model
/budget            lihat budget; /budget tokens=600000 | tokens=unlimited | time=N tools=N context=N
/identity FILE     file identitas (skenario IDOR)
/resume [ID|last]  lanjutkan run yang tersimpan di checkpoint
/clear  /help      bersihkan log / bantuan
/quit              keluar (Ctrl-C saat run sedang membatalkan run)
```

Target default juga bisa diset lewat `.env`: `ADAPTIX_TUI_TARGET=http://127.0.0.1:3000`.

### Mode 3 — GUI lokal (web)

```bash
adaptix-web                 # default http://127.0.0.1:8420
adaptix-web 0.0.0.0 9000    # host & port custom
```

Dashboard Flask (login/register, isolasi data per akun, Settings dengan API tokens):

1. Buka URL di atas, register/login.
2. Pilih provider + model di **Settings → API Tokens** (overrides `.env`), atau biarkan default dari `.env`.
3. Set target & budget, tekan **Start** — run berjalan satu per satu, hasil (temuan, evidence, token ledger) muncul live di dashboard.

GUI memakai run controller yang sama dengan TUI (`ui.runner.Runner`), jadi perilakunya identik — hanya kulit kedua dari engine yang sama.

---

## Verifikasi Cepat

```bash
pytest tests/ -q                          # test suite
scripts/smoke_web.py http://127.0.0.1:3000/   # smoke test adapter web (tanpa LLM)
scripts/ui-preview.py                     # render satu frame TUI tanpa terminal
```

## Dokumen Lain

- `docs/PROVIDER.md` — ganti provider (base URL + API key)
- `docs/UI.md` — detail layar TUI
- `docs/budgets.md` — model budget
- `.env.example` — semua variabel konfigurasi
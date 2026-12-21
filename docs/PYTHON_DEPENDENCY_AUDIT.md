# CYBERSEV-AI — Python Dependency & Supply-Chain Audit (`pip-audit`)

**Tool:** `pip-audit 2.10.1`
**Runtime Audited:** Local Python `3.10.9` vs. Production Container Target (`python:3.11-slim` in [backend/Dockerfile](../backend/Dockerfile))

---

## 1. Initial vs. Post-Remediation Audit (`requirements.txt`)

| Metric | Initial Baseline | Post-Remediation |
| :--- | :---: | :---: |
| **Vulnerable Packages in `requirements.txt`** | `2` (`cryptography`, `pillow`) | **`1` (`pillow 12.3.0` on Python 3.10 only)** |
| **Total CVEs Flagged in `requirements.txt`** | `49` (`7` `cryptography` + `42` `pillow`) | **`42` (`pillow` only; `0` in `cryptography`, `fastapi`, `starlette`, `python-multipart`, `anyio`)** |

---

## 2. Packages Upgraded & Constrained

| Package | Before | After | Advisories Addressed |
| :--- | :--- | :--- | :--- |
| **`cryptography`** | `46.0.3` / `<47.0.0` | **`51.0.1`** (`>=50.0.0,<52.0.0`) | `PYSEC-2026-2141`, `PYSEC-2026-35`, `PYSEC-2026-36`, `PYSEC-2026-3552/3553/3554`, `GHSA-537c-gmf6-5ccf` (`0` remaining CVEs) |
| **`fastapi`** | `0.123.5` | **`0.162.5`** (`>=0.162.0,<1.0.0`) | Upgraded alongside Starlette |
| **`starlette`** | `0.50.0` | **`1.7.0`** (`>=1.7.0,<2.0.0`) | `PYSEC-2026-161`, `PYSEC-2026-248/249`, `PYSEC-2026-2280/2281` |
| **`python-multipart`** | `0.0.21` | **`0.0.32`** (`>=0.0.32,<1.0.0`) | `PYSEC-2026-1852`, `PYSEC-2026-3036..3040` |
| **`anyio`** | `4.12.0` | **`4.16.0`** (`>=4.14.2,<5.0.0`) | `PYSEC-2026-4024`, `PYSEC-2026-4025` |
| **`psycopg[binary]`** | *Absent locally* | **`3.3.10`** (`>=3.1.18,<4.0.0`) | Added & installed locally with `0` reported vulnerabilities |
| **`pytest`** | `9.1.1` | **`9.2.0`** (`>=8.0.0,<10.0.0`) | Clean |

---

## 3. Transitive Risk & Python Version Compatibility Finding (`pillow`)

- **Package:** `pillow` (transitive dependency pulled by `fpdf2>=2.8.9`, used in PDF report rendering; **user-uploaded images are never decoded through Pillow**, limiting exploit exposure on the `PDF` export generation path).
- **Finding:** `pip-audit` flags `42` CVEs against `pillow==12.3.0` (including `GHSA-78g4-xqwv-q3g8`, `PYSEC-2026-4326..4363`, `CVE-2026-96638..128067`) all fixed in **`pillow 13.0.0`**.
- **Compatibility Constraint:** `pillow 13.0.0` dropped Python `3.10` support (`cp310` ended at `12.3.0`), so on this workstation's `Python 3.10.9` interpreter `12.3.0` is the newest resolvable wheel.
- **Mitigation Applied in [requirements.txt](../requirements.txt):** Added environment markers:
  ```text
  pillow>=13.0.0; python_version >= "3.11"
  pillow>=12.3.0,<14.0.0; python_version < "3.11"
  ```
  Production containers use `FROM python:3.11-slim` ([backend/Dockerfile](../backend/Dockerfile)), which installs `pillow >= 13.0.0` automatically. Upgrading local development Python to `3.11+` closes the remaining local `pip-audit` warning.

---

## 4. Global Shared Python Interpreter Note

Running `pip-audit` across the entire shared Windows Python `3.10.9` global interpreter flagged `632` CVEs across `64` total packages (mostly pre-existing unrelated packages such as `chromadb`, `transformers`, `streamlit`, `pymupdf`, `werkzeug`, `virtualenv` that are **not** in `requirements.txt` and are **not** packaged in `backend/Dockerfile`). Isolate production deployments strictly via Docker (`backend/Dockerfile`) or a dedicated Python `3.11+` `.venv`.

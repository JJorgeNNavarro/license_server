"""
Hermes POS — Servidor de Licencias
===================================
Panel de administración + API de validación de claves de un solo uso.
Soporta claves permanentes y con duración limitada (suscripción mensual).

Variables de entorno:
  HERMES_LICENSE_SECRET   — mismo secreto que usa el POS
  HERMES_ADMIN_PASSWORD   — contraseña del panel admin
  HERMES_ADMIN_USER       — usuario del panel admin (default: admin)
  LICENSE_DB_PATH         — ruta a la BD SQLite (default: licenses.db)

Arrancar localmente:
  pip install -r requirements.txt
  uvicorn main:app --host 0.0.0.0 --port 8001 --reload

Panel admin: http://localhost:8001/admin
"""

import hmac
import hashlib
import secrets
import os
import sqlite3
from datetime import datetime, timezone, timedelta
from typing import Optional

from fastapi import FastAPI, HTTPException, Depends, Form
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel

# ── Config ────────────────────────────────────────────────────────────────────
LICENSE_SECRET  = os.environ.get("HERMES_LICENSE_SECRET", "hermes-pos-secret-navarro-2025")
ADMIN_USER      = os.environ.get("HERMES_ADMIN_USER",     "admin")
ADMIN_PASSWORD  = os.environ.get("HERMES_ADMIN_PASSWORD", "cambia-esta-contrasena")
DB_PATH         = os.environ.get("LICENSE_DB_PATH",        "licenses.db")
VALID_PLANS     = {"V1", "V2"}

DURATIONS = {
    0:   "Permanente",
    30:  "30 días (mensual)",
    60:  "60 días (bimestral)",
    90:  "90 días (trimestral)",
    180: "180 días (semestral)",
    365: "1 año",
}

# ── Base de datos ─────────────────────────────────────────────────────────────
def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_conn()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS license_keys (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            key         TEXT    UNIQUE NOT NULL,
            plan        TEXT    NOT NULL,
            days        INTEGER DEFAULT 0,
            expires_at  TEXT,
            note        TEXT    DEFAULT '',
            created_at  TEXT    NOT NULL,
            used        INTEGER DEFAULT 0,
            used_at     TEXT,
            client_info TEXT
        )
    """)
    # Migrar tabla existente si le falta la columna expires_at / days
    cur = conn.execute("PRAGMA table_info(license_keys)")
    cols = {row[1] for row in cur.fetchall()}
    if "days" not in cols:
        conn.execute("ALTER TABLE license_keys ADD COLUMN days INTEGER DEFAULT 0")
    if "expires_at" not in cols:
        conn.execute("ALTER TABLE license_keys ADD COLUMN expires_at TEXT")
    conn.commit()
    conn.close()

init_db()

# ── HMAC ──────────────────────────────────────────────────────────────────────
def _sign(payload: str) -> str:
    return hmac.new(LICENSE_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()[:8].upper()

def _make_key(plan: str) -> str:
    nonce = secrets.token_hex(4).upper()
    payload = f"HRM-{plan}-{nonce}"
    return f"{payload}-{_sign(payload)}"

def _verify_hmac(key: str) -> str:
    """Verifica firma. Retorna plan en minúsculas o lanza ValueError."""
    parts = key.upper().strip().split("-")
    if len(parts) != 4 or parts[0] != "HRM":
        raise ValueError("Formato incorrecto. Ejemplo: HRM-V1-A3F8B2C1-4D9E2F1A")
    _, plan, nonce, sig = parts
    if plan not in VALID_PLANS:
        raise ValueError(f"Plan desconocido: {plan}")
    if not hmac.compare_digest(_sign(f"HRM-{plan}-{nonce}"), sig):
        raise ValueError("Clave inválida o alterada")
    return plan.lower()

# ── Auth admin ────────────────────────────────────────────────────────────────
security = HTTPBasic()

def require_admin(creds: HTTPBasicCredentials = Depends(security)):
    ok = secrets.compare_digest(creds.username, ADMIN_USER) and \
         secrets.compare_digest(creds.password, ADMIN_PASSWORD)
    if not ok:
        raise HTTPException(status_code=401, headers={"WWW-Authenticate": "Basic"})
    return creds.username

# ── Helpers ───────────────────────────────────────────────────────────────────
def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

def _expires_iso(days: int) -> Optional[str]:
    if days <= 0:
        return None
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()

def _is_expired(expires_at: Optional[str]) -> bool:
    if not expires_at:
        return False
    try:
        dt = datetime.fromisoformat(expires_at)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) > dt
    except ValueError:
        return False

def _days_left(expires_at: Optional[str]) -> Optional[int]:
    if not expires_at:
        return None
    try:
        dt = datetime.fromisoformat(expires_at)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = dt - datetime.now(timezone.utc)
        return max(0, delta.days)
    except ValueError:
        return None

# ── App ───────────────────────────────────────────────────────────────────────
app = FastAPI(title="Hermes License Server", docs_url=None, redoc_url=None)

# ── API para el POS ───────────────────────────────────────────────────────────
class ValidateRequest(BaseModel):
    license_key: str
    client_info: Optional[str] = ""

@app.post("/validate")
def validate(data: ValidateRequest):
    key = data.license_key.upper().strip()

    try:
        plan = _verify_hmac(key)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM license_keys WHERE key = ?", (key,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Clave no registrada. Contacta al vendedor.")
        if row["used"]:
            fecha = (row["used_at"] or "")[:10]
            raise HTTPException(status_code=409, detail=f"Esta clave ya fue activada el {fecha}. Cada clave es de un solo uso.")
        if _is_expired(row["expires_at"]):
            raise HTTPException(status_code=410, detail="Esta clave ha vencido antes de ser activada. Solicita una nueva.")

        now = _now_iso()
        conn.execute(
            "UPDATE license_keys SET used=1, used_at=?, client_info=? WHERE key=?",
            (now, data.client_info or "desconocido", key),
        )
        conn.commit()
    finally:
        conn.close()

    days_left = _days_left(row["expires_at"])
    return {
        "ok": True,
        "plan": plan,
        "expires_at": row["expires_at"],   # None = permanente
        "days_left": days_left,            # None = permanente
    }

# ── Panel admin ───────────────────────────────────────────────────────────────
def _render_admin(message="", error=""):
    conn = get_conn()
    keys = conn.execute("SELECT * FROM license_keys ORDER BY created_at DESC").fetchall()
    conn.close()

    total   = len(keys)
    used_n  = sum(1 for k in keys if k["used"])
    v1_n    = sum(1 for k in keys if k["plan"] == "V1")
    v2_n    = sum(1 for k in keys if k["plan"] == "V2")
    perm_n  = sum(1 for k in keys if not k["days"])
    subs_n  = sum(1 for k in keys if k["days"])

    rows = ""
    for k in keys:
        plan_badge = (
            '<span style="background:#dbeafe;color:#1d4ed8;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600">V1</span>'
            if k["plan"] == "V1" else
            '<span style="background:#ede9fe;color:#7c3aed;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600">V2</span>'
        )
        # Duración
        if k["days"]:
            dur_label = f'{k["days"]}d'
            if k["expires_at"]:
                exp_date = (k["expires_at"] or "")[:10]
                expired = _is_expired(k["expires_at"])
                dur_label += f' · vence {exp_date}'
                if expired:
                    dur_label = f'<span style="color:#ef4444">⚠ Vencida {exp_date}</span>'
        else:
            dur_label = '<span style="color:#6b7280;font-size:11px">Permanente</span>'

        # Estado
        if k["used"]:
            fecha = (k["used_at"] or "")[:10]
            estado = f'<span style="color:#16a34a;font-size:12px">✓ Activada {fecha}</span>'
        else:
            estado = '<span style="color:#6b7280;font-size:12px">○ Disponible</span>'

        rows += f"""
        <tr>
          <td style="font-family:monospace;font-size:11px;letter-spacing:1px">{k["key"]}</td>
          <td style="text-align:center">{plan_badge}</td>
          <td style="font-size:12px">{dur_label}</td>
          <td style="font-size:12px;color:#374151">{(k["created_at"] or "")[:10]}</td>
          <td>{estado}</td>
          <td style="font-size:11px;color:#9ca3af">{k["client_info"] or "—"}</td>
          <td style="font-size:11px;color:#9ca3af">{k["note"] or ""}</td>
        </tr>"""

    table_body = rows or "<tr><td colspan='7' style='text-align:center;color:#9ca3af;padding:32px'>Sin claves. Genera la primera arriba.</td></tr>"

    duration_options = "".join(
        f'<option value="{d}">{label}</option>' for d, label in DURATIONS.items()
    )

    msg_html = f'<div class="alert alert-ok">{message}</div>' if message else ""
    err_html = f'<div class="alert alert-err">{error}</div>'   if error   else ""

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Hermes POS — Licencias</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:system-ui,sans-serif;background:#f3f4f6;color:#111827;padding:24px 16px}}
.wrap{{max-width:1200px;margin:0 auto}}
h1{{font-size:22px;font-weight:700;margin-bottom:2px}}
.sub{{color:#6b7280;font-size:13px;margin-bottom:22px}}
.stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(100px,1fr));gap:10px;margin-bottom:20px}}
.stat{{background:#fff;border:1px solid #e5e7eb;border-radius:10px;padding:14px 10px;text-align:center}}
.stat-n{{font-size:26px;font-weight:700;color:#4f46e5}}
.stat-l{{font-size:10px;color:#9ca3af;margin-top:2px;text-transform:uppercase;letter-spacing:.5px}}
.card{{background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:20px 22px;margin-bottom:18px}}
.card h2{{font-size:15px;font-weight:600;margin-bottom:14px;color:#374151}}
.form-row{{display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap}}
label{{display:block;font-size:11px;font-weight:600;color:#6b7280;text-transform:uppercase;letter-spacing:.5px;margin-bottom:4px}}
select,input[type=number],input[type=text]{{border:1px solid #d1d5db;border-radius:8px;padding:8px 11px;font-size:14px;background:#fff}}
.btn{{background:#4f46e5;color:#fff;border:none;border-radius:8px;padding:9px 20px;font-size:14px;cursor:pointer;font-weight:500}}
.btn:hover{{background:#4338ca}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th{{text-align:left;padding:9px 11px;background:#f9fafb;border-bottom:2px solid #e5e7eb;font-size:10px;text-transform:uppercase;color:#9ca3af;font-weight:600}}
td{{padding:9px 11px;border-bottom:1px solid #f3f4f6;vertical-align:middle}}
tr:last-child td{{border-bottom:none}}
tr:hover td{{background:#fafafa}}
.alert{{padding:11px 16px;border-radius:8px;margin-bottom:14px;font-size:13px}}
.alert-ok{{background:#d1fae5;border:1px solid #6ee7b7;color:#065f46}}
.alert-err{{background:#fee2e2;border:1px solid #fca5a5;color:#991b1b}}
</style>
</head>
<body>
<div class="wrap">
<h1>🔑 Hermes POS — Panel de Licencias</h1>
<p class="sub">Genera y administra claves de activación. Cada clave es de <strong>un solo uso</strong>. Puedes generar claves permanentes o con fecha de vencimiento para cobro mensual.</p>

{msg_html}{err_html}

<div class="stats">
  <div class="stat"><div class="stat-n">{total}</div><div class="stat-l">Total</div></div>
  <div class="stat"><div class="stat-n" style="color:#16a34a">{total - used_n}</div><div class="stat-l">Disponibles</div></div>
  <div class="stat"><div class="stat-n" style="color:#6b7280">{used_n}</div><div class="stat-l">Activadas</div></div>
  <div class="stat"><div class="stat-n" style="color:#1d4ed8">{v1_n}</div><div class="stat-l">V1</div></div>
  <div class="stat"><div class="stat-n" style="color:#7c3aed">{v2_n}</div><div class="stat-l">V2</div></div>
  <div class="stat"><div class="stat-n" style="color:#0891b2">{perm_n}</div><div class="stat-l">Permanentes</div></div>
  <div class="stat"><div class="stat-n" style="color:#d97706">{subs_n}</div><div class="stat-l">Suscripción</div></div>
</div>

<div class="card">
  <h2>➕ Generar nuevas claves</h2>
  <form method="post" action="/admin/generate">
    <div class="form-row">
      <div>
        <label>Plan</label>
        <select name="plan">
          <option value="V1">V1</option>
          <option value="V2">V2</option>
        </select>
      </div>
      <div>
        <label>Duración</label>
        <select name="days">{duration_options}</select>
      </div>
      <div>
        <label>Cantidad</label>
        <input type="number" name="count" value="1" min="1" max="50" style="width:75px">
      </div>
      <div>
        <label>Nota (cliente / pedido)</label>
        <input type="text" name="note" placeholder="Ej: Juan Pérez, Tienda La Rosa" style="width:240px">
      </div>
      <div><button class="btn" type="submit">Generar</button></div>
    </div>
  </form>
</div>

<div class="card">
  <h2>📋 Claves ({total})</h2>
  <div style="overflow-x:auto">
    <table>
      <thead>
        <tr>
          <th>Clave</th><th>Plan</th><th>Duración / Vencimiento</th>
          <th>Generada</th><th>Estado</th><th>Cliente</th><th>Nota</th>
        </tr>
      </thead>
      <tbody>{table_body}</tbody>
    </table>
  </div>
</div>
</div>
</body>
</html>"""

@app.get("/admin", response_class=HTMLResponse)
def admin_panel(_: str = Depends(require_admin)):
    return _render_admin()

@app.post("/admin/generate", response_class=HTMLResponse)
def admin_generate(
    plan:  str = Form(...),
    days:  int = Form(0),
    count: int = Form(1),
    note:  str = Form(""),
    _:     str = Depends(require_admin),
):
    plan = plan.upper()
    if plan not in VALID_PLANS:
        return _render_admin(error="Plan inválido")
    count = max(1, min(count, 50))
    days  = max(0, days)

    conn = get_conn()
    generated = []
    try:
        for _ in range(count):
            key = _make_key(plan)
            expires_at = _expires_iso(days)
            conn.execute(
                "INSERT INTO license_keys (key, plan, days, expires_at, note, created_at) VALUES (?,?,?,?,?,?)",
                (key, plan, days, expires_at, note.strip(), _now_iso()),
            )
            generated.append(key)
        conn.commit()
    finally:
        conn.close()

    dur_label = DURATIONS.get(days, f"{days} días")
    claves = " &nbsp;|&nbsp; ".join(f"<code>{k}</code>" for k in generated)
    msg = f"Se generaron {count} clave(s) <strong>{plan}</strong> · {dur_label}: {claves}"
    return _render_admin(message=msg)

@app.get("/")
def root():
    return {"service": "Hermes License Server", "admin": "/admin"}

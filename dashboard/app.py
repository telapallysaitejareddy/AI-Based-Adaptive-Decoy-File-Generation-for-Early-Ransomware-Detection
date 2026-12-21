from contextlib import closing
import os
import secrets
import sys
from pathlib import Path
import sqlite3
from flask import Flask, render_template, jsonify

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dashboard.decoy_manager_routes import decoy_manager_bp

DB = ROOT / "data" / "file_activity.db"
SECRET_KEY_FILE = ROOT / "data" / ".flask_secret"


def load_or_create_secret_key():
    """Return a stable SECRET_KEY from environment or persisted local key file."""
    env_key = os.environ.get("DECOY_AI_SECRET_KEY") or os.environ.get("FLASK_SECRET_KEY")
    if env_key:
        return env_key

    if SECRET_KEY_FILE.is_file():
        stored = SECRET_KEY_FILE.read_text(encoding="utf-8").strip()
        if stored:
            return stored

    generated = secrets.token_hex(32)
    SECRET_KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    SECRET_KEY_FILE.write_text(generated, encoding="utf-8")
    return generated


app = Flask(__name__)
app.secret_key = load_or_create_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


@decoy_manager_bp.context_processor
def inject_dashboard_data():
    return {"d": safe_data()}


if "decoy_manager" not in app.blueprints:
    app.register_blueprint(decoy_manager_bp)

def connect():
    if not DB.exists():
        raise FileNotFoundError(f"Database not found: {DB}")
    c = sqlite3.connect(DB, timeout=10)
    c.row_factory = sqlite3.Row
    return c

def exists(c, table):
    return c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone() is not None

def cols(c, table):
    return {r["name"] for r in c.execute(f'PRAGMA table_info("{table}")')} if exists(c, table) else set()

def count(c, table, condition=None):
    if not exists(c, table): return 0
    try:
        return c.execute(f'SELECT COUNT(*) FROM "{table}"' + (f" WHERE {condition}" if condition else "")).fetchone()[0]
    except sqlite3.Error:
        return 0

def rows(c, table, order_options, limit=150):
    if not exists(c, table): return []
    names = cols(c, table)
    order = next((x for x in order_options if x in names), None)
    sql = f'SELECT * FROM "{table}"' + (f' ORDER BY "{order}" DESC' if order else "") + " LIMIT ?"
    try: return [dict(x) for x in c.execute(sql, (limit,)).fetchall()]
    except sqlite3.Error: return []

def overview():
    with closing(connect()) as c:
        with c:
            dc, ac = cols(c, "decoy_files"), cols(c, "security_alerts")
            total = count(c, "decoy_files")
            active = count(c, "decoy_files", "UPPER(status)='ACTIVE'") if "status" in dc else 0
            triggered = count(c, "decoy_files", "UPPER(status)='TRIGGERED'") if "status" in dc else 0
            paths = []
            if "file_path" in dc:
                paths = [r[0] for r in c.execute("SELECT file_path FROM decoy_files WHERE file_path IS NOT NULL")]
            return {
                "decoys_total": total, "decoys_active": active, "decoys_triggered": triggered,
                "alerts_total": count(c, "security_alerts"),
                "alerts_new": count(c, "security_alerts", "UPPER(status)='NEW'") if "status" in ac else 0,
                "events_total": count(c, "file_events"),
                "priority_total": count(c, "file_priority"),
                "cluster_total": count(c, "file_behavior_clusters"),
                "watched_dirs": len({str(Path(p).parent).casefold() for p in paths if p}),
                "alerts": rows(c, "security_alerts", ["detected_at", "id"], 6),
                "events": rows(c, "file_events", ["timestamp", "id"], 8),
                "tables": {t: exists(c, t) for t in ["file_events","file_priority","decoy_files","file_behavior_clusters","security_alerts"]}
            }

def safe_data():
    try: return overview()
    except Exception as e: return {"error": str(e), "tables": {}}

@app.route("/")
def home(): return render_template("dashboard.html", page="overview", d=safe_data())

@app.route("/ai-analysis")
def ai():
    with connect() as c:
        p = rows(c, "file_priority", ["priority_score","score"], 100)
        k = rows(c, "file_behavior_clusters", ["id"], 100)
    return render_template("ai.html", page="ai", d=safe_data(), priority=p, clusters=k)

@app.route("/decoys")
def decoys():
    with connect() as c: r = rows(c, "decoy_files", ["created_at","id"], 200)
    return render_template("table.html", page="decoys", title="Decoy Manager", subtitle="Registered decoy files", rows=r, d=safe_data())

@app.route("/decoy-mapping")
def decoy_mapping():
    """Show the original source file paired with each generated decoy."""
    with connect() as c:
        available = cols(c, "decoy_files")
        records = rows(c, "decoy_files", ["created_at", "id"], 500)

    mappings = []
    for record in records:
        source = record.get("source_path") or record.get("original_path") or record.get("source_file")
        decoy = record.get("file_path") or record.get("decoy_path")
        mappings.append({
            "source": source or "Source path not recorded for this older decoy",
            "decoy": decoy or "Decoy path unavailable",
            "status": record.get("status", "Unknown"),
            "created_at": record.get("created_at", "—"),
            "category": record.get("category", "—"),
            "priority": record.get("priority_score", "—"),
            "reason": record.get("generation_reason", "—"),
            "has_source": bool(source),
        })

    return render_template(
        "decoy_mapping.html",
        page="mapping",
        d=safe_data(),
        mappings=mappings,
        has_source_column=bool({"source_path", "original_path", "source_file"} & available),
    )

@app.route("/alerts")
def alerts():
    with connect() as c: r = rows(c, "security_alerts", ["detected_at","id"], 200)
    return render_template("table.html", page="alerts", title="Threat Detection Centre", subtitle="Recorded suspicious interactions with registered decoys", rows=r, d=safe_data())

@app.route("/monitoring")
def monitoring():
    with connect() as c: r = rows(c, "file_events", ["timestamp","id"], 200)
    return render_template("table.html", page="monitoring", title="File Monitoring", subtitle="Filesystem events collected by Watchdog", rows=r, d=safe_data())

@app.route("/reports")
def reports(): return render_template("reports.html", page="reports", d=safe_data())

@app.route("/system")
def system(): return render_template("system.html", page="system", d=safe_data(), db=str(DB), project=str(ROOT))

@app.route("/api/overview")
def api():
    try:
        d = overview()
        return jsonify({k:d[k] for k in ["decoys_total","decoys_active","decoys_triggered","alerts_total","alerts_new","events_total","priority_total","cluster_total","watched_dirs"]})
    except Exception as e: return jsonify({"error":str(e)}), 500

@app.route("/health")
def health(): return jsonify({"status":"ok","database_exists":DB.exists(),"database":str(DB)})

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)

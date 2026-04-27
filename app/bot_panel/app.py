import os
import sqlite3
import subprocess
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import psutil
from cryptography.fernet import Fernet
from dotenv import load_dotenv
from flask import (
    Flask,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from flask_socketio import SocketIO, join_room, leave_room


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _panel_home() -> Path:
    home = os.getenv("BOT_PANEL_HOME") or str(Path(__file__).resolve().parents[2])
    return Path(home).resolve()


def _db_path() -> Path:
    return _panel_home() / "data" / "panel.db"


def _ensure_dirs() -> None:
    home = _panel_home()
    (home / "data").mkdir(parents=True, exist_ok=True)
    (home / "botdata").mkdir(parents=True, exist_ok=True)
    (home / "logs").mkdir(parents=True, exist_ok=True)


def _bot_root(port: int) -> Path:
    return (_panel_home() / "botdata" / str(port)).resolve()


def _ensure_bot_dirs(port: int) -> None:
    root = _bot_root(port)
    root.mkdir(parents=True, exist_ok=True)
    (root / "data").mkdir(parents=True, exist_ok=True)


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    return conn


def _init_db() -> None:
    _ensure_dirs()
    with _connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              username TEXT UNIQUE NOT NULL,
              password TEXT NOT NULL,
              role TEXT NOT NULL DEFAULT 'user',
              created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS bots (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              name TEXT NOT NULL,
              token_enc TEXT NOT NULL,
              status TEXT NOT NULL DEFAULT 'stopped',
              port INTEGER UNIQUE,
              bot_type TEXT NOT NULL DEFAULT 'discord',
              user_id INTEGER,
              created_at TEXT NOT NULL,
              last_start TEXT
            );

            CREATE TABLE IF NOT EXISTS logs (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              bot_id INTEGER,
              level TEXT NOT NULL,
              message TEXT NOT NULL,
              timestamp TEXT NOT NULL,
              FOREIGN KEY(bot_id) REFERENCES bots(id)
            );

            CREATE TABLE IF NOT EXISTS settings (
              key TEXT PRIMARY KEY,
              value TEXT NOT NULL
            );
            """
        )
        _migrate_db(conn)
    _ensure_admin_user()


def _migrate_db(conn: sqlite3.Connection) -> None:
    # Lightweight migration for older DBs.
    try:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()]
        if "role" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")
            conn.commit()
    except Exception:
        pass

    try:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(bots)").fetchall()]
        if "user_id" not in cols:
            conn.execute("ALTER TABLE bots ADD COLUMN user_id INTEGER")
            conn.commit()
    except Exception:
        pass


def _ensure_admin_user() -> None:
    username = (os.getenv("ADMIN_USERNAME") or "admin").strip() or "admin"
    password = (os.getenv("ADMIN_PASSWORD") or "").strip()
    if not password:
        return

    from werkzeug.security import check_password_hash, generate_password_hash

    with _connect() as conn:
        row = conn.execute("SELECT id, password FROM users WHERE username=?", (username,)).fetchone()
        if row:
            # If the env password matches, keep as-is. If it doesn't match, don't auto-rotate.
            if check_password_hash(row["password"], password):
                return
            return

        conn.execute(
            "INSERT INTO users (username, password, role, created_at) VALUES (?, ?, 'admin', ?)",
            (username, generate_password_hash(password), _utc_now_iso()),
        )
        conn.commit()


def _token_cipher() -> Fernet:
    key_hex = os.getenv("TOKEN_ENC_KEY", "")
    if not key_hex:
        raise RuntimeError("TOKEN_ENC_KEY manquant dans .env")
    raw = bytes.fromhex(key_hex)
    # Fernet wants a base64 urlsafe key of 32 bytes.
    import base64

    return Fernet(base64.urlsafe_b64encode(raw))


def _encrypt_token(token: str) -> str:
    return _token_cipher().encrypt(token.encode("utf-8")).decode("utf-8")


def _decrypt_token(token_enc: str) -> str:
    return _token_cipher().decrypt(token_enc.encode("utf-8")).decode("utf-8")


def _pm2_json() -> List[Dict[str, Any]]:
    try:
        res = subprocess.run(
            ["pm2", "jlist"],
            check=True,
            capture_output=True,
            text=True,
        )
        import json

        return json.loads(res.stdout or "[]")
    except Exception:
        return []


def _pm2_find(proc_name: str) -> Optional[Dict[str, Any]]:
    for item in _pm2_json():
        if item.get("name") == proc_name:
            return item
    return None


def _pm2_home() -> Path:
    pm2_home = os.getenv("PM2_HOME")
    if pm2_home:
        return Path(pm2_home).expanduser().resolve()
    return (Path.home() / ".pm2").resolve()


def _pm2_log_paths(proc_name: str) -> Tuple[Path, Path]:
    logs_dir = _pm2_home() / "logs"
    return (logs_dir / f"{proc_name}-out.log", logs_dir / f"{proc_name}-error.log")


def _tail_lines(path: Path, max_lines: int) -> List[str]:
    if max_lines <= 0:
        return []
    try:
        with path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            block = 4096
            data = b""
            pos = size
            while pos > 0 and data.count(b"\n") <= max_lines:
                pos = max(0, pos - block)
                f.seek(pos)
                data = f.read(size - pos) + data
                size = pos
            lines = data.splitlines()[-max_lines:]
            out: List[str] = []
            for ln in lines:
                try:
                    out.append(ln.decode("utf-8", errors="replace"))
                except Exception:
                    out.append(str(ln))
            return out
    except FileNotFoundError:
        return []
    except Exception:
        return []


def _safe_int(val: Any) -> Optional[int]:
    try:
        if val is None or val == "":
            return None
        return int(val)
    except Exception:
        return None


def _normalize_rel_path(p: str) -> str:
    p = (p or "").replace("\\", "/").strip()
    p = p.lstrip("/")
    return p


def _resolve_under(root: Path, rel_path: str) -> Path:
    rel = _normalize_rel_path(rel_path)
    target = (root / rel).resolve()
    root_res = root.resolve()
    if target == root_res:
        return target
    if root_res not in target.parents:
        raise ValueError("Invalid path")
    return target


def _is_text_file(path: Path) -> bool:
    # Best-effort: treat common editable files as text.
    ext = path.suffix.lower()
    return ext in {
        ".js",
        ".mjs",
        ".cjs",
        ".json",
        ".txt",
        ".md",
        ".env",
        ".yml",
        ".yaml",
        ".toml",
        ".ini",
        ".log",
        ".py",
        ".ts",
        ".tsx",
        ".html",
        ".css",
    }


@dataclass(frozen=True)
class BotSpec:
    name: str
    token: str
    bot_type: str
    port: Optional[int]
    user_id: Optional[int]


class BotManager:
    def __init__(self, socketio: SocketIO) -> None:
        self.socketio = socketio
        self._history_cpu: List[float] = []
        self._history_ram: List[float] = []
        self._history_ts: List[str] = []
        self._stop_evt = threading.Event()
        self._thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._thread.start()

    def shutdown(self) -> None:
        self._stop_evt.set()

    def _monitor_loop(self) -> None:
        while not self._stop_evt.is_set():
            cpu = psutil.cpu_percent(interval=0.2)
            ram = psutil.virtual_memory().used / (1024 * 1024)
            ts = datetime.now().strftime("%H:%M:%S")

            self._history_cpu.append(float(cpu))
            self._history_ram.append(float(ram))
            self._history_ts.append(ts)

            self._history_cpu = self._history_cpu[-60:]
            self._history_ram = self._history_ram[-60:]
            self._history_ts = self._history_ts[-60:]

            try:
                self.socketio.emit("stats_update", {"ts": _utc_now_iso()})
            except Exception:
                pass

            time.sleep(4.8)

    def get_free_port(self) -> int:
        used = set()
        with _connect() as conn:
            for row in conn.execute("SELECT port FROM bots WHERE port IS NOT NULL"):
                used.add(int(row["port"]))

        for port in range(8081, 9000):
            if port in used:
                continue
            with socket_guard(port) as ok:
                if ok:
                    return port
        raise RuntimeError("No free port found")

    def create_bot(self, spec: BotSpec) -> int:
        if not spec.name.strip():
            raise ValueError("Nom vide")
        if not spec.token.strip():
            raise ValueError("Token vide")

        port = spec.port or self.get_free_port()
        _ensure_bot_dirs(port)
        bot_dir = _bot_root(port)
        bot_path = bot_dir / "index.js"

        bot_code = generate_bot_code(spec.bot_type, spec.token)
        bot_path.write_text(bot_code, encoding="utf-8")
        os.chmod(bot_dir, 0o700)
        os.chmod(bot_path, 0o600)
        try:
            import json

            meta = {
                "name": spec.name,
                "type": spec.bot_type,
                "port": port,
                "created_at": _utc_now_iso(),
            }
            (bot_dir / "bot.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
            os.chmod(bot_dir / "bot.json", 0o600)
        except Exception:
            pass

        with _connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO bots (name, token_enc, status, port, bot_type, user_id, created_at)
                VALUES (?, ?, 'stopped', ?, ?, ?, ?)
                """,
                (
                    spec.name,
                    _encrypt_token(spec.token),
                    port,
                    spec.bot_type,
                    spec.user_id,
                    _utc_now_iso(),
                ),
            )
            bot_id = int(cur.lastrowid)
            conn.commit()

        self.add_log(bot_id, "info", f"Bot created: {spec.name} (port {port})")
        self.start_bot(bot_id)
        return bot_id

    def start_bot(self, bot_id: int) -> None:
        bot = self._get_bot(bot_id)
        if not bot:
            raise ValueError("Bot introuvable")
        port = int(bot["port"])
        proc_name = f"bot_{port}"
        bot_dir = _bot_root(port)
        script_path = str((bot_dir / "index.js").resolve())

        # Legacy migration: bots/bot_<port>.js -> botdata/<port>/index.js
        try:
            if not (bot_dir / "index.js").exists():
                legacy = (_panel_home() / "bots" / f"bot_{port}.js").resolve()
                if legacy.exists():
                    _ensure_bot_dirs(port)
                    (bot_dir / "index.js").write_text(
                        legacy.read_text(encoding="utf-8", errors="replace"),
                        encoding="utf-8",
                    )
                    legacy.unlink(missing_ok=True)
        except Exception:
            pass

        # Ensure stopped instance isn't duplicated
        existing = _pm2_find(proc_name)
        if existing:
            subprocess.run(["pm2", "restart", proc_name], check=False)
        else:
            subprocess.run(
                ["pm2", "start", script_path, "--name", proc_name, "--cwd", str(bot_dir)],
                check=False,
            )

        with _connect() as conn:
            conn.execute(
                "UPDATE bots SET status='online', last_start=? WHERE id=?",
                (_utc_now_iso(), bot_id),
            )
            conn.commit()

        self.add_log(bot_id, "info", "Bot started")

    def stop_bot(self, bot_id: int) -> None:
        bot = self._get_bot(bot_id)
        if not bot:
            return
        port = int(bot["port"])
        proc_name = f"bot_{port}"
        subprocess.run(["pm2", "stop", proc_name], check=False)
        subprocess.run(["pm2", "delete", proc_name], check=False)

        with _connect() as conn:
            conn.execute("UPDATE bots SET status='stopped' WHERE id=?", (bot_id,))
            conn.commit()

        self.add_log(bot_id, "info", "Bot stopped")

    def restart_bot(self, bot_id: int) -> None:
        bot = self._get_bot(bot_id)
        if not bot:
            return
        port = int(bot["port"])
        proc_name = f"bot_{port}"
        subprocess.run(["pm2", "restart", proc_name], check=False)
        with _connect() as conn:
            conn.execute("UPDATE bots SET status='online' WHERE id=?", (bot_id,))
            conn.commit()
        self.add_log(bot_id, "info", "Bot restarted")

    def delete_bot(self, bot_id: int) -> None:
        bot = self._get_bot(bot_id)
        if not bot:
            return
        self.stop_bot(bot_id)

        port = int(bot["port"])
        try:
            bot_dir = _bot_root(port)
            for p in sorted(bot_dir.rglob("*"), reverse=True):
                if p.is_file() or p.is_symlink():
                    p.unlink(missing_ok=True)
                elif p.is_dir():
                    p.rmdir()
            bot_dir.rmdir()
        except Exception:
            pass

        try:
            legacy = (_panel_home() / "bots" / f"bot_{port}.js").resolve()
            legacy.unlink(missing_ok=True)
        except Exception:
            pass

        with _connect() as conn:
            conn.execute("DELETE FROM bots WHERE id=?", (bot_id,))
            conn.commit()

        self.add_log(bot_id, "info", "Bot deleted")

    def bots_list(self, user_id: Optional[int] = None, is_admin: bool = False) -> List[Dict[str, Any]]:
        pm2 = _pm2_json()
        pm2_by_name = {p.get("name"): p for p in pm2 if p.get("name")}

        bots: List[Dict[str, Any]] = []
        with _connect() as conn:
            q = "SELECT id, name, status, port, bot_type, user_id, created_at, last_start FROM bots"
            params: Tuple[Any, ...] = ()
            if user_id and not is_admin:
                q += " WHERE user_id = ?"
                params = (int(user_id),)
            q += " ORDER BY id DESC"
            rows = conn.execute(q, params).fetchall()
            for r in rows:
                port = int(r["port"]) if r["port"] is not None else None
                proc_name = f"bot_{port}" if port else None
                proc = pm2_by_name.get(proc_name) if proc_name else None
                cpu = None
                ram = None
                if proc and proc.get("monit"):
                    cpu = proc["monit"].get("cpu")
                    ram = proc["monit"].get("memory")
                    if isinstance(ram, (int, float)):
                        ram = round(float(ram) / (1024 * 1024), 1)

                bots.append(
                    {
                        "id": int(r["id"]),
                        "name": r["name"],
                        "status": (proc.get("pm2_env", {}).get("status") if proc else r["status"]),
                        "port": port,
                        "type": r["bot_type"],
                        "user_id": r["user_id"],
                        "cpu": cpu,
                        "ram": ram,
                        "created_at": r["created_at"],
                        "last_start": r["last_start"],
                    }
                )
        return bots

    def stats(self, user_id: Optional[int] = None, is_admin: bool = False) -> Dict[str, Any]:
        bots = self.bots_list(user_id=user_id, is_admin=is_admin)
        active = sum(1 for b in bots if b.get("status") == "online")
        total = len(bots)
        cpu = psutil.cpu_percent(interval=0.05)
        ram = psutil.virtual_memory().used / (1024 * 1024)
        return {
            "active_bots": active,
            "total_bots": total,
            "cpu_usage": round(float(cpu), 1),
            "ram_usage": float(ram),
            "cpu_history": self._history_cpu,
            "ram_history": self._history_ram,
            "timestamps": self._history_ts,
        }

    def add_log(self, bot_id: Optional[int], level: str, message: str) -> None:
        with _connect() as conn:
            conn.execute(
                "INSERT INTO logs (bot_id, level, message, timestamp) VALUES (?, ?, ?, ?)",
                (bot_id, level, message, _utc_now_iso()),
            )
            conn.commit()

    def logs(self, limit: int = 120) -> List[Dict[str, Any]]:
        with _connect() as conn:
            rows = conn.execute(
                "SELECT bot_id, level, message, timestamp FROM logs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        rows = list(reversed(rows))
        return [
            {
                "bot_id": r["bot_id"],
                "level": r["level"],
                "message": r["message"],
                "timestamp": r["timestamp"],
            }
            for r in rows
        ]

    def bot_dir(self, bot_id: int) -> Path:
        bot = self._get_bot(bot_id)
        if not bot:
            raise ValueError("Bot introuvable")
        port = int(bot["port"])
        _ensure_bot_dirs(port)
        return _bot_root(port)

    def _get_bot(self, bot_id: int) -> Optional[sqlite3.Row]:
        with _connect() as conn:
            return conn.execute("SELECT * FROM bots WHERE id=?", (bot_id,)).fetchone()


class socket_guard:
    def __init__(self, port: int) -> None:
        self.port = port
        self.ok = False

    def __enter__(self) -> bool:
        import socket

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", self.port))
            self.ok = True
        except Exception:
            self.ok = False
        finally:
            try:
                s.close()
            except Exception:
                pass
        return self.ok

    def __exit__(self, exc_type, exc, tb) -> None:
        return None


def generate_bot_code(bot_type: str, token: str) -> str:
    # Token is embedded because it's the simplest way to run bots via pm2.
    # File permissions are restricted by the panel.
    base = f"""\
const {{ Client, GatewayIntentBits }} = require('discord.js');

const client = new Client({{
  intents: [
    GatewayIntentBits.Guilds,
    GatewayIntentBits.GuildMessages,
    GatewayIntentBits.MessageContent
  ]
}});

client.once('ready', () => {{
  console.log(`[OK] Bot connecte: ${{client.user.tag}}`);
}});

client.on('messageCreate', async (message) => {{
  if (!message.guild) return;
  if (message.author.bot) return;
  const content = message.content.trim();

  if (content === '!ping') {{
    await message.reply(`Pong! ${{client.ws.ping}}ms`);
  }}
}});

process.on('unhandledRejection', (err) => {{
  console.error('UnhandledRejection:', err);
}});

client.login('{token}');
"""

    if bot_type == "discord-mod":
        base += """

client.on('messageCreate', async (message) => {
  if (!message.guild) return;
  if (message.author.bot) return;
  const content = message.content.trim();

  if (content.startsWith('!kick ')) {
    if (!message.member.permissions.has('KickMembers')) return;
    const member = message.mentions.members.first();
    if (!member) return;
    await member.kick();
    await message.reply('Kick effectue');
  }
});
"""
    elif bot_type == "discord-economy":
        base += """

const balances = new Map();
function getBal(userId) {
  if (!balances.has(userId)) balances.set(userId, { coins: 100 });
  return balances.get(userId);
}

client.on('messageCreate', async (message) => {
  if (!message.guild) return;
  if (message.author.bot) return;
  const content = message.content.trim();

  if (content === '!balance') {
    const bal = getBal(message.author.id);
    await message.reply(`${bal.coins} coins`);
  }

  if (content === '!work') {
    const bal = getBal(message.author.id);
    const earn = Math.floor(Math.random() * 30) + 10;
    bal.coins += earn;
    await message.reply(`+${earn} coins`);
  }
});
"""
    return base


def create_app() -> Flask:
    load_dotenv()
    _init_db()

    app = Flask(
        __name__,
        template_folder=str((_panel_home() / "templates").resolve()),
        static_folder=str((_panel_home() / "static").resolve()),
    )
    app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "change-me")
    return app


def create_socketio(app: Flask) -> SocketIO:
    socketio = SocketIO(app, cors_allowed_origins="*")
    manager = BotManager(socketio)
    console_lock = threading.Lock()
    console_subs: Dict[int, set] = {}
    console_offsets: Dict[Tuple[int, str], int] = {}

    def _console_room(bot_id: int) -> str:
        return f"console:{bot_id}"

    def _read_new(path: Path, offset: int) -> Tuple[int, List[str]]:
        try:
            if not path.exists():
                return 0, []
            size = path.stat().st_size
            if offset > size:
                offset = 0
            with path.open("rb") as f:
                f.seek(offset)
                data = f.read()
            new_off = offset + len(data)
            if not data:
                return new_off, []
            text = data.decode("utf-8", errors="replace")
            lines = text.splitlines()
            return new_off, lines
        except Exception:
            return offset, []

    def console_loop() -> None:
        while True:
            try:
                with console_lock:
                    active = [bid for bid, sids in console_subs.items() if sids]

                for bot_id in active:
                    bot = manager._get_bot(int(bot_id))
                    if not bot:
                        continue
                    port = int(bot["port"])
                    proc_name = f"bot_{port}"
                    out_p, err_p = _pm2_log_paths(proc_name)

                    for stream, pth in (("out", out_p), ("err", err_p)):
                        key = (int(bot_id), stream)
                        with console_lock:
                            off = console_offsets.get(key, 0)
                        new_off, lines = _read_new(pth, off)
                        with console_lock:
                            console_offsets[key] = new_off
                        if lines:
                            socketio.emit(
                                "console_append",
                                {"bot_id": int(bot_id), "stream": stream, "lines": lines[-200:]},
                                room=_console_room(int(bot_id)),
                            )
                time.sleep(1.0)
            except Exception:
                time.sleep(1.0)

    threading.Thread(target=console_loop, daemon=True).start()

    def is_logged_in() -> bool:
        return bool(session.get("user_id"))

    def require_login():
        if is_logged_in():
            return None
        return jsonify({"ok": False, "error": "auth_required"}), 401

    def require_admin():
        auth = require_login()
        if auth:
            return auth
        if (session.get("role") or "user") != "admin":
            return jsonify({"ok": False, "error": "forbidden"}), 403
        return None

    def get_bot_checked(bot_id: int):
        bot = manager._get_bot(bot_id)
        if not bot:
            return None, (jsonify({"ok": False, "error": "not_found"}), 404)
        uid = _safe_int(session.get("user_id"))
        admin = (session.get("role") or "user") == "admin"
        if admin:
            return bot, None
        if uid and bot["user_id"] == uid:
            return bot, None
        return None, (jsonify({"ok": False, "error": "forbidden"}), 403)

    @app.get("/")
    def index():
        if is_logged_in():
            return redirect(url_for("panel"))
        return redirect(url_for("login"))

    @app.get("/panel")
    def panel():
        if not is_logged_in():
            return redirect(url_for("login"))
        return render_template("index.html", username=session.get("username"))

    @app.get("/login")
    def login():
        if is_logged_in():
            return redirect(url_for("panel"))
        return render_template("login.html")

    @app.post("/login")
    def login_post():
        username = str((request.form or {}).get("username", "")).strip()
        password = str((request.form or {}).get("password", "")).strip()
        if not username or not password:
            return render_template("login.html", error="Identifiants invalides"), 400

        from werkzeug.security import check_password_hash

        with _connect() as conn:
            row = conn.execute(
                "SELECT id, password, role FROM users WHERE username=?", (username,)
            ).fetchone()
        if not row or not check_password_hash(row["password"], password):
            return render_template("login.html", error="Identifiants invalides"), 401

        session["user_id"] = int(row["id"])
        session["username"] = username
        session["role"] = row["role"] or "user"
        return redirect(url_for("panel"))

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/api/stats")
    def api_stats():
        auth = require_login()
        if auth:
            return auth
        uid = _safe_int(session.get("user_id"))
        admin = (session.get("role") or "user") == "admin"
        return jsonify(manager.stats(user_id=uid, is_admin=admin))

    @app.get("/api/bots")
    def api_bots():
        auth = require_login()
        if auth:
            return auth
        uid = _safe_int(session.get("user_id"))
        admin = (session.get("role") or "user") == "admin"
        return jsonify(manager.bots_list(user_id=uid, is_admin=admin))

    @app.post("/api/bots")
    def api_create_bot():
        auth = require_login()
        if auth:
            return auth
        data = request.get_json(force=True, silent=True) or {}
        spec = BotSpec(
            name=str(data.get("name", "")).strip(),
            token=str(data.get("token", "")).strip(),
            bot_type=str(data.get("type", "discord")).strip() or "discord",
            port=_safe_int(data.get("port")),
            user_id=_safe_int(session.get("user_id")),
        )
        bot_id = manager.create_bot(spec)
        return jsonify({"ok": True, "id": bot_id})

    @app.post("/api/bots/<int:bot_id>/<action>")
    def api_control_bot(bot_id: int, action: str):
        auth = require_login()
        if auth:
            return auth
        _, err = get_bot_checked(bot_id)
        if err:
            return err
        if action == "start":
            manager.start_bot(bot_id)
        elif action == "stop":
            manager.stop_bot(bot_id)
        elif action == "restart":
            manager.restart_bot(bot_id)
        else:
            return jsonify({"ok": False, "error": "action invalide"}), 400
        return jsonify({"ok": True})

    @app.get("/api/bots/<int:bot_id>/console")
    def api_bot_console(bot_id: int):
        auth = require_login()
        if auth:
            return auth
        lines = _safe_int(request.args.get("lines")) or 200
        bot, err = get_bot_checked(bot_id)
        if err:
            return err
        port = int(bot["port"])
        proc_name = f"bot_{port}"
        out_p, err_p = _pm2_log_paths(proc_name)
        out_lines = _tail_lines(out_p, max(0, lines // 2))
        err_lines = _tail_lines(err_p, max(0, lines - len(out_lines)))
        merged = []
        for l in out_lines:
            merged.append(l)
        for l in err_lines:
            merged.append("[ERR] " + l)
        return jsonify({"ok": True, "lines": merged[-lines:]})

    @app.get("/api/bots/<int:bot_id>/files")
    def api_list_files(bot_id: int):
        auth = require_login()
        if auth:
            return auth
        _, err = get_bot_checked(bot_id)
        if err:
            return err
        rel = request.args.get("path", "")
        root = manager.bot_dir(bot_id)
        target = _resolve_under(root, rel)
        if not target.exists():
            return jsonify({"ok": False, "error": "not_found"}), 404
        if not target.is_dir():
            return jsonify({"ok": False, "error": "not_a_dir"}), 400

        items: List[Dict[str, Any]] = []
        for child in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            try:
                st = child.stat()
                items.append(
                    {
                        "name": child.name,
                        "type": "dir" if child.is_dir() else "file",
                        "size": int(st.st_size),
                        "mtime": int(st.st_mtime),
                    }
                )
            except Exception:
                items.append({"name": child.name, "type": "dir" if child.is_dir() else "file"})

        return jsonify(
            {
                "ok": True,
                "path": _normalize_rel_path(rel),
                "items": items,
            }
        )

    @app.get("/api/bots/<int:bot_id>/file")
    def api_get_file(bot_id: int):
        auth = require_login()
        if auth:
            return auth
        _, err = get_bot_checked(bot_id)
        if err:
            return err
        rel = request.args.get("path", "")
        root = manager.bot_dir(bot_id)
        target = _resolve_under(root, rel)
        if not target.exists() or not target.is_file():
            return jsonify({"ok": False, "error": "not_found"}), 404
        if not _is_text_file(target):
            return jsonify({"ok": False, "error": "binary_file"}), 400
        content = target.read_text(encoding="utf-8", errors="replace")
        return jsonify({"ok": True, "path": _normalize_rel_path(rel), "content": content})

    @app.put("/api/bots/<int:bot_id>/file")
    def api_put_file(bot_id: int):
        auth = require_login()
        if auth:
            return auth
        _, err = get_bot_checked(bot_id)
        if err:
            return err
        data = request.get_json(force=True, silent=True) or {}
        rel = str(data.get("path", ""))
        content = str(data.get("content", ""))
        root = manager.bot_dir(bot_id)
        target = _resolve_under(root, rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        manager.add_log(bot_id, "info", f"File saved: {rel}")
        return jsonify({"ok": True})

    @app.post("/api/bots/<int:bot_id>/mkdir")
    def api_mkdir(bot_id: int):
        auth = require_login()
        if auth:
            return auth
        _, err = get_bot_checked(bot_id)
        if err:
            return err
        data = request.get_json(force=True, silent=True) or {}
        rel = str(data.get("path", ""))
        root = manager.bot_dir(bot_id)
        target = _resolve_under(root, rel)
        target.mkdir(parents=True, exist_ok=True)
        manager.add_log(bot_id, "info", f"Folder created: {rel}")
        return jsonify({"ok": True})

    @app.post("/api/bots/<int:bot_id>/touch")
    def api_touch(bot_id: int):
        auth = require_login()
        if auth:
            return auth
        _, err = get_bot_checked(bot_id)
        if err:
            return err
        data = request.get_json(force=True, silent=True) or {}
        rel = str(data.get("path", ""))
        root = manager.bot_dir(bot_id)
        target = _resolve_under(root, rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            target.write_text("", encoding="utf-8")
        manager.add_log(bot_id, "info", f"File created: {rel}")
        return jsonify({"ok": True})

    @app.delete("/api/bots/<int:bot_id>/path")
    def api_delete_path(bot_id: int):
        auth = require_login()
        if auth:
            return auth
        _, err = get_bot_checked(bot_id)
        if err:
            return err
        rel = request.args.get("path", "")
        root = manager.bot_dir(bot_id)
        target = _resolve_under(root, rel)
        if not target.exists():
            return jsonify({"ok": True})
        if target.is_dir():
            for p in sorted(target.rglob("*"), reverse=True):
                if p.is_file() or p.is_symlink():
                    p.unlink(missing_ok=True)
                elif p.is_dir():
                    p.rmdir()
            target.rmdir()
        else:
            target.unlink(missing_ok=True)
        manager.add_log(bot_id, "info", f"Deleted: {rel}")
        return jsonify({"ok": True})

    @app.get("/api/bots/<int:bot_id>/download")
    def api_download(bot_id: int):
        auth = require_login()
        if auth:
            return auth
        _, err = get_bot_checked(bot_id)
        if err:
            return err
        rel = request.args.get("path", "")
        root = manager.bot_dir(bot_id)
        target = _resolve_under(root, rel)
        if not target.exists() or not target.is_file():
            return jsonify({"ok": False, "error": "not_found"}), 404
        return send_file(str(target), as_attachment=True, download_name=target.name)

    @app.post("/api/bots/<int:bot_id>/upload")
    def api_upload(bot_id: int):
        auth = require_login()
        if auth:
            return auth
        _, err = get_bot_checked(bot_id)
        if err:
            return err
        rel_dir = request.form.get("path", "")
        root = manager.bot_dir(bot_id)
        target_dir = _resolve_under(root, rel_dir)
        target_dir.mkdir(parents=True, exist_ok=True)
        if "file" not in request.files:
            return jsonify({"ok": False, "error": "missing_file"}), 400
        up = request.files["file"]
        filename = (up.filename or "").replace("\\", "/").split("/")[-1]
        if not filename:
            return jsonify({"ok": False, "error": "bad_filename"}), 400
        dest = _resolve_under(target_dir, filename)
        up.save(str(dest))
        manager.add_log(bot_id, "info", f"Uploaded: {filename}")
        return jsonify({"ok": True})

    @app.delete("/api/bots/<int:bot_id>")
    def api_delete_bot(bot_id: int):
        auth = require_login()
        if auth:
            return auth
        _, err = get_bot_checked(bot_id)
        if err:
            return err
        manager.delete_bot(bot_id)
        return jsonify({"ok": True})

    @app.get("/api/logs")
    def api_logs():
        auth = require_login()
        if auth:
            return auth
        return jsonify(manager.logs())

    @app.post("/api/settings")
    def api_settings():
        auth = require_login()
        if auth:
            return auth
        data = request.get_json(force=True, silent=True) or {}
        with _connect() as conn:
            for k, v in data.items():
                conn.execute(
                    "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (str(k), str(v)),
                )
            conn.commit()
        manager.add_log(None, "info", "Paramètres mis à jour")
        return jsonify({"ok": True})

    @app.get("/api/users")
    def api_users():
        auth = require_admin()
        if auth:
            return auth
        with _connect() as conn:
            rows = conn.execute(
                "SELECT id, username, role, created_at FROM users ORDER BY id ASC"
            ).fetchall()
        return jsonify(
            [
                {
                    "id": int(r["id"]),
                    "username": r["username"],
                    "role": r["role"],
                    "created_at": r["created_at"],
                }
                for r in rows
            ]
        )

    @app.post("/api/users")
    def api_users_create():
        auth = require_admin()
        if auth:
            return auth
        data = request.get_json(force=True, silent=True) or {}
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", "")).strip()
        role = str(data.get("role", "user")).strip() or "user"
        if role not in ("admin", "user"):
            role = "user"
        if not username or not password:
            return jsonify({"ok": False, "error": "bad_request"}), 400

        from werkzeug.security import generate_password_hash

        try:
            with _connect() as conn:
                conn.execute(
                    "INSERT INTO users (username, password, role, created_at) VALUES (?, ?, ?, ?)",
                    (username, generate_password_hash(password), role, _utc_now_iso()),
                )
                conn.commit()
            manager.add_log(None, "info", f"User created: {username} ({role})")
            return jsonify({"ok": True})
        except sqlite3.IntegrityError:
            return jsonify({"ok": False, "error": "username_taken"}), 409

    @socketio.on("request_update")
    def request_update():
        if not is_logged_in():
            return {"ok": False, "error": "auth_required"}
        return manager.stats()

    @socketio.on("console_subscribe")
    def console_subscribe(data):
        if not is_logged_in():
            return {"ok": False, "error": "auth_required"}
        bot_id = _safe_int((data or {}).get("bot_id"))
        if not bot_id:
            return {"ok": False, "error": "bad_bot_id"}
        _, err = get_bot_checked(int(bot_id))
        if err:
            return {"ok": False, "error": "forbidden"}
        room = _console_room(bot_id)
        join_room(room)
        with console_lock:
            console_subs.setdefault(bot_id, set()).add(request.sid)
            console_offsets[(bot_id, "out")] = 0
            console_offsets[(bot_id, "err")] = 0
        return {"ok": True}

    @socketio.on("console_unsubscribe")
    def console_unsubscribe(data):
        bot_id = _safe_int((data or {}).get("bot_id"))
        if not bot_id:
            return {"ok": False}
        room = _console_room(bot_id)
        leave_room(room)
        with console_lock:
            s = console_subs.get(bot_id)
            if s and request.sid in s:
                s.remove(request.sid)
        return {"ok": True}

    @socketio.on("disconnect")
    def on_disconnect():
        with console_lock:
            for s in console_subs.values():
                s.discard(request.sid)

    return socketio

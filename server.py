"""Zero-dependency Python 3 Full-Stack Server for Portfolio CMS."""

import base64
import json
import mimetypes
import os
import re
import secrets
from datetime import datetime, timezone
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import database as db

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

ALLOWED_UPLOAD_MIMES = {
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/webp": ".webp",
    "image/gif": ".gif",
}
MAX_BODY_BYTES = 8 * 1024 * 1024  # 8 MB

COLLECTION_SCHEMAS = {
    "education": ["degree", "institution", "location", "period", "grade", "description", "sort_order"],
    "skills": ["name", "category", "level", "sort_order"],
    "projects": ["title", "category", "summary", "description", "tags", "liveUrl", "repoUrl", "imageUrl", "featured", "sort_order"],
    "experience": ["role", "company", "location", "period", "description", "sort_order"],
    "certificates": ["title", "issuer", "issueDate", "credentialId", "credentialUrl", "imageUrl", "sort_order"],
}


class PortfolioHandler(BaseHTTPRequestHandler):
    server_version = "PortfolioCMS/1.0"

    def log_message(self, format, *args):
        if os.environ.get("QUIET_LOGS") != "1":
            super().log_message(format, *args)

    def _send_json(self, status: int, payload: dict, extra_headers: list[tuple[str, str]] | None = None):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _send_file(self, filepath: str):
        if not os.path.isfile(filepath):
            self._send_json(404, {"error": "Not found"})
            return
        mime, _ = mimetypes.guess_type(filepath)
        with open(filepath, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", mime or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0 or length > MAX_BODY_BYTES:
            return None
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
            return parsed if isinstance(parsed, dict) else None
        except Exception:
            return None

    def _get_session_token(self) -> str | None:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return None
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw_cookie)
        except Exception:
            return None
        morsel = jar.get("portfolio_session")
        return morsel.value if morsel else None

    def _require_auth(self):
        user = db.get_session_user(self._get_session_token())
        if not user:
            self._send_json(401, {"error": "Authentication required"})
            return None
        return user

    def do_GET(self):
        path = urlparse(self.path).path

        if path == "/api/health":
            self._send_json(200, {"status": "ok"})
            return

        if path == "/api/portfolio":
            self._send_json(200, db.get_full_portfolio())
            return

        if path == "/api/auth/me":
            user = db.get_session_user(self._get_session_token())
            self._send_json(200, {"authenticated": bool(user), "user": user})
            return

        if path == "/api/messages":
            if not self._require_auth():
                return
            with db.get_connection() as conn:
                rows = [dict(r) for r in conn.execute("SELECT * FROM messages ORDER BY id DESC").fetchall()]
            self._send_json(200, {"messages": rows})
            return

        if path == "/api/export":
            if not self._require_auth():
                return
            self._send_json(200, db.get_full_portfolio())
            return

        if path.startswith("/uploads/"):
            fname = os.path.basename(path[len("/uploads/"):])
            if not re.fullmatch(r"[A-Za-z0-9._-]+", fname):
                self._send_json(400, {"error": "Invalid filename"})
                return
            self._send_file(os.path.join(UPLOAD_DIR, fname))
            return

        if path == "/" or path == "/index.html":
            self._send_file(os.path.join(STATIC_DIR, "index.html"))
            return

        # Serve static assets safely if present, otherwise SPA fallback
        safe_rel = os.path.normpath(path.lstrip("/"))
        if not safe_rel.startswith(".."):
            candidate = os.path.join(STATIC_DIR, safe_rel)
            if os.path.isfile(candidate):
                self._send_file(candidate)
                return

        self._send_file(os.path.join(STATIC_DIR, "index.html"))

    def do_POST(self):
        path = urlparse(self.path).path
        body = self._read_json_body()

        if path == "/api/auth/login":
            if not body:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            username = str(body.get("username", "")).strip()
            password = str(body.get("password", ""))
            with db.get_connection() as conn:
                row = conn.execute("SELECT * FROM admin_users WHERE username = ?", (username,)).fetchone()
            if not row or not db.verify_password(password, row["password_hash"], row["salt"]):
                self._send_json(401, {"error": "Invalid username or password"})
                return
            token = db.create_session(row["id"])
            cookie_val = f"portfolio_session={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={db.SESSION_TTL_HOURS * 3600}"
            self._send_json(200, {"authenticated": True, "user": {"id": row["id"], "username": row["username"]}}, [("Set-Cookie", cookie_val)])
            return

        if path == "/api/auth/logout":
            db.delete_session(self._get_session_token())
            self._send_json(200, {"ok": True}, [("Set-Cookie", "portfolio_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")])
            return

        if path == "/api/auth/password":
            user = self._require_auth()
            if not user:
                return
            if not body:
                self._send_json(400, {"error": "Invalid request"})
                return
            current_pw = str(body.get("currentPassword", ""))
            new_pw = str(body.get("newPassword", ""))
            new_user = str(body.get("newUsername", user["username"])).strip() or user["username"]
            if len(new_pw) < 6:
                self._send_json(400, {"error": "New password must be at least 6 characters"})
                return
            with db.get_connection() as conn:
                row = conn.execute("SELECT * FROM admin_users WHERE id = ?", (user["id"],)).fetchone()
                if not row or not db.verify_password(current_pw, row["password_hash"], row["salt"]):
                    self._send_json(400, {"error": "Current password is incorrect"})
                    return
                pw_hash, salt = db.hash_password(new_pw)
                now = datetime.now(timezone.utc).isoformat()
                conn.execute(
                    "UPDATE admin_users SET username = ?, password_hash = ?, salt = ?, updated_at = ? WHERE id = ?",
                    (new_user, pw_hash, salt, now, user["id"]),
                )
                conn.commit()
            self._send_json(200, {"ok": True, "username": new_user})
            return

        if path == "/api/contact":
            if not body:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            name = str(body.get("name", "")).strip()
            email = str(body.get("email", "")).strip()
            subject = str(body.get("subject", "")).strip()
            msg_body = str(body.get("body", "")).strip()
            if not name or not email or not msg_body:
                self._send_json(400, {"error": "Name, email, and message are required"})
                return
            now = datetime.now(timezone.utc).isoformat()
            with db.get_connection() as conn:
                cur = conn.execute(
                    "INSERT INTO messages (name, email, subject, body, is_read, created_at) VALUES (?, ?, ?, ?, 0, ?)",
                    (name, email, subject, msg_body, now),
                )
                conn.commit()
                msg_id = cur.lastrowid
            self._send_json(201, {"ok": True, "id": msg_id})
            return

        if path == "/api/upload":
            if not self._require_auth():
                return
            if not body or not body.get("dataUrl"):
                self._send_json(400, {"error": "Missing image dataUrl"})
                return
            m = re.match(r"^data:(image/[a-zA-Z0-9.+-]+);base64,(.+)$", str(body["dataUrl"]), re.DOTALL)
            if not m:
                self._send_json(400, {"error": "Invalid image data URL"})
                return
            mime, b64 = m.group(1).lower(), m.group(2)
            ext = ALLOWED_UPLOAD_MIMES.get(mime)
            if not ext:
                self._send_json(400, {"error": "Unsupported image format (use PNG, JPG, WebP, or GIF)"})
                return
            try:
                raw_bytes = base64.b64decode(b64, validate=True)
            except Exception:
                self._send_json(400, {"error": "Corrupt base64 image data"})
                return
            if len(raw_bytes) > 5 * 1024 * 1024:
                self._send_json(400, {"error": "Image must be 5 MB or smaller"})
                return
            filename = f"img_{secrets.token_hex(10)}{ext}"
            with open(os.path.join(UPLOAD_DIR, filename), "wb") as f:
                f.write(raw_bytes)
            self._send_json(201, {"url": f"/uploads/{filename}"})
            return

        if path == "/api/import":
            if not self._require_auth():
                return
            if not body:
                self._send_json(400, {"error": "Invalid backup JSON"})
                return
            db.import_portfolio_snapshot(body)
            self._send_json(200, db.get_full_portfolio())
            return

        # Collection create: /api/<collection>
        m = re.fullmatch(r"/api/(education|skills|projects|experience|certificates)", path)
        if m:
            if not self._require_auth():
                return
            if not body:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            table = m.group(1)
            cols = COLLECTION_SCHEMAS[table]
            vals = self._extract_collection_values(cols, body)
            placeholders = ", ".join(["?"] * len(cols))
            with db.get_connection() as conn:
                cur = conn.execute(f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({placeholders})", vals)
                conn.commit()
                row = dict(conn.execute(f"SELECT * FROM {table} WHERE id = ?", (cur.lastrowid,)).fetchone())
            self._send_json(201, row)
            return

        self._send_json(404, {"error": "Endpoint not found"})

    def do_PUT(self):
        path = urlparse(self.path).path
        if not self._require_auth():
            return
        body = self._read_json_body()
        if body is None:
            self._send_json(400, {"error": "Invalid JSON body"})
            return

        if path == "/api/profile":
            db.save_kv("profile", body)
            self._send_json(200, {"ok": True, "profile": body})
            return

        if path == "/api/settings":
            db.save_kv("settings", body)
            self._send_json(200, {"ok": True, "settings": body})
            return

        m = re.fullmatch(r"/api/(education|skills|projects|experience|certificates)/(\d+)", path)
        if m:
            table, item_id = m.group(1), int(m.group(2))
            cols = COLLECTION_SCHEMAS[table]
            vals = self._extract_collection_values(cols, body)
            set_sql = ", ".join([f"{c} = ?" for c in cols])
            with db.get_connection() as conn:
                cur = conn.execute(f"UPDATE {table} SET {set_sql} WHERE id = ?", vals + [item_id])
                conn.commit()
                if cur.rowcount == 0:
                    self._send_json(404, {"error": "Item not found"})
                    return
                row = dict(conn.execute(f"SELECT * FROM {table} WHERE id = ?", (item_id,)).fetchone())
            self._send_json(200, row)
            return

        m_msg = re.fullmatch(r"/api/messages/(\d+)/read", path)
        if m_msg:
            msg_id = int(m_msg.group(1))
            is_read = 1 if body.get("is_read", True) else 0
            with db.get_connection() as conn:
                conn.execute("UPDATE messages SET is_read = ? WHERE id = ?", (is_read, msg_id))
                conn.commit()
            self._send_json(200, {"ok": True})
            return

        self._send_json(404, {"error": "Endpoint not found"})

    def do_DELETE(self):
        path = urlparse(self.path).path
        if not self._require_auth():
            return

        m = re.fullmatch(r"/api/(education|skills|projects|experience|certificates|messages)/(\d+)", path)
        if m:
            table, item_id = m.group(1), int(m.group(2))
            with db.get_connection() as conn:
                cur = conn.execute(f"DELETE FROM {table} WHERE id = ?", (item_id,))
                conn.commit()
            if cur.rowcount == 0:
                self._send_json(404, {"error": "Item not found"})
                return
            self._send_json(200, {"ok": True, "deletedId": item_id})
            return

        self._send_json(404, {"error": "Endpoint not found"})

    @staticmethod
    def _extract_collection_values(cols: list[str], body: dict) -> list:
        vals = []
        for c in cols:
            if c == "level":
                try:
                    vals.append(max(0, min(100, int(body.get(c, 80)))))
                except (TypeError, ValueError):
                    vals.append(80)
            elif c == "featured":
                vals.append(1 if body.get(c) else 0)
            elif c == "sort_order":
                try:
                    vals.append(int(body.get(c, 0)))
                except (TypeError, ValueError):
                    vals.append(0)
            else:
                vals.append(str(body.get(c, "") or "").strip())
        return vals


def run_server(host: str | None = None, port: int | None = None):
    db.init_db()
    bind_host = host or os.environ.get("HOST", "0.0.0.0")
    bind_port = port or int(os.environ.get("PORT", "8080"))
    httpd = ThreadingHTTPServer((bind_host, bind_port), PortfolioHandler)
    print(f"Portfolio CMS running at http://localhost:{bind_port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    run_server()

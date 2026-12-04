"""SQLite database layer and secure PBKDF2 authentication for Portfolio CMS."""

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone

DB_PATH = os.environ.get("PORTFOLIO_DB_PATH", os.path.join(os.path.dirname(__file__), "portfolio.db"))
SESSION_TTL_HOURS = int(os.environ.get("SESSION_TTL_HOURS", "24"))
PBKDF2_ITERATIONS = 260_000

DEFAULT_SETTINGS = {
    "accentColor": "#4F46E5",
    "accentPreset": "indigo",
    "fontPairing": "jakarta",
    "layout": "split",
    "radius": "rounded",
    "defaultTheme": "light",
    "showEarthBg": True,
}

DEFAULT_PROFILE = {
    "fullName": "Your Name",
    "initials": "YN",
    "role": "Full-Stack Developer & UI Designer",
    "tagline": "Building thoughtful digital products with clean architecture, accessible interfaces, and measurable impact.",
    "availability": "Available for select opportunities",
    "location": "Your City, Country",
    "email": "hello@yourdomain.com",
    "phone": "+1 (000) 000-0000",
    "resumeUrl": "",
    "avatarUrl": "",
    "linkedinUrl": "https://linkedin.com/in/yourhandle",
    "websiteUrl": "https://yourdomain.com",
    "aboutHeadline": "Turning complex problems into calm, resilient software.",
    "aboutBio": (
        "Write a concise overview of your background, craft, and the kinds of problems you enjoy solving. "
        "You can update every word on this page directly from the Admin Dashboard without touching code.\n\n"
        "Use this second paragraph to highlight your engineering philosophy, design principles, or what "
        "you are currently focused on learning and building."
    ),
    "highlights": [
        {"id": "hl-1", "label": "Core Focus", "value": "Web Applications & Design Systems"},
        {"id": "hl-2", "label": "Work Style", "value": "Remote-First & Async Collaboration"},
        {"id": "hl-3", "label": "Languages", "value": "English (Fluent)"},
    ],
}

DEFAULT_EDUCATION = [
    {
        "degree": "B.S. in Computer Science",
        "institution": "Your University Name",
        "location": "City, Country",
        "period": "2019 — 2023",
        "grade": "GPA / Honors (Optional)",
        "description": "Focused on software engineering, distributed systems, human-computer interaction, and database design.",
        "sort_order": 1,
    },
    {
        "degree": "Higher Secondary / Diploma",
        "institution": "Your College or School",
        "location": "City, Country",
        "period": "2017 — 2019",
        "grade": "Distinction",
        "description": "Completed foundational studies in mathematics, physics, and computer programming.",
        "sort_order": 2,
    },
]

DEFAULT_SKILLS = [
    {"name": "TypeScript / JavaScript", "category": "Frontend", "level": 92, "sort_order": 1},
    {"name": "React & Modern CSS", "category": "Frontend", "level": 90, "sort_order": 2},
    {"name": "Python & REST APIs", "category": "Backend", "level": 88, "sort_order": 3},
    {"name": "SQL & Database Design", "category": "Backend", "level": 85, "sort_order": 4},
    {"name": "UI/UX & Design Systems", "category": "Design", "level": 84, "sort_order": 5},
    {"name": "Docker & Cloud Deployment", "category": "Tools & Cloud", "level": 80, "sort_order": 6},
]

DEFAULT_PROJECTS = [
    {
        "title": "Workspace Analytics Platform",
        "category": "Full-Stack",
        "summary": "A responsive SaaS analytics suite with real-time dashboards, role-based access, and automated reporting.",
        "description": "Describe the problem statement, architecture decisions, key technical challenges, and final results for your project. Edit or replace this entry anytime from the Admin Dashboard.",
        "tags": "React, Python, SQLite, Tailwind CSS",
        "liveUrl": "https://example.com/demo",
        "repoUrl": "",
        "imageUrl": "",
        "featured": 1,
        "sort_order": 1,
    },
    {
        "title": "Minimal Design System Kit",
        "category": "Design",
        "summary": "Accessible component library and token pipeline supporting light/dark themes and responsive layouts.",
        "description": "Built a cohesive library of 40+ accessible UI primitives with keyboard navigation, semantic color tokens, and automated visual regression tests.",
        "tags": "Design Tokens, CSS Variables, Accessibility",
        "liveUrl": "https://example.com/design-system",
        "repoUrl": "",
        "imageUrl": "",
        "featured": 1,
        "sort_order": 2,
    },
    {
        "title": "Developer Documentation Portal",
        "category": "Frontend",
        "summary": "Fast, searchable technical documentation portal with interactive API examples and versioned guides.",
        "description": "Designed a clean reading experience with instant client-side search, syntax highlighting, and dark-mode support.",
        "tags": "HTML5, TypeScript, Search, Performance",
        "liveUrl": "https://example.com/docs",
        "repoUrl": "",
        "imageUrl": "",
        "featured": 0,
        "sort_order": 3,
    },
]

DEFAULT_EXPERIENCE = [
    {
        "role": "Senior Software Engineer",
        "company": "Your Current Company",
        "location": "Remote / City",
        "period": "2024 — Present",
        "description": "Lead architecture and delivery of customer-facing web applications. Collaborate with product and design teams to ship accessible, maintainable features.",
        "sort_order": 1,
    },
    {
        "role": "Software Developer",
        "company": "Previous Organization",
        "location": "City, Country",
        "period": "2022 — 2024",
        "description": "Built REST APIs, optimized database queries, and modernized legacy frontend modules into a responsive component architecture.",
        "sort_order": 2,
    },
]

DEFAULT_CERTIFICATES = [
    {
        "title": "Cloud Architecture Fundamentals",
        "issuer": "Issuing Organization",
        "issueDate": "2025",
        "credentialId": "CERT-0001",
        "credentialUrl": "https://example.com/verify",
        "imageUrl": "",
        "sort_order": 1,
    },
    {
        "title": "Full-Stack Web Engineering",
        "issuer": "Issuing Organization",
        "issueDate": "2024",
        "credentialId": "CERT-0002",
        "credentialUrl": "https://example.com/verify",
        "imageUrl": "",
        "sort_order": 2,
    },
]


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    if salt_hex is None:
        salt_bytes = secrets.token_bytes(16)
        salt_hex = salt_bytes.hex()
    else:
        salt_bytes = bytes.fromhex(salt_hex)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, PBKDF2_ITERATIONS)
    return dk.hex(), salt_hex


def verify_password(password: str, stored_hash: str, salt_hex: str) -> bool:
    computed, _ = hash_password(password, salt_hex)
    return hmac.compare_digest(computed, stored_hash)


def init_db():
    with get_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS admin_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES admin_users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS kv_store (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS education (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                degree TEXT NOT NULL,
                institution TEXT NOT NULL,
                location TEXT DEFAULT '',
                period TEXT DEFAULT '',
                grade TEXT DEFAULT '',
                description TEXT DEFAULT '',
                sort_order INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS skills (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                level INTEGER DEFAULT 80,
                sort_order INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                category TEXT DEFAULT 'Web',
                summary TEXT DEFAULT '',
                description TEXT DEFAULT '',
                tags TEXT DEFAULT '',
                liveUrl TEXT DEFAULT '',
                repoUrl TEXT DEFAULT '',
                imageUrl TEXT DEFAULT '',
                featured INTEGER DEFAULT 0,
                sort_order INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS experience (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                role TEXT NOT NULL,
                company TEXT NOT NULL,
                location TEXT DEFAULT '',
                period TEXT DEFAULT '',
                description TEXT DEFAULT '',
                sort_order INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS certificates (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                issuer TEXT NOT NULL,
                issueDate TEXT DEFAULT '',
                credentialId TEXT DEFAULT '',
                credentialUrl TEXT DEFAULT '',
                imageUrl TEXT DEFAULT '',
                sort_order INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                subject TEXT DEFAULT '',
                body TEXT NOT NULL,
                is_read INTEGER DEFAULT 0,
                created_at TEXT NOT NULL
            );
            """
        )

        now = datetime.now(timezone.utc).isoformat()

        # Seed admin user if none exists
        row = conn.execute("SELECT COUNT(*) AS c FROM admin_users").fetchone()
        if row["c"] == 0:
            default_user = os.environ.get("ADMIN_USERNAME", "admin")
            default_pass = os.environ.get("ADMIN_PASSWORD", "admin123")
            pw_hash, salt = hash_password(default_pass)
            conn.execute(
                "INSERT INTO admin_users (username, password_hash, salt, updated_at) VALUES (?, ?, ?, ?)",
                (default_user, pw_hash, salt, now),
            )

        # Seed kv_store profile & settings if missing
        for key, default_val in [("profile", DEFAULT_PROFILE), ("settings", DEFAULT_SETTINGS)]:
            exists = conn.execute("SELECT 1 FROM kv_store WHERE key = ?", (key,)).fetchone()
            if not exists:
                conn.execute(
                    "INSERT INTO kv_store (key, value, updated_at) VALUES (?, ?, ?)",
                    (key, json.dumps(default_val), now),
                )

        # Seed collections only on fresh DB
        if conn.execute("SELECT COUNT(*) AS c FROM education").fetchone()["c"] == 0:
            for item in DEFAULT_EDUCATION:
                conn.execute(
                    "INSERT INTO education (degree, institution, location, period, grade, description, sort_order) VALUES (:degree, :institution, :location, :period, :grade, :description, :sort_order)",
                    item,
                )

        if conn.execute("SELECT COUNT(*) AS c FROM skills").fetchone()["c"] == 0:
            for item in DEFAULT_SKILLS:
                conn.execute(
                    "INSERT INTO skills (name, category, level, sort_order) VALUES (:name, :category, :level, :sort_order)",
                    item,
                )

        if conn.execute("SELECT COUNT(*) AS c FROM projects").fetchone()["c"] == 0:
            for item in DEFAULT_PROJECTS:
                conn.execute(
                    "INSERT INTO projects (title, category, summary, description, tags, liveUrl, repoUrl, imageUrl, featured, sort_order) VALUES (:title, :category, :summary, :description, :tags, :liveUrl, :repoUrl, :imageUrl, :featured, :sort_order)",
                    item,
                )

        if conn.execute("SELECT COUNT(*) AS c FROM experience").fetchone()["c"] == 0:
            for item in DEFAULT_EXPERIENCE:
                conn.execute(
                    "INSERT INTO experience (role, company, location, period, description, sort_order) VALUES (:role, :company, :location, :period, :description, :sort_order)",
                    item,
                )

        if conn.execute("SELECT COUNT(*) AS c FROM certificates").fetchone()["c"] == 0:
            for item in DEFAULT_CERTIFICATES:
                conn.execute(
                    "INSERT INTO certificates (title, issuer, issueDate, credentialId, credentialUrl, imageUrl, sort_order) VALUES (:title, :issuer, :issueDate, :credentialId, :credentialUrl, :imageUrl, :sort_order)",
                    item,
                )

        conn.commit()


def create_session(user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    expires = (datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS)).isoformat()
    with get_connection() as conn:
        conn.execute("INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)", (token, user_id, expires))
        conn.commit()
    return token


def get_session_user(token: str | None):
    if not token:
        return None
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT u.id, u.username, s.expires_at
            FROM sessions s
            JOIN admin_users u ON u.id = s.user_id
            WHERE s.token = ?
            """,
            (token,),
        ).fetchone()
        if not row:
            return None
        if row["expires_at"] < now:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()
            return None
        return {"id": row["id"], "username": row["username"]}


def delete_session(token: str | None):
    if not token:
        return
    with get_connection() as conn:
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
        conn.commit()


def get_full_portfolio():
    with get_connection() as conn:
        kv = {r["key"]: json.loads(r["value"]) for r in conn.execute("SELECT key, value FROM kv_store").fetchall()}
        return {
            "profile": kv.get("profile", DEFAULT_PROFILE),
            "settings": kv.get("settings", DEFAULT_SETTINGS),
            "education": [dict(r) for r in conn.execute("SELECT * FROM education ORDER BY sort_order ASC, id DESC").fetchall()],
            "skills": [dict(r) for r in conn.execute("SELECT * FROM skills ORDER BY sort_order ASC, id ASC").fetchall()],
            "projects": [dict(r) for r in conn.execute("SELECT * FROM projects ORDER BY featured DESC, sort_order ASC, id DESC").fetchall()],
            "experience": [dict(r) for r in conn.execute("SELECT * FROM experience ORDER BY sort_order ASC, id DESC").fetchall()],
            "certificates": [dict(r) for r in conn.execute("SELECT * FROM certificates ORDER BY sort_order ASC, id DESC").fetchall()],
        }


def save_kv(key: str, value: dict):
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO kv_store (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            (key, json.dumps(value), now),
        )
        conn.commit()


def import_portfolio_snapshot(data: dict):
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        if isinstance(data.get("profile"), dict):
            conn.execute(
                "INSERT INTO kv_store (key, value, updated_at) VALUES ('profile', ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                (json.dumps(data["profile"]), now),
            )
        if isinstance(data.get("settings"), dict):
            conn.execute(
                "INSERT INTO kv_store (key, value, updated_at) VALUES ('settings', ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                (json.dumps(data["settings"]), now),
            )

        table_specs = {
            "education": ["degree", "institution", "location", "period", "grade", "description", "sort_order"],
            "skills": ["name", "category", "level", "sort_order"],
            "projects": ["title", "category", "summary", "description", "tags", "liveUrl", "repoUrl", "imageUrl", "featured", "sort_order"],
            "experience": ["role", "company", "location", "period", "description", "sort_order"],
            "certificates": ["title", "issuer", "issueDate", "credentialId", "credentialUrl", "imageUrl", "sort_order"],
        }
        for table, cols in table_specs.items():
            if isinstance(data.get(table), list):
                conn.execute(f"DELETE FROM {table}")
                placeholders = ", ".join(["?"] * len(cols))
                col_sql = ", ".join(cols)
                for idx, item in enumerate(data[table]):
                    if not isinstance(item, dict):
                        continue
                    vals = []
                    for c in cols:
                        if c == "sort_order":
                            vals.append(int(item.get(c, idx + 1)))
                        elif c == "featured":
                            vals.append(1 if item.get(c) else 0)
                        elif c == "level":
                            vals.append(max(0, min(100, int(item.get(c, 80)))))
                        else:
                            vals.append(str(item.get(c, "") or ""))
                    conn.execute(f"INSERT INTO {table} ({col_sql}) VALUES ({placeholders})", vals)
        conn.commit()

# Personal Portfolio & No-Code Admin Dashboard (Full-Stack SQLite CMS)

A modern, minimal, fully responsive personal portfolio website with a complete **Admin Dashboard**, **PBKDF2-secured authentication**, **permanent SQLite database storage**, **dark/light mode**, and **live theme, font, layout, and content customization**.

Built with **zero external backend dependencies** (Python 3 standard library + SQLite), so it runs anywhere in seconds and deploys cleanly to Render, Railway, Fly.io, or any VPS.

## Project Structure

```text
portfolio-cms/
├── server.py          # Python 3 HTTP server, REST API, session auth & image upload handler
├── database.py        # SQLite schema, PBKDF2-SHA256 password hashing & default seed data
├── static/
│   └── index.html     # Complete responsive frontend + Admin Dashboard SPA
├── uploads/           # Permanently stored uploaded images (profile photo, projects, certificates)
├── Dockerfile         # Container definition for cloud hosting
├── render.yaml        # One-click Render deployment blueprint
└── README.md          # Setup and publishing guide
```

## Quick Start (Run Locally)

**Prerequisite:** Python 3.10 or newer (`python3 --version`). No `pip install` or `npm install` required.

1. Unzip the project and open a terminal inside `portfolio-cms/`.
2. Start the server:
   ```bash
   python3 server.py
   ```
3. Open your browser to `http://localhost:8080`.
4. Click **Admin** in the top navigation bar and sign in with the default credentials:
   - **Username:** `admin`
   - **Password:** `admin123`
5. Go to **Admin → Account & Security** immediately to change your username and password.

All edits (profile photo, text, education, skills, projects, experience, certificates, colors, fonts, layouts, and contact messages) are saved permanently to `portfolio.db` (SQLite) and uploaded images are stored in `uploads/`.

### Optional Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `8080` | Port the HTTP server listens on |
| `HOST` | `0.0.0.0` | Bind address |
| `PORTFOLIO_DB_PATH` | `./portfolio.db` | Path to the SQLite database file |
| `ADMIN_USERNAME` | `admin` | Initial admin username (used only on first boot) |
| `ADMIN_PASSWORD` | `admin123` | Initial admin password (used only on first boot) |
| `SESSION_TTL_HOURS` | `24` | Admin login session duration in hours |

## How to Publish Online

### Option 1: Render (Recommended — Docker + Persistent Disk)
1. Push the `portfolio-cms/` folder to a GitHub repository.
2. Sign in to Render, click **New → Blueprint** (or **Web Service**), and connect your repository.
3. Render automatically detects `render.yaml` / `Dockerfile`.
4. Set `ADMIN_USERNAME` and a strong `ADMIN_PASSWORD` in **Environment Variables** (and attach a persistent disk mounted at `/app/data` so `portfolio.db` survives redeploys).
5. Click **Deploy** — you will receive a live HTTPS URL (and can connect your own custom domain under **Settings → Custom Domains**).

### Option 2: Railway or Fly.io
1. Push the folder to GitHub (or install the Fly CLI).
2. Create a new service from the `Dockerfile`.
3. Mount a persistent volume at `/app/data` and `/app/uploads` so your database and uploaded images persist across deployments.
4. Set `PORT=8080`, `PORTFOLIO_DB_PATH=/app/data/portfolio.db`, `ADMIN_USERNAME`, and `ADMIN_PASSWORD`.

### Option 3: Linux VPS (Ubuntu / Debian + Nginx + HTTPS)
1. Copy `portfolio-cms/` to `/opt/portfolio-cms` on your server.
2. Run it behind `systemd` (`ExecStart=/usr/bin/python3 /opt/portfolio-cms/server.py`) with `PORT=8080`.
3. Point Nginx to `http://127.0.0.1:8080` and enable free HTTPS with Certbot (`certbot --nginx -d yourdomain.com`).

## Backup & Maintenance
- Inside **Admin → Account & Security**, click **Export JSON Backup** anytime to download a complete snapshot of your portfolio.
- Use **Import JSON Backup** to restore or migrate your content to a new server.

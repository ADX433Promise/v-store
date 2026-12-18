# WEX HOST

Private bot-hosting control panel for you and people you approve. Supports Node.js and Python bot projects.

## Included in this first build
- Admin account created on first start.
- Admin-created one-time invite codes for approved users.
- Login, private accounts, ZIP upload, start/stop/restart/delete, and last 200 log lines.
- Docker container per bot with memory/CPU/PID limits, dropped Linux capabilities, no-new-privileges, read-only root filesystem, and automatic restart policy.
- SQLite persistence.

## Requirements
- Linux VPS with Docker Engine installed and running.
- Node.js 22+ and npm installed on the VPS.
- `unzip` installed on the VPS.
- The account running WEX HOST must be able to access Docker. This is highly privileged.
- A domain and HTTPS reverse proxy before public use.

## First run (run directly on the Docker host)
Running the panel directly on the same Linux host as Docker is required in this MVP. Do not run the panel inside a container yet: Docker bind-mount paths must be host paths.

1. Upload/extract this project on your Linux VPS.
2. Run `cp .env.example .env`.
3. Edit `.env`: set a unique `SESSION_SECRET` (at least 32 characters), a strong `ADMIN_PASSWORD`, and optionally `ADMIN_USERNAME`.
4. Install dependencies with `npm install`.
5. Start with `npm start` and keep it running using a process manager such as systemd or PM2.
6. Open `http://YOUR_SERVER_IP:3000` from your trusted network and sign in.
7. Create a one-time invite from the Admin panel and send it to an approved person.

Keep the panel port blocked from the public internet until HTTPS and access controls are configured.

## Bot ZIP format
Upload one ZIP containing the project files at its root. Choose the entry file:
- Node.js: `index.js` (include `package.json`).
- Python: `main.py` (include `requirements.txt` if needed).

### Current MVP limitation
This build starts `node entry.js` or `python entry.py` but does not yet install npm or pip dependencies. Typical bots that need third-party packages will need the dependency-builder feature before they can run. The first release is a working control-panel foundation, not yet a complete production hosting service.

## Critical security notes
- This is an early MVP, not a hardened commercial hosting service.
- Access to Docker is effectively root-equivalent on the host. Keep the panel private, restrict firewall access, use HTTPS, rate limiting, CSRF protection, and a security review before inviting anyone.
- Uploaded bot code is executable. Invite only people you trust.
- Containers have basic resource limits but share the host kernel. For stronger isolation use dedicated VMs or a sandboxed container runtime.
- Configure backups for `./data` and `./bot-data`.
- Do not expose this panel directly to the public internet without a security review.

## Next development stage
- Automated npm/pip dependency installation in isolated build containers.
- Per-user quotas and admin resource controls.
- Live console streaming, file manager, environment variables/secrets, usage charts.
- Better status polling, audit logs, and multi-server worker support.

# Monthwise

Personal finance app: Node + Express + Postgres (works with Neon's free tier). Frontend: `public/index.html`.

## Run locally
    npm install
    DATABASE_URL=postgresql://user:pass@localhost:5432/dbname npm start   # http://localhost:3000

Tables are created automatically on first start.

## Deploy (Render free + Neon free)
1. Create a Neon project and copy its connection string (use the pooled one).
2. Render > New Web Service > Root Directory `monthwise-app` (if nested), Build `npm install`, Start `npm start`.
3. Environment: `NODE_VERSION=22`, `DATABASE_URL=<your Neon string>`. Optional: `PUBLIC_URL=https://your-app.onrender.com`.

## Notes
- Passwords: scrypt with per-user salt. Sessions: random token in an HttpOnly cookie (only its hash is stored).
- Money is stored as integer paise; the server validates every split (exactly 100%) and computes allocations itself.
- Forgot password: no mail service is configured, so the reset link is printed in the server log (Render > Logs).

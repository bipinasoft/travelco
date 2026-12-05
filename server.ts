import 'dotenv/config';
import express from 'express';
import path from 'path';
import crypto from 'crypto';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
// Production mode is chosen explicitly, not by whether a dist/ folder happens to exist.
const isProd = process.env.NODE_ENV === 'production' || process.argv.includes('--prod');

app.disable('x-powered-by');
// Behind Nginx or another reverse proxy, set TRUST_PROXY=1 so req.ip is the real client IP.
if (process.env.TRUST_PROXY) {
  app.set('trust proxy', Number(process.env.TRUST_PROXY) || process.env.TRUST_PROXY);
}
app.use(express.json({ limit: '100kb' }));

// Health check endpoint for cloud probes, load balancers, and Docker health checks
app.get('/api/health', (_req, res) => {
  res.status(200).json({
    status: 'healthy',
    app: 'TravelCo',
    timestamp: new Date().toISOString(),
    uptime: process.uptime(),
    environment: isProd ? 'production' : 'development',
  });
});

// ==================== ADMIN AUTHENTICATION ====================
// Admin credentials come from the environment (ADMIN_EMAIL, ADMIN_PASSWORD) and are
// never shipped to the browser. A successful login returns a signed, expiring token.

const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
// If no secret is set, a random one is used, so tokens stop working after a restart.
const SESSION_SECRET = process.env.ADMIN_SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours
const adminConfigured = ADMIN_EMAIL.length > 0 && ADMIN_PASSWORD.length > 0;

if (!adminConfigured) {
  console.warn('[TravelCo Server] ADMIN_EMAIL / ADMIN_PASSWORD not set: admin login is disabled.');
}

function safeEqual(a: string, b: string): boolean {
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function sign(payload: string): string {
  return crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
}

function issueToken(): string {
  const payload = Buffer.from(JSON.stringify({ role: 'admin', exp: Date.now() + SESSION_TTL_MS })).toString(
    'base64url'
  );
  return `${payload}.${sign(payload)}`;
}

function verifyToken(token: string | undefined): boolean {
  if (!token) return false;
  const [payload, signature] = token.split('.');
  if (!payload || !signature || !safeEqual(signature, sign(payload))) return false;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return data.role === 'admin' && typeof data.exp === 'number' && data.exp > Date.now();
  } catch {
    return false;
  }
}

// Simple in-memory limit on failed logins: 10 per IP per 15 minutes.
const FAILED_LOGIN_LIMIT = 10;
const FAILED_LOGIN_WINDOW_MS = 15 * 60 * 1000;
const failedLogins = new Map<string, { count: number; resetAt: number }>();

app.post('/api/admin/login', (req, res) => {
  if (!adminConfigured) {
    return res.status(503).json({ error: 'Admin login is not configured on this server.' });
  }

  const ip = req.ip || 'unknown';
  const now = Date.now();
  const entry = failedLogins.get(ip);
  if (entry && entry.resetAt > now && entry.count >= FAILED_LOGIN_LIMIT) {
    return res.status(429).json({ error: 'Too many failed attempts. Try again later.' });
  }

  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  // Evaluate both comparisons so timing does not reveal which one failed.
  const emailOk = safeEqual(email, ADMIN_EMAIL);
  const passwordOk = safeEqual(password, ADMIN_PASSWORD);

  if (!(emailOk && passwordOk)) {
    if (!entry || entry.resetAt <= now) {
      failedLogins.set(ip, { count: 1, resetAt: now + FAILED_LOGIN_WINDOW_MS });
    } else {
      entry.count += 1;
    }
    return res.status(401).json({ error: 'Invalid email or password.' });
  }

  failedLogins.delete(ip);
  return res.status(200).json({ token: issueToken(), expiresInMs: SESSION_TTL_MS });
});

app.get('/api/admin/session', (req, res) => {
  const header = req.get('authorization') || '';
  const token = header.startsWith('Bearer ') ? header.slice('Bearer '.length) : undefined;
  if (verifyToken(token)) {
    return res.status(200).json({ authenticated: true });
  }
  return res.status(401).json({ authenticated: false });
});

// Unknown API routes return JSON 404 instead of falling through to the SPA.
app.use('/api', (_req, res) => {
  res.status(404).json({ error: 'Not found' });
});

async function startServer() {
  if (isProd) {
    // Serve production static assets from dist
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath, { maxAge: '1d', etag: true }));

    // SPA fallback: send index.html for any unhandled route
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  } else {
    // Development mode: Vite dev server middleware
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(
      `[TravelCo ${isProd ? 'Production' : 'Development'} Server] Running at http://0.0.0.0:${PORT}`
    );
  });
}

startServer().catch((err) => {
  console.error('[TravelCo Server] Fatal startup error:', err);
  process.exit(1);
});

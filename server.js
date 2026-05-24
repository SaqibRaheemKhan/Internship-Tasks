/**
 * Week 4 Security Hardening Assignment
 *
 * This Express server demonstrates:
 *  - API-wide and login-specific rate limiting.
 *  - Strict CORS for trusted browser origins.
 *  - X-API-Key authentication middleware for protected API routes.
 *  - Helmet security headers, including CSP and HSTS.
 *  - Login failure logging in a format that Fail2Ban can monitor.
 *
 * Required packages:
 *   npm install express express-rate-limit cors helmet dotenv
 *
 * Required environment variable:
 *   API_KEYS="replace-with-a-long-random-secret"
 */

'use strict';

require('dotenv').config();

const crypto = require('crypto');
const fs = require('fs/promises');
const path = require('path');

const cors = require('cors');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const app = express();

const PORT = Number.parseInt(process.env.PORT || '3000', 10);
const NODE_ENV = process.env.NODE_ENV || 'development';

/**
 * In production, API keys must come from a secret manager or environment
 * variable. Comma-separated values allow smooth key rotation:
 *   API_KEYS="old-key,new-key"
 */
function parseCsv(value) {
  return String(value || '')
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
}

const API_KEYS = parseCsv(process.env.API_KEYS);

if (API_KEYS.length === 0) {
  console.error('Startup blocked: set API_KEYS to at least one strong secret.');
  process.exit(1);
}

if (NODE_ENV === 'production' && API_KEYS.some((key) => key.length < 32)) {
  console.error('Startup blocked: production API keys must be at least 32 characters.');
  process.exit(1);
}

/**
 * Only enable trust proxy when the app sits behind a trusted reverse proxy
 * such as Nginx, Apache, Cloudflare, or a load balancer. This makes req.ip
 * reflect the real client IP and keeps rate limiting and Fail2Ban logs useful.
 *
 * Examples:
 *   TRUST_PROXY=1       Trust the first proxy hop.
 *   TRUST_PROXY=loopback
 */
if (process.env.TRUST_PROXY) {
  const proxyValue = Number.isNaN(Number(process.env.TRUST_PROXY))
    ? process.env.TRUST_PROXY
    : Number(process.env.TRUST_PROXY);
  app.set('trust proxy', proxyValue);
}

const trustedOrigins = parseCsv(process.env.TRUSTED_ORIGINS || 'https://trustedapp.com');

/**
 * Helmet should be early in the middleware stack so normal and error responses
 * get defensive headers.
 */
app.use(
  helmet({
    contentSecurityPolicy: {
      useDefaults: true,
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", 'https://cdn.jsdelivr.net'],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        frameAncestors: ["'none'"]
      }
    },
    hsts: {
      maxAge: 31536000,
      includeSubDomains: true,
      preload: false
    }
  })
);

/**
 * CORS is a browser security control. Requests from trusted browser origins are
 * allowed. Requests without an Origin header, such as curl, server health
 * checks, or server-to-server API clients, are allowed because they are outside
 * the browser CORS model.
 */
app.use(
  cors({
    origin(origin, callback) {
      if (!origin || trustedOrigins.includes(origin)) {
        callback(null, true);
        return;
      }

      const error = new Error(`CORS blocked origin: ${origin}`);
      error.statusCode = 403;
      callback(error);
    },
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    allowedHeaders: ['Content-Type', 'X-API-Key'],
    maxAge: 600,
    optionsSuccessStatus: 204
  })
);

/**
 * Keep request bodies small unless the application explicitly needs larger
 * payloads. This reduces memory pressure and makes abuse less useful.
 */
app.use(express.json({ limit: '10kb', strict: true }));
app.use(express.urlencoded({ extended: false, limit: '10kb' }));

const fifteenMinutesMs = 15 * 60 * 1000;

const apiLimiter = rateLimit({
  windowMs: fifteenMinutesMs,
  limit: 100,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: {
    error: 'Too many API requests. Try again later.'
  }
});

const loginLimiter = rateLimit({
  windowMs: fifteenMinutesMs,
  limit: 5,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: {
    error: 'Too many login attempts. Try again later.'
  }
});

/**
 * Mount the stricter login limiter first. Login requests will also pass through
 * the general /api limiter, but the 5-request login limit is reached first.
 */
app.use('/api/v1/auth/login', loginLimiter);
app.use('/api', apiLimiter);

const SECURITY_LOG_FILE =
  process.env.SECURITY_LOG_FILE || path.join(__dirname, 'logs', 'auth.log');

function sha256Buffer(value) {
  return crypto.createHash('sha256').update(String(value), 'utf8').digest();
}

const API_KEY_HASHES = API_KEYS.map(sha256Buffer);

function timingSafeMatch(candidate, knownHashes) {
  if (typeof candidate !== 'string' || candidate.length === 0) {
    return false;
  }

  const candidateHash = sha256Buffer(candidate);

  /**
   * Check all configured keys instead of returning at the first match. This
   * keeps timing behavior more consistent during key rotation.
   */
  return knownHashes.reduce((isValid, knownHash) => {
    return crypto.timingSafeEqual(candidateHash, knownHash) || isValid;
  }, false);
}

function requireApiKey(req, res, next) {
  const apiKey = req.get('X-API-Key');

  if (!timingSafeMatch(apiKey, API_KEY_HASHES)) {
    res.status(401).json({ error: 'Unauthorized' });
    return;
  }

  next();
}

function logSafe(value, maxLength = 160) {
  return String(value ?? '-')
    .replace(/[\r\n\t]/g, '_')
    .replace(/[^\x20-\x7E]/g, '?')
    .slice(0, maxLength);
}

async function appendSecurityLog(line) {
  await fs.mkdir(path.dirname(SECURITY_LOG_FILE), { recursive: true });
  await fs.appendFile(SECURITY_LOG_FILE, `${line}\n`, {
    encoding: 'utf8',
    mode: 0o600
  });
}

async function logLoginFailure(req) {
  const username = logSafe(req.body?.username, 80);
  const ip = logSafe(req.ip, 80);
  const route = '/api/v1/auth/login';

  /**
   * The Fail2Ban filter in the documentation matches this exact structure:
   *   AUTH_FAILURE ip=<HOST> route=/api/v1/auth/login
   */
  const line = `${new Date().toISOString()} AUTH_FAILURE ip=${ip} route=${route} method=POST username=${username}`;

  try {
    await appendSecurityLog(line);
  } catch (error) {
    /**
     * Do not expose logging failures to the attacker. Operational monitoring
     * should alert on this server-side error.
     */
    console.error('Unable to write security log:', error.message);
  }
}

function constantTimeStringEquals(left, right) {
  return crypto.timingSafeEqual(sha256Buffer(left), sha256Buffer(right));
}

async function validateLogin(username, password) {
  /**
   * Demo-only credential check so the assignment can run end to end.
   *
   * Real production code should verify a per-user password hash from a database
   * with a password hashing algorithm such as Argon2id or bcrypt, then issue a
   * short-lived session or token.
   */
  const demoUsername = process.env.DEMO_USERNAME;
  const demoPassword = process.env.DEMO_PASSWORD;

  if (!demoUsername || !demoPassword) {
    return false;
  }

  return (
    constantTimeStringEquals(username || '', demoUsername) &&
    constantTimeStringEquals(password || '', demoPassword)
  );
}

app.get('/health', (req, res) => {
  res.status(200).json({
    status: 'ok',
    environment: NODE_ENV
  });
});

app.post('/api/v1/auth/login', async (req, res) => {
  const { username, password } = req.body || {};

  if (await validateLogin(username, password)) {
    res.status(200).json({
      message: 'Login accepted. Replace demo authentication with real session or token issuance.'
    });
    return;
  }

  await logLoginFailure(req);

  res.status(401).json({
    error: 'Invalid username or password'
  });
});

const secureRouter = express.Router();

/**
 * Every route mounted below this point requires a valid X-API-Key header.
 */
secureRouter.use(requireApiKey);

secureRouter.get('/status', (req, res) => {
  res.status(200).json({
    message: 'Protected API route reached successfully.'
  });
});

secureRouter.put('/profile', (req, res) => {
  res.status(200).json({
    message: 'Protected profile update accepted.',
    received: req.body
  });
});

app.use('/api/v1/secure', secureRouter);

app.use((req, res) => {
  res.status(404).json({
    error: 'Not Found'
  });
});

app.use((error, req, res, next) => {
  if (res.headersSent) {
    next(error);
    return;
  }

  const statusCode = error.statusCode || error.status || 500;

  res.status(statusCode).json({
    error: statusCode === 500 ? 'Internal Server Error' : error.message
  });
});

app.listen(PORT, () => {
  console.log(`Security-hardened API listening on port ${PORT}`);
});

# Week 4: Advanced Threat Detection & Web Security Enhancements

## 1. Overview & Prerequisites

This submission combines system-level intrusion monitoring with application-level API hardening for a Node.js/Express backend.

Install the required Node.js packages:

```bash
npm init -y
npm install express express-rate-limit cors helmet dotenv
```

Recommended runtime environment variables:

```bash
export NODE_ENV=production
export PORT=3000
export API_KEYS="replace-with-a-long-random-api-key-at-least-32-chars"
export TRUSTED_ORIGINS="https://trustedapp.com"
export SECURITY_LOG_FILE="/var/log/myapp/auth.log"
export TRUST_PROXY=1
```

For local testing, copy `.env.example` to `.env` and update the secret values.

Notes:

- `API_KEYS` is comma-separated so teams can rotate keys without downtime.
- `TRUST_PROXY=1` should only be used when Express is behind a trusted reverse proxy such as Nginx, Apache, Cloudflare, or a load balancer.
- The demo login route supports optional `DEMO_USERNAME` and `DEMO_PASSWORD` environment variables only to make the sample runnable. Production login should use database-backed password hashes and proper session or token issuance.

## 2. Task 1: System-Level Monitoring Setup

### Install Fail2Ban on Ubuntu/Debian

```bash
sudo apt update
sudo apt install -y fail2ban
sudo systemctl enable --now fail2ban
```

Create the application log directory used by the Express server:

```bash
sudo mkdir -p /var/log/myapp
sudo chown "$USER":"$USER" /var/log/myapp
sudo chmod 750 /var/log/myapp
```

If the Node.js process runs as a dedicated service user, replace `$USER:$USER` with that service user and group.

### `/etc/fail2ban/filter.d/express-auth.conf`

Fail2Ban needs a custom filter for the Express login failure log line.

```ini
[Definition]
failregex = ^.*AUTH_FAILURE ip=<HOST> route=/api/v1/auth/login .*$
ignoreregex =
```

### `/etc/fail2ban/jail.local`

This configuration monitors both SSH and the custom Express login route. It bans an IP for 10 minutes after 5 failures within 5 minutes.

```ini
[DEFAULT]
bantime = 10m
findtime = 5m
maxretry = 5
ignoreip = 127.0.0.1/8 ::1
banaction = iptables-multiport

[sshd]
enabled = true
port = ssh
filter = sshd
logpath = /var/log/auth.log
backend = auto

[express-auth]
enabled = true
port = http,https
filter = express-auth
logpath = /var/log/myapp/auth.log
backend = auto
bantime = 10m
findtime = 5m
maxretry = 5
```

Validate and restart Fail2Ban:

```bash
sudo fail2ban-client -d
sudo systemctl restart fail2ban
sudo fail2ban-client status
sudo fail2ban-client status sshd
sudo fail2ban-client status express-auth
```

## 3. Task 2 & 3: Secured Code Implementation

Save this file as `server.js`.

```js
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

if (process.env.TRUST_PROXY) {
  const proxyValue = Number.isNaN(Number(process.env.TRUST_PROXY))
    ? process.env.TRUST_PROXY
    : Number(process.env.TRUST_PROXY);
  app.set('trust proxy', proxyValue);
}

const trustedOrigins = parseCsv(process.env.TRUSTED_ORIGINS || 'https://trustedapp.com');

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

  const line = `${new Date().toISOString()} AUTH_FAILURE ip=${ip} route=${route} method=POST username=${username}`;

  try {
    await appendSecurityLog(line);
  } catch (error) {
    console.error('Unable to write security log:', error.message);
  }
}

function constantTimeStringEquals(left, right) {
  return crypto.timingSafeEqual(sha256Buffer(left), sha256Buffer(right));
}

async function validateLogin(username, password) {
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
```

## 4. Verification Guide

Start the server locally:

```bash
export API_KEYS="intern-demo-key-change-this-value"
export TRUSTED_ORIGINS="https://trustedapp.com"
export SECURITY_LOG_FILE="./logs/auth.log"
node server.js
```

On Windows PowerShell:

```powershell
$env:API_KEYS="intern-demo-key-change-this-value"
$env:TRUSTED_ORIGINS="https://trustedapp.com"
$env:SECURITY_LOG_FILE="./logs/auth.log"
node server.js
```

### Verify Helmet security headers

```bash
curl -i http://localhost:3000/health
```

Expected headers include:

- `Content-Security-Policy` with `script-src 'self' https://cdn.jsdelivr.net`
- `Strict-Transport-Security: max-age=31536000; includeSubDomains`
- `X-Content-Type-Options: nosniff`

### Verify trusted CORS origin

```bash
curl -i \
  -H "Origin: https://trustedapp.com" \
  http://localhost:3000/health
```

Expected result:

```text
Access-Control-Allow-Origin: https://trustedapp.com
```

### Verify blocked CORS origin

```bash
curl -i \
  -H "Origin: https://evil.example" \
  http://localhost:3000/health
```

Expected result:

```text
HTTP/1.1 403 Forbidden
```

### Verify API key protection

Missing key:

```bash
curl -i http://localhost:3000/api/v1/secure/status
```

Expected result:

```text
HTTP/1.1 401 Unauthorized
```

Valid key:

```bash
curl -i \
  -H "X-API-Key: intern-demo-key-change-this-value" \
  http://localhost:3000/api/v1/secure/status
```

Expected result:

```text
HTTP/1.1 200 OK
```

### Verify login rate limiting

Run six failed login attempts. The first five should return `401`; the sixth should return `429`.

```bash
for i in 1 2 3 4 5 6; do
  curl -s -o /dev/null -w "Attempt $i: HTTP %{http_code}\n" \
    -H "Content-Type: application/json" \
    -d '{"username":"alice","password":"wrong"}' \
    http://localhost:3000/api/v1/auth/login
done
```

PowerShell alternative:

```powershell
$body = '{"username":"alice","password":"wrong"}'
for ($i = 1; $i -le 6; $i++) {
  try {
    $response = Invoke-WebRequest `
      -Uri "http://localhost:3000/api/v1/auth/login" `
      -Method Post `
      -Body $body `
      -ContentType "application/json"
    "Attempt ${i}: HTTP $($response.StatusCode)"
  } catch {
    "Attempt ${i}: HTTP $([int]$_.Exception.Response.StatusCode)"
  }
}
```

### Verify Fail2Ban log format

```bash
tail -n 5 ./logs/auth.log
```

Expected log format:

```text
2026-05-24T00:00:00.000Z AUTH_FAILURE ip=::1 route=/api/v1/auth/login method=POST username=alice
```

On the Ubuntu/Debian server, Fail2Ban reads the same format from `/var/log/myapp/auth.log`.

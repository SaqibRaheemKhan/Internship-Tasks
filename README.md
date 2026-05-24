# Week 4 Security Hardening Assignment

This project is a Node.js/Express implementation for a cybersecurity internship task on advanced threat detection and web security enhancements.

It includes:

- Fail2Ban configuration for SSH and a custom Express login route.
- API-wide and login-specific rate limiting.
- Strict CORS configuration for trusted browser origins.
- `X-API-Key` authentication middleware for protected routes.
- Helmet security headers with Content Security Policy and HSTS.
- Fail2Ban-compatible login failure logging.

## Project Location

```text
C:\Users\Haris Raheem Khan\Documents\Internship Tasks
```

## Files

```text
server.js                     Express API with all security controls
WEEK4_SECURITY_ASSIGNMENT.md  Full submission documentation
README.md                     Project overview and setup guide
package.json                  Node.js package metadata and scripts
package-lock.json             Locked npm dependency versions
.env.example                  Example environment variables
.gitignore                    Files excluded from Git
scripts/upload-to-github.js   Optional GitHub API upload helper
```

## Requirements

- Node.js 18 or newer
- npm
- Ubuntu/Debian server for the Fail2Ban portion

Install dependencies:

```bash
npm install
```

## Environment Setup

Copy the example environment file:

```bash
cp .env.example .env
```

For PowerShell:

```powershell
Copy-Item .env.example .env
```

Update `.env` with secure values:

```env
NODE_ENV=development
PORT=3000
API_KEYS=replace-with-a-long-random-api-key-at-least-32-chars
TRUSTED_ORIGINS=https://trustedapp.com
SECURITY_LOG_FILE=./logs/auth.log
```

In production, use a long random API key and store it in a secure environment variable or secret manager.

## Run the Server

```bash
npm start
```

The server listens on:

```text
http://localhost:3000
```

## Available Endpoints

### Health Check

```http
GET /health
```

Returns server status and includes security headers.

### Login Route

```http
POST /api/v1/auth/login
```

Security behavior:

- Limited to 5 requests per 15 minutes per IP.
- Failed logins are written to `SECURITY_LOG_FILE`.
- Log format is compatible with the provided Fail2Ban filter.

### Protected Status Route

```http
GET /api/v1/secure/status
```

Requires:

```http
X-API-Key: your-api-key
```

### Protected Profile Route

```http
PUT /api/v1/secure/profile
```

Requires:

```http
X-API-Key: your-api-key
```

## Security Controls Implemented

### Rate Limiting

- `/api/*`: 100 requests per 15 minutes per IP.
- `/api/v1/auth/login`: 5 requests per 15 minutes per IP.

### CORS

Only trusted origins are allowed. The default trusted origin is:

```text
https://trustedapp.com
```

Allowed HTTP methods:

```text
GET, POST, PUT, DELETE
```

### API Key Authentication

Protected routes require the `X-API-Key` header.

The server hashes configured API keys and uses timing-safe comparison to reduce timing attack risk.

### Helmet Security Headers

Helmet is configured with:

- Content Security Policy allowing scripts from `'self'` and `https://cdn.jsdelivr.net`.
- HTTP Strict Transport Security with `max-age=31536000` and `includeSubDomains`.
- Additional defensive browser headers.

### Fail2Ban Monitoring

The Express server logs failed login attempts in this format:

```text
2026-05-24T00:00:00.000Z AUTH_FAILURE ip=127.0.0.1 route=/api/v1/auth/login method=POST username=alice
```

The full Fail2Ban setup is documented in:

```text
WEEK4_SECURITY_ASSIGNMENT.md
```

## Verification

Run a syntax check:

```bash
npm run check
```

Check security headers:

```bash
curl -i http://localhost:3000/health
```

Test a protected route without an API key:

```bash
curl -i http://localhost:3000/api/v1/secure/status
```

Expected result:

```text
HTTP/1.1 401 Unauthorized
```

Test a protected route with an API key:

```bash
curl -i \
  -H "X-API-Key: replace-with-a-long-random-api-key-at-least-32-chars" \
  http://localhost:3000/api/v1/secure/status
```

Expected result:

```text
HTTP/1.1 200 OK
```

Test login rate limiting:

```bash
for i in 1 2 3 4 5 6; do
  curl -s -o /dev/null -w "Attempt $i: HTTP %{http_code}\n" \
    -H "Content-Type: application/json" \
    -d '{"username":"alice","password":"wrong"}' \
    http://localhost:3000/api/v1/auth/login
done
```

Expected result:

- Attempts 1 through 5 return `401`.
- Attempt 6 returns `429`.

## Submission Notes

The main assignment write-up is in `WEEK4_SECURITY_ASSIGNMENT.md`. It contains:

- Overview and prerequisites.
- Exact Fail2Ban configuration contents.
- Ubuntu/Debian installation and restart commands.
- Complete Express implementation.
- Verification commands for rate limiting, CORS, API keys, security headers, and Fail2Ban logs.

## Upload to GitHub

This project includes an upload helper because Git is not available in the current PowerShell environment.

Create a fine-grained GitHub personal access token with:

- `Contents: Read and write`
- `Metadata: Read`
- `Administration: Read and write`, only if the script needs to create a new repository

Then run:

```powershell
$env:GITHUB_TOKEN="your-token-here"
$env:GITHUB_REPO="week4-security-hardening"
$env:GITHUB_PRIVATE="false"
npm run upload:github
```

Optional variables:

```powershell
$env:GITHUB_OWNER="your-github-username"
$env:GITHUB_BRANCH="main"
```

Never commit `.env` files or GitHub tokens to the repository.

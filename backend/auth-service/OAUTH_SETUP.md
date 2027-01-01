# CloudPilot OAuth & Secret Configuration Guide

Local password login works without OAuth provider credentials. Social OAuth login (Google, GitHub, Microsoft) requires OAuth client credentials configured in your environment.

## 1. Required Cryptographic Secrets

CloudPilot fails fast if required secrets are missing or use insecure defaults:

```powershell
# Generate a strong JWT_SECRET (share identically between auth-service and cloud-service)
python -c "import secrets; print(secrets.token_urlsafe(48))"

# Generate a 32-byte URL-safe base64 FERNET_KEY for cloud-service credential encryption
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Never commit `.env` files or default secrets. `docker-compose.yml` rejects startup unless `JWT_SECRET` and `FERNET_KEY` are explicitly provisioned.

### Legacy Credential Migration Note (Cloud Service)
`decrypt_credential()` fails closed on invalid Fernet tokens or key mismatches (`CredentialDecryptionError` -> `AWSValidationError` `CREDENTIAL_DECRYPTION_FAILED`). If upgrading from early development data containing unencrypted `role_arn` or `external_id` rows, encrypt them in PostgreSQL using your active `FERNET_KEY` before starting discovery or sync workers.

---

## 2. Redirect Allowlist & Token Exchange Security

- OAuth login and account-linking callbacks redirect ONLY to origins listed in `ALLOWED_REDIRECT_ORIGINS` (plus `API_BASE_URL` and `FRONTEND_SUCCESS_URL`). External/arbitrary `redirect_uri` values are rejected with `400 Bad Request`.
- Callback redirects never expose JWT access tokens in query parameters (`?token=...`). Instead, CloudPilot appends a short-lived single-use `?code=<exchange_code>&provider=<provider>` (120s TTL) which clients exchange via:

```http
POST /api/v1/auth/oauth/exchange
Content-Type: application/json

{ "code": "<exchange_code>" }
```

---

## 3. OAuth Providers & Authenticated Account Linking

- **CSRF State & PKCE**: Every login/linking flow generates a cryptographically random 32-byte `state` (hashed at rest with SHA-256, single-use consumed atomically) and RFC 7636 `S256` PKCE verifier.
- **Account Takeover Prevention**: Social login (`/{provider}/login`) requires a verified email from the provider and refuses to silently link to an existing local account by email match (`409 Conflict`).
- **Authenticated Account Linking**: Signed-in users must initiate explicit linking via `GET /api/v1/auth/{provider}/link` with a valid Bearer JWT. Each `(provider, provider_id)` can bind to at most one CloudPilot account.

### Google
Authorized redirect URI: `http://localhost:8000/api/v1/auth/google/callback`
```env
GOOGLE_CLIENT_ID=your_google_client_id
GOOGLE_CLIENT_SECRET=your_google_client_secret
GOOGLE_REDIRECT_URI=http://localhost:8000/api/v1/auth/google/callback
```

### GitHub
Authorization callback URL: `http://localhost:8000/api/v1/auth/github/callback`
```env
GITHUB_CLIENT_ID=your_github_client_id
GITHUB_CLIENT_SECRET=your_github_client_secret
GITHUB_REDIRECT_URI=http://localhost:8000/api/v1/auth/github/callback
```

### Microsoft Entra ID
Redirect URI: `http://localhost:8000/api/v1/auth/microsoft/callback`
```env
MICROSOFT_CLIENT_ID=your_microsoft_client_id
MICROSOFT_CLIENT_SECRET=your_microsoft_client_secret
MICROSOFT_REDIRECT_URI=http://localhost:8000/api/v1/auth/microsoft/callback
MICROSOFT_TENANT=common
```

---

## 4. Development Mock OAuth Sandbox (Disabled by Default)

Mock OAuth is **disabled by default** (`ENABLE_MOCK_OAUTH=false`) and is **blocked outside `development`** (`staging` and `production` reject it even if `ENABLE_MOCK_OAUTH=true`).

To enable the local sandbox strictly for development testing, set BOTH variables in `backend/auth-service/.env`:

```env
ENVIRONMENT=development
ENABLE_MOCK_OAUTH=true
```

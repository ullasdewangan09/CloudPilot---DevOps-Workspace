import datetime
from jose import jwt
import pytest
from app.core.config import JWT_SECRET, JWT_ALGORITHM
from app.models.user import User


# ==============================================================================
# 1. USER REGISTRATION TESTS
# ==============================================================================

def test_register_user_success(client, db):
    """Verify standard user registration succeeds and persists user with hashed password."""
    payload = {
        "email": "newuser@example.com",
        "username": "newuser",
        "password": "Password123!"
    }
    response = client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["message"] == "User created successfully"
    assert "user_id" in data

    # Verify directly in test database
    user = db.query(User).filter(User.email == "newuser@example.com").first()
    assert user is not None
    assert user.username == "newuser"
    assert user.password_hash != "Password123!"
    assert user.password_hash.startswith("$2b$")


def test_register_duplicate_email_rejected(client, test_user):
    """Verify registering an existing email returns 400 Bad Request."""
    payload = {
        "email": test_user.email,
        "username": "distinct_user",
        "password": "Password123!"
    }
    response = client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == 400
    assert "already exists" in response.json()["detail"].lower()


def test_register_duplicate_username_rejected(client, test_user):
    """Verify registering an existing username returns 400 Bad Request."""
    payload = {
        "email": "different_email@example.com",
        "username": test_user.username,
        "password": "Password123!"
    }
    response = client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == 400
    assert "already exists" in response.json()["detail"].lower()


def test_register_missing_required_fields(client):
    """Verify missing username, email, or password triggers 422 Unprocessable Entity."""
    response = client.post("/api/v1/auth/register", json={"email": "incomplete@example.com"})
    assert response.status_code == 422


# ==============================================================================
# 2. PASSWORD SECURITY & LOGIN TESTS
# ==============================================================================

def test_password_hashing_stored_securely(test_user, db):
    """Verify passwords are never stored in plaintext and use bcrypt hashing format."""
    user = db.query(User).filter(User.id == test_user.id).first()
    assert user.password_hash != "SecurePassword123!"
    assert user.password_hash.startswith("$2b$") or user.password_hash.startswith("$2a$")
    assert len(user.password_hash) >= 50


def test_login_success(client, test_user):
    """Verify user can authenticate with valid credentials and receive access token."""
    login_data = {
        "email": test_user.email,
        "password": "SecurePassword123!"
    }
    response = client.post("/api/v1/auth/login", json=login_data)
    assert response.status_code == 200, response.text
    data = response.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"


def test_login_wrong_password_rejected(client, test_user):
    """Verify login with incorrect password returns 401 Unauthorized."""
    login_data = {
        "email": test_user.email,
        "password": "WrongPassword999!"
    }
    response = client.post("/api/v1/auth/login", json=login_data)
    assert response.status_code == 401
    assert "invalid credentials" in response.json()["detail"].lower()


def test_login_nonexistent_user_rejected(client):
    """Verify login with non-existent user returns 401 Unauthorized."""
    login_data = {
        "email": "ghost_user@example.com",
        "password": "AnyPassword123!"
    }
    response = client.post("/api/v1/auth/login", json=login_data)
    assert response.status_code == 401


# ==============================================================================
# 3. JWT & SESSION AUTHORIZATION TESTS
# ==============================================================================

def test_jwt_token_claims_and_structure(test_user, test_user_token):
    """Verify generated JWT contains expected payload claims: sub, role, exp."""
    decoded = jwt.decode(test_user_token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    assert decoded["sub"] == test_user.email
    assert decoded["role"] == test_user.role
    assert "exp" in decoded
    # Expiration is in the future
    assert decoded["exp"] > datetime.datetime.now(datetime.timezone.utc).timestamp()


def test_me_endpoint_with_valid_token(client, auth_headers, test_user):
    """Verify /api/v1/auth/me returns current user profile with valid Bearer token."""
    response = client.get("/api/v1/auth/me", headers=auth_headers)
    assert response.status_code == 200, response.text
    profile = response.json()
    assert profile["id"] == test_user.id
    assert profile["email"] == test_user.email
    assert profile["username"] == test_user.username
    assert "password_hash" not in profile


def test_me_endpoint_expired_token_rejected(client):
    """Verify expired JWT tokens are rejected with 401 Unauthorized."""
    past_time = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
    expired_payload = {
        "sub": "expired_user@example.com",
        "exp": int(past_time.timestamp())
    }
    expired_token = jwt.encode(expired_payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    headers = {"Authorization": f"Bearer {expired_token}"}
    response = client.get("/api/v1/auth/me", headers=headers)
    assert response.status_code == 401


def test_me_endpoint_malformed_token_rejected(client):
    """Verify malformed/garbage JWT strings are rejected with 401 Unauthorized."""
    headers = {"Authorization": "Bearer not.a.valid.jwt.token"}
    response = client.get("/api/v1/auth/me", headers=headers)
    assert response.status_code == 401


def test_me_endpoint_missing_token_rejected(client):
    """Verify calling protected endpoints without Authorization header returns 401."""
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 401


# ==============================================================================
# 4. OAUTH & SANDBOX TESTS
# ==============================================================================

def test_oauth_providers_status(client):
    """Verify GET /api/v1/auth/providers returns configuration status without leaking secrets."""
    response = client.get("/api/v1/auth/providers")
    assert response.status_code == 200
    providers = response.json()
    assert "google" in providers
    assert "github" in providers
    assert "microsoft" in providers
    assert providers["microsoft"]["mock_enabled"] is False


def test_mock_oauth_disabled_by_default_and_rejected_outside_dev(client, monkeypatch):
    """Verify mock OAuth is disabled by default and blocked in staging/production even if flag is set."""
    from app.core import config as auth_config
    from app.services import social_oauth_service

    monkeypatch.setitem(social_oauth_service.PROVIDER_CONFIG["microsoft"], "client_id", None)
    monkeypatch.setitem(social_oauth_service.PROVIDER_CONFIG["microsoft"], "client_secret", None)
    monkeypatch.setitem(social_oauth_service.PROVIDER_CONFIG["google"], "client_id", None)
    monkeypatch.setitem(social_oauth_service.PROVIDER_CONFIG["google"], "client_secret", None)

    # 1. Default state (ENABLE_MOCK_OAUTH=false): login returns 503 and mock portal returns 403
    r_login = client.get("/api/v1/auth/microsoft/login", headers={"accept": "application/json"})
    assert r_login.status_code == 503

    r_mock = client.get("/api/v1/auth/mock/login?provider=microsoft")
    assert r_mock.status_code == 403

    # 2. Rejected in staging/production even if ENABLE_MOCK_OAUTH=True
    for bad_env in ("staging", "production"):
        monkeypatch.setattr(auth_config, "ENVIRONMENT", bad_env)
        monkeypatch.setattr(auth_config, "ENABLE_MOCK_OAUTH", True)
        assert auth_config.is_mock_oauth_enabled() is False
        assert client.get("/api/v1/auth/mock/login?provider=microsoft").status_code == 403
        assert client.get("/api/v1/auth/google/login", headers={"accept": "application/json"}).status_code == 503


def test_mock_oauth_explicitly_enabled_in_development_and_exchanges_code(client, db, monkeypatch):
    """Verify dev-only mock OAuth works with CSRF state & one-time exchange code (zero JWT in URL)."""
    from urllib.parse import urlparse, parse_qs
    from app.core import config as auth_config

    monkeypatch.setattr(auth_config, "ENVIRONMENT", "development")
    monkeypatch.setattr(auth_config, "ENABLE_MOCK_OAUTH", True)

    # 1. Login returns sandbox URL with valid server-issued state
    resp = client.get("/api/v1/auth/microsoft/login", headers={"accept": "application/json"})
    assert resp.status_code == 200
    mock_url = resp.json()["url"]
    assert "/api/v1/auth/mock/login" in mock_url
    state = parse_qs(urlparse(mock_url).query)["state"][0]

    # 2. Sandbox HTML renders cleanly
    page = client.get(mock_url)
    assert page.status_code == 200
    assert "Simulated Microsoft Authentication" in page.text

    # 3. Callback consumes state and redirects with single-use ?code=... (NEVER ?token=...)
    callback_url = (
        f"/api/v1/auth/microsoft/callback"
        f"?code=mock_code_xyz&state={state}"
        f"&email=mock_oauth_dev@example.com&username=MockOAuthDev"
    )
    cb_resp = client.get(callback_url, follow_redirects=False)
    assert cb_resp.status_code in (302, 307)
    loc = cb_resp.headers["location"]
    assert "token=" not in loc
    exchange_code = parse_qs(urlparse(loc).query)["code"][0]

    # 4. Exchange POST yields JWT; replay fails
    ex1 = client.post("/api/v1/auth/oauth/exchange", json={"code": exchange_code})
    assert ex1.status_code == 200
    assert "access_token" in ex1.json()

    ex2 = client.post("/api/v1/auth/oauth/exchange", json={"code": exchange_code})
    assert ex2.status_code == 400

    # Verify social user + social link created in test DB
    user = db.query(User).filter(User.email == "mock_oauth_dev@example.com").first()
    assert user is not None
    assert user.provider == "microsoft"


# ==============================================================================
# 5. PHASE 3D.2A OAUTH STATE, PKCE, ACCOUNT LINKING & SECRET HARDENING TESTS
# ==============================================================================

def test_oauth_state_missing_invalid_expired_and_replay_rejected(client, db, monkeypatch):
    """Verify missing, invalid, expired, and replayed OAuth state parameters are all rejected."""
    from urllib.parse import urlparse, parse_qs
    from app.core import config as auth_config
    from app.models.user import OAuthFlowState
    from app.services import social_oauth_service
    from app.services.social_oauth_service import hash_secret_token

    monkeypatch.setattr(auth_config, "ENVIRONMENT", "development")
    monkeypatch.setattr(auth_config, "ENABLE_MOCK_OAUTH", True)
    monkeypatch.setitem(social_oauth_service.PROVIDER_CONFIG["google"], "client_id", None)
    monkeypatch.setitem(social_oauth_service.PROVIDER_CONFIG["google"], "client_secret", None)

    # 1. Missing state
    r_missing = client.get("/api/v1/auth/google/callback?code=abc&email=a@example.com", follow_redirects=False)
    assert r_missing.status_code == 400

    # 2. Invalid/forged state
    r_invalid = client.get("/api/v1/auth/google/callback?code=abc&state=forged_state&email=a@example.com", follow_redirects=False)
    assert r_invalid.status_code == 400

    # 3. Expired state
    resp_exp = client.get("/api/v1/auth/google/login", headers={"accept": "application/json"})
    exp_state = parse_qs(urlparse(resp_exp.json()["url"]).query)["state"][0]
    row = db.query(OAuthFlowState).filter(OAuthFlowState.state_hash == hash_secret_token(exp_state)).first()
    row.expires_at = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    db.commit()

    r_exp = client.get(f"/api/v1/auth/google/callback?code=abc&state={exp_state}&email=exp@example.com", follow_redirects=False)
    assert r_exp.status_code == 400
    assert "expired" in r_exp.json()["detail"].lower()

    # 4. State replay prevention
    resp_ok = client.get("/api/v1/auth/google/login", headers={"accept": "application/json"})
    ok_state = parse_qs(urlparse(resp_ok.json()["url"]).query)["state"][0]
    r1 = client.get(f"/api/v1/auth/google/callback?code=c1&state={ok_state}&email=replay@example.com", follow_redirects=False)
    assert r1.status_code in (302, 307)

    r2 = client.get(f"/api/v1/auth/google/callback?code=c1&state={ok_state}&email=replay@example.com", follow_redirects=False)
    assert r2.status_code == 400
    assert "consumed" in r2.json()["detail"].lower()


def test_real_oauth_pkce_s256_and_verifier_propagation(client, db, monkeypatch):
    """Verify Google/Microsoft OAuth sends S256 PKCE code_challenge and passes code_verifier during callback."""
    from unittest.mock import AsyncMock, patch
    from urllib.parse import urlparse, parse_qs
    from app.services import social_oauth_service

    monkeypatch.setattr(social_oauth_service, "GOOGLE_CLIENT_ID", "real-client-id")
    monkeypatch.setattr(social_oauth_service, "GOOGLE_CLIENT_SECRET", "real-client-secret")
    monkeypatch.setitem(social_oauth_service.PROVIDER_CONFIG["google"], "client_id", "real-client-id")
    monkeypatch.setitem(social_oauth_service.PROVIDER_CONFIG["google"], "client_secret", "real-client-secret")

    login_resp = client.get("/api/v1/auth/google/login", headers={"accept": "application/json"})
    assert login_resp.status_code == 200
    auth_url = login_resp.json()["url"]
    assert "https://accounts.google.com/o/oauth2/v2/auth" in auth_url
    q = parse_qs(urlparse(auth_url).query)
    assert q["code_challenge_method"][0] == "S256"
    assert len(q["code_challenge"][0]) >= 40
    state = q["state"][0]

    captured_verifier = {}

    async def fake_fetch_google(code: str, code_verifier: str = None):
        captured_verifier["val"] = code_verifier
        return {
            "provider_id": "google-sub-999",
            "email": "pkce_user@example.com",
            "email_verified": True,
            "username": "PKCEUser",
            "avatar_url": None,
        }

    with patch("app.api.auth.fetch_google_profile", new=AsyncMock(side_effect=fake_fetch_google)):
        cb = client.get(f"/api/v1/auth/google/callback?code=auth-code-123&state={state}", follow_redirects=False)
        assert cb.status_code in (302, 307)
        assert captured_verifier.get("val")
        assert len(captured_verifier["val"]) >= 43


def test_account_takeover_prevented_and_authenticated_linking_enforced(
    client, db, test_user, auth_headers, second_user, second_auth_headers, monkeypatch
):
    """
    Verify:
    1. Unauthenticated social login matching an existing local email returns 409 Conflict (blocks takeover).
    2. Authenticated linking via /{provider}/link binds social identity to test_user cleanly.
    3. Duplicate linking of the same social identity to second_user is blocked with 409 Conflict.
    """
    from unittest.mock import AsyncMock, patch
    from urllib.parse import urlparse, parse_qs
    from app.core import config as auth_config
    from app.services import social_oauth_service

    monkeypatch.setattr(auth_config, "ENVIRONMENT", "development")
    monkeypatch.setattr(auth_config, "ENABLE_MOCK_OAUTH", True)
    monkeypatch.setitem(social_oauth_service.PROVIDER_CONFIG["github"], "client_id", None)
    monkeypatch.setitem(social_oauth_service.PROVIDER_CONFIG["github"], "client_secret", None)

    # 1. Account takeover attempt: attacker logs in via mock OAuth using test_user's local email
    resp_atk = client.get("/api/v1/auth/github/login", headers={"accept": "application/json"})
    atk_state = parse_qs(urlparse(resp_atk.json()["url"]).query)["state"][0]

    cb_atk = client.get(
        f"/api/v1/auth/github/callback?code=evil&state={atk_state}&email={test_user.email}",
        follow_redirects=False,
    )
    assert cb_atk.status_code == 409
    db.refresh(test_user)
    assert test_user.provider == "local"
    assert test_user.provider_id is None

    # 2. Legitimate authenticated linking by test_user
    link_init = client.get("/api/v1/auth/github/link", headers=auth_headers)
    assert link_init.status_code == 200
    link_state = parse_qs(urlparse(link_init.json()["url"]).query)["state"][0]

    cb_link = client.get(
        f"/api/v1/auth/github/callback?code=good&state={link_state}&email={test_user.email}",
        follow_redirects=False,
    )
    assert cb_link.status_code in (302, 307)

    links_resp = client.get("/api/v1/auth/social-links", headers=auth_headers)
    assert links_resp.status_code == 200
    assert len(links_resp.json()) == 1
    assert links_resp.json()[0]["provider"] == "github"

    # Subsequent social login with that linked GitHub identity now succeeds for test_user!
    resp_login = client.get("/api/v1/auth/github/login", headers={"accept": "application/json"})
    ok_state = parse_qs(urlparse(resp_login.json()["url"]).query)["state"][0]
    cb_ok = client.get(
        f"/api/v1/auth/github/callback?code=ok&state={ok_state}&email={test_user.email}",
        follow_redirects=False,
    )
    assert cb_ok.status_code in (302, 307)
    ex_code = parse_qs(urlparse(cb_ok.headers["location"]).query)["code"][0]
    ex_res = client.post("/api/v1/auth/oauth/exchange", json={"code": ex_code})
    assert ex_res.status_code == 200

    # 3. Prevent duplicate social identity linking onto second_user
    link_init_2 = client.get("/api/v1/auth/github/link", headers=second_auth_headers)
    link_state_2 = parse_qs(urlparse(link_init_2.json()["url"]).query)["state"][0]
    cb_dup = client.get(
        f"/api/v1/auth/github/callback?code=dup&state={link_state_2}&email={test_user.email}",
        follow_redirects=False,
    )
    assert cb_dup.status_code == 409

    # 4. Reject unverified social email during non-mock login
    from app.services import social_oauth_service
    monkeypatch.setattr(social_oauth_service, "GOOGLE_CLIENT_ID", "id")
    monkeypatch.setattr(social_oauth_service, "GOOGLE_CLIENT_SECRET", "sec")
    monkeypatch.setitem(social_oauth_service.PROVIDER_CONFIG["google"], "client_id", "id")
    monkeypatch.setitem(social_oauth_service.PROVIDER_CONFIG["google"], "client_secret", "sec")

    unver_init = client.get("/api/v1/auth/google/login", headers={"accept": "application/json"})
    unver_state = parse_qs(urlparse(unver_init.json()["url"]).query)["state"][0]
    with patch(
        "app.api.auth.fetch_google_profile",
        new=AsyncMock(return_value={
            "provider_id": "g-unver",
            "email": "unverified@example.com",
            "email_verified": False,
            "username": "Unver",
        }),
    ):
        r_unver = client.get(f"/api/v1/auth/google/callback?code=c&state={unver_state}", follow_redirects=False)
        assert r_unver.status_code == 400


def test_malicious_redirect_rejected_and_missing_jwt_secret_fails_fast(client, monkeypatch):
    """Verify open redirects/XSS schemes fail with 400 and missing JWT_SECRET raises RuntimeError."""
    from app.core import config as auth_config

    monkeypatch.setattr(auth_config, "ENVIRONMENT", "development")
    monkeypatch.setattr(auth_config, "ENABLE_MOCK_OAUTH", True)

    for bad_uri in (
        "https://evil.attacker.com/steal",
        "javascript:alert(1)",
        "http://user:pass@localhost:8000/docs",
    ):
        r1 = client.get(
            f"/api/v1/auth/microsoft/login?redirect_uri={bad_uri}",
            headers={"accept": "application/json"},
        )
        assert r1.status_code == 400

        r2 = client.get(f"/api/v1/auth/mock/login?provider=microsoft&redirect_uri={bad_uri}")
        assert r2.status_code == 400

    with monkeypatch.context() as m:
        m.delenv("JWT_SECRET", raising=False)
        with pytest.raises(RuntimeError, match="JWT_SECRET"):
            auth_config._required_env("JWT_SECRET")

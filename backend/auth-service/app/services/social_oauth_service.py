import base64
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

import httpx
from fastapi import HTTPException, status
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import (
    GITHUB_CLIENT_ID,
    GITHUB_CLIENT_SECRET,
    GITHUB_REDIRECT_URI,
    GOOGLE_CLIENT_ID,
    GOOGLE_CLIENT_SECRET,
    GOOGLE_REDIRECT_URI,
    MICROSOFT_CLIENT_ID,
    MICROSOFT_CLIENT_SECRET,
    MICROSOFT_REDIRECT_URI,
    MICROSOFT_TENANT,
    OAUTH_EXCHANGE_CODE_EXPIRE_SECONDS,
    OAUTH_STATE_EXPIRE_SECONDS,
    is_mock_oauth_enabled,
    validate_redirect_url,
    with_query_params,
)
from app.models.user import OAuthExchangeCode, OAuthFlowState

PROVIDER_CONFIG = {
    "google": {
        "client_id": GOOGLE_CLIENT_ID,
        "client_secret": GOOGLE_CLIENT_SECRET,
        "redirect_uri": GOOGLE_REDIRECT_URI,
        "login_url": "/api/v1/auth/google/login",
    },
    "github": {
        "client_id": GITHUB_CLIENT_ID,
        "client_secret": GITHUB_CLIENT_SECRET,
        "redirect_uri": GITHUB_REDIRECT_URI,
        "login_url": "/api/v1/auth/github/login",
    },
    "microsoft": {
        "client_id": MICROSOFT_CLIENT_ID,
        "client_secret": MICROSOFT_CLIENT_SECRET,
        "redirect_uri": MICROSOFT_REDIRECT_URI,
        "login_url": "/api/v1/auth/microsoft/login",
    },
}


def provider_status() -> dict:
    mock_enabled = is_mock_oauth_enabled()
    status_map = {}
    for name, config in PROVIDER_CONFIG.items():
        status_map[name] = {
            "configured": bool(config["client_id"] and config["client_secret"]),
            "mock_enabled": mock_enabled,
            "redirect_uri": config["redirect_uri"],
            "login_url": config["login_url"],
        }
    return status_map


def require_provider_config(
    provider: str,
    client_id: str | None,
    client_secret: str | None,
):
    if not client_id or not client_secret:
        provider_key = provider.upper()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                f"{provider.title()} OAuth is not configured. "
                f"Set {provider_key}_CLIENT_ID and {provider_key}_CLIENT_SECRET "
                "in your environment before enabling this provider."
            ),
        )


def hash_secret_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_pkce_pair() -> Tuple[str, str]:
    """Generates RFC 7636 S256 (code_verifier, code_challenge)."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


def create_oauth_state(
    db: Session,
    provider: str,
    flow_type: str,
    redirect_uri: str,
    is_mock: bool = False,
    link_user_id: Optional[int] = None,
) -> Tuple[str, str]:
    """
    Creates a short-lived, cryptographically random, single-use OAuth state and PKCE verifier.
    Returns (raw_state_token, code_challenge).
    """
    try:
        safe_redirect = validate_redirect_url(redirect_uri)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    if flow_type == "link" and link_user_id is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Account linking flow requires an authenticated user context.",
        )

    raw_state = secrets.token_urlsafe(32)
    verifier, challenge = generate_pkce_pair()
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=OAUTH_STATE_EXPIRE_SECONDS)

    row = OAuthFlowState(
        state_hash=hash_secret_token(raw_state),
        provider=provider,
        flow_type=flow_type,
        link_user_id=link_user_id,
        code_verifier=verifier,
        redirect_uri=safe_redirect,
        is_mock=is_mock,
        expires_at=expires_at,
        consumed_at=None,
    )
    db.add(row)
    db.commit()
    return raw_state, challenge


def consume_oauth_state(
    db: Session,
    raw_state: Optional[str],
    provider: str,
) -> OAuthFlowState:
    """
    Atomically verifies and consumes OAuth state.
    Rejects missing, unknown, expired, mismatched-provider, or replayed states.
    """
    if not raw_state or not raw_state.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing OAuth state parameter.",
        )

    state_hash = hash_secret_token(raw_state.strip())
    now = datetime.now(timezone.utc)

    # Atomic single-use update prevents concurrent replay
    res = db.execute(
        text("""
            UPDATE oauth_flow_states
            SET consumed_at = :now
            WHERE state_hash = :state_hash
              AND provider = :provider
              AND consumed_at IS NULL
              AND expires_at > :now
            RETURNING state_hash
        """),
        {"now": now, "state_hash": state_hash, "provider": provider},
    )
    consumed_row = res.first()
    if not consumed_row:
        db.rollback()
        existing = (
            db.query(OAuthFlowState)
            .filter(OAuthFlowState.state_hash == state_hash)
            .first()
        )
        if existing is None:
            raise HTTPException(status_code=400, detail="Invalid OAuth state parameter.")
        if existing.provider != provider:
            raise HTTPException(status_code=400, detail="OAuth state does not match initiating provider.")
        if existing.consumed_at is not None:
            raise HTTPException(status_code=400, detail="OAuth state has already been consumed.")
        raise HTTPException(status_code=400, detail="OAuth state has expired.")

    db.commit()
    record = db.query(OAuthFlowState).filter(OAuthFlowState.state_hash == state_hash).first()
    return record


def create_exchange_code(db: Session, user_id: int, provider: str) -> str:
    """Creates a short-lived, single-use authorization code to swap for a JWT via POST."""
    raw_code = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    row = OAuthExchangeCode(
        code_hash=hash_secret_token(raw_code),
        user_id=user_id,
        provider=provider,
        expires_at=now + timedelta(seconds=OAUTH_EXCHANGE_CODE_EXPIRE_SECONDS),
        consumed_at=None,
    )
    db.add(row)
    db.commit()
    return raw_code


def consume_exchange_code(db: Session, raw_code: Optional[str]) -> Tuple[int, str]:
    """Atomically validates and consumes a one-time OAuth exchange code."""
    if not raw_code or not raw_code.strip():
        raise HTTPException(status_code=400, detail="Missing OAuth exchange code.")

    code_hash = hash_secret_token(raw_code.strip())
    now = datetime.now(timezone.utc)
    res = db.execute(
        text("""
            UPDATE oauth_exchange_codes
            SET consumed_at = :now
            WHERE code_hash = :code_hash
              AND consumed_at IS NULL
              AND expires_at > :now
            RETURNING user_id, provider
        """),
        {"now": now, "code_hash": code_hash},
    )
    row = res.first()
    if not row:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid, expired, or already used OAuth exchange code.",
        )
    db.commit()
    return int(row[0]), str(row[1])


def google_authorization_url(state: str, code_challenge: str) -> str:
    require_provider_config("google", GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET)
    return with_query_params(
        "https://accounts.google.com/o/oauth2/v2/auth",
        {
            "client_id": GOOGLE_CLIENT_ID,
            "redirect_uri": GOOGLE_REDIRECT_URI,
            "response_type": "code",
            "scope": "openid email profile",
            "access_type": "offline",
            "prompt": "consent",
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        },
    )


def github_authorization_url(state: str, code_challenge: Optional[str] = None) -> str:
    require_provider_config("github", GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET)
    params = {
        "client_id": GITHUB_CLIENT_ID,
        "redirect_uri": GITHUB_REDIRECT_URI,
        "scope": "read:user user:email",
        "state": state,
    }
    if code_challenge:
        params["code_challenge"] = code_challenge
        params["code_challenge_method"] = "S256"
    return with_query_params("https://github.com/login/oauth/authorize", params)


def microsoft_authorization_url(state: str, code_challenge: str) -> str:
    require_provider_config("microsoft", MICROSOFT_CLIENT_ID, MICROSOFT_CLIENT_SECRET)
    return with_query_params(
        f"https://login.microsoftonline.com/{MICROSOFT_TENANT}/oauth2/v2.0/authorize",
        {
            "client_id": MICROSOFT_CLIENT_ID,
            "redirect_uri": MICROSOFT_REDIRECT_URI,
            "response_type": "code",
            "scope": "openid email profile User.Read",
            "response_mode": "query",
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        },
    )


async def fetch_google_profile(code: str, code_verifier: Optional[str] = None) -> dict:
    require_provider_config("google", GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET)
    token_data = {
        "client_id": GOOGLE_CLIENT_ID,
        "client_secret": GOOGLE_CLIENT_SECRET,
        "code": code,
        "grant_type": "authorization_code",
        "redirect_uri": GOOGLE_REDIRECT_URI,
    }
    if code_verifier:
        token_data["code_verifier"] = code_verifier

    async with httpx.AsyncClient(timeout=10) as client:
        token_response = await client.post("https://oauth2.googleapis.com/token", data=token_data)
        token_response.raise_for_status()
        access_token = token_response.json()["access_token"]

        profile_response = await client.get(
            "https://www.googleapis.com/oauth2/v2/userinfo",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        profile_response.raise_for_status()

    profile = profile_response.json()
    return {
        "provider_id": str(profile["id"]),
        "email": profile["email"],
        "email_verified": bool(profile.get("verified_email", False)),
        "username": profile.get("name") or profile["email"].split("@")[0],
        "avatar_url": profile.get("picture"),
    }


async def fetch_github_profile(code: str, code_verifier: Optional[str] = None) -> dict:
    require_provider_config("github", GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET)
    token_data = {
        "client_id": GITHUB_CLIENT_ID,
        "client_secret": GITHUB_CLIENT_SECRET,
        "code": code,
        "redirect_uri": GITHUB_REDIRECT_URI,
    }
    if code_verifier:
        token_data["code_verifier"] = code_verifier

    async with httpx.AsyncClient(timeout=10) as client:
        token_response = await client.post(
            "https://github.com/login/oauth/access_token",
            data=token_data,
            headers={"Accept": "application/json"},
        )
        token_response.raise_for_status()
        res_json = token_response.json()
        if "access_token" not in res_json:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"GitHub OAuth error: {res_json.get('error_description') or res_json.get('error') or 'No access token returned'}",
            )
        access_token = res_json["access_token"]

        profile_response = await client.get(
            "https://api.github.com/user",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        profile_response.raise_for_status()
        profile = profile_response.json()

        # Always verify email ownership via /user/emails
        email_response = await client.get(
            "https://api.github.com/user/emails",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        email_response.raise_for_status()
        emails = email_response.json()
        verified_primary = next(
            (item for item in emails if item.get("primary") and item.get("verified")),
            None,
        )
        verified_any = verified_primary or next(
            (item for item in emails if item.get("verified")),
            None,
        )
        email = verified_any["email"] if verified_any else profile.get("email")
        email_verified = bool(verified_any is not None)

    if not email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="GitHub account email is not available.",
        )

    return {
        "provider_id": str(profile["id"]),
        "email": email,
        "email_verified": email_verified,
        "username": profile.get("login") or email.split("@")[0],
        "avatar_url": profile.get("avatar_url"),
    }


async def fetch_microsoft_profile(code: str, code_verifier: Optional[str] = None) -> dict:
    require_provider_config("microsoft", MICROSOFT_CLIENT_ID, MICROSOFT_CLIENT_SECRET)
    token_data = {
        "client_id": MICROSOFT_CLIENT_ID,
        "client_secret": MICROSOFT_CLIENT_SECRET,
        "code": code,
        "grant_type": "authorization_code",
        "redirect_uri": MICROSOFT_REDIRECT_URI,
        "scope": "openid email profile User.Read",
    }
    if code_verifier:
        token_data["code_verifier"] = code_verifier

    async with httpx.AsyncClient(timeout=10) as client:
        token_response = await client.post(
            f"https://login.microsoftonline.com/{MICROSOFT_TENANT}/oauth2/v2.0/token",
            data=token_data,
        )
        token_response.raise_for_status()
        access_token = token_response.json()["access_token"]

        profile_response = await client.get(
            "https://graph.microsoft.com/v1.0/me",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        profile_response.raise_for_status()

    profile = profile_response.json()
    email = profile.get("mail") or profile.get("userPrincipalName")
    if not email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Microsoft account email is not available.",
        )

    return {
        "provider_id": str(profile["id"]),
        "email": email,
        "email_verified": True,
        "username": profile.get("displayName") or email.split("@")[0],
        "avatar_url": None,
    }

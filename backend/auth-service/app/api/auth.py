import html
import json
from typing import Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from app.core.config import (
    COOKIE_SECURE,
    FRONTEND_SUCCESS_URL,
    GITHUB_CLIENT_ID,
    GITHUB_CLIENT_SECRET,
    GITHUB_REDIRECT_URI,
    GOOGLE_CLIENT_ID,
    GOOGLE_CLIENT_SECRET,
    GOOGLE_REDIRECT_URI,
    MICROSOFT_CLIENT_ID,
    MICROSOFT_CLIENT_SECRET,
    MICROSOFT_REDIRECT_URI,
    OAUTH_STATE_EXPIRE_SECONDS,
    is_mock_oauth_enabled,
    validate_redirect_url,
    with_query_params,
)
from app.core.database import get_db
from app.core.security import create_access_token, get_current_user
from app.models.user import User, UserSocialLink
from app.schemas.user import (
    OAuthExchangeRequest,
    OAuthUrlResponse,
    TokenResponse,
    UserLogin,
    UserRegister,
    UserResponse,
    UserSocialLinkResponse,
)
from app.services.auth_service import (
    authenticate_user,
    create_user,
    link_social_identity_to_user,
    resolve_social_login_user,
)
from app.services.social_oauth_service import (
    PROVIDER_CONFIG,
    consume_exchange_code,
    consume_oauth_state,
    create_exchange_code,
    create_oauth_state,
    fetch_github_profile,
    fetch_google_profile,
    fetch_microsoft_profile,
    github_authorization_url,
    google_authorization_url,
    hash_secret_token,
    microsoft_authorization_url,
    provider_status,
)

router = APIRouter()

_URL_BUILDERS = {
    "google": google_authorization_url,
    "github": github_authorization_url,
    "microsoft": microsoft_authorization_url,
}


def build_token_response(user: User):
    token = create_access_token(
        {
            "sub": user.email,
            "role": user.role,
        }
    )
    return {
        "access_token": token,
        "token_type": "bearer",
    }


def _initiate_oauth_flow(
    db: Session,
    provider: str,
    flow_type: str,
    redirect_uri: Optional[str],
    link_user_id: Optional[int] = None,
) -> str:
    if provider not in PROVIDER_CONFIG:
        raise HTTPException(status_code=400, detail=f"Unsupported OAuth provider '{provider}'.")

    target_redirect = redirect_uri or FRONTEND_SUCCESS_URL
    config = PROVIDER_CONFIG[provider]
    configured = bool(config["client_id"] and config["client_secret"])

    if not configured:
        if not is_mock_oauth_enabled():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=(
                    f"{provider.title()} OAuth is not configured and sandbox mock mode is disabled. "
                    f"Configure {provider.upper()}_CLIENT_ID and {provider.upper()}_CLIENT_SECRET."
                ),
            )
        state, _ = create_oauth_state(
            db=db,
            provider=provider,
            flow_type=flow_type,
            redirect_uri=target_redirect,
            is_mock=True,
            link_user_id=link_user_id,
        )
        return with_query_params(
            "/api/v1/auth/mock/login",
            {"provider": provider, "state": state},
        )

    state, challenge = create_oauth_state(
        db=db,
        provider=provider,
        flow_type=flow_type,
        redirect_uri=target_redirect,
        is_mock=False,
        link_user_id=link_user_id,
    )
    return _URL_BUILDERS[provider](state=state, code_challenge=challenge)


@router.get("/health")
def auth_health():
    return {"status": "healthy"}


@router.get("/providers")
def providers():
    return provider_status()


@router.post("/register")
def register(user: UserRegister, db: Session = Depends(get_db)):
    created_user, error = create_user(db, user)
    if not created_user:
        raise HTTPException(status_code=400, detail=error or "User already exists")
    return {"message": "User created successfully", "user_id": created_user.id}


@router.get("/me", response_model=UserResponse)
def me(current_user: User = Depends(get_current_user)):
    return current_user


@router.get("/social-links", response_model=list[UserSocialLinkResponse])
def list_my_social_links(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return (
        db.query(UserSocialLink)
        .filter(UserSocialLink.user_id == current_user.id)
        .order_by(UserSocialLink.created_at.asc())
        .all()
    )


@router.post("/login", response_model=TokenResponse)
def login(user: UserLogin, db: Session = Depends(get_db)):
    db_user = authenticate_user(db, user.email, user.password)
    if not db_user:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return build_token_response(db_user)


@router.post("/token", response_model=TokenResponse)
def token(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    db_user = authenticate_user(db, form_data.username, form_data.password)
    if not db_user:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return build_token_response(db_user)


@router.post("/oauth/exchange", response_model=TokenResponse)
def exchange_oauth_code(
    payload: OAuthExchangeRequest,
    db: Session = Depends(get_db),
):
    """Exchanges a short-lived, single-use OAuth exchange code for a JWT via POST body."""
    user_id, _ = consume_exchange_code(db, payload.code)
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=401, detail="User no longer exists.")
    return build_token_response(user)


@router.get("/mock/login", response_class=HTMLResponse)
def mock_login_page(
    provider: str,
    state: Optional[str] = Query(default=None),
    redirect_uri: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    if not is_mock_oauth_enabled():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Mock OAuth sandbox is disabled. Requires ENVIRONMENT=development and ENABLE_MOCK_OAUTH=true.",
        )

    prov_clean = provider.strip().lower()
    if prov_clean not in PROVIDER_CONFIG:
        raise HTTPException(status_code=400, detail=f"Unsupported provider '{provider}'.")

    callback_uri = PROVIDER_CONFIG[prov_clean]["redirect_uri"]
    if state:
        # Ensure referenced state exists cleanly in DB without consuming yet
        from app.models.user import OAuthFlowState
        from datetime import datetime, timezone

        st_row = (
            db.query(OAuthFlowState)
            .filter(
                OAuthFlowState.state_hash == hash_secret_token(state.strip()),
                OAuthFlowState.provider == prov_clean,
                OAuthFlowState.consumed_at.is_(None),
                OAuthFlowState.expires_at > datetime.now(timezone.utc),
            )
            .first()
        )
        if not st_row:
            raise HTTPException(status_code=400, detail="Invalid or expired mock OAuth state.")
        active_state = state.strip()
    else:
        target_dest = redirect_uri or FRONTEND_SUCCESS_URL
        try:
            validate_redirect_url(target_dest)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        active_state, _ = create_oauth_state(
            db=db,
            provider=prov_clean,
            flow_type="login",
            redirect_uri=FRONTEND_SUCCESS_URL,
            is_mock=True,
        )

    safe_title = html.escape(prov_clean.title())
    safe_prov = html.escape(prov_clean)
    default_email = html.escape(f"developer_{prov_clean}@example.com")
    default_username = html.escape(f"Dev{prov_clean.title()}User")
    js_callback = json.dumps(callback_uri)
    js_state = json.dumps(active_state)

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CloudPilot Identity Sandbox</title>
</head>
<body>
    <div class="container">
        <h1>CloudPilot Auth</h1>
        <p>Simulated {safe_title} Authentication</p>
        <form id="mock-form">
            <label for="email">Email Address</label>
            <input type="email" id="email" value="{default_email}" required>
            <label for="username">Display Name / Username</label>
            <input type="text" id="username" value="{default_username}" required>
            <button type="submit">Authorize & Login</button>
        </form>
    </div>
    <script>
        document.getElementById('mock-form').addEventListener('submit', function(e) {{
            e.preventDefault();
            const email = document.getElementById('email').value;
            const username = document.getElementById('username').value;
            const callbackUri = {js_callback};
            const state = {js_state};
            const url = new URL(callbackUri);
            url.searchParams.set('code', 'mock_code_' + Math.random().toString(36).substring(2, 15));
            url.searchParams.set('state', state);
            url.searchParams.set('email', email);
            url.searchParams.set('username', username);
            url.searchParams.set('provider', {json.dumps(safe_prov)});
            window.location.href = url.toString();
        }});
    </script>
</body>
</html>"""
    return HTMLResponse(content=html_content)


@router.get("/{provider}/link", response_model=OAuthUrlResponse)
def start_link_social_account(
    provider: str,
    redirect_uri: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Authenticated endpoint to initiate linking a social provider to current_user."""
    target_url = _initiate_oauth_flow(
        db=db,
        provider=provider.strip().lower(),
        flow_type="link",
        redirect_uri=redirect_uri,
        link_user_id=current_user.id,
    )
    return OAuthUrlResponse(
        url=target_url,
        provider=provider.strip().lower(),
        flow_type="link",
        state_expires_in=OAUTH_STATE_EXPIRE_SECONDS,
    )


@router.get("/google/login")
def google_login(
    request: Request,
    redirect_uri: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    target_url = _initiate_oauth_flow(db, "google", "login", redirect_uri)
    if "application/json" in request.headers.get("accept", ""):
        return {"url": target_url}
    return RedirectResponse(target_url)


@router.get("/google/callback")
async def google_callback(
    request: Request,
    code: str,
    state: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    return await social_callback(db, "google", code, state, fetch_google_profile, request)


@router.get("/github/login")
def github_login(
    request: Request,
    redirect_uri: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    target_url = _initiate_oauth_flow(db, "github", "login", redirect_uri)
    if "application/json" in request.headers.get("accept", ""):
        return {"url": target_url}
    return RedirectResponse(target_url)


@router.get("/github/callback")
async def github_callback(
    request: Request,
    code: str,
    state: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    return await social_callback(db, "github", code, state, fetch_github_profile, request)


@router.get("/microsoft/login")
def microsoft_login(
    request: Request,
    redirect_uri: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    target_url = _initiate_oauth_flow(db, "microsoft", "login", redirect_uri)
    if "application/json" in request.headers.get("accept", ""):
        return {"url": target_url}
    return RedirectResponse(target_url)


@router.get("/microsoft/callback")
async def microsoft_callback(
    request: Request,
    code: str,
    state: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    return await social_callback(db, "microsoft", code, state, fetch_microsoft_profile, request)


async def social_callback(
    db: Session,
    provider: str,
    code: str,
    state: Optional[str],
    profile_loader,
    request: Request,
):
    # 1. Atomically verify and consume single-use state bound to this provider (CSRF + replay protection)
    flow_state = consume_oauth_state(db, state, provider)

    # 2. Authenticate via trusted provider or explicitly enabled development mock
    if flow_state.is_mock:
        if not is_mock_oauth_enabled():
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Mock OAuth sandbox is disabled.",
            )
        email = (request.query_params.get("email") or "").strip()
        if not email or "@" not in email:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Mock OAuth callback requires a valid email parameter.",
            )
        username = (request.query_params.get("username") or "").strip() or email.split("@")[0]
        avatar_url = request.query_params.get("avatar_url")
        profile = {
            "provider_id": f"mock_{provider}_{hash_secret_token(email)[:16]}",
            "email": email,
            "email_verified": True,
            "username": username,
            "avatar_url": avatar_url,
        }
    else:
        try:
            profile = await profile_loader(code, code_verifier=flow_state.code_verifier)
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"{provider.title()} OAuth failed",
            ) from exc

    # 3. Route strictly based on server-bound flow_type ('login' vs authenticated 'link')
    if flow_state.flow_type == "link":
        user = link_social_identity_to_user(
            db=db,
            target_user_id=flow_state.link_user_id,
            provider=provider,
            provider_id=profile["provider_id"],
            email=profile["email"],
            email_verified=bool(profile.get("email_verified", False)),
        )
    else:
        user = resolve_social_login_user(
            db=db,
            provider=provider,
            provider_id=profile["provider_id"],
            email=profile["email"],
            email_verified=bool(profile.get("email_verified", False)),
            username=profile["username"],
            avatar_url=profile.get("avatar_url"),
        )

    # 4. Issue short-lived single-use exchange code (NEVER expose JWT in URL query params!)
    exchange_code = create_exchange_code(db, user.id, provider)
    redirect_url = with_query_params(
        flow_state.redirect_uri,
        {"code": exchange_code, "provider": provider},
    )
    response = RedirectResponse(url=redirect_url)
    response.headers["Cache-Control"] = "no-store"
    return response

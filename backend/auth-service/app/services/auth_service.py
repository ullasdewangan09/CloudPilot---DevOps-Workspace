from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.core.security import hash_password, verify_password
from app.models.user import User, UserSocialLink
from app.schemas.user import UserRegister


def get_user_by_email(db: Session, email: str):
    return db.query(User).filter(User.email == email).first()


def get_user_by_username(db: Session, username: str):
    return db.query(User).filter(User.username == username).first()


def create_user(db: Session, user: UserRegister):
    if get_user_by_email(db, user.email):
        return None, "Email already exists"

    if get_user_by_username(db, user.username):
        return None, "Username already exists"

    db_user = User(
        username=user.username,
        email=user.email,
        password_hash=hash_password(user.password),
        provider="local",
    )

    db.add(db_user)
    db.commit()
    db.refresh(db_user)

    return db_user, None


def authenticate_user(db: Session, email: str, password: str):
    user = get_user_by_email(db, email)
    if not user or not user.password_hash:
        return None
    if not verify_password(password, user.password_hash):
        return None
    return user


def resolve_social_login_user(
    db: Session,
    provider: str,
    provider_id: str,
    email: str,
    email_verified: bool,
    username: str,
    avatar_url: str | None = None,
) -> User:
    """
    Resolves social authentication safely:
    1. Requires verified email from the trusted identity provider.
    2. Matches an existing explicit UserSocialLink (or existing social User matching BOTH provider and provider_id).
    3. Strictly refuses silent email-based account takeover of existing local/other accounts (409 Conflict).
    4. Safely creates first-time social accounts and records UserSocialLink.
    """
    if not email_verified:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{provider.title()} account email address is not verified.",
        )

    # 1. Explicit social link match
    existing_link = (
        db.query(UserSocialLink)
        .filter(
            UserSocialLink.provider == provider,
            UserSocialLink.provider_id == provider_id,
        )
        .first()
    )
    if existing_link:
        linked_user = db.query(User).filter(User.id == existing_link.user_id).first()
        if linked_user:
            if avatar_url and not linked_user.avatar_url:
                linked_user.avatar_url = avatar_url
                db.commit()
                db.refresh(linked_user)
            return linked_user

    # 2. Legacy first-class social user match (must match BOTH provider AND provider_id)
    social_user = (
        db.query(User)
        .filter(User.provider == provider, User.provider_id == provider_id)
        .first()
    )
    if social_user:
        # Backfill explicit social link safely
        link = UserSocialLink(
            user_id=social_user.id,
            provider=provider,
            provider_id=provider_id,
            email=email,
            email_verified=True,
        )
        db.add(link)
        db.commit()
        db.refresh(social_user)
        return social_user

    # 3. Critical Guard: Reject unlinked email collision (prevents local account takeover!)
    collision = get_user_by_email(db, email)
    if collision:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "An account with this email already exists. Sign in with your password "
                "and use authenticated account linking to connect this provider."
            ),
        )

    # 4. Safe first-time social registration
    unique_username = username
    suffix = 1
    while get_user_by_username(db, unique_username):
        suffix += 1
        unique_username = f"{username}{suffix}"

    user = User(
        username=unique_username,
        email=email,
        password_hash=None,
        provider=provider,
        provider_id=provider_id,
        avatar_url=avatar_url,
    )
    db.add(user)
    db.flush()

    link = UserSocialLink(
        user_id=user.id,
        provider=provider,
        provider_id=provider_id,
        email=email,
        email_verified=True,
    )
    db.add(link)
    db.commit()
    db.refresh(user)
    return user


def link_social_identity_to_user(
    db: Session,
    target_user_id: int,
    provider: str,
    provider_id: str,
    email: str,
    email_verified: bool,
) -> User:
    """
    Explicit authenticated account linking flow.
    Verifies provider email, enforces exclusive ownership of (provider, provider_id),
    and links without clobbering existing local password credentials.
    """
    if not email_verified:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{provider.title()} email address must be verified before linking.",
        )

    target_user = db.query(User).filter(User.id == target_user_id).first()
    if not target_user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    # Check if (provider, provider_id) is already claimed by ANY account
    owner_link = (
        db.query(UserSocialLink)
        .filter(
            UserSocialLink.provider == provider,
            UserSocialLink.provider_id == provider_id,
        )
        .first()
    )
    if owner_link:
        if owner_link.user_id != target_user_id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"This {provider.title()} identity is already linked to another CloudPilot account.",
            )
        return target_user

    legacy_owner = (
        db.query(User)
        .filter(User.provider == provider, User.provider_id == provider_id)
        .first()
    )
    if legacy_owner and legacy_owner.id != target_user_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"This {provider.title()} identity is already linked to another CloudPilot account.",
        )

    # Check if target_user already linked a different identity for this provider
    existing_for_provider = (
        db.query(UserSocialLink)
        .filter(
            UserSocialLink.user_id == target_user_id,
            UserSocialLink.provider == provider,
        )
        .first()
    )
    if existing_for_provider:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Your account already has a linked {provider.title()} identity.",
        )

    new_link = UserSocialLink(
        user_id=target_user_id,
        provider=provider,
        provider_id=provider_id,
        email=email,
        email_verified=True,
    )
    db.add(new_link)
    db.commit()
    db.refresh(target_user)
    return target_user


def get_or_create_social_user(
    db: Session,
    provider: str,
    provider_id: str,
    email: str,
    username: str,
    avatar_url: str | None = None,
    email_verified: bool = True,
):
    return resolve_social_login_user(
        db=db,
        provider=provider,
        provider_id=provider_id,
        email=email,
        email_verified=email_verified,
        username=username,
        avatar_url=avatar_url,
    )

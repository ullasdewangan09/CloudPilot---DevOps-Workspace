from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from app.core.database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    username = Column(
        String(100),
        unique=True,
        nullable=False
    )

    email = Column(
        String(255),
        unique=True,
        nullable=False
    )

    password_hash = Column(
        String,
        nullable=True
    )

    role = Column(
        String(50),
        default="developer",
        nullable=False
    )

    provider = Column(
        String(50),
        default="local",
        nullable=False
    )

    provider_id = Column(
        String(255),
        nullable=True
    )

    avatar_url = Column(
        String(500),
        nullable=True
    )

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now()
    )

    workspaces = relationship(
        "Workspace",
        back_populates="owner",
        cascade="all, delete-orphan"
    )

    workspace_memberships = relationship(
        "WorkspaceMember",
        back_populates="user",
        cascade="all, delete-orphan"
    )

    workspace_audit_logs = relationship(
        "WorkspaceAuditLog",
        back_populates="user",
        cascade="all, delete-orphan"
    )

    social_links = relationship(
        "UserSocialLink",
        back_populates="user",
        cascade="all, delete-orphan"
    )


class UserSocialLink(Base):
    """Explicit, verified social identity linkage preventing cross-account email hijacking."""
    __tablename__ = "user_social_links"
    __table_args__ = (
        UniqueConstraint("provider", "provider_id", name="uq_user_social_provider_identity"),
        UniqueConstraint("user_id", "provider", name="uq_user_social_user_provider"),
    )

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    provider = Column(String(50), nullable=False)
    provider_id = Column(String(255), nullable=False)
    email = Column(String(255), nullable=False)
    email_verified = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    user = relationship("User", back_populates="social_links")


class OAuthFlowState(Base):
    """Short-lived, single-use OAuth CSRF state + PKCE verifier bound to initiating flow."""
    __tablename__ = "oauth_flow_states"

    state_hash = Column(String(64), primary_key=True)
    provider = Column(String(32), nullable=False, index=True)
    flow_type = Column(String(20), nullable=False, default="login")
    link_user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    code_verifier = Column(String(128), nullable=True)
    redirect_uri = Column(String(500), nullable=False)
    is_mock = Column(Boolean, default=False, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)
    consumed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class OAuthExchangeCode(Base):
    """Short-lived, single-use authorization code exchanged via POST for a JWT (never in URLs)."""
    __tablename__ = "oauth_exchange_codes"

    code_hash = Column(String(64), primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    provider = Column(String(32), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)
    consumed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)


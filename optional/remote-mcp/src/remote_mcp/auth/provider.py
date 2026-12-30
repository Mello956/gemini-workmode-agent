"""OAuth 2.1 Authorization Server Provider for MCP Python SDK 2.x."""

from __future__ import annotations

import secrets
import time
from urllib.parse import urlencode, urlparse

from pydantic import AnyUrl

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from remote_mcp.auth.store import OAuthStore, PendingAuthRequest, StoredAuthCode
from remote_mcp.config import AppConfig
from remote_mcp.security.audit import AuditLogger

DEFAULT_SCOPE = "mcp:tools"
LOCAL_OWNER_SUBJECT = "local-owner"


def _normalize_url_str(url: str) -> str:
    return url.strip().rstrip("/")


class LocalOAuthProvider(OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]):
    """Self-contained OAuth 2.1 + PKCE provider backed by SQLite."""

    def __init__(self, config: AppConfig, store: OAuthStore, audit: AuditLogger) -> None:
        self._config = config
        self._store = store
        self._audit = audit
        self._resource_url = _normalize_url_str(config.server.resource_server_url)
        self._static_clients: dict[str, OAuthClientInformationFull] = {}
        self._load_static_clients()

    def _load_static_clients(self) -> None:
        for sc in self._config.auth.static_clients:
            info = OAuthClientInformationFull(
                client_id=sc.client_id,
                client_secret=sc.client_secret,
                client_name=sc.client_name,
                redirect_uris=[AnyUrl(u) for u in sc.redirect_uris],
                grant_types=["authorization_code", "refresh_token"],
                response_types=["code"],
                scope=" ".join(sc.scopes) if sc.scopes else DEFAULT_SCOPE,
                token_endpoint_auth_method="client_secret_post" if sc.client_secret else "none",
            )
            self._static_clients[sc.client_id] = info

    @property
    def store(self) -> OAuthStore:
        return self._store

    @property
    def config(self) -> AppConfig:
        return self._config

    @property
    def audit(self) -> AuditLogger:
        return self._audit

    def is_redirect_uri_allowed(self, uri: str) -> bool:
        """Strictly validate scheme + netloc + path boundary against allowlist (R2-M6)."""
        raw = uri.strip()
        parsed = urlparse(raw)
        if parsed.scheme not in ("https", "http") or not parsed.netloc:
            return False
        if parsed.username or parsed.password or parsed.fragment:
            return False
        if ".." in parsed.path.split("/"):
            return False

        cand_scheme = parsed.scheme.lower()
        cand_netloc = parsed.netloc.lower()
        cand_path = parsed.path or "/"

        for prefix in self._config.auth.allowed_redirect_uri_prefixes:
            p = prefix.strip()
            if not p:
                continue
            p_parsed = urlparse(p)
            if p_parsed.scheme.lower() != cand_scheme:
                continue
            if p_parsed.netloc.lower() != cand_netloc:
                continue
            p_path = p_parsed.path or "/"
            if p_path.endswith("/"):
                if cand_path.startswith(p_path):
                    return True
            else:
                if cand_path == p_path or cand_path.startswith(p_path + "/"):
                    return True
        return False

    def _validate_resource(self, resource: str | None) -> str:
        if not resource:
            return self._resource_url
        cleaned = _normalize_url_str(resource)
        if cleaned != self._resource_url:
            raise AuthorizeError(
                error="invalid_target",
                error_description=f"Requested resource '{resource}' does not match this MCP server.",
            )
        return self._resource_url

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        if client_id in self._static_clients:
            return self._static_clients[client_id]
        raw = self._store.get_client(client_id)
        if raw is None:
            return None
        return OAuthClientInformationFull.model_validate(raw)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if not self._config.auth.allow_dynamic_registration:
            self._audit.record(
                event_type="auth",
                action="register_client",
                status="denied",
                detail={"reason": "dynamic_registration_disabled"},
            )
            raise RegistrationError(
                error="invalid_client_metadata",
                error_description="Dynamic client registration is disabled.",
            )

        # Validate redirect_uris BEFORE consuming DCR rate-limit budget (R2-M6)
        if not client_info.redirect_uris:
            raise RegistrationError(
                error="invalid_redirect_uri",
                error_description="At least one redirect_uri is required.",
            )

        for uri in client_info.redirect_uris:
            if not self.is_redirect_uri_allowed(str(uri)):
                self._audit.record(
                    event_type="security_block",
                    action="register_client",
                    status="denied",
                    target=str(uri),
                    detail={"reason": "redirect_uri_not_whitelisted"},
                )
                raise RegistrationError(
                    error="invalid_redirect_uri",
                    error_description=f"Redirect URI is not in server allowlist: {uri}",
                )

        # Clean up expired never-authorized DCR clients before enforcing slot & rate limits
        self._store.purge_expired(unused_client_ttl=self._config.auth.dcr_unused_client_ttl_seconds)

        if self._store.count_clients() >= self._config.auth.max_registered_clients:
            self._audit.record(
                event_type="security_block",
                action="register_client",
                status="denied",
                detail={"reason": "max_registered_clients_reached"},
            )
            raise RegistrationError(
                error="invalid_client_metadata",
                error_description="Maximum number of registered OAuth clients reached.",
            )

        if not self._store.check_and_record_dcr_rate(self._config.auth.dcr_rate_limit_per_hour):
            self._audit.record(
                event_type="security_block",
                action="register_client",
                status="denied",
                detail={"reason": "dcr_rate_limited"},
            )
            raise RegistrationError(
                error="invalid_client_metadata",
                error_description="Dynamic client registration rate limit exceeded; try again later.",
            )

        client_info.scope = DEFAULT_SCOPE
        assert client_info.client_id is not None
        self._store.save_client(client_info.client_id, client_info.model_dump(mode="json"))
        self._audit.record(
            event_type="auth",
            action="register_client",
            status="ok",
            client_id=client_info.client_id,
            detail={"client_name": client_info.client_name or "", "redirect_count": len(client_info.redirect_uris)},
        )

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        self._store.purge_expired(unused_client_ttl=self._config.auth.dcr_unused_client_ttl_seconds)

        redirect_str = str(params.redirect_uri)
        if not self.is_redirect_uri_allowed(redirect_str):
            self._audit.record(
                event_type="security_block",
                action="authorize",
                status="denied",
                client_id=client.client_id or "",
                target=redirect_str,
                detail={"reason": "redirect_uri_not_whitelisted"},
            )
            raise AuthorizeError(
                error="invalid_request",
                error_description="redirect_uri is not permitted by server allowlist.",
            )

        bound_resource = self._validate_resource(params.resource)

        # Bound live pending_auth rows to prevent table flooding (R2-M6)
        if self._store.count_pending_auth() >= self._config.auth.max_pending_auth:
            self._audit.record(
                event_type="security_block",
                action="authorize",
                status="denied",
                client_id=client.client_id or "",
                detail={"reason": "max_pending_auth_reached"},
            )
            raise AuthorizeError(
                error="temporarily_unavailable",
                error_description="Too many pending authorization requests; please retry shortly.",
            )

        scopes = params.scopes or [DEFAULT_SCOPE]

        request_id = secrets.token_urlsafe(24)
        csrf_token = secrets.token_urlsafe(24)
        pending = PendingAuthRequest(
            request_id=request_id,
            csrf_token=csrf_token,
            client_id=client.client_id or "",
            client_name=client.client_name or (client.client_id or "Unknown Client"),
            redirect_uri=redirect_str,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            state=params.state,
            scopes=scopes,
            code_challenge=params.code_challenge,
            resource=bound_resource,
            expires_at=time.time() + self._config.auth.auth_code_ttl_seconds,
        )
        self._store.save_pending_auth(pending)
        self._audit.record(
            event_type="auth",
            action="authorize_init",
            status="ok",
            client_id=pending.client_id,
            target=redirect_str,
        )
        return f"{self._config.server.public_base_url}/login?{urlencode({'req': request_id})}"

    def approve_pending_request(self, request_id: str) -> str:
        """Issue an authorization code after user authenticates on /login."""
        pending = self._store.consume_pending_auth(request_id)
        if pending is None:
            raise AuthorizeError(error="invalid_request", error_description="Authorization request expired or invalid.")

        raw_code = secrets.token_urlsafe(32)
        self._store.save_auth_code(
            raw_code,
            StoredAuthCode(
                code_hash="",
                client_id=pending.client_id,
                redirect_uri=pending.redirect_uri,
                redirect_uri_provided_explicitly=pending.redirect_uri_provided_explicitly,
                scopes=pending.scopes,
                code_challenge=pending.code_challenge,
                resource=pending.resource,
                subject=LOCAL_OWNER_SUBJECT,
                expires_at=time.time() + self._config.auth.auth_code_ttl_seconds,
            ),
        )
        self._audit.record(
            event_type="auth",
            action="authorize_approved",
            status="ok",
            client_id=pending.client_id,
            target=pending.redirect_uri,
        )
        return construct_redirect_uri(pending.redirect_uri, code=raw_code, state=pending.state)

    def deny_pending_request(self, request_id: str) -> str:
        pending = self._store.consume_pending_auth(request_id)
        if pending is None:
            raise AuthorizeError(error="invalid_request", error_description="Authorization request expired or invalid.")
        self._audit.record(
            event_type="auth",
            action="authorize_denied",
            status="denied",
            client_id=pending.client_id,
            target=pending.redirect_uri,
        )
        return construct_redirect_uri(
            pending.redirect_uri,
            error="access_denied",
            error_description="User denied authorization.",
            state=pending.state,
        )

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        if not client.client_id:
            return None
        stored = self._store.get_auth_code(client.client_id, authorization_code)
        if stored is None:
            return None
        return AuthorizationCode(
            code=authorization_code,
            scopes=stored.scopes,
            expires_at=stored.expires_at,
            client_id=stored.client_id,
            code_challenge=stored.code_challenge,
            redirect_uri=AnyUrl(stored.redirect_uri),
            redirect_uri_provided_explicitly=stored.redirect_uri_provided_explicitly,
            resource=stored.resource,
            subject=stored.subject,
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        if not self._store.delete_auth_code(authorization_code.code):
            self._audit.record(
                event_type="security_block",
                action="exchange_code",
                status="denied",
                client_id=client.client_id or "",
                detail={"reason": "auth_code_replayed_or_missing"},
            )
            raise TokenError(error="invalid_grant", error_description="Authorization code already used or expired.")

        now = int(time.time())
        access_ttl = self._config.auth.access_token_ttl_seconds
        refresh_ttl = self._config.auth.refresh_token_ttl_seconds
        raw_access = secrets.token_urlsafe(32)
        raw_refresh = secrets.token_urlsafe(40)
        family_id = secrets.token_urlsafe(16)
        bound_resource = authorization_code.resource or self._resource_url

        self._store.save_token_pair(
            family_id=family_id,
            client_id=authorization_code.client_id,
            scopes=authorization_code.scopes,
            resource=bound_resource,
            subject=authorization_code.subject or LOCAL_OWNER_SUBJECT,
            raw_access_token=raw_access,
            access_expires_at=now + access_ttl,
            raw_refresh_token=raw_refresh,
            refresh_expires_at=now + refresh_ttl,
        )
        self._audit.record(
            event_type="auth",
            action="exchange_code",
            status="ok",
            client_id=authorization_code.client_id,
            detail={"scopes": authorization_code.scopes},
        )
        return OAuthToken(
            access_token=raw_access,
            token_type="Bearer",
            expires_in=access_ttl,
            scope=" ".join(authorization_code.scopes),
            refresh_token=raw_refresh,
        )

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        if not client.client_id:
            return None
        stored = self._store.get_refresh_token(client.client_id, refresh_token)
        if stored is None:
            replayed_family = self._store.detect_and_revoke_replayed_refresh(refresh_token)
            if replayed_family is not None:
                self._audit.record(
                    event_type="security_block",
                    action="refresh_token_replay",
                    status="denied",
                    client_id=client.client_id,
                    detail={"reason": "rotated_refresh_replayed_family_revoked", "family_id": replayed_family},
                )
            return None
        return RefreshToken(
            token=refresh_token,
            client_id=stored.client_id,
            scopes=stored.scopes,
            expires_at=stored.expires_at,
            resource=stored.resource,
            subject=stored.subject,
        )

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        granted_scopes = scopes or refresh_token.scopes or [DEFAULT_SCOPE]
        original_set = set(refresh_token.scopes)
        if not set(granted_scopes).issubset(original_set):
            raise TokenError(error="invalid_scope", error_description="Requested scopes exceed original grant.")

        now = int(time.time())
        access_ttl = self._config.auth.access_token_ttl_seconds
        refresh_ttl = self._config.auth.refresh_token_ttl_seconds
        new_access = secrets.token_urlsafe(32)
        new_refresh = secrets.token_urlsafe(40)
        bound_resource = refresh_token.resource or self._resource_url

        rotated = self._store.rotate_refresh_token(
            old_raw_refresh_token=refresh_token.token,
            client_id=refresh_token.client_id,
            scopes=granted_scopes,
            resource=bound_resource,
            subject=refresh_token.subject or LOCAL_OWNER_SUBJECT,
            new_raw_access_token=new_access,
            access_expires_at=now + access_ttl,
            new_raw_refresh_token=new_refresh,
            refresh_expires_at=now + refresh_ttl,
        )
        if not rotated:
            self._audit.record(
                event_type="security_block",
                action="exchange_refresh",
                status="denied",
                client_id=refresh_token.client_id,
                detail={"reason": "refresh_token_invalid_or_replayed"},
            )
            raise TokenError(error="invalid_grant", error_description="Refresh token is invalid or already rotated.")

        self._audit.record(
            event_type="auth",
            action="exchange_refresh",
            status="ok",
            client_id=refresh_token.client_id,
        )
        return OAuthToken(
            access_token=new_access,
            token_type="Bearer",
            expires_in=access_ttl,
            scope=" ".join(granted_scopes),
            refresh_token=new_refresh,
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        stored = self._store.get_access_token(token)
        if stored is None:
            return None
        return AccessToken(
            token=token,
            client_id=stored.client_id,
            scopes=stored.scopes,
            expires_at=stored.expires_at,
            resource=stored.resource or self._resource_url,
            subject=stored.subject,
            claims={"iss": self._config.server.public_base_url},
        )

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        revoked = self._store.revoke_by_token(token.token)
        self._audit.record(
            event_type="auth",
            action="revoke_token",
            status="ok" if revoked else "noop",
            client_id=token.client_id,
        )

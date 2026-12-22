from __future__ import annotations

import hashlib
import hmac
import json
import smtplib
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.pii_tokenizer import build_token_map_from_pii, rehydrate_text
from app.config import get_settings
from app.mcp_servers.context import SignedMCPContext
from app.models.tables import (
    ContactsPIIVault,
    EmailDispatchConfig,
    EntityTemplate,
    ExtractedRecord,
    OutreachDraft,
    SuppressionEntry,
)
from app.security.audit import record_audit_event
from app.security.auth import verify_hitl_approval_token
from app.security.vault import (
    decrypt_pii_from_vault,
    decrypt_platform_secret,
    hash_identifier,
)


def send_smtp_message(
    *,
    host: str,
    port: int,
    sender: str,
    recipient: str,
    subject: str,
    body: str,
    username: str = "",
    password: str = "",
    use_tls: bool = True,
    use_ssl: bool = False,
) -> None:
    """Sends a single email via authenticated SMTP (SSL 465 or STARTTLS 587)."""
    msg = EmailMessage()
    msg["From"] = sender or username
    msg["To"] = recipient
    msg["Subject"] = subject
    msg.set_content(body)
    if use_ssl or port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=15) as server:
            if username and password:
                server.login(username, password)
            server.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=15) as server:
            if use_tls:
                server.starttls()
            if username and password:
                server.login(username, password)
            server.send_message(msg)


def verify_smtp_connection(
    *,
    host: str,
    port: int,
    username: str = "",
    password: str = "",
    use_tls: bool = True,
    use_ssl: bool = False,
) -> None:
    """Verifies SMTP server connectivity and login credentials without sending mail."""
    if not password:
        raise ValueError("SMTP password is required to verify authenticated login.")
    if use_ssl or port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=15) as server:
            if username:
                server.login(username, password)
            server.noop()
    else:
        with smtplib.SMTP(host, port, timeout=15) as server:
            if use_tls:
                server.starttls()
            if username:
                server.login(username, password)
            server.noop()


class OutreachDispatcherMCP:
    """
    mcp-outreach-dispatcher:
    Strictly blocked unless supplied a cryptographically signed approval_token
    issued by a user holding can_approve_outreach on the draft's category_id.
    """

    @staticmethod
    async def dispatch(
        db: AsyncSession,
        ctx: SignedMCPContext,
        *,
        draft: OutreachDraft,
        approval_token: str,
    ) -> dict[str, Any]:
        ctx.assert_category_allowed(draft.category_id)

        # 1. Verify cryptographic HITL approval_token bound to draft + tenant + category
        claims = verify_hitl_approval_token(
            approval_token,
            expected_draft_id=draft.draft_id,
            expected_tenant_id=draft.tenant_id,
            expected_category_id=draft.category_id,
        )
        if draft.status not in ("APPROVED", "PENDING_APPROVAL"):
            raise ValueError(f"Draft status '{draft.status}' is not eligible for dispatch.")
        if draft.compliance_verdict == "BLOCKED":
            raise PermissionError("Cannot dispatch a draft whose compliance verdict is BLOCKED.")

        record = (
            await db.execute(
                select(ExtractedRecord).where(ExtractedRecord.record_id == draft.record_id)
            )
        ).scalar_one_or_none()
        if record is None or record.compliance_status == "ERASED":
            raise PermissionError("Target record does not exist or has been erased.")

        template = (
            await db.execute(
                select(EntityTemplate).where(EntityTemplate.slug == draft.template_slug)
            )
        ).scalars().first()
        pii_paths = template.pii_field_paths if template else []

        # 2. Re-hydrate PII strictly at post-approval dispatch time
        token_map: dict[str, str] = {}
        recipient_email = ""
        if record.pii_vault_ref_id:
            vault = (
                await db.execute(
                    select(ContactsPIIVault).where(
                        ContactsPIIVault.pii_vault_ref_id == record.pii_vault_ref_id
                    )
                )
            ).scalar_one_or_none()
            if vault and not vault.is_erased:
                decrypted = await decrypt_pii_from_vault(db, vault_row=vault)
                token_map = build_token_map_from_pii(decrypted, pii_paths)
                cd = decrypted.get("contact_details") or {}
                recipient_email = cd.get("email") or decrypted.get("email") or ""

        # Final pre-send suppression check
        if recipient_email:
            sup = (
                await db.execute(
                    select(SuppressionEntry).where(
                        SuppressionEntry.tenant_id == draft.tenant_id,
                        SuppressionEntry.channel == "email",
                        SuppressionEntry.identifier_hash == hash_identifier(recipient_email),
                    )
                )
            ).scalar_one_or_none()
            if sup is not None:
                draft.status = "BLOCKED"
                await db.flush()
                raise PermissionError("Blocked at final pre-send gate: recipient is on suppression list.")

        final_subject = rehydrate_text(draft.subject_tokenized, token_map)
        final_body = rehydrate_text(draft.body_tokenized, token_map) + "\n\n---\n" + draft.compliance_footer
        final_linkedin = rehydrate_text(draft.linkedin_tokenized, token_map)

        # 3. Dispatch adapter (n8n Webhook / Resend / SMTP / Local Sandbox Queue)
        settings = get_settings()
        delivery_mode = "local-sandbox-queue"
        if settings.n8n_dispatch_webhook_url:
            webhook_payload = {
                "draft_id": draft.draft_id,
                "tenant_id": draft.tenant_id,
                "category_id": draft.category_id,
                "record_id": draft.record_id,
                "template_slug": draft.template_slug,
                "channel": draft.channel,
                "jurisdiction": record.jurisdiction,
                "recipient_email": recipient_email,
                "subject": final_subject,
                "body": final_body,
                "linkedin_message": final_linkedin,
                "compliance_footer": draft.compliance_footer,
                "approval_token_jti": claims.get("jti"),
                "approved_by": claims.get("approver_user_id"),
            }
            canonical = json.dumps(webhook_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            sig = hmac.new(
                settings.n8n_webhook_secret.encode("utf-8"),
                canonical,
                hashlib.sha256,
            ).hexdigest()
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    settings.n8n_dispatch_webhook_url,
                    content=canonical,
                    headers={
                        "Content-Type": "application/json",
                        "X-Antigravity-Signature": sig,
                    },
                )
                resp.raise_for_status()
            delivery_mode = "n8n-webhook"
        elif draft.channel == "email" and recipient_email:
            active_email_cfg = (
                await db.execute(
                    select(EmailDispatchConfig).where(EmailDispatchConfig.is_active == True)  # noqa: E712
                )
            ).scalar_one_or_none()

            if active_email_cfg and active_email_cfg.provider_preset == "resend":
                api_key = (
                    decrypt_platform_secret(active_email_cfg.encrypted_password_b64)
                    if active_email_cfg.encrypted_password_b64
                    else settings.resend_api_key
                )
                sender = active_email_cfg.smtp_sender or settings.smtp_sender
                async with httpx.AsyncClient(timeout=10.0) as client:
                    await client.post(
                        "https://api.resend.com/emails",
                        headers={"Authorization": f"Bearer {api_key}"},
                        json={
                            "from": sender,
                            "to": [recipient_email],
                            "subject": final_subject,
                            "text": final_body,
                        },
                    )
                delivery_mode = "resend"
            elif (
                active_email_cfg
                and active_email_cfg.provider_preset != "local_sandbox"
                and active_email_cfg.smtp_host
            ):
                smtp_pwd = (
                    decrypt_platform_secret(active_email_cfg.encrypted_password_b64)
                    if active_email_cfg.encrypted_password_b64
                    else ""
                )
                send_smtp_message(
                    host=active_email_cfg.smtp_host,
                    port=active_email_cfg.smtp_port,
                    sender=active_email_cfg.smtp_sender or active_email_cfg.smtp_username,
                    recipient=recipient_email,
                    subject=final_subject,
                    body=final_body,
                    username=active_email_cfg.smtp_username,
                    password=smtp_pwd,
                    use_tls=active_email_cfg.use_tls,
                    use_ssl=active_email_cfg.use_ssl,
                )
                delivery_mode = f"smtp:{active_email_cfg.provider_preset}"
            elif settings.resend_api_key:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    await client.post(
                        "https://api.resend.com/emails",
                        headers={"Authorization": f"Bearer {settings.resend_api_key}"},
                        json={
                            "from": settings.smtp_sender,
                            "to": [recipient_email],
                            "subject": final_subject,
                            "text": final_body,
                        },
                    )
                delivery_mode = "resend"
            elif settings.smtp_host:
                send_smtp_message(
                    host=settings.smtp_host,
                    port=settings.smtp_port,
                    sender=settings.smtp_sender or settings.smtp_username,
                    recipient=recipient_email,
                    subject=final_subject,
                    body=final_body,
                    username=settings.smtp_username,
                    password=settings.smtp_password,
                    use_tls=settings.smtp_use_tls,
                    use_ssl=settings.smtp_use_ssl,
                )
                delivery_mode = "smtp"
        elif draft.channel == "linkedin":
            delivery_mode = "linkedin-webhook-queue"

        now = datetime.now(timezone.utc)
        draft.status = "DISPATCHED"
        draft.dispatched_at_utc = now
        draft.approval_token_jti = claims.get("jti")
        await db.flush()

        await record_audit_event(
            db,
            action="MCP_OUTREACH_DISPATCHED",
            actor_user_id=claims.get("approver_user_id"),
            actor_role=ctx.actor_role,
            tenant_id=draft.tenant_id,
            category_id=draft.category_id,
            template_slug=draft.template_slug,
            jurisdiction=record.jurisdiction,
            resource_id=draft.draft_id,
            metadata={
                "channel": draft.channel,
                "delivery_mode": delivery_mode,
                "approval_token_jti": claims.get("jti"),
            },
        )
        return {
            "draft_id": draft.draft_id,
            "status": "DISPATCHED",
            "delivery_mode": delivery_mode,
            "dispatched_at_utc": now.isoformat(),
            "subject_preview": final_subject,
            "linkedin_preview": final_linkedin,
        }

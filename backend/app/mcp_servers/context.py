from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.security.auth import sign_mcp_context, verify_mcp_context
from app.security.rbac_gbac import ActorContext


@dataclass
class SignedMCPContext:
    tenant_id: str | None
    user_id: str
    actor_role: str
    permitted_category_ids: list[str]
    signature: str

    @classmethod
    def from_actor(
        cls,
        actor: ActorContext,
        action_flag: str = "can_view_records",
        *,
        tenant_id_override: str | None = None,
    ) -> SignedMCPContext:
        permitted = sorted(actor.permitted_category_ids(action_flag))
        effective_tenant = tenant_id_override if tenant_id_override is not None else actor.tenant_id
        payload = cls._canonical(
            tenant_id=effective_tenant,
            user_id=actor.user_id,
            actor_role=actor.role,
            permitted_category_ids=permitted,
        )
        return cls(
            tenant_id=effective_tenant,
            user_id=actor.user_id,
            actor_role=actor.role,
            permitted_category_ids=permitted,
            signature=sign_mcp_context(payload),
        )

    @staticmethod
    def _canonical(
        *,
        tenant_id: str | None,
        user_id: str,
        actor_role: str,
        permitted_category_ids: list[str],
    ) -> dict[str, Any]:
        return {
            "tenant_id": tenant_id,
            "user_id": user_id,
            "actor_role": actor_role,
            "permitted_category_ids": sorted(permitted_category_ids),
        }

    def verify(self) -> None:
        payload = self._canonical(
            tenant_id=self.tenant_id,
            user_id=self.user_id,
            actor_role=self.actor_role,
            permitted_category_ids=self.permitted_category_ids,
        )
        if not verify_mcp_context(payload, self.signature):
            raise PermissionError("MCP caller context signature verification failed.")

    def assert_category_allowed(self, category_id: str) -> None:
        self.verify()
        if category_id not in self.permitted_category_ids:
            raise PermissionError(
                f"MCP containment breach blocked: category_id '{category_id}' is not in caller's permitted_category_ids."
            )

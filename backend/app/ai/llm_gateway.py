from __future__ import annotations

import hashlib
import json
import os
import time
from typing import Any, Literal, TypeVar

from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.pii_tokenizer import scrub_text_with_tokens
from app.config import get_settings
from app.models.tables import LLMUsageLedger

os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")

try:
    import litellm
except Exception:  # pragma: no cover
    litellm = None

try:
    import redis.asyncio as aioredis
except Exception:  # pragma: no cover
    aioredis = None

T = TypeVar("T", bound=BaseModel)
TaskType = Literal["compliance", "reasoning", "extraction", "classification", "drafting"]


class CircuitBreaker:
    """Simple sliding-window circuit breaker per provider/model."""

    def __init__(self, failure_threshold: int = 3, reset_seconds: int = 60) -> None:
        self.failure_threshold = failure_threshold
        self.reset_seconds = reset_seconds
        self._failures: dict[str, int] = {}
        self._opened_at: dict[str, float] = {}

    def is_open(self, key: str) -> bool:
        opened = self._opened_at.get(key)
        if opened is None:
            return False
        if time.time() - opened > self.reset_seconds:
            self._opened_at.pop(key, None)
            self._failures[key] = 0
            return False
        return True

    def record_failure(self, key: str) -> None:
        self._failures[key] = self._failures.get(key, 0) + 1
        if self._failures[key] >= self.failure_threshold:
            self._opened_at[key] = time.time()

    def record_success(self, key: str) -> None:
        self._failures[key] = 0
        self._opened_at.pop(key, None)


_breaker = CircuitBreaker()
_memory_cache: dict[str, tuple[float, str]] = {}


class MultiLLMGateway:
    """
    Task-routed Multi-LLM Gateway (LiteLLM / OpenAI-compatible / Ollama ZDR)
    with mandatory PII tokenization middleware, Pydantic schema enforcement,
    semantic cache, circuit breaker, and per-tenant/category metering.
    """

    def __init__(self) -> None:
        self.settings = get_settings()
        self._redis = None
        if aioredis is not None and self.settings.redis_url:
            try:
                self._redis = aioredis.from_url(self.settings.redis_url, decode_responses=True)
            except Exception:
                self._redis = None

    def route_model(self, task_type: TaskType) -> str:
        if task_type in ("compliance", "reasoning"):
            return self.settings.llm_frontier_model
        return self.settings.llm_fast_model

    async def _cache_get(self, key: str) -> str | None:
        if self._redis is not None:
            try:
                val = await self._redis.get(key)
                if val:
                    return val
            except Exception:
                pass
        entry = _memory_cache.get(key)
        if entry and entry[0] > time.time():
            return entry[1]
        return None

    async def _cache_set(self, key: str, value: str, ttl_seconds: int = 300) -> None:
        if self._redis is not None:
            try:
                await self._redis.setex(key, ttl_seconds, value)
                return
            except Exception:
                pass
        _memory_cache[key] = (time.time() + ttl_seconds, value)

    async def generate_structured(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        category_id: str | None,
        task_type: TaskType,
        system_prompt: str,
        user_prompt: str,
        response_model: type[T],
        pii_reverse_map: dict[str, str] | None = None,
        fallback_factory: Any = None,
    ) -> tuple[T, str, bool]:
        """
        1. Runs PII Tokenization Middleware on prompts before any LLM invocation.
        2. Checks semantic/prompt cache.
        3. Calls routed LiteLLM model (with ZDR headers if enabled) or circuit-breaker fallback.
        4. Validates structured output against `response_model`.
        5. Records token/cost usage in `llm_usage_ledger`.
        """
        safe_system = scrub_text_with_tokens(system_prompt, pii_reverse_map)
        safe_user = scrub_text_with_tokens(user_prompt, pii_reverse_map)
        model_name = self.route_model(task_type)

        cache_key = "llm_cache:" + hashlib.sha256(
            f"{tenant_id}:{category_id}:{task_type}:{model_name}:{safe_system}:{safe_user}".encode("utf-8")
        ).hexdigest()

        cached = await self._cache_get(cache_key)
        if cached:
            parsed = response_model.model_validate_json(cached)
            db.add(
                LLMUsageLedger(
                    tenant_id=tenant_id,
                    category_id=category_id,
                    task_type=task_type,
                    model_name=model_name,
                    prompt_tokens=0,
                    completion_tokens=0,
                    cost_usd=0.0,
                    cache_hit=True,
                )
            )
            await db.flush()
            return parsed, model_name, True

        raw_json_str: str | None = None
        prompt_tokens = max(1, len(safe_user) // 4)
        completion_tokens = 120
        used_model = model_name

        should_call_remote = (
            litellm is not None
            and not _breaker.is_open(model_name)
            and (
                model_name.startswith("ollama/")
                or bool(self.settings.openai_api_key)
            )
        )

        if should_call_remote:
            try:
                extra_headers = {"X-Data-Retention": "zero"} if self.settings.zero_data_retention_mode else {}
                kwargs: dict[str, Any] = {
                    "model": model_name,
                    "messages": [
                        {"role": "system", "content": safe_system},
                        {"role": "user", "content": safe_user},
                    ],
                    "temperature": 0.2,
                    "extra_headers": extra_headers,
                    "timeout": 12,
                }
                if model_name.startswith("ollama/"):
                    kwargs["api_base"] = self.settings.ollama_base_url
                else:
                    kwargs["api_key"] = self.settings.openai_api_key
                    kwargs["response_format"] = response_model

                resp = await litellm.acompletion(**kwargs)
                raw_json_str = resp.choices[0].message.content
                usage = getattr(resp, "usage", None)
                if usage:
                    prompt_tokens = getattr(usage, "prompt_tokens", prompt_tokens) or prompt_tokens
                    completion_tokens = getattr(usage, "completion_tokens", completion_tokens) or completion_tokens
                _breaker.record_success(model_name)
            except Exception:
                _breaker.record_failure(model_name)
                raw_json_str = None

        if raw_json_str:
            try:
                parsed = response_model.model_validate_json(raw_json_str)
            except Exception:
                parsed = fallback_factory(safe_user) if callable(fallback_factory) else response_model()
                used_model = f"{model_name}:schema-fallback"
        else:
            parsed = fallback_factory(safe_user) if callable(fallback_factory) else response_model()
            used_model = "local-deterministic-zdr"

        serialized = parsed.model_dump_json()
        await self._cache_set(cache_key, serialized)

        cost_usd = 0.0 if "ollama" in used_model or "local" in used_model else round(
            (prompt_tokens * 0.00015 + completion_tokens * 0.0006) / 1000.0, 6
        )
        db.add(
            LLMUsageLedger(
                tenant_id=tenant_id,
                category_id=category_id,
                task_type=task_type,
                model_name=used_model,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                cost_usd=cost_usd,
                cache_hit=False,
            )
        )
        await db.flush()
        return parsed, used_model, False

from __future__ import annotations

import csv
import io
import json
from typing import Any
from urllib.parse import urlparse
from urllib.robotparser import RobotFileParser

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.mcp_servers.context import SignedMCPContext
from app.mcp_servers.enrichment_quota import (
    ENRICHMENT_CONNECTORS,
    consume_monthly_credits,
    resolve_connector_runtime,
)
from app.models.tables import ExternalAPIConfig

DISALLOWED_WALL_INDICATORS = (
    "captcha",
    "cf-turnstile",
    "g-recaptcha",
    "hcaptcha",
    "please verify you are human",
    "sign in to continue",
    "authwall",
)


def _normalize_enriched_person(
    *,
    template_slug: str,
    full_name: str,
    company: str,
    title: str,
    email: str,
    phone: str,
    linkedin_url: str,
    country: str,
    region: str,
    skills: list[str] | None = None,
) -> dict[str, Any]:
    contact_details = {
        k: v
        for k, v in {
            "email": email,
            "phone": phone,
            "linkedin_url": linkedin_url,
        }.items()
        if v
    }
    if template_slug == "candidates":
        return {
            "candidate_name": full_name or "Unknown Candidate",
            "expertise": title or "Technology & Operations",
            "years_of_experience": 5,
            "skills": skills or ["B2B", "Domain Expertise"],
            "country": country,
            "region": region,
            "contact_details": contact_details,
        }
    if template_slug == "sales_professionals":
        return {
            "salesperson_name": full_name or "Unknown Salesperson",
            "company": company or "Unknown Company",
            "nature_of_sales": title or "B2B Enterprise Sales",
            "territory": region,
            "country": country,
            "region": region,
            "contact_details": contact_details,
        }
    if template_slug == "product_service_offerings":
        return {
            "company": company or "Unknown Company",
            "offering_name": title or "B2B Solution",
            "contact_person": full_name or "Unknown Contact",
            "product_details": f"Enriched B2B profile for {company} ({title}).",
            "country": country,
            "region": region,
            "contact_details": contact_details,
        }
    return {
        "company": company or "Unknown Company",
        "hiring_manager": full_name or "Hiring Manager",
        "job_role": title or "Open Role",
        "job_description": f"Authorized B2B role discovery for {title} at {company}.",
        "requirements": ", ".join(skills or ["Domain expertise", "Regional compliance"]),
        "country": country,
        "region": region,
        "contact_details": contact_details,
    }


class LeadIngestionMCP:
    """
    mcp-lead-ingestion:
    Compliant adapters configured dynamically by Super Admin (Apollo, People Data Labs,
    Hunter.io, custom enrichment APIs, or licensed feeds), CSV/JSON/Sales Navigator batch
    importers, and robots.txt-respecting public pages.
    Strictly prohibits bypassing login walls, auth gates, or CAPTCHAs.
    """

    @staticmethod
    async def ingest_batch(
        ctx: SignedMCPContext,
        *,
        category_id: str,
        source_connector: str,
        records: list[dict[str, Any]],
        source_url: str | None = None,
        criteria: dict[str, Any] | None = None,
        db: AsyncSession | None = None,
    ) -> dict[str, Any]:
        ctx.assert_category_allowed(category_id)
        crit = criteria or {}
        template_slug = str(crit.get("template_slug") or "sales_professionals")
        country = str(crit.get("country") or "SG")
        region = str(crit.get("region") or "APAC")

        effective_connector = source_connector
        if effective_connector == "default_external_api" and db is not None:
            default_cfg = (
                await db.execute(
                    select(ExternalAPIConfig).where(
                        ExternalAPIConfig.is_default == True,  # noqa: E712
                        ExternalAPIConfig.is_enabled == True,  # noqa: E712
                    )
                )
            ).scalar_one_or_none()
            if default_cfg is None:
                raise ValueError("No default external API is enabled by Super Admin.")
            effective_connector = default_cfg.connector

        runtime = None
        is_db_custom = False
        if db is not None:
            cfg_exists = (
                await db.execute(
                    select(ExternalAPIConfig).where(
                        ExternalAPIConfig.connector == effective_connector
                    )
                )
            ).scalar_one_or_none()
            if cfg_exists is not None or effective_connector in ENRICHMENT_CONNECTORS:
                runtime = await resolve_connector_runtime(db, effective_connector)
                is_db_custom = cfg_exists is not None
        elif effective_connector in ENRICHMENT_CONNECTORS:
            runtime = await resolve_connector_runtime(None, effective_connector)

        if runtime is not None:
            if not runtime.is_enabled:
                raise PermissionError(
                    f"External API connector '{effective_connector}' is disabled by Super Admin."
                )
            if db is not None and ctx.tenant_id:
                credits_needed = 1 if runtime.provider_type == "pdl" else max(1, int(crit.get("limit", 1)))
                await consume_monthly_credits(
                    db,
                    tenant_id=ctx.tenant_id,
                    connector=effective_connector,
                    credits_needed=credits_needed,
                )

        resolved_records = list(records)

        if runtime is not None and runtime.provider_type == "pdl":
            if not runtime.api_key:
                raise ValueError(f"API token for '{effective_connector}' is not configured by Super Admin.")
            params: dict[str, Any] = {}
            if crit.get("linkedin_url"):
                params["profile"] = crit["linkedin_url"]
            elif crit.get("email"):
                params["email"] = crit["email"]
            elif crit.get("company") and crit.get("name"):
                params["company"] = crit["company"]
                params["name"] = crit["name"]
            else:
                raise ValueError("PDL connector requires criteria.linkedin_url, email, or (name + company).")

            async with httpx.AsyncClient(timeout=12.0) as client:
                resp = await client.get(
                    runtime.base_url or "https://api.peopledatalabs.com/v5/person/enrich",
                    headers={"X-Api-Key": runtime.api_key},
                    params=params,
                )
                resp.raise_for_status()
                data = resp.json().get("data") or {}
            resolved_records.append(
                _normalize_enriched_person(
                    template_slug=template_slug,
                    full_name=data.get("full_name", ""),
                    company=data.get("job_company_name", ""),
                    title=data.get("job_title", ""),
                    email=(data.get("work_email") or (data.get("emails") or [{}])[0].get("address", ""))
                    if isinstance(data.get("emails"), list) or data.get("work_email")
                    else "",
                    phone=(data.get("phone_numbers") or [""])[0]
                    if isinstance(data.get("phone_numbers"), list)
                    else "",
                    linkedin_url=data.get("linkedin_url", crit.get("linkedin_url", "")),
                    country=data.get("location_country", country),
                    region=region,
                    skills=data.get("skills") or [],
                )
            )

        elif runtime is not None and runtime.provider_type == "apollo":
            if not runtime.api_key:
                raise ValueError(f"API token for '{effective_connector}' is not configured by Super Admin.")
            payload = {
                "q_keywords": crit.get("keywords", ""),
                "person_locations": [crit.get("location") or country],
                "person_titles": crit.get("titles") or ([crit["title"]] if crit.get("title") else []),
                "page": 1,
                "per_page": int(crit.get("limit", 5)),
            }
            async with httpx.AsyncClient(timeout=12.0) as client:
                resp = await client.post(
                    runtime.base_url or "https://api.apollo.io/api/v1/mixed_people/search",
                    headers={
                        "X-Api-Key": runtime.api_key,
                        "Content-Type": "application/json",
                    },
                    json=payload,
                )
                resp.raise_for_status()
                people = resp.json().get("people") or []
            for p in people:
                org = p.get("organization") or {}
                resolved_records.append(
                    _normalize_enriched_person(
                        template_slug=template_slug,
                        full_name=p.get("name", ""),
                        company=org.get("name", ""),
                        title=p.get("title", ""),
                        email=p.get("email", ""),
                        phone=(p.get("phone_numbers") or [{}])[0].get("sanitized_number", "")
                        if isinstance(p.get("phone_numbers"), list) and p.get("phone_numbers")
                        else "",
                        linkedin_url=p.get("linkedin_url", ""),
                        country=p.get("country", country),
                        region=region,
                    )
                )

        elif runtime is not None and runtime.provider_type == "hunter":
            if not runtime.api_key:
                raise ValueError(f"API token for '{effective_connector}' is not configured by Super Admin.")
            domain = crit.get("domain")
            if not domain:
                raise ValueError("Hunter connector requires criteria.domain (e.g. 'company.com').")
            async with httpx.AsyncClient(timeout=12.0) as client:
                resp = await client.get(
                    runtime.base_url or "https://api.hunter.io/v2/domain-search",
                    params={
                        "domain": domain,
                        "api_key": runtime.api_key,
                        "limit": int(crit.get("limit", 5)),
                    },
                )
                resp.raise_for_status()
                body = resp.json().get("data") or {}
            company_name = body.get("organization") or domain
            for e in body.get("emails") or []:
                full_name = f"{e.get('first_name', '')} {e.get('last_name', '')}".strip()
                resolved_records.append(
                    _normalize_enriched_person(
                        template_slug=template_slug,
                        full_name=full_name,
                        company=company_name,
                        title=e.get("position", ""),
                        email=e.get("value", ""),
                        phone=e.get("phone_number", "") or "",
                        linkedin_url=e.get("linkedin", "") or "",
                        country=country,
                        region=region,
                    )
                )

        elif runtime is not None and is_db_custom and runtime.provider_type == "custom":
            if not runtime.base_url:
                raise ValueError(f"Custom external API '{effective_connector}' has no base_url configured.")
            headers = {"Content-Type": "application/json"}
            if runtime.api_key:
                headers["Authorization"] = f"Bearer {runtime.api_key}"
            async with httpx.AsyncClient(timeout=12.0) as client:
                resp = await client.post(
                    runtime.base_url,
                    headers=headers,
                    json={"criteria": crit, "template_slug": template_slug, "country": country, "region": region},
                )
                resp.raise_for_status()
                payload_out = resp.json()
            custom_items = payload_out.get("records") if isinstance(payload_out, dict) else payload_out
            if isinstance(custom_items, list):
                resolved_records.extend(custom_items)

        elif effective_connector == "public_web_robots" and source_url:
            parsed = urlparse(source_url)
            if parsed.scheme not in ("http", "https"):
                raise ValueError("Only http/https URLs are supported for public web ingestion.")
            robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
            rp = RobotFileParser()
            try:
                async with httpx.AsyncClient(timeout=6.0) as client:
                    rob_resp = await client.get(robots_url)
                    if rob_resp.status_code == 200:
                        rp.parse(rob_resp.text.splitlines())
                        if not rp.can_fetch("AntigravityComplianceBot/1.0", source_url):
                            raise PermissionError(f"Blocked by robots.txt policy at {robots_url}")
                    page_resp = await client.get(
                        source_url,
                        headers={"User-Agent": "AntigravityComplianceBot/1.0"},
                        follow_redirects=False,
                    )
                    if page_resp.status_code in (401, 403):
                        raise PermissionError("Refused: target page requires authentication or denies access.")
                    low = page_resp.text.lower()
                    if any(ind in low for ind in DISALLOWED_WALL_INDICATORS):
                        raise PermissionError(
                            "Refused: login wall, auth gate, or CAPTCHA detected. Bypass is strictly prohibited."
                        )
            except PermissionError:
                raise
            except Exception as exc:
                raise RuntimeError(f"Public web compliance fetch failed: {exc}") from exc

        return {
            "category_id": category_id,
            "source_connector": effective_connector,
            "ingested_count": len(resolved_records),
            "records": resolved_records,
        }

    @staticmethod
    def parse_csv_payload(csv_text: str) -> list[dict[str, Any]]:
        reader = csv.DictReader(io.StringIO(csv_text))
        rows: list[dict[str, Any]] = []
        for row in reader:
            item: dict[str, Any] = {}
            contact_details: dict[str, Any] = {}
            for k, v in row.items():
                if k in ("email", "phone", "linkedin_url"):
                    if v:
                        contact_details[k] = v
                elif k == "skills" and v:
                    item[k] = [s.strip() for s in v.split(",") if s.strip()]
                else:
                    item[k] = v
            if contact_details:
                item["contact_details"] = contact_details
            rows.append(item)
        return rows

    @staticmethod
    def parse_json_payload(json_text: str) -> list[dict[str, Any]]:
        data = json.loads(json_text)
        if isinstance(data, list):
            return data
        if isinstance(data, dict) and isinstance(data.get("records"), list):
            return data["records"]
        raise ValueError("JSON payload must be a list of objects or {'records': [...]}.")

"use client";

import React, { useCallback, useEffect, useState } from "react";
import { useAuth } from "@/components/AuthProvider";
import { Badge, Button, Card, CardHeader, Input, Textarea } from "@/components/ui/primitives";
import { apiFetch } from "@/lib/api";

interface TenantRow {
  tenant_id: string;
  slug: string;
  name: string;
  default_country: string;
  default_region: string;
}

interface Category {
  category_id: string;
  slug: string;
  name: string;
  default_jurisdiction: string;
}

interface Group {
  group_id: string;
  name: string;
  member_ids: string[];
}

interface UserRow {
  user_id: string;
  email: string;
  full_name: string;
  role: string;
}

interface PermRow {
  id: string;
  category_id: string;
  group_id: string;
  can_view_records: boolean;
  can_run_discovery: boolean;
  can_draft_outreach: boolean;
  can_approve_outreach: boolean;
  can_unmask_pii: boolean;
  can_manage_category_kb: boolean;
  can_export_csv: boolean;
  can_delete_records: boolean;
}

interface ExternalAPIRow {
  config_id: string;
  connector: string;
  display_name: string;
  provider_type: "pdl" | "apollo" | "hunter" | "custom";
  base_url: string;
  has_api_key: boolean;
  api_key_masked: string;
  subscription_tier: "FREE" | "PAID";
  monthly_token_limit: number;
  is_enabled: boolean;
  is_default: boolean;
  notes: string;
}

interface EnrichmentQuotaRow {
  connector: string;
  period_ym: string;
  tier: string;
  credits_used: number;
  monthly_limit: number;
  remaining_credits: number | null;
  unlimited: boolean;
  last_reset_utc: string;
  next_reset_utc: string;
}

interface ValidationResult {
  connector: string;
  provider_type: string;
  valid: boolean;
  status_code: number | null;
  message: string;
  vendor_plan: string | null;
  vendor_credits_remaining: number | null;
  vendor_credits_used: number | null;
  vendor_reset_date: string | null;
}

interface EmailConfigRow {
  config_id: string;
  provider_preset: string;
  display_name: string;
  smtp_host: string;
  smtp_port: number;
  smtp_sender: string;
  smtp_username: string;
  has_password: boolean;
  password_masked: string;
  use_tls: boolean;
  use_ssl: boolean;
  is_active: boolean;
  notes: string;
}

interface EmailTestResult {
  provider_preset: string;
  valid: boolean;
  delivery_mode: string;
  message: string;
  test_email_sent: boolean;
}

const PERM_FLAGS = [
  { key: "can_view_records", label: "View" },
  { key: "can_run_discovery", label: "Discover" },
  { key: "can_draft_outreach", label: "Draft" },
  { key: "can_approve_outreach", label: "Approve" },
  { key: "can_unmask_pii", label: "Unmask" },
  { key: "can_manage_category_kb", label: "KB" },
  { key: "can_export_csv", label: "CSV" },
  { key: "can_delete_records", label: "Erase" },
] as const;

export default function AdminPage() {
  const { user, refreshUser } = useAuth();
  const [tenants, setTenants] = useState<TenantRow[]>([]);
  const [targetTenantId, setTargetTenantId] = useState<string>("");
  const [categories, setCategories] = useState<Category[]>([]);
  const [groups, setGroups] = useState<Group[]>([]);
  const [users, setUsers] = useState<UserRow[]>([]);
  const [perms, setPerms] = useState<PermRow[]>([]);

  // Forms
  const [catSlug, setCatSlug] = useState("");
  const [catName, setCatName] = useState("");
  const [catJurisdiction, setCatJurisdiction] = useState("SG-PDPA");
  const [groupName, setGroupName] = useState("");

  // Custom Entity Schema Builder
  const [tplSlug, setTplSlug] = useState("partner_resellers");
  const [tplName, setTplName] = useState("Partner Resellers");
  const [tplFields, setTplFields] = useState("company, partner_tier, contact_person, country, region");
  const [tplPii, setTplPii] = useState("contact_person, contact_details.email, contact_details.phone");

  const [statusMsg, setStatusMsg] = useState("");
  const [error, setError] = useState("");

  // Super Admin External API Config & Quota state
  const [extApis, setExtApis] = useState<ExternalAPIRow[]>([]);
  const [quotas, setQuotas] = useState<EnrichmentQuotaRow[]>([]);
  const [validatingConnector, setValidatingConnector] = useState<string | null>(null);
  const [validationRes, setValidationRes] = useState<ValidationResult | null>(null);
  const [apiConnector, setApiConnector] = useState("pdl_free_api");
  const [apiDisplayName, setApiDisplayName] = useState("People Data Labs (PDL)");
  const [apiProviderType, setApiProviderType] = useState<"pdl" | "apollo" | "hunter" | "custom">("pdl");
  const [apiBaseUrl, setApiBaseUrl] = useState("https://api.peopledatalabs.com/v5/person/enrich");
  const [apiToken, setApiToken] = useState("");
  const [apiTier, setApiTier] = useState<"FREE" | "PAID">("FREE");
  const [apiMonthlyLimit, setApiMonthlyLimit] = useState(100);
  const [apiEnabled, setApiEnabled] = useState(true);
  const [apiDefault, setApiDefault] = useState(true);
  const [apiNotes, setApiNotes] = useState("");

  // Email Dispatch Configuration & Test state
  const [emailConfigs, setEmailConfigs] = useState<EmailConfigRow[]>([]);
  const [emailPreset, setEmailPreset] = useState("thenewgeninfotech");
  const [emailDisplayName, setEmailDisplayName] = useState("thenewgeninfotech.com (HostGator SMTP)");
  const [emailHost, setEmailHost] = useState("mail.thenewgeninfotech.com");
  const [emailPort, setEmailPort] = useState(465);
  const [emailSender, setEmailSender] = useState("consulting@thenewgeninfotech.com");
  const [emailUsername, setEmailUsername] = useState("consulting@thenewgeninfotech.com");
  const [emailPassword, setEmailPassword] = useState("");
  const [emailUseTls, setEmailUseTls] = useState(false);
  const [emailUseSsl, setEmailUseSsl] = useState(true);
  const [emailActive, setEmailActive] = useState(true);
  const [emailNotes, setEmailNotes] = useState("");
  const [emailTestRecipient, setEmailTestRecipient] = useState("");
  const [testingEmail, setTestingEmail] = useState(false);
  const [savingEmail, setSavingEmail] = useState(false);
  const [emailTestRes, setEmailTestRes] = useState<EmailTestResult | null>(null);
  const [emailFeedback, setEmailFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const loadAdminData = useCallback(async () => {
    if (!user || (user.role !== "CLIENT_ADMIN" && user.role !== "SUPERUSER")) return;
    try {
      let scopedTenantId = user.tenant_id || "";
      if (user.role === "SUPERUSER") {
        const [list, tList] = await Promise.all([
          apiFetch<ExternalAPIRow[]>("/governance/external-apis"),
          apiFetch<TenantRow[]>("/governance/tenants"),
        ]);
        setExtApis(list);
        setTenants(tList);
        scopedTenantId = targetTenantId || tList[0]?.tenant_id || "";
        if (!targetTenantId && scopedTenantId) {
          setTargetTenantId(scopedTenantId);
        }
      }
      const q = user.role === "SUPERUSER" && scopedTenantId ? `?tenant_id=${scopedTenantId}` : "";
      const [c, g, u, p, qRows, eRows] = await Promise.all([
        apiFetch<Category[]>(`/governance/categories${q}`),
        apiFetch<Group[]>(`/governance/groups${q}`),
        apiFetch<UserRow[]>(`/governance/users${q}`),
        apiFetch<PermRow[]>(`/governance/permissions${q}`),
        apiFetch<EnrichmentQuotaRow[]>(`/governance/enrichment-quotas${q}`),
        apiFetch<EmailConfigRow[]>("/governance/email-configs"),
      ]);
      setCategories(c);
      setGroups(g);
      setUsers(u);
      setPerms(p);
      setQuotas(qRows);
      setEmailConfigs(eRows);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load admin console");
    }
  }, [user, targetTenantId]);

  useEffect(() => {
    loadAdminData();
  }, [loadAdminData]);

  const createCategory = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    try {
      await apiFetch("/governance/categories", {
        method: "POST",
        body: JSON.stringify({
          tenant_id: user?.role === "SUPERUSER" ? targetTenantId || null : null,
          slug: catSlug,
          name: catName,
          default_jurisdiction: catJurisdiction,
        }),
      });
      setCatSlug("");
      setCatName("");
      setStatusMsg("Category created.");
      await loadAdminData();
      await refreshUser();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create category");
    }
  };

  const createGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    try {
      await apiFetch("/governance/groups", {
        method: "POST",
        body: JSON.stringify({
          tenant_id: user?.role === "SUPERUSER" ? targetTenantId || null : null,
          name: groupName,
          description: "Team group",
        }),
      });
      setGroupName("");
      setStatusMsg("User Group created.");
      await loadAdminData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create group");
    }
  };

  const togglePermission = async (
    categoryId: string,
    groupId: string,
    flag: string,
    nextVal: boolean
  ) => {
    const existing = perms.find((p) => p.category_id === categoryId && p.group_id === groupId);
    const body = {
      category_id: categoryId,
      group_id: groupId,
      can_view_records: existing?.can_view_records || false,
      can_run_discovery: existing?.can_run_discovery || false,
      can_draft_outreach: existing?.can_draft_outreach || false,
      can_approve_outreach: existing?.can_approve_outreach || false,
      can_unmask_pii: existing?.can_unmask_pii || false,
      can_manage_category_kb: existing?.can_manage_category_kb || false,
      can_export_csv: existing?.can_export_csv || false,
      can_delete_records: existing?.can_delete_records || false,
      [flag]: nextVal,
    };
    await apiFetch("/governance/permissions", { method: "PUT", body: JSON.stringify(body) });
    await loadAdminData();
  };

  const toggleMember = async (groupId: string, userId: string, isMember: boolean) => {
    if (isMember) {
      await apiFetch(`/governance/groups/${groupId}/members/${userId}`, { method: "DELETE" });
    } else {
      await apiFetch(`/governance/groups/${groupId}/members`, {
        method: "POST",
        body: JSON.stringify({ user_id: userId }),
      });
    }
    await loadAdminData();
  };

  const createCustomTemplate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    const fieldNames = tplFields.split(",").map((s) => s.trim()).filter(Boolean);
    const properties: Record<string, unknown> = {
      contact_details: {
        type: "object",
        properties: {
          email: { type: "string", format: "email" },
          phone: { type: "string" },
          linkedin_url: { type: "string" },
        },
      },
    };
    for (const f of fieldNames) {
      properties[f] = { type: "string", title: f.replace(/_/g, " ") };
    }
    try {
      await apiFetch("/governance/templates", {
        method: "POST",
        body: JSON.stringify({
          slug: tplSlug,
          display_name: tplName,
          description: "Custom Client Admin Entity Template",
          json_schema: { type: "object", required: fieldNames, properties },
          pii_field_paths: tplPii.split(",").map((s) => s.trim()).filter(Boolean),
          default_outreach_prompt_template: `Draft a compliant outreach note to {{PERSON_1}} using ${tplName} fields.`,
        }),
      });
      setStatusMsg(`Custom entity template '${tplName}' saved.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save template");
    }
  };

  const selectExtApiForEdit = (row: ExternalAPIRow) => {
    setApiConnector(row.connector);
    setApiDisplayName(row.display_name);
    setApiProviderType(row.provider_type);
    setApiBaseUrl(row.base_url);
    setApiToken("");
    setApiTier(row.subscription_tier);
    setApiMonthlyLimit(row.monthly_token_limit);
    setApiEnabled(row.is_enabled);
    setApiDefault(row.is_default);
    setApiNotes(row.notes);
  };

  const saveExternalApiConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setStatusMsg("");
    try {
      await apiFetch(`/governance/external-apis/${encodeURIComponent(apiConnector.trim())}`, {
        method: "PUT",
        body: JSON.stringify({
          display_name: apiDisplayName,
          provider_type: apiProviderType,
          base_url: apiBaseUrl,
          api_token: apiToken.trim() ? apiToken.trim() : null,
          subscription_tier: apiTier,
          monthly_token_limit: Number(apiMonthlyLimit),
          is_enabled: apiEnabled,
          is_default: apiDefault,
          notes: apiNotes,
        }),
      });
      setApiToken("");
      setStatusMsg(`Saved external API '${apiConnector}' (token encrypted at rest).`);
      await loadAdminData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save external API configuration");
    }
  };

  const validateExternalApi = async (connector: string, unsavedToken?: string) => {
    setError("");
    setValidationRes(null);
    setValidatingConnector(connector);
    try {
      const res = await apiFetch<ValidationResult>(
        `/governance/external-apis/${encodeURIComponent(connector)}/validate`,
        {
          method: "POST",
          body: JSON.stringify({
            api_token: unsavedToken && unsavedToken.trim() ? unsavedToken.trim() : null,
          }),
        }
      );
      setValidationRes(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Validation failed");
    } finally {
      setValidatingConnector(null);
    }
  };

  const selectEmailPreset = (row: EmailConfigRow) => {
    setEmailPreset(row.provider_preset);
    setEmailDisplayName(row.display_name);
    setEmailHost(row.smtp_host);
    setEmailPort(row.smtp_port);
    setEmailSender(row.smtp_sender);
    setEmailUsername(row.smtp_username);
    setEmailPassword("");
    setEmailUseTls(row.use_tls);
    setEmailUseSsl(row.use_ssl);
    setEmailActive(true);
    setEmailNotes(row.notes);
    setEmailTestRes(null);
    setEmailFeedback(null);
  };

  const persistEmailConfig = async (forceActive?: boolean): Promise<EmailConfigRow | null> => {
    setError("");
    setStatusMsg("");
    setEmailFeedback(null);
    setSavingEmail(true);
    const desiredActive = forceActive ?? emailActive;
    try {
      const saved = await apiFetch<EmailConfigRow>(
        `/governance/email-configs/${encodeURIComponent(emailPreset)}`,
        {
          method: "PUT",
          body: JSON.stringify({
            display_name: emailDisplayName,
            smtp_host: emailHost,
            smtp_port: Number(emailPort),
            smtp_sender: emailSender,
            smtp_username: emailUsername,
            smtp_password: emailPassword.trim() ? emailPassword.trim() : null,
            use_tls: emailUseTls,
            use_ssl: emailUseSsl,
            is_active: desiredActive,
            notes: emailNotes,
          }),
        }
      );
      setEmailPassword("");
      setEmailActive(saved.is_active);
      setEmailFeedback({
        kind: "ok",
        text: `Saved '${saved.provider_preset}' (${saved.is_active ? "ACTIVE outbound mailer" : "INACTIVE"}).`,
      });
      await loadAdminData();
      return saved;
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to save email configuration";
      setEmailFeedback({ kind: "err", text: msg });
      setError(msg);
      return null;
    } finally {
      setSavingEmail(false);
    }
  };

  const saveEmailConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    await persistEmailConfig();
  };

  const saveActivateAndTestEmail = async () => {
    setEmailActive(true);
    const saved = await persistEmailConfig(true);
    if (saved) {
      await runEmailTest(saved.provider_preset, true);
    }
  };

  const activateEmailRow = async (row: EmailConfigRow) => {
    if (row.provider_preset !== "local_sandbox" && !row.has_password) {
      selectEmailPreset(row);
      setEmailFeedback({
        kind: "err",
        text: `Enter the SMTP Password / App Password for '${row.provider_preset}' below, then click "Save, Activate & Test".`,
      });
      return;
    }
    setEmailFeedback(null);
    try {
      const saved = await apiFetch<EmailConfigRow>(
        `/governance/email-configs/${encodeURIComponent(row.provider_preset)}`,
        {
          method: "PUT",
          body: JSON.stringify({
            display_name: row.display_name,
            smtp_host: row.smtp_host,
            smtp_port: row.smtp_port,
            smtp_sender: row.smtp_sender,
            smtp_username: row.smtp_username,
            smtp_password: null,
            use_tls: row.use_tls,
            use_ssl: row.use_ssl,
            is_active: true,
            notes: row.notes,
          }),
        }
      );
      setEmailFeedback({ kind: "ok", text: `Activated '${saved.provider_preset}' as the live email dispatcher.` });
      await loadAdminData();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to activate mailer";
      setEmailFeedback({ kind: "err", text: msg });
    }
  };

  const runEmailTest = async (presetOverride?: string, useSavedOnly = false) => {
    const targetPreset = presetOverride || emailPreset;
    setError("");
    setEmailTestRes(null);
    setTestingEmail(true);
    try {
      const body =
        useSavedOnly || (presetOverride && presetOverride !== emailPreset)
          ? { test_recipient: emailTestRecipient.trim() || null }
          : {
              smtp_host: emailHost,
              smtp_port: Number(emailPort),
              smtp_sender: emailSender,
              smtp_username: emailUsername,
              smtp_password: emailPassword.trim() ? emailPassword.trim() : null,
              use_tls: emailUseTls,
              use_ssl: emailUseSsl,
              test_recipient: emailTestRecipient.trim() || null,
            };
      const res = await apiFetch<EmailTestResult>(
        `/governance/email-configs/${encodeURIComponent(targetPreset)}/test`,
        {
          method: "POST",
          body: JSON.stringify(body),
        }
      );
      setEmailTestRes(res);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Email test failed";
      setEmailFeedback({ kind: "err", text: msg });
      setError(msg);
    } finally {
      setTestingEmail(false);
    }
  };

  const resetConnectorQuota = async (connector?: string) => {
    setError("");
    setStatusMsg("");
    try {
      const params = new URLSearchParams();
      if (connector) params.set("connector", connector);
      if (user?.role === "SUPERUSER" && targetTenantId) params.set("tenant_id", targetTenantId);
      const qs = params.toString() ? `?${params.toString()}` : "";
      await apiFetch(`/governance/enrichment-quotas/reset${qs}`, { method: "POST" });
      setStatusMsg(`Monthly quota counter reset for ${connector || "all connectors"}.`);
      await loadAdminData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to reset quota");
    }
  };

  const openBreakGlass = async () => {
    if (!targetTenantId) return;
    setError("");
    setStatusMsg("");
    try {
      const res = await apiFetch<{ session_id: string; expires_at_utc: string }>("/auth/break-glass", {
        method: "POST",
        body: JSON.stringify({
          target_tenant_id: targetTenantId,
          reason: "Super Admin governance & PII verification session",
          approved_by: user?.email || "SUPERUSER",
          duration_minutes: 30,
        }),
      });
      setStatusMsg(`Break-glass PII session active until ${new Date(res.expires_at_utc).toLocaleTimeString()}.`);
      await refreshUser();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to open break-glass session");
    }
  };

  if (user?.role !== "CLIENT_ADMIN" && user?.role !== "SUPERUSER") {
    return (
      <Card className="p-8 text-center text-sm text-slate-500">
        Admin Governance Console requires the CLIENT_ADMIN or SUPERUSER role.
      </Card>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">
            {user.role === "SUPERUSER" ? "Super Admin & Tenant Governance Console" : "Admin Governance Console"}
          </h1>
          <p className="text-sm text-slate-500">
            {user.role === "SUPERUSER"
              ? "Manage external APIs, encrypted tokens, and govern categories, groups, permissions, and custom schemas across all tenants."
              : "Manage Categories, Custom Entity Schemas, User Groups, and the Category-Group Permission Matrix."}
          </p>
        </div>

        {user.role === "SUPERUSER" && tenants.length > 0 && (
          <div className="flex flex-wrap items-center gap-2">
            <label className="text-xs font-semibold uppercase text-slate-500">Target Tenant:</label>
            <select
              value={targetTenantId}
              onChange={(e) => setTargetTenantId(e.target.value)}
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-800"
            >
              {tenants.map((t) => (
                <option key={t.tenant_id} value={t.tenant_id}>
                  {t.name} ({t.default_country})
                </option>
              ))}
            </select>
            <Button variant="secondary" size="sm" onClick={openBreakGlass}>
              Open Break-Glass PII (30m)
            </Button>
          </div>
        )}
      </div>

      {error && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-2 text-sm text-rose-700">
          {error}
        </div>
      )}
      {statusMsg && (
        <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-2 text-sm text-emerald-800">
          {statusMsg}
        </div>
      )}

      {user.role === "SUPERUSER" && (
        <>
          <Card>
            <CardHeader
              title="Configured External Enrichment APIs"
              subtitle="Click Edit on any row to select it, update its token, or switch FREE / PAID tier"
            />
            <div className="overflow-x-auto p-5">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="py-2 pr-3">Connector</th>
                    <th className="py-2 pr-3">Provider</th>
                    <th className="py-2 pr-3">Tier / Monthly Limit</th>
                    <th className="py-2 pr-3">Token</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {extApis.map((row) => (
                    <tr key={row.config_id}>
                      <td className="py-2.5 pr-3">
                        <div className="font-semibold text-slate-900">{row.display_name}</div>
                        <div className="font-mono text-[11px] text-slate-500">{row.connector}</div>
                      </td>
                      <td className="py-2.5 pr-3">
                        <Badge variant="indigo">{row.provider_type.toUpperCase()}</Badge>
                      </td>
                      <td className="py-2.5 pr-3">
                        <Badge variant={row.subscription_tier === "PAID" ? "green" : "amber"}>
                          {row.subscription_tier}
                        </Badge>{" "}
                        <span className="ml-1 text-slate-600">
                          {row.monthly_token_limit === 0 ? "Unlimited" : `${row.monthly_token_limit}/mo`}
                        </span>
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px]">
                        {row.has_api_key ? (
                          <Badge variant="green">{row.api_key_masked}</Badge>
                        ) : (
                          <Badge variant="red">Not Set</Badge>
                        )}
                      </td>
                      <td className="py-2.5 pr-3">
                        <Badge variant={row.is_enabled ? "green" : "slate"}>
                          {row.is_enabled ? "ENABLED" : "DISABLED"}
                        </Badge>{" "}
                        {row.is_default && <Badge variant="blue">DEFAULT</Badge>}
                      </td>
                      <td className="py-2.5">
                        <div className="flex flex-wrap gap-1.5">
                          <Button size="sm" variant="secondary" onClick={() => selectExtApiForEdit(row)}>
                            Edit / Set Token
                          </Button>
                          <Button
                            size="sm"
                            variant="secondary"
                            disabled={validatingConnector === row.connector}
                            onClick={() => validateExternalApi(row.connector)}
                          >
                            {validatingConnector === row.connector ? "Checking..." : "Test Key"}
                          </Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>

          <Card>
            <CardHeader
              title="Configure or Add External API Connector"
              subtitle="API tokens are AES-256-GCM encrypted using the platform Master KEK and never returned in plaintext"
            />
            <form onSubmit={saveExternalApiConfig} className="grid grid-cols-1 gap-3 p-5 md:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600">Connector Slug</label>
                <Input
                  required
                  value={apiConnector}
                  onChange={(e) => setApiConnector(e.target.value)}
                  placeholder="e.g. pdl_free_api or custom_linkedin_feed"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600">Display Name</label>
                <Input
                  required
                  value={apiDisplayName}
                  onChange={(e) => setApiDisplayName(e.target.value)}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600">Provider Type</label>
                <select
                  value={apiProviderType}
                  onChange={(e) =>
                    setApiProviderType(e.target.value as "pdl" | "apollo" | "hunter" | "custom")
                  }
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                >
                  <option value="pdl">People Data Labs (PDL)</option>
                  <option value="apollo">Apollo.io</option>
                  <option value="hunter">Hunter.io</option>
                  <option value="custom">Custom REST Endpoint</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600">Endpoint Base URL</label>
                <Input
                  value={apiBaseUrl}
                  onChange={(e) => setApiBaseUrl(e.target.value)}
                  placeholder="https://api.peopledatalabs.com/v5/person/enrich"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600">
                  API Token / Key (leave blank to keep existing stored token)
                </label>
                <Input
                  type="password"
                  value={apiToken}
                  onChange={(e) => setApiToken(e.target.value)}
                  placeholder="Paste vendor API key/token"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">Subscription Tier</label>
                  <select
                    value={apiTier}
                    onChange={(e) => setApiTier(e.target.value as "FREE" | "PAID")}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                  >
                    <option value="FREE">FREE (Monthly Reset Cap)</option>
                    <option value="PAID">PAID</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">
                    Monthly Token Limit (0 = Unlimited)
                  </label>
                  <Input
                    type="number"
                    min={0}
                    value={apiMonthlyLimit}
                    onChange={(e) => setApiMonthlyLimit(Number(e.target.value))}
                  />
                </div>
              </div>
              <div className="md:col-span-2">
                <label className="mb-1 block text-xs font-medium text-slate-600">
                  Available Token Details &amp; Plan Notes
                </label>
                <Textarea
                  rows={2}
                  value={apiNotes}
                  onChange={(e) => setApiNotes(e.target.value)}
                  placeholder="e.g. Free tier 100 credits/mo resets on 1st UTC; upgrade to PAID when scaling."
                />
              </div>
              <div className="flex items-center gap-6 md:col-span-2">
                <label className="flex items-center gap-2 text-sm text-slate-700">
                  <input
                    type="checkbox"
                    checked={apiEnabled}
                    onChange={(e) => setApiEnabled(e.target.checked)}
                    className="h-4 w-4 accent-blue-600"
                  />
                  Enable Connector for Discovery
                </label>
                <label className="flex items-center gap-2 text-sm text-slate-700">
                  <input
                    type="checkbox"
                    checked={apiDefault}
                    onChange={(e) => setApiDefault(e.target.checked)}
                    className="h-4 w-4 accent-blue-600"
                  />
                  Set as Platform Default API
                </label>
              </div>
              <div className="flex flex-wrap gap-2 md:col-span-2">
                <Button type="submit">Save External API Configuration</Button>
                <Button
                  type="button"
                  variant="secondary"
                  disabled={validatingConnector === apiConnector}
                  onClick={() => validateExternalApi(apiConnector, apiToken)}
                >
                  {validatingConnector === apiConnector
                    ? "Testing Key..."
                    : "Test Key & Check Live Balance"}
                </Button>
              </div>
            </form>
            {validationRes && (
              <div
                className={`mx-5 mb-5 rounded-lg border p-3 text-xs ${
                  validationRes.valid
                    ? "border-emerald-200 bg-emerald-50 text-emerald-900"
                    : "border-rose-200 bg-rose-50 text-rose-900"
                }`}
              >
                <div className="flex flex-wrap items-center gap-2 font-semibold">
                  <Badge variant={validationRes.valid ? "green" : "red"}>
                    {validationRes.valid ? "VALID API KEY" : "INVALID / BLOCKED"}
                  </Badge>
                  <span>{validationRes.connector}</span>
                  {validationRes.status_code !== null && (
                    <span className="font-mono">HTTP {validationRes.status_code}</span>
                  )}
                </div>
                <p className="mt-1">{validationRes.message}</p>
                <div className="mt-2 flex flex-wrap gap-4 text-[11px]">
                  {validationRes.vendor_plan && (
                    <span>
                      <strong>Vendor Plan:</strong> {validationRes.vendor_plan}
                    </span>
                  )}
                  {validationRes.vendor_credits_remaining !== null && (
                    <span>
                      <strong>Vendor Credits Remaining:</strong>{" "}
                      {validationRes.vendor_credits_remaining}
                    </span>
                  )}
                  {validationRes.vendor_credits_used !== null && (
                    <span>
                      <strong>Vendor Credits Used:</strong> {validationRes.vendor_credits_used}
                    </span>
                  )}
                  {validationRes.vendor_reset_date && (
                    <span>
                      <strong>Vendor Reset Date:</strong> {validationRes.vendor_reset_date}
                    </span>
                  )}
                </div>
              </div>
            )}
          </Card>

          <Card>
            <CardHeader
              title="Monthly Token Availability & Quota Tracker"
              subtitle="Per-tenant monthly usage (auto-resets every UTC month YYYY-MM) with manual test reset"
              action={
                <Button size="sm" variant="secondary" onClick={() => resetConnectorQuota()}>
                  Reset All Counters
                </Button>
              }
            />
            <div className="overflow-x-auto p-5">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="py-2 pr-3">Connector</th>
                    <th className="py-2 pr-3">Period (UTC)</th>
                    <th className="py-2 pr-3">Tier</th>
                    <th className="py-2 pr-3">Used / Limit</th>
                    <th className="py-2 pr-3">Available Tokens</th>
                    <th className="py-2 pr-3">Next Auto-Reset</th>
                    <th className="py-2">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {quotas.map((q) => (
                    <tr key={q.connector}>
                      <td className="py-2 pr-3 font-mono font-semibold text-slate-800">
                        {q.connector}
                      </td>
                      <td className="py-2 pr-3 text-slate-600">{q.period_ym}</td>
                      <td className="py-2 pr-3">
                        <Badge variant={q.tier === "PAID" ? "green" : "amber"}>{q.tier}</Badge>
                      </td>
                      <td className="py-2 pr-3 text-slate-700">
                        {q.credits_used} / {q.unlimited ? "∞" : q.monthly_limit}
                      </td>
                      <td className="py-2 pr-3">
                        <Badge
                          variant={
                            q.unlimited || (q.remaining_credits ?? 0) > 0 ? "green" : "red"
                          }
                        >
                          {q.unlimited ? "Unlimited" : `${q.remaining_credits} left`}
                        </Badge>
                      </td>
                      <td className="py-2 pr-3 text-slate-500">
                        {new Date(q.next_reset_utc).toLocaleDateString()}
                      </td>
                      <td className="py-2">
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => resetConnectorQuota(q.connector)}
                        >
                          Reset
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </>
      )}

      {/* Email Dispatch Configuration & Test (Local / thenewgeninfotech / Gmail) */}
      <Card>
        <CardHeader
          title="Email Dispatch Configuration & Test (Local / thenewgeninfotech.com / Gmail)"
          subtitle="Select a mailer preset, save encrypted SMTP/API credentials, test connection, or send a live test email"
        />
        <div className="space-y-5 p-5">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500">
                  <th className="py-2 pr-3">Mailer Preset</th>
                  <th className="py-2 pr-3">SMTP Host / Port</th>
                  <th className="py-2 pr-3">Sender</th>
                  <th className="py-2 pr-3">Password / Key</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {emailConfigs.map((row) => (
                  <tr key={row.config_id}>
                    <td className="py-2.5 pr-3">
                      <div className="font-semibold text-slate-900">{row.display_name}</div>
                      <div className="font-mono text-[11px] text-slate-500">{row.provider_preset}</div>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-600">
                      {row.smtp_host ? `${row.smtp_host}:${row.smtp_port}` : "Local Queue"}
                    </td>
                    <td className="py-2.5 pr-3 text-slate-700">{row.smtp_sender || "-"}</td>
                    <td className="py-2.5 pr-3">
                      {row.provider_preset === "local_sandbox" ? (
                        <Badge variant="slate">Not Needed</Badge>
                      ) : row.has_password ? (
                        <Badge variant="green">{row.password_masked}</Badge>
                      ) : (
                        <Badge variant="red">Not Set</Badge>
                      )}
                    </td>
                    <td className="py-2.5 pr-3">
                      <Badge variant={row.is_active ? "green" : "slate"}>
                        {row.is_active ? "ACTIVE" : "INACTIVE"}
                      </Badge>
                    </td>
                    <td className="py-2.5">
                      <div className="flex flex-wrap gap-1.5">
                        <Button size="sm" variant="secondary" onClick={() => selectEmailPreset(row)}>
                          Configure
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={testingEmail}
                          onClick={() => runEmailTest(row.provider_preset, true)}
                        >
                          Test Saved
                        </Button>
                        {!row.is_active && (
                          <Button
                            size="sm"
                            disabled={savingEmail}
                            onClick={() => activateEmailRow(row)}
                          >
                            Activate
                          </Button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <form onSubmit={saveEmailConfig} className="grid grid-cols-1 gap-3 border-t border-slate-100 pt-4 md:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-600">Mailer Preset</label>
              <select
                value={emailPreset}
                onChange={(e) => {
                  const p = e.target.value;
                  const existing = emailConfigs.find((x) => x.provider_preset === p);
                  if (existing) {
                    selectEmailPreset(existing);
                    return;
                  }
                  setEmailPreset(p);
                  if (p === "gmail") {
                    setEmailDisplayName("Gmail SMTP (App Password)");
                    setEmailHost("smtp.gmail.com");
                    setEmailPort(587);
                    setEmailUseTls(true);
                    setEmailUseSsl(false);
                  } else if (p === "thenewgeninfotech") {
                    setEmailDisplayName("thenewgeninfotech.com (HostGator SMTP)");
                    setEmailHost("mail.thenewgeninfotech.com");
                    setEmailPort(465);
                    setEmailSender("consulting@thenewgeninfotech.com");
                    setEmailUsername("consulting@thenewgeninfotech.com");
                    setEmailUseTls(false);
                    setEmailUseSsl(true);
                  } else if (p === "local_sandbox") {
                    setEmailDisplayName("Local Sandbox Queue (No External Send)");
                    setEmailHost("");
                  }
                }}
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
              >
                <option value="local_sandbox">Local Sandbox Queue (Simulated)</option>
                <option value="thenewgeninfotech">thenewgeninfotech.com (HostGator SMTP)</option>
                <option value="gmail">Gmail SMTP (App Password)</option>
                <option value="custom_smtp">Custom SMTP Server</option>
                <option value="resend">Resend API</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-600">Display Name</label>
              <Input
                required
                value={emailDisplayName}
                onChange={(e) => setEmailDisplayName(e.target.value)}
              />
            </div>

            {emailPreset !== "local_sandbox" && (
              <>
                {emailPreset !== "resend" && (
                  <>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-slate-600">SMTP Host</label>
                      <Input
                        value={emailHost}
                        onChange={(e) => setEmailHost(e.target.value)}
                        placeholder="mail.thenewgeninfotech.com or smtp.gmail.com"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-slate-600">SMTP Port</label>
                      <Input
                        type="number"
                        value={emailPort}
                        onChange={(e) => setEmailPort(Number(e.target.value))}
                      />
                    </div>
                  </>
                )}
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">Sender Email (From)</label>
                  <Input
                    value={emailSender}
                    onChange={(e) => setEmailSender(e.target.value)}
                    placeholder="consulting@thenewgeninfotech.com"
                  />
                </div>
                {emailPreset !== "resend" && (
                  <div>
                    <label className="mb-1 block text-xs font-medium text-slate-600">SMTP Username</label>
                    <Input
                      value={emailUsername}
                      onChange={(e) => setEmailUsername(e.target.value)}
                      placeholder="consulting@thenewgeninfotech.com"
                    />
                  </div>
                )}
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">
                    {emailPreset === "resend"
                      ? "Resend API Key"
                      : "SMTP Password / Gmail App Password (blank keeps existing)"}
                  </label>
                  <Input
                    type="password"
                    value={emailPassword}
                    onChange={(e) => setEmailPassword(e.target.value)}
                    placeholder="Encrypted with AES-256-GCM at rest"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-600">
                    Test Recipient Email (optional — sends a real test email if filled)
                  </label>
                  <Input
                    type="email"
                    value={emailTestRecipient}
                    onChange={(e) => setEmailTestRecipient(e.target.value)}
                    placeholder="your-inbox@example.com"
                  />
                </div>
                {emailPreset !== "resend" && (
                  <div className="flex items-center gap-6 md:col-span-2">
                    <label className="flex items-center gap-2 text-xs text-slate-700">
                      <input
                        type="checkbox"
                        checked={emailUseSsl}
                        onChange={(e) => setEmailUseSsl(e.target.checked)}
                        className="h-4 w-4 accent-blue-600"
                      />
                      Use SSL (Port 465 — HostGator)
                    </label>
                    <label className="flex items-center gap-2 text-xs text-slate-700">
                      <input
                        type="checkbox"
                        checked={emailUseTls}
                        onChange={(e) => setEmailUseTls(e.target.checked)}
                        className="h-4 w-4 accent-blue-600"
                      />
                      Use STARTTLS (Port 587 — Gmail / HostGator TLS)
                    </label>
                  </div>
                )}
              </>
            )}

            <div className="flex items-center gap-6 md:col-span-2">
              <label className="flex items-center gap-2 text-sm text-slate-700">
                <input
                  type="checkbox"
                  checked={emailActive}
                  onChange={(e) => setEmailActive(e.target.checked)}
                  className="h-4 w-4 accent-blue-600"
                />
                Set as Active Email Dispatcher
              </label>
            </div>

            <div className="flex flex-wrap gap-2 md:col-span-2">
              <Button type="button" disabled={savingEmail || testingEmail} onClick={saveActivateAndTestEmail}>
                {savingEmail || testingEmail ? "Saving & Testing..." : "Save, Activate & Test"}
              </Button>
              <Button type="submit" variant="secondary" disabled={savingEmail}>
                Save Email Configuration
              </Button>
              <Button
                type="button"
                variant="secondary"
                disabled={testingEmail}
                onClick={() => runEmailTest()}
              >
                {testingEmail ? "Testing Connection..." : "Test Connection / Send Test Email"}
              </Button>
            </div>
          </form>

          {emailFeedback && (
            <div
              className={`rounded-lg border p-3 text-xs font-medium ${
                emailFeedback.kind === "ok"
                  ? "border-emerald-200 bg-emerald-50 text-emerald-900"
                  : "border-rose-200 bg-rose-50 text-rose-900"
              }`}
            >
              {emailFeedback.text}
            </div>
          )}

          {emailTestRes && (
            <div
              className={`rounded-lg border p-3 text-xs ${
                emailTestRes.valid
                  ? "border-emerald-200 bg-emerald-50 text-emerald-900"
                  : "border-rose-200 bg-rose-50 text-rose-900"
              }`}
            >
              <div className="flex items-center gap-2 font-semibold">
                <Badge variant={emailTestRes.valid ? "green" : "red"}>
                  {emailTestRes.valid ? "EMAIL CHECK PASSED" : "EMAIL CHECK FAILED"}
                </Badge>
                <span className="font-mono">{emailTestRes.delivery_mode}</span>
              </div>
              <p className="mt-1">{emailTestRes.message}</p>
            </div>
          )}
        </div>
      </Card>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader title="Create Category" subtitle="Boundary for records, KB & outreach" />
          <form onSubmit={createCategory} className="space-y-3 p-5">
            <Input
              required
              placeholder="Slug (e.g. sg-tech-hiring)"
              value={catSlug}
              onChange={(e) => setCatSlug(e.target.value)}
            />
            <Input
              required
              placeholder="Display Name (e.g. SG Tech Hiring)"
              value={catName}
              onChange={(e) => setCatName(e.target.value)}
            />
            <select
              value={catJurisdiction}
              onChange={(e) => setCatJurisdiction(e.target.value)}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            >
              <option value="SG-PDPA">SG-PDPA</option>
              <option value="EU-GDPR">EU-GDPR</option>
              <option value="GLOBAL">GLOBAL</option>
            </select>
            <Button type="submit">Create Category</Button>
          </form>
        </Card>

        <Card>
          <CardHeader title="Create User Group" subtitle="Assign users & category permissions" />
          <form onSubmit={createGroup} className="space-y-3 p-5">
            <Input
              required
              placeholder="Group Name (e.g. SG Recruiting Squad)"
              value={groupName}
              onChange={(e) => setGroupName(e.target.value)}
            />
            <Button type="submit">Create User Group</Button>

            <div className="mt-4 space-y-2 border-t border-slate-100 pt-3">
              {groups.map((g) => (
                <div key={g.group_id} className="rounded-lg border border-slate-200 p-3 text-xs">
                  <div className="font-semibold text-slate-800">{g.name}</div>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {users.map((u) => {
                      const active = g.member_ids.includes(u.user_id);
                      return (
                        <button
                          key={u.user_id}
                          type="button"
                          onClick={() => toggleMember(g.group_id, u.user_id, active)}
                          className={`rounded-full border px-2.5 py-0.5 text-[11px] ${
                            active
                              ? "border-blue-500 bg-blue-50 text-blue-700"
                              : "border-slate-200 bg-white text-slate-500"
                          }`}
                        >
                          {active ? "✓ " : "+ "}
                          {u.email}
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          </form>
        </Card>
      </div>

      {/* Category-Group Permission Matrix */}
      <Card>
        <CardHeader
          title="Category × Group Permission Matrix"
          subtitle="Live toggles immediately update FastAPI, MCP context, and Hybrid RAG containment"
        />
        <div className="overflow-x-auto p-5">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500">
                <th className="py-2 pr-4">Category</th>
                <th className="py-2 pr-4">User Group</th>
                {PERM_FLAGS.map((f) => (
                  <th key={f.key} className="py-2 px-2 text-center">
                    {f.label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {categories.flatMap((c) =>
                groups.map((g) => {
                  const row = perms.find(
                    (p) => p.category_id === c.category_id && p.group_id === g.group_id
                  );
                  return (
                    <tr key={`${c.category_id}-${g.group_id}`}>
                      <td className="py-2.5 pr-4 font-semibold text-slate-900">
                        {c.name}{" "}
                        <Badge variant="indigo">{c.default_jurisdiction}</Badge>
                      </td>
                      <td className="py-2.5 pr-4 text-slate-700">{g.name}</td>
                      {PERM_FLAGS.map((f) => {
                        const checked = Boolean(row?.[f.key]);
                        return (
                          <td key={f.key} className="py-2.5 px-2 text-center">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={(e) =>
                                togglePermission(c.category_id, g.group_id, f.key, e.target.checked)
                              }
                              className="h-4 w-4 accent-blue-600 cursor-pointer"
                            />
                          </td>
                        );
                      })}
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </Card>

      {/* Custom Entity Schema Builder */}
      <Card>
        <CardHeader
          title="Custom Entity Schema Builder"
          subtitle="Define new target entity schemas + PII field paths alongside the 4 baseline templates"
        />
        <form onSubmit={createCustomTemplate} className="grid grid-cols-1 gap-3 p-5 md:grid-cols-2">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-600">Template Slug</label>
            <Input value={tplSlug} onChange={(e) => setTplSlug(e.target.value)} required />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-600">Display Name</label>
            <Input value={tplName} onChange={(e) => setTplName(e.target.value)} required />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-600">
              Schema Fields (comma-separated)
            </label>
            <Textarea rows={2} value={tplFields} onChange={(e) => setTplFields(e.target.value)} />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-600">
              PII Field Paths (tokenized before LLM & encrypted in Vault)
            </label>
            <Textarea rows={2} value={tplPii} onChange={(e) => setTplPii(e.target.value)} />
          </div>
          <div className="md:col-span-2">
            <Button type="submit">Register Custom Entity Template</Button>
          </div>
        </form>
      </Card>
    </div>
  );
}

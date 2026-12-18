"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Download, Eye, EyeOff, Plus, Trash2 } from "lucide-react";
import { useAuth } from "@/components/AuthProvider";
import { DynamicRecordForm } from "@/components/DynamicRecordForm";
import { Badge, Button, Card, CardHeader } from "@/components/ui/primitives";
import { API_BASE, apiFetch, getStoredToken } from "@/lib/api";

interface EntityTemplate {
  template_id: string;
  slug: string;
  display_name: string;
  description: string;
  json_schema: { properties?: Record<string, { type?: string; title?: string }> };
  pii_field_paths: string[];
}

interface ExtractedRecord {
  record_id: string;
  category_id: string;
  template_slug: string;
  country: string;
  region: string;
  jurisdiction: string;
  structured_data: Record<string, unknown>;
  masked_pii: Record<string, unknown>;
  unmasked_pii?: Record<string, unknown> | null;
  source_connector: string;
  compliance_status: string;
  compliance_notes: string[];
}

interface AvailableExternalAPI {
  connector: string;
  display_name: string;
  provider_type: string;
  subscription_tier: string;
  monthly_token_limit: number;
  is_default: boolean;
  has_api_key: boolean;
}

export default function ExplorerPage() {
  const { user, activeCategoryId, activeCategoryPerm, refreshUser } = useAuth();
  const [templates, setTemplates] = useState<EntityTemplate[]>([]);
  const [selectedSlug, setSelectedSlug] = useState<string>("job_offerings");
  const [records, setRecords] = useState<ExtractedRecord[]>([]);
  const [showIngest, setShowIngest] = useState(false);
  const [country, setCountry] = useState("SG");
  const [region, setRegion] = useState("APAC");
  const [externalApis, setExternalApis] = useState<AvailableExternalAPI[]>([]);
  const [selectedConnector, setSelectedConnector] = useState("ui_manual_discovery");
  const [apiCriteriaValue, setApiCriteriaValue] = useState("");
  const [error, setError] = useState("");

  const loadData = useCallback(async () => {
    if (!activeCategoryId) return;
    setError("");
    try {
      const [tpls, recs, apis] = await Promise.all([
        apiFetch<EntityTemplate[]>("/governance/templates"),
        apiFetch<ExtractedRecord[]>(`/records?category_id=${activeCategoryId}`),
        apiFetch<AvailableExternalAPI[]>("/governance/external-apis/available"),
      ]);
      setTemplates(tpls);
      setRecords(recs);
      setExternalApis(apis);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load records");
    }
  }, [activeCategoryId]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const activeTemplate = templates.find((t) => t.slug === selectedSlug) || templates[0];

  const handleExternalApiDiscovery = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeCategoryId || !activeTemplate || selectedConnector === "ui_manual_discovery") return;
    setError("");
    const apiMeta = externalApis.find((a) => a.connector === selectedConnector);
    const criteria: Record<string, unknown> = {};
    if (apiMeta?.provider_type === "pdl") {
      if (apiCriteriaValue.includes("@")) criteria.email = apiCriteriaValue;
      else criteria.linkedin_url = apiCriteriaValue;
    } else if (apiMeta?.provider_type === "hunter") {
      criteria.domain = apiCriteriaValue;
      criteria.limit = 5;
    } else {
      criteria.keywords = apiCriteriaValue;
      criteria.limit = 5;
    }
    try {
      await apiFetch("/records/discover", {
        method: "POST",
        body: JSON.stringify({
          category_id: activeCategoryId,
          template_slug: activeTemplate.slug,
          country,
          region,
          source_connector: selectedConnector,
          criteria,
        }),
      });
      setApiCriteriaValue("");
      setShowIngest(false);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "External API discovery failed");
    }
  };

  const handleIngest = async (raw: Record<string, unknown>) => {
    if (!activeCategoryId || !activeTemplate) return;
    setError("");
    try {
      await apiFetch("/records/discover", {
        method: "POST",
        body: JSON.stringify({
          category_id: activeCategoryId,
          template_slug: activeTemplate.slug,
          country,
          region,
          source_connector: "ui_manual_discovery",
          records: [raw],
        }),
      });
      setShowIngest(false);
      await loadData();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Ingestion failed");
    }
  };

  const handleUnmask = async (recordId: string) => {
    setError("");
    try {
      const updated = await apiFetch<ExtractedRecord>(`/records/${recordId}/unmask`, {
        method: "POST",
        body: JSON.stringify({ reason: "Authorized category review in Entity Explorer" }),
      });
      setRecords((prev) => prev.map((r) => (r.record_id === recordId ? updated : r)));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Unmask blocked");
    }
  };

  const handleErase = async (recordId: string) => {
    setError("");
    try {
      await apiFetch(`/records/${recordId}/erase`, { method: "DELETE" });
      await loadData();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Erasure failed");
    }
  };

  const handleBreakGlass = async () => {
    const targetTenant = activeCategoryPerm?.tenant_id;
    if (!targetTenant) return;
    setError("");
    try {
      await apiFetch("/auth/break-glass", {
        method: "POST",
        body: JSON.stringify({
          target_tenant_id: targetTenant,
          reason: "Superuser operational PII inspection from Entity Explorer",
          approved_by: user?.email || "SUPERUSER",
          duration_minutes: 15,
        }),
      });
      await refreshUser();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Break-glass activation failed");
    }
  };

  const handleCsvExport = () => {
    const token = getStoredToken();
    fetch(`${API_BASE}/records/export/csv?category_id=${activeCategoryId}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
      .then((r) => r.blob())
      .then((blob) => {
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `category_${activeCategoryId}.csv`;
        a.click();
      });
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">Dynamic Entity Explorer</h1>
          <p className="text-sm text-slate-500">
            PII is AES-256-GCM encrypted in the vault and masked by default. Unmasking requires{" "}
            <code>can_unmask_pii</code> and creates an immutable audit log.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          {user?.role === "SUPERUSER" &&
            activeCategoryPerm?.tenant_id &&
            !activeCategoryPerm.can_unmask_pii && (
              <Button variant="secondary" onClick={handleBreakGlass}>
                <Eye className="h-4 w-4" /> Open Break-Glass PII Session (15m)
              </Button>
            )}
          {activeCategoryPerm?.can_export_csv && (
            <Button variant="secondary" onClick={handleCsvExport}>
              <Download className="h-4 w-4" /> Export Masked CSV
            </Button>
          )}
          {activeCategoryPerm?.can_run_discovery && (
            <Button onClick={() => setShowIngest((s) => !s)}>
              <Plus className="h-4 w-4" /> {showIngest ? "Close Form" : "Ingest Entity"}
            </Button>
          )}
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-2 text-sm text-rose-700">
          {error}
        </div>
      )}

      {showIngest && activeTemplate && (
        <Card>
          <CardHeader
            title={`Ingest Record (${activeTemplate.display_name})`}
            subtitle="Schema-driven validation + automatic PII Vault split"
            action={
              <div className="flex gap-2">
                <select
                  value={selectedSlug}
                  onChange={(e) => setSelectedSlug(e.target.value)}
                  className="rounded-lg border border-slate-300 px-2.5 py-1 text-xs"
                >
                  {templates.map((t) => (
                    <option key={t.slug} value={t.slug}>
                      {t.display_name}
                    </option>
                  ))}
                </select>
                <input
                  value={country}
                  onChange={(e) => setCountry(e.target.value)}
                  className="w-16 rounded-lg border border-slate-300 px-2 py-1 text-xs"
                  placeholder="SG"
                />
                <input
                  value={region}
                  onChange={(e) => setRegion(e.target.value)}
                  className="w-20 rounded-lg border border-slate-300 px-2 py-1 text-xs"
                  placeholder="APAC"
                />
              </div>
            }
          />
          <div className="space-y-4 p-5">
            <div className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-200 bg-slate-50 p-3">
              <span className="text-xs font-semibold text-slate-700">Ingestion Source:</span>
              <select
                value={selectedConnector}
                onChange={(e) => setSelectedConnector(e.target.value)}
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="ui_manual_discovery">Manual Form Entry</option>
                {externalApis.map((a) => (
                  <option key={a.connector} value={a.connector}>
                    {a.display_name} ({a.subscription_tier} •{" "}
                    {a.monthly_token_limit === 0 ? "Unlimited" : `${a.monthly_token_limit}/mo`} •{" "}
                    {a.has_api_key ? "Token Ready" : "No Token"})
                  </option>
                ))}
              </select>
              {selectedConnector !== "ui_manual_discovery" && (
                <form onSubmit={handleExternalApiDiscovery} className="flex flex-1 gap-2">
                  <input
                    required
                    value={apiCriteriaValue}
                    onChange={(e) => setApiCriteriaValue(e.target.value)}
                    placeholder="Enter LinkedIn URL (PDL), domain (Hunter), or keywords (Apollo)"
                    className="flex-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs"
                  />
                  <Button type="submit" size="sm">
                    Run External API
                  </Button>
                </form>
              )}
            </div>
            {selectedConnector === "ui_manual_discovery" && (
              <DynamicRecordForm schema={activeTemplate.json_schema} onSubmit={handleIngest} />
            )}
          </div>
        </Card>
      )}

      <div className="grid grid-cols-1 gap-4">
        {records.map((rec) => {
          const isUnmasked = Boolean(rec.unmasked_pii);
          const piiDisplay = isUnmasked ? rec.unmasked_pii : rec.masked_pii;
          return (
            <Card key={rec.record_id} className="p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="blue">{rec.template_slug}</Badge>
                  <Badge variant="indigo">{rec.jurisdiction}</Badge>
                  <Badge
                    variant={
                      rec.compliance_status === "PASS"
                        ? "green"
                        : rec.compliance_status === "FLAGGED"
                        ? "amber"
                        : "red"
                    }
                  >
                    {rec.compliance_status}
                  </Badge>
                  <span className="text-xs text-slate-500">
                    {rec.country} / {rec.region} • {rec.source_connector}
                  </span>
                </div>

                <div className="flex gap-2">
                  {activeCategoryPerm?.can_unmask_pii && rec.compliance_status !== "ERASED" && (
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() =>
                        isUnmasked
                          ? setRecords((p) =>
                              p.map((x) =>
                                x.record_id === rec.record_id ? { ...x, unmasked_pii: null } : x
                              )
                            )
                          : handleUnmask(rec.record_id)
                      }
                    >
                      {isUnmasked ? (
                        <>
                          <EyeOff className="h-3.5 w-3.5" /> Hide PII
                        </>
                      ) : (
                        <>
                          <Eye className="h-3.5 w-3.5" /> Unmask PII (Logged)
                        </>
                      )}
                    </Button>
                  )}
                  {activeCategoryPerm?.can_delete_records && rec.compliance_status !== "ERASED" && (
                    <Button size="sm" variant="danger" onClick={() => handleErase(rec.record_id)}>
                      <Trash2 className="h-3.5 w-3.5" /> GDPR Erase
                    </Button>
                  )}
                </div>
              </div>

              <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="rounded-lg bg-slate-50 p-3">
                  <div className="mb-1 text-[11px] font-semibold uppercase text-slate-400">
                    Non-PII Structured Data
                  </div>
                  <pre className="overflow-x-auto text-xs text-slate-800">
                    {JSON.stringify(rec.structured_data, null, 2)}
                  </pre>
                </div>
                <div className="rounded-lg border border-amber-200/70 bg-amber-50/40 p-3">
                  <div className="mb-1 text-[11px] font-semibold uppercase text-amber-700">
                    {isUnmasked ? "Unmasked Vault PII (Audit Logged)" : "Masked Vault PII"}
                  </div>
                  <pre className="overflow-x-auto text-xs text-slate-800">
                    {JSON.stringify(piiDisplay, null, 2)}
                  </pre>
                </div>
              </div>
            </Card>
          );
        })}
        {records.length === 0 && (
          <Card className="p-8 text-center text-sm text-slate-500">
            No records in the active category yet.
          </Card>
        )}
      </div>
    </div>
  );
}

"use client";

import React, { useEffect, useState } from "react";
import { BookOpen, Play, Search } from "lucide-react";
import { useAuth } from "@/components/AuthProvider";
import { Badge, Button, Card, CardHeader, Input, Textarea } from "@/components/ui/primitives";
import { apiFetch } from "@/lib/api";

interface RagHit {
  chunk_id: string;
  title: string;
  namespace: string;
  content: string;
  dense_score: number;
  bm25_score: number;
  rerank_score: number;
}

export default function CampaignsPage() {
  const { activeCategoryId, activeCategoryPerm } = useAuth();
  const [templates, setTemplates] = useState<{ slug: string; display_name: string }[]>([]);
  const [templateSlug, setTemplateSlug] = useState("job_offerings");
  const [country, setCountry] = useState("SG");
  const [region, setRegion] = useState("APAC");
  const [keywords, setKeywords] = useState("Cloud Security Architect");
  const [channel, setChannel] = useState<"email" | "linkedin">("email");
  const [runResult, setRunResult] = useState<string>("");
  const [busy, setBusy] = useState(false);

  // Category Playbook KB state
  const [kbTitle, setKbTitle] = useState("");
  const [kbContent, setKbContent] = useState("");
  const [ragQuery, setRagQuery] = useState("PDPA business contact outreach");
  const [ragHits, setRagHits] = useState<RagHit[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    apiFetch<{ slug: string; display_name: string }[]>("/governance/templates")
      .then((t) => {
        setTemplates(t);
        if (t.length) setTemplateSlug(t[0].slug);
      })
      .catch(() => {});
  }, []);

  const handleRunCampaign = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeCategoryId) return;
    setError("");
    setBusy(true);
    try {
      const res = await apiFetch<{ thread_id: string; processed_count: number; checkpoint_status: string }>(
        "/outreach/campaigns/run",
        {
          method: "POST",
          body: JSON.stringify({
            category_id: activeCategoryId,
            template_slug: templateSlug,
            country,
            region,
            domain_keywords: keywords,
            channel,
          }),
        }
      );
      setRunResult(
        `LangGraph Thread ${res.thread_id} generated ${res.processed_count} tokenized draft(s) and halted at ${res.checkpoint_status}.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Campaign run failed");
    } finally {
      setBusy(false);
    }
  };

  const handleUploadKb = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeCategoryId) return;
    setError("");
    try {
      await apiFetch("/rag/documents", {
        method: "POST",
        body: JSON.stringify({
          category_id: activeCategoryId,
          namespace: "CATEGORY_PLAYBOOK",
          title: kbTitle,
          content: kbContent,
        }),
      });
      setKbTitle("");
      setKbContent("");
      setRunResult("Category Playbook indexed into Hybrid RAG (pgvector + BM25).");
    } catch (err) {
      setError(err instanceof Error ? err.message : "KB upload failed");
    }
  };

  const handleSearchRag = async () => {
    if (!activeCategoryId) return;
    setError("");
    try {
      const res = await apiFetch<{ hits: RagHit[] }>("/rag/search", {
        method: "POST",
        body: JSON.stringify({
          query: ragQuery,
          category_id: activeCategoryId,
          include_global_compliance: true,
          include_entity_index: true,
          top_k: 5,
        }),
      });
      setRagHits(res.hits);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Hybrid RAG search failed");
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-900">LangGraph Campaign & Hybrid RAG Builder</h1>
        <p className="text-sm text-slate-500">
          Executes Supervisor → Discovery → Hybrid RAG Match → Compliance Guard → Tokenized Drafting → HITL Interrupt.
        </p>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-2 text-sm text-rose-700">
          {error}
        </div>
      )}
      {runResult && (
        <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-2 text-sm text-emerald-800">
          {runResult}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader
            title="Run Stateful Outreach Pipeline"
            subtitle="Requires can_draft_outreach on the active category"
          />
          <form onSubmit={handleRunCampaign} className="space-y-3 p-5">
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-600">Entity Template</label>
              <select
                value={templateSlug}
                onChange={(e) => setTemplateSlug(e.target.value)}
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
              >
                {templates.map((t) => (
                  <option key={t.slug} value={t.slug}>
                    {t.display_name} ({t.slug})
                  </option>
                ))}
              </select>
            </div>
            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600">Country</label>
                <Input value={country} onChange={(e) => setCountry(e.target.value)} />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600">Region</label>
                <Input value={region} onChange={(e) => setRegion(e.target.value)} />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600">Channel</label>
                <select
                  value={channel}
                  onChange={(e) => setChannel(e.target.value as "email" | "linkedin")}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                >
                  <option value="email">Email</option>
                  <option value="linkedin">LinkedIn</option>
                </select>
              </div>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-600">
                Domain / ICP Keywords
              </label>
              <Input value={keywords} onChange={(e) => setKeywords(e.target.value)} />
            </div>
            <Button
              type="submit"
              disabled={busy || !activeCategoryPerm?.can_draft_outreach}
              className="w-full"
            >
              <Play className="h-4 w-4" />
              {busy ? "Running LangGraph..." : "Generate Tokenized Drafts (HITL Gate)"}
            </Button>
          </form>
        </Card>

        <Card>
          <CardHeader
            title="Category-Scoped Hybrid RAG Search"
            subtitle="Dense pgvector + BM25 lexical + RRF reranker"
          />
          <div className="space-y-3 p-5">
            <div className="flex gap-2">
              <Input value={ragQuery} onChange={(e) => setRagQuery(e.target.value)} />
              <Button variant="secondary" onClick={handleSearchRag}>
                <Search className="h-4 w-4" /> Search
              </Button>
            </div>
            <div className="max-h-64 space-y-2 overflow-y-auto">
              {ragHits.map((h) => (
                <div key={h.chunk_id} className="rounded-lg border border-slate-200 p-3 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-800">{h.title}</span>
                    <div className="flex gap-1">
                      <Badge variant="indigo">{h.namespace}</Badge>
                      <Badge variant="green">Score {h.rerank_score}</Badge>
                    </div>
                  </div>
                  <p className="mt-1 text-slate-600">{h.content}</p>
                </div>
              ))}
            </div>
          </div>
        </Card>
      </div>

      {activeCategoryPerm?.can_manage_category_kb && (
        <Card>
          <CardHeader
            title="Upload Category Playbook to Hybrid RAG"
            subtitle="Strictly isolated to the active category_id"
          />
          <form onSubmit={handleUploadKb} className="space-y-3 p-5">
            <Input
              required
              placeholder="Playbook Title (e.g. APAC Cloud Hiring ICP)"
              value={kbTitle}
              onChange={(e) => setKbTitle(e.target.value)}
            />
            <Textarea
              required
              rows={3}
              placeholder="Paste ICP guidelines, messaging playbook, or role brief..."
              value={kbContent}
              onChange={(e) => setKbContent(e.target.value)}
            />
            <Button type="submit" variant="secondary">
              <BookOpen className="h-4 w-4" /> Index Category Playbook
            </Button>
          </form>
        </Card>
      )}
    </div>
  );
}

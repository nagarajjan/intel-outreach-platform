"use client";

import React, { useCallback, useEffect, useState } from "react";
import { CheckCircle, XCircle } from "lucide-react";
import { useAuth } from "@/components/AuthProvider";
import { Badge, Button, Card } from "@/components/ui/primitives";
import { apiFetch } from "@/lib/api";

interface DraftItem {
  draft_id: string;
  category_id: string;
  template_slug: string;
  channel: string;
  subject_tokenized: string;
  body_tokenized: string;
  linkedin_tokenized: string;
  compliance_footer: string;
  compliance_verdict: string;
  rag_citations: { title: string; namespace: string; score: number }[];
  fit_score: number;
  status: string;
  rehydrated_preview?: { subject: string; body: string; linkedin: string } | null;
}

export default function ApprovalsPage() {
  const { activeCategoryId, activeCategoryPerm } = useAuth();
  const [drafts, setDrafts] = useState<DraftItem[]>([]);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const loadDrafts = useCallback(async () => {
    if (!activeCategoryId) return;
    try {
      const rows = await apiFetch<DraftItem[]>(`/outreach/drafts?category_id=${activeCategoryId}`);
      setDrafts(rows);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load drafts");
    }
  }, [activeCategoryId]);

  useEffect(() => {
    loadDrafts();
  }, [loadDrafts]);

  const decide = async (draftId: string, decision: "APPROVE" | "REJECT") => {
    setError("");
    setMessage("");
    try {
      const res = await apiFetch<DraftItem>(`/outreach/drafts/${draftId}/decision`, {
        method: "POST",
        body: JSON.stringify({
          decision,
          review_note: decision === "APPROVE" ? "Verified compliance & copy" : "Rejected in HITL review",
          dispatch_immediately: decision === "APPROVE",
        }),
      });
      setMessage(`Draft ${res.draft_id.slice(0, 8)} updated to ${res.status}.`);
      await loadDrafts();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Decision failed");
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-900">Category-Scoped HITL Approval Queue</h1>
        <p className="text-sm text-slate-500">
          Every LangGraph run halts at <code>INTERRUPT_BEFORE_SEND</code>. Only users holding{" "}
          <code>can_approve_outreach</code> on this category can mint a signed <code>approval_token</code> to dispatch.
        </p>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-2 text-sm text-rose-700">
          {error}
        </div>
      )}
      {message && (
        <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-2 text-sm text-emerald-800">
          {message}
        </div>
      )}

      <div className="space-y-4">
        {drafts.map((d) => (
          <Card key={d.draft_id} className="p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant="blue">{d.template_slug}</Badge>
                <Badge variant="indigo">{d.channel.toUpperCase()}</Badge>
                <Badge
                  variant={
                    d.status === "DISPATCHED"
                      ? "green"
                      : d.status === "PENDING_APPROVAL"
                      ? "amber"
                      : "red"
                  }
                >
                  {d.status}
                </Badge>
                <Badge variant={d.compliance_verdict === "PASS" ? "green" : "amber"}>
                  Compliance: {d.compliance_verdict}
                </Badge>
                <span className="text-xs text-slate-500">Fit Score: {d.fit_score}</span>
              </div>

              {d.status === "PENDING_APPROVAL" && activeCategoryPerm?.can_approve_outreach && (
                <div className="flex gap-2">
                  <Button size="sm" onClick={() => decide(d.draft_id, "APPROVE")}>
                    <CheckCircle className="h-3.5 w-3.5" /> Approve & Sign Dispatch
                  </Button>
                  <Button size="sm" variant="danger" onClick={() => decide(d.draft_id, "REJECT")}>
                    <XCircle className="h-3.5 w-3.5" /> Reject
                  </Button>
                </div>
              )}
            </div>

            <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
              <div className="rounded-lg bg-slate-50 p-3 text-xs">
                <div className="mb-1 font-semibold uppercase text-slate-400">
                  LLM-Generated Tokenized Draft (Zero PII Sent to LLM)
                </div>
                <div className="font-semibold text-slate-900">{d.subject_tokenized}</div>
                <p className="mt-2 whitespace-pre-wrap text-slate-700">{d.body_tokenized}</p>
                <div className="mt-3 rounded border border-slate-200 bg-white p-2 text-[11px] text-slate-500">
                  {d.compliance_footer}
                </div>
              </div>

              <div className="rounded-lg border border-blue-100 bg-blue-50/40 p-3 text-xs">
                <div className="mb-1 font-semibold uppercase text-blue-700">
                  {d.rehydrated_preview
                    ? "Authorized Re-Hydrated Preview (can_unmask_pii)"
                    : "Re-Hydration Masked (Missing can_unmask_pii)"}
                </div>
                {d.rehydrated_preview ? (
                  <>
                    <div className="font-semibold text-slate-900">
                      {d.rehydrated_preview.subject}
                    </div>
                    <p className="mt-2 whitespace-pre-wrap text-slate-700">
                      {d.rehydrated_preview.body}
                    </p>
                  </>
                ) : (
                  <p className="text-slate-500">
                    Contact identifiers remain tokenized until post-approval dispatch.
                  </p>
                )}
                {d.rag_citations.length > 0 && (
                  <div className="mt-3 border-t border-blue-100 pt-2">
                    <div className="font-semibold text-slate-600">Hybrid RAG Citations:</div>
                    <ul className="mt-1 list-disc pl-4 text-slate-500">
                      {d.rag_citations.map((c, idx) => (
                        <li key={idx}>
                          {c.title} ({c.namespace}, score {c.score})
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            </div>
          </Card>
        ))}
        {drafts.length === 0 && (
          <Card className="p-8 text-center text-sm text-slate-500">
            No outreach drafts in this category. Run a LangGraph campaign to populate the queue.
          </Card>
        )}
      </div>
    </div>
  );
}

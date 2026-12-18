"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { useAuth } from "@/components/AuthProvider";
import { Badge, Button, Card, CardHeader } from "@/components/ui/primitives";
import { apiFetch } from "@/lib/api";

export default function DashboardPage() {
  const { user, activeCategoryId, activeCategoryPerm } = useAuth();
  const [recordCount, setRecordCount] = useState(0);
  const [pendingDrafts, setPendingDrafts] = useState(0);

  useEffect(() => {
    if (!activeCategoryId || user?.role === "SUPERUSER") return;
    apiFetch<unknown[]>(`/records?category_id=${activeCategoryId}`)
      .then((rows) => setRecordCount(rows.length))
      .catch(() => setRecordCount(0));
    apiFetch<unknown[]>(`/outreach/drafts?category_id=${activeCategoryId}&status_filter=PENDING_APPROVAL`)
      .then((rows) => setPendingDrafts(rows.length))
      .catch(() => setPendingDrafts(0));
  }, [activeCategoryId, user?.role]);

  if (!user) return null;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">Category-Scoped Intelligence Workspace</h1>
          <p className="text-sm text-slate-500">
            All queries, Hybrid RAG retrievals, and MCP tool calls are strictly confined to your permitted categories.
          </p>
        </div>
        <div className="flex gap-2">
          <Link href="/explorer">
            <Button variant="secondary">Open Entity Explorer</Button>
          </Link>
          <Link href="/campaigns">
            <Button>Launch LangGraph Campaign</Button>
          </Link>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <Card className="p-5">
          <div className="text-xs font-semibold uppercase text-slate-400">Permitted Categories</div>
          <div className="mt-1 text-3xl font-bold text-slate-900">
            {user.permitted_categories.length}
          </div>
          <div className="mt-2 text-xs text-slate-500">
            Groups: {user.groups.length ? user.groups.join(", ") : user.role}
          </div>
        </Card>

        <Card className="p-5">
          <div className="text-xs font-semibold uppercase text-slate-400">
            Records in Active Category
          </div>
          <div className="mt-1 text-3xl font-bold text-blue-600">{recordCount}</div>
          <div className="mt-2 text-xs text-slate-500">
            {activeCategoryPerm ? activeCategoryPerm.name : "No category selected"}
          </div>
        </Card>

        <Card className="p-5">
          <div className="text-xs font-semibold uppercase text-slate-400">
            Pending HITL Approvals
          </div>
          <div className="mt-1 text-3xl font-bold text-amber-600">{pendingDrafts}</div>
          <div className="mt-2 text-xs text-slate-500">
            Halted at LangGraph INTERRUPT_BEFORE_SEND
          </div>
        </Card>
      </div>

      <Card>
        <CardHeader
          title="Your Effective Category-Group Permission Matrix"
          subtitle="Resolved live from RBAC workspace role + Group-Based Category Access Control"
        />
        <div className="overflow-x-auto p-5">
          {user.permitted_categories.length === 0 ? (
            <div className="text-sm text-slate-500">
              {user.role === "SUPERUSER"
                ? "Superuser accounts manage global templates, compliance KB, and tenant metadata. Tenant PII is blocked unless a break-glass session is opened."
                : "No categories are assigned to your groups yet. Contact your Client Admin."}
            </div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500">
                  <th className="py-2 pr-4">Category</th>
                  <th className="py-2 pr-4">Jurisdiction</th>
                  <th className="py-2 pr-3">View</th>
                  <th className="py-2 pr-3">Discovery</th>
                  <th className="py-2 pr-3">Draft</th>
                  <th className="py-2 pr-3">HITL Approve</th>
                  <th className="py-2 pr-3">Unmask PII</th>
                  <th className="py-2 pr-3">Manage KB</th>
                  <th className="py-2 pr-3">Export</th>
                  <th className="py-2">Erase</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {user.permitted_categories.map((cat) => (
                  <tr key={cat.category_id}>
                    <td className="py-2.5 pr-4 font-semibold text-slate-900">{cat.name}</td>
                    <td className="py-2.5 pr-4">
                      <Badge variant="indigo">{cat.default_jurisdiction}</Badge>
                    </td>
                    {[
                      cat.can_view_records,
                      cat.can_run_discovery,
                      cat.can_draft_outreach,
                      cat.can_approve_outreach,
                      cat.can_unmask_pii,
                      cat.can_manage_category_kb,
                      cat.can_export_csv,
                      cat.can_delete_records,
                    ].map((flag, i) => (
                      <td key={i} className="py-2.5 pr-3">
                        <Badge variant={flag ? "green" : "slate"}>{flag ? "YES" : "NO"}</Badge>
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </Card>
    </div>
  );
}

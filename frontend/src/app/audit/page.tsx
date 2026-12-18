"use client";

import React, { useCallback, useEffect, useState } from "react";
import { ShieldAlert, ShieldCheck } from "lucide-react";
import { Badge, Button, Card, CardHeader } from "@/components/ui/primitives";
import { apiFetch } from "@/lib/api";

interface AuditRow {
  seq_id: number;
  event_id: string;
  timestamp_utc: string;
  action: string;
  actor_role: string;
  jurisdiction: string | null;
  resource_id: string;
  payload_hash: string;
  previous_event_hash: string;
  event_metadata: Record<string, unknown>;
}

interface ChainVerify {
  valid: boolean;
  checked_events: number;
  message: string;
}

export default function AuditPage() {
  const [logs, setLogs] = useState<AuditRow[]>([]);
  const [verifyRes, setVerifyRes] = useState<ChainVerify | null>(null);

  const loadLogs = useCallback(async () => {
    const rows = await apiFetch<AuditRow[]>("/audit/logs?limit=100");
    setLogs(rows);
  }, []);

  useEffect(() => {
    loadLogs().catch(() => {});
  }, [loadLogs]);

  const verifyChain = async () => {
    const res = await apiFetch<ChainVerify>("/audit/verify");
    setVerifyRes(res);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">Immutable Audit & Erasure Explorer</h1>
          <p className="text-sm text-slate-500">
            Append-only SHA-256 hash-chained log protected by PostgreSQL triggers blocking UPDATE and DELETE.
          </p>
        </div>
        <Button onClick={verifyChain}>
          <ShieldCheck className="h-4 w-4" /> Verify SHA-256 Hash Chain
        </Button>
      </div>

      {verifyRes && (
        <div
          className={`flex items-center gap-2 rounded-lg border px-4 py-3 text-sm ${
            verifyRes.valid
              ? "border-emerald-200 bg-emerald-50 text-emerald-800"
              : "border-rose-200 bg-rose-50 text-rose-800"
          }`}
        >
          {verifyRes.valid ? (
            <ShieldCheck className="h-4 w-4" />
          ) : (
            <ShieldAlert className="h-4 w-4" />
          )}
          <span>{verifyRes.message}</span>
        </div>
      )}

      <Card>
        <CardHeader title="Recent Tamper-Evident Events" subtitle={`Showing ${logs.length} events`} />
        <div className="overflow-x-auto p-5">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500">
                <th className="py-2 pr-3">Seq</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2 pr-3">Role</th>
                <th className="py-2 pr-3">Jurisdiction</th>
                <th className="py-2 pr-3">Payload Hash</th>
                <th className="py-2">Timestamp (UTC)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {logs.map((l) => (
                <tr key={l.event_id}>
                  <td className="py-2 pr-3 font-mono text-slate-500">#{l.seq_id}</td>
                  <td className="py-2 pr-3">
                    <Badge
                      variant={
                        l.action.includes("DENIED") || l.action.includes("BLOCKED")
                          ? "red"
                          : l.action.includes("ERASURE") || l.action.includes("UNMASK")
                          ? "amber"
                          : "blue"
                      }
                    >
                      {l.action}
                    </Badge>
                  </td>
                  <td className="py-2 pr-3 text-slate-700">{l.actor_role}</td>
                  <td className="py-2 pr-3 text-slate-500">{l.jurisdiction || "-"}</td>
                  <td className="py-2 pr-3 font-mono text-[11px] text-slate-500">
                    {l.payload_hash.slice(0, 16)}...
                  </td>
                  <td className="py-2 text-slate-500">
                    {new Date(l.timestamp_utc).toLocaleString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}

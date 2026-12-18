"use client";

import React, { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { useAuth } from "@/components/AuthProvider";
import { Button, Card, CardHeader, Input } from "@/components/ui/primitives";

const DEMO_ACCOUNTS = [
  { label: "SG Client Admin", email: "admin@sg-talent.local", role: "CLIENT_ADMIN" },
  { label: "SG Recruiting User", email: "recruiter@sg-talent.local", role: "USER (SG Tech Hiring)" },
  { label: "SG Sales User", email: "sales@sg-talent.local", role: "USER (APAC SaaS Sales)" },
  { label: "SG Compliance Approver", email: "approver@sg-talent.local", role: "APPROVER (HITL)" },
  { label: "EU Client Admin", email: "admin@eu-cloud.local", role: "CLIENT_ADMIN (EU-GDPR)" },
  { label: "Platform Superuser", email: "superuser@antigravity.local", role: "SUPERUSER" },
];

export default function LoginPage() {
  const { login } = useAuth();
  const [email, setEmail] = useState("recruiter@sg-talent.local");
  const [password, setPassword] = useState("AntigravityDemo#2026");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      await login(email, password);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-900 p-4">
      <div className="grid w-full max-w-4xl grid-cols-1 gap-6 md:grid-cols-2">
        <Card className="p-6">
          <div className="mb-6 flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-blue-600 text-white">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-lg font-bold text-slate-900">Antigravity Intel & Outreach</h1>
              <p className="text-xs text-slate-500">RBAC + Group-Scoped Category Access Control</p>
            </div>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700">Email</label>
              <Input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@company.com"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700">Password</label>
              <Input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
            {error && (
              <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
                {error}
              </div>
            )}
            <Button type="submit" className="w-full" disabled={busy}>
              {busy ? "Signing in..." : "Sign In"}
            </Button>
          </form>
        </Card>

        <Card>
          <CardHeader
            title="Seeded Tenant & Group Personas"
            subtitle="Click any persona to test cross-group isolation & HITL"
          />
          <div className="space-y-2 p-5">
            {DEMO_ACCOUNTS.map((acc) => (
              <button
                key={acc.email}
                type="button"
                onClick={() => {
                  setEmail(acc.email);
                  setPassword("AntigravityDemo#2026");
                }}
                className="flex w-full items-center justify-between rounded-lg border border-slate-200 px-3 py-2 text-left text-xs transition hover:border-blue-400 hover:bg-blue-50/50"
              >
                <div>
                  <div className="font-semibold text-slate-800">{acc.label}</div>
                  <div className="text-slate-500">{acc.email}</div>
                </div>
                <span className="rounded bg-slate-100 px-2 py-0.5 font-mono text-[11px] text-slate-700">
                  {acc.role}
                </span>
              </button>
            ))}
          </div>
        </Card>
      </div>
    </div>
  );
}

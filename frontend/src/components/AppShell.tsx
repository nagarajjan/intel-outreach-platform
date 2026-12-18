"use client";

import React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  CheckSquare,
  Database,
  FileSearch,
  LayoutDashboard,
  LogOut,
  Send,
  Shield,
  Sliders,
} from "lucide-react";
import { useAuth } from "./AuthProvider";
import { Badge, Button } from "./ui/primitives";

const NAV_ITEMS = [
  { href: "/", label: "Category Workspace", icon: LayoutDashboard },
  { href: "/explorer", label: "Entity Explorer", icon: Database },
  { href: "/campaigns", label: "Campaign & RAG Builder", icon: Send },
  { href: "/approvals", label: "HITL Approval Queue", icon: CheckSquare },
  { href: "/admin", label: "Admin Governance", icon: Sliders, adminOnly: true },
  { href: "/audit", label: "Audit & Erasure", icon: FileSearch },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const { user, loading, activeCategoryId, setActiveCategoryId, activeCategoryPerm, logout } =
    useAuth();
  const pathname = usePathname();

  if (pathname === "/login") {
    return <>{children}</>;
  }

  if (loading || !user) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-50 text-sm text-slate-500">
        Verifying security context & category permissions...
      </div>
    );
  }

  const visibleNav = NAV_ITEMS.filter(
    (item) => !item.adminOnly || user.role === "CLIENT_ADMIN" || user.role === "SUPERUSER"
  );

  return (
    <div className="flex min-h-screen bg-slate-50">
      {/* Sidebar */}
      <aside className="flex w-64 flex-col border-r border-slate-200 bg-slate-900 text-slate-100">
        <div className="flex items-center gap-2.5 border-b border-slate-800 px-5 py-4">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-blue-600">
            <Shield className="h-4 w-4 text-white" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight">Antigravity Intel</div>
            <div className="text-[11px] text-slate-400">Compliance & Outreach</div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 p-3">
          {visibleNav.map((item) => {
            const Icon = item.icon;
            const active = pathname === item.href;
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                  active
                    ? "bg-blue-600 text-white"
                    : "text-slate-300 hover:bg-slate-800 hover:text-white"
                }`}
              >
                <Icon className="h-4 w-4" />
                {item.label}
              </Link>
            );
          })}
        </nav>

        <div className="border-t border-slate-800 p-4 text-xs">
          <div className="font-medium text-slate-200">{user.full_name}</div>
          <div className="text-slate-400">{user.email}</div>
          <div className="mt-2 flex flex-wrap gap-1">
            <Badge variant="indigo">{user.role}</Badge>
            {user.groups.map((g) => (
              <Badge key={g} variant="blue">
                {g}
              </Badge>
            ))}
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex flex-1 flex-col">
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 bg-white px-6 py-3">
          <div className="flex items-center gap-3">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Tenant:
            </span>
            <span className="text-sm font-semibold text-slate-800">
              {user.tenant_name || "Global Platform (Superuser)"}
            </span>

            {user.permitted_categories.length > 0 && (
              <div className="ml-4 flex items-center gap-2">
                <label className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Category Scope:
                </label>
                <select
                  value={activeCategoryId}
                  onChange={(e) => setActiveCategoryId(e.target.value)}
                  className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-sm font-medium text-slate-800 focus:border-blue-500 focus:outline-none"
                >
                  {user.permitted_categories.map((cat) => (
                    <option key={cat.category_id} value={cat.category_id}>
                      {cat.name} ({cat.default_jurisdiction})
                      {cat.tenant_name ? ` — ${cat.tenant_name}` : ""}
                    </option>
                  ))}
                </select>
              </div>
            )}
          </div>

          <div className="flex items-center gap-3">
            {activeCategoryPerm && (
              <div className="hidden items-center gap-1.5 lg:flex">
                {activeCategoryPerm.can_run_discovery && <Badge variant="green">Discovery</Badge>}
                {activeCategoryPerm.can_draft_outreach && <Badge variant="blue">Draft</Badge>}
                {activeCategoryPerm.can_approve_outreach && <Badge variant="indigo">HITL Approver</Badge>}
                {activeCategoryPerm.can_unmask_pii && <Badge variant="amber">Unmask PII</Badge>}
              </div>
            )}
            <Button variant="secondary" size="sm" onClick={logout}>
              <LogOut className="h-3.5 w-3.5" />
              Logout
            </Button>
          </div>
        </header>

        <main className="flex-1 p-6">{children}</main>
      </div>
    </div>
  );
}

export const API_BASE =
  process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8555/api/v1";

export interface CategoryPermSummary {
  category_id: string;
  tenant_id?: string | null;
  tenant_name?: string | null;
  slug: string;
  name: string;
  default_jurisdiction: string;
  can_view_records: boolean;
  can_run_discovery: boolean;
  can_draft_outreach: boolean;
  can_approve_outreach: boolean;
  can_unmask_pii: boolean;
  can_manage_category_kb: boolean;
  can_export_csv: boolean;
  can_delete_records: boolean;
}

export interface UserProfile {
  user_id: string;
  tenant_id: string | null;
  tenant_name: string | null;
  email: string;
  full_name: string;
  role: "SUPERUSER" | "CLIENT_ADMIN" | "APPROVER" | "USER";
  groups: string[];
  permitted_categories: CategoryPermSummary[];
}

const TOKEN_KEY = "agy_intel_token";

export function getStoredToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem(TOKEN_KEY);
}

export function setStoredToken(token: string | null): void {
  if (typeof window === "undefined") return;
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(options.headers || {});
  if (!headers.has("Content-Type") && !(options.body instanceof FormData)) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
    credentials: "include",
  });

  if (res.status === 401) {
    setStoredToken(null);
    if (typeof window !== "undefined" && !window.location.pathname.startsWith("/login")) {
      window.location.href = "/login";
    }
    throw new Error("Session expired or unauthorized.");
  }

  if (!res.ok) {
    const body = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(body.detail || `Request failed (${res.status})`);
  }

  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    return (await res.json()) as T;
  }
  return (await res.text()) as unknown as T;
}

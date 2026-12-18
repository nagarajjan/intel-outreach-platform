"use client";

import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import {
  apiFetch,
  CategoryPermSummary,
  getStoredToken,
  setStoredToken,
  UserProfile,
} from "@/lib/api";

interface AuthContextValue {
  user: UserProfile | null;
  loading: boolean;
  activeCategoryId: string;
  setActiveCategoryId: (id: string) => void;
  activeCategoryPerm: CategoryPermSummary | null;
  login: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  refreshUser: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [activeCategoryId, setActiveCategoryId] = useState<string>("");
  const router = useRouter();
  const pathname = usePathname();

  const refreshUser = useCallback(async () => {
    const token = getStoredToken();
    if (!token) {
      setUser(null);
      setLoading(false);
      return;
    }
    try {
      const profile = await apiFetch<UserProfile>("/auth/me");
      setUser(profile);
      setActiveCategoryId((prev) => {
        if (prev && profile.permitted_categories.some((c) => c.category_id === prev)) {
          return prev;
        }
        return profile.permitted_categories[0]?.category_id || "";
      });
    } catch {
      setStoredToken(null);
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshUser();
  }, [refreshUser]);

  useEffect(() => {
    if (!loading && !user && pathname !== "/login") {
      router.push("/login");
    }
  }, [loading, user, pathname, router]);

  const login = async (email: string, password: string) => {
    const res = await apiFetch<{ access_token: string; user: UserProfile }>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
    setStoredToken(res.access_token);
    setUser(res.user);
    setActiveCategoryId(res.user.permitted_categories[0]?.category_id || "");
    router.push("/");
  };

  const logout = async () => {
    try {
      await apiFetch("/auth/logout", { method: "POST" });
    } catch {
      // Clear local session regardless
    }
    setStoredToken(null);
    setUser(null);
    setActiveCategoryId("");
    router.push("/login");
  };

  const activeCategoryPerm =
    user?.permitted_categories.find((c) => c.category_id === activeCategoryId) || null;

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        activeCategoryId,
        setActiveCategoryId,
        activeCategoryPerm,
        login,
        logout,
        refreshUser,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}

'use client';

import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import {
  ApiError,
  clearAuthToken,
  clearLastSignedInEmail,
  fetchCurrentUser,
  fetchHealth,
  getAuthToken,
  refreshAuthSession,
  setLastSignedInEmail,
} from '@/lib/api';
import { UserProfile } from '@/types/api';

export type AuthStatus = 'checking' | 'authenticated' | 'unauthenticated' | 'unavailable';
type ApiStatus = 'ONLINE' | 'DEGRADED' | 'OFFLINE';

const PROACTIVE_REFRESH_INTERVAL_MS = 15 * 60 * 1000;

interface AuthContextValue {
  apiStatus: ApiStatus;
  authStatus: AuthStatus;
  sessionExpired: boolean;
  user: UserProfile | null;
  authenticate: (profile: UserProfile) => void;
  refreshSession: () => Promise<UserProfile | null>;
  signOut: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [authStatus, setAuthStatus] = useState<AuthStatus>('checking');
  const [sessionExpired, setSessionExpired] = useState(false);
  const [apiStatus, setApiStatus] = useState<ApiStatus>('ONLINE');
  const lastTokenRefreshAtRef = useRef<number>(0);

  const maybeProactiveRefresh = useCallback(async () => {
    const token = getAuthToken();
    if (!token) return;
    const now = Date.now();
    if (now - lastTokenRefreshAtRef.current < PROACTIVE_REFRESH_INTERVAL_MS) return;
    lastTokenRefreshAtRef.current = now;
    try {
      const refreshed = await refreshAuthSession();
      if (refreshed?.user) {
        setUser(refreshed.user);
      }
    } catch {
      // Non-fatal: active session remains valid until expiry or explicit 401 handler.
    }
  }, []);

  const refreshSession = useCallback(async () => {
    const token = getAuthToken();
    if (!token) {
      setUser(null);
      setAuthStatus('unauthenticated');
      return null;
    }

    setAuthStatus((current) => (current === 'authenticated' ? current : 'checking'));
    try {
      const profile = await fetchCurrentUser();
      if (getAuthToken() !== token) return null;
      setUser(profile);
      setLastSignedInEmail(profile.email);
      setSessionExpired(false);
      setAuthStatus('authenticated');
      void maybeProactiveRefresh();
      return profile;
    } catch (error: unknown) {
      if (getAuthToken() !== token) return null;
      if (error instanceof ApiError && error.status === 401) {
        clearAuthToken();
        setUser(null);
        setSessionExpired(true);
        setAuthStatus('unauthenticated');
      } else {
        setAuthStatus((current) => (current === 'authenticated' ? current : 'unavailable'));
      }
      return null;
    }
  }, [maybeProactiveRefresh]);

  const authenticate = useCallback((profile: UserProfile) => {
    setUser(profile);
    setLastSignedInEmail(profile.email);
    setSessionExpired(false);
    lastTokenRefreshAtRef.current = Date.now();
    setAuthStatus('authenticated');
  }, []);

  const signOut = useCallback(() => {
    clearAuthToken();
    clearLastSignedInEmail();
    setUser(null);
    setSessionExpired(false);
    lastTokenRefreshAtRef.current = 0;
    setAuthStatus('unauthenticated');
  }, []);

  useEffect(() => {
    let active = true;
    Promise.resolve().then(() => {
      if (active) void refreshSession();
    });
    return () => {
      active = false;
    };
  }, [refreshSession]);

  useEffect(() => {
    const handleVisibilityOrFocus = () => {
      if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
      if (getAuthToken()) {
        void maybeProactiveRefresh();
      }
    };
    window.addEventListener('focus', handleVisibilityOrFocus);
    document.addEventListener('visibilitychange', handleVisibilityOrFocus);
    return () => {
      window.removeEventListener('focus', handleVisibilityOrFocus);
      document.removeEventListener('visibilitychange', handleVisibilityOrFocus);
    };
  }, [maybeProactiveRefresh]);

  useEffect(() => {
    const handleSessionExpired = (event: Event) => {
      const expiredToken = (event as CustomEvent<{ token?: string }>).detail?.token;
      if (expiredToken && getAuthToken() !== expiredToken) return;
      clearAuthToken();
      setUser(null);
      setSessionExpired(true);
      setAuthStatus('unauthenticated');
    };
    window.addEventListener('cybersev:session-expired', handleSessionExpired);
    return () => window.removeEventListener('cybersev:session-expired', handleSessionExpired);
  }, []);

  useEffect(() => {
    let active = true;
    const checkHealth = async () => {
      try {
        const health = await fetchHealth();
        if (active) setApiStatus(health.status === 'healthy' ? 'ONLINE' : 'DEGRADED');
      } catch {
        if (active) setApiStatus('OFFLINE');
      }
    };

    void checkHealth();
    const interval = setInterval(() => void checkHealth(), 30000);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, []);

  const value = useMemo(
    () => ({ apiStatus, authStatus, sessionExpired, user, authenticate, refreshSession, signOut }),
    [apiStatus, authStatus, sessionExpired, user, authenticate, refreshSession, signOut]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within AuthProvider.');
  }
  return context;
}

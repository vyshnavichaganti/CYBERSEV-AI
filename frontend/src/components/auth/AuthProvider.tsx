'use client';

import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { ApiError, clearAuthToken, fetchCurrentUser, fetchHealth, getAuthToken } from '@/lib/api';
import { UserProfile } from '@/types/api';

export type AuthStatus = 'checking' | 'authenticated' | 'unauthenticated' | 'unavailable';
type ApiStatus = 'ONLINE' | 'DEGRADED' | 'OFFLINE';

interface AuthContextValue {
  apiStatus: ApiStatus;
  authStatus: AuthStatus;
  user: UserProfile | null;
  authenticate: (profile: UserProfile) => void;
  refreshSession: () => Promise<UserProfile | null>;
  signOut: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [authStatus, setAuthStatus] = useState<AuthStatus>('checking');
  const [apiStatus, setApiStatus] = useState<ApiStatus>('ONLINE');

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
      setAuthStatus('authenticated');
      return profile;
    } catch (error: unknown) {
      if (getAuthToken() !== token) return null;
      if (error instanceof ApiError && error.status === 401) {
        clearAuthToken();
        setUser(null);
        setAuthStatus('unauthenticated');
      } else {
        setAuthStatus((current) => (current === 'authenticated' ? current : 'unavailable'));
      }
      return null;
    }
  }, []);

  const authenticate = useCallback((profile: UserProfile) => {
    setUser(profile);
    setAuthStatus('authenticated');
  }, []);

  const signOut = useCallback(() => {
    clearAuthToken();
    setUser(null);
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
    const handleSessionExpired = (event: Event) => {
      const expiredToken = (event as CustomEvent<{ token?: string }>).detail?.token;
      if (expiredToken && getAuthToken() !== expiredToken) return;
      clearAuthToken();
      setUser(null);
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
    () => ({ apiStatus, authStatus, user, authenticate, refreshSession, signOut }),
    [apiStatus, authStatus, user, authenticate, refreshSession, signOut]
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

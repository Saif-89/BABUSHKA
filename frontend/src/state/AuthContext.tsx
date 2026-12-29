import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { api, ApiError } from '../lib/api';
import type { User } from '../lib/types';

interface AuthState {
  user: User | null;
  permissions: string[];
  loading: boolean;
  can: (permission: string) => boolean;
  login: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  refresh: () => Promise<void>;
}

interface MeResponse {
  user: User;
  permissions: string[];
}

const AuthContext = createContext<AuthState | undefined>(undefined);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [permissions, setPermissions] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    try {
      const me = await api.get<MeResponse>('/auth/me');
      setUser(me.user);
      setPermissions(me.permissions);
    } catch (err) {
      if (!(err instanceof ApiError) || err.status !== 401) {
        // The API may be starting up; keep the UI unauthenticated but do not loop.
      }
      setUser(null);
      setPermissions([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    const onUnauthorized = () => {
      setUser(null);
      setPermissions([]);
    };
    window.addEventListener('babushka:unauthorized', onUnauthorized);
    return () => window.removeEventListener('babushka:unauthorized', onUnauthorized);
  }, []);

  const login = useCallback(async (email: string, password: string) => {
    const result = await api.post<MeResponse & { expiresAt: string }>('/auth/login', { email, password });
    setUser(result.user);
    setPermissions(result.permissions);
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.post('/auth/logout');
    } finally {
      setUser(null);
      setPermissions([]);
    }
  }, []);

  const can = useCallback((permission: string) => permissions.includes(permission), [permissions]);

  const value = useMemo<AuthState>(
    () => ({ user, permissions, loading, can, login, logout, refresh }),
    [user, permissions, loading, can, login, logout, refresh],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const context = useContext(AuthContext);
  if (!context) throw new Error('useAuth must be used inside AuthProvider');
  return context;
}

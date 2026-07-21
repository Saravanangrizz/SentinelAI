import { createContext, ReactNode, useContext, useMemo, useState } from 'react';
import { api, User } from '../services/api';

interface AuthContextValue {
  user: User | null;
  login: (email: string, password: string) => Promise<void>;
  register: (name: string, email: string, password: string) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(() => {
    const cached = localStorage.getItem('sentinelai_user');
    return cached ? JSON.parse(cached) : null;
  });

  const value = useMemo<AuthContextValue>(() => ({
    user,
    async login(email, password) {
      const result = await api.login({ email, password });
      localStorage.setItem('sentinelai_token', result.token);
      localStorage.setItem('sentinelai_user', JSON.stringify(result.user));
      setUser(result.user);
    },
    async register(name, email, password) {
      const result = await api.register({ name, email, password });
      localStorage.setItem('sentinelai_token', result.token);
      localStorage.setItem('sentinelai_user', JSON.stringify(result.user));
      setUser(result.user);
    },
    logout() {
      localStorage.removeItem('sentinelai_token');
      localStorage.removeItem('sentinelai_user');
      setUser(null);
    },
  }), [user]);

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const value = useContext(AuthContext);
  if (!value) throw new Error('useAuth must be used inside AuthProvider');
  return value;
}

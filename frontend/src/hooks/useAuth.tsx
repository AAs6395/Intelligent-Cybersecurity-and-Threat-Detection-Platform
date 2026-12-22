import React, { createContext, useContext, useEffect, useState } from 'react';
import { api } from '../services/api';
import { User } from '../types';

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  login: (emailOrUsername: string, password: string) => Promise<void>;
  register: (payload: { email: string; username: string; full_name: string; password: string; role_name?: string }) => Promise<void>;
  logout: () => void;
  hasPermission: (perm: string) => boolean;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState<boolean>(true);

  useEffect(() => {
    const token = localStorage.getItem('cs_access_token');
    if (!token) {
      setLoading(false);
      return;
    }
    api
      .get('/auth/profile')
      .then((res) => setUser(res.data))
      .catch(() => {
        localStorage.removeItem('cs_access_token');
        localStorage.removeItem('cs_refresh_token');
      })
      .finally(() => setLoading(false));
  }, []);

  const login = async (email_or_username: string, password: string) => {
    const res = await api.post('/auth/login', { email_or_username, password });
    localStorage.setItem('cs_access_token', res.data.access_token);
    localStorage.setItem('cs_refresh_token', res.data.refresh_token);
    setUser(res.data.user);
  };

  const register = async (payload: { email: string; username: string; full_name: string; password: string; role_name?: string }) => {
    const res = await api.post('/auth/register', payload);
    localStorage.setItem('cs_access_token', res.data.access_token);
    localStorage.setItem('cs_refresh_token', res.data.refresh_token);
    setUser(res.data.user);
  };

  const logout = () => {
    localStorage.removeItem('cs_access_token');
    localStorage.removeItem('cs_refresh_token');
    setUser(null);
  };

  const hasPermission = (perm: string) => {
    return user?.permissions?.includes(perm) ?? false;
  };

  return (
    <AuthContext.Provider value={{ user, loading, login, register, logout, hasPermission }}>
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}

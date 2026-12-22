import axios from 'axios';

const API_BASE = import.meta.env.VITE_API_BASE_URL || '/api';

export const api = axios.create({
  baseURL: API_BASE,
  timeout: 30000,
});

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('cs_access_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (res) => res,
  async (err) => {
    const original = err.config;
    if (err.response?.status === 401 && !original?._retry) {
      const refresh = localStorage.getItem('cs_refresh_token');
      if (refresh) {
        original._retry = true;
        try {
          const r = await axios.post(`${API_BASE}/auth/refresh`, { refresh_token: refresh });
          localStorage.setItem('cs_access_token', r.data.access_token);
          localStorage.setItem('cs_refresh_token', r.data.refresh_token);
          original.headers.Authorization = `Bearer ${r.data.access_token}`;
          return api(original);
        } catch {
          localStorage.removeItem('cs_access_token');
          localStorage.removeItem('cs_refresh_token');
        }
      }
    }
    return Promise.reject(err);
  }
);

export function getWsUrl(): string {
  const envWs = import.meta.env.VITE_WS_BASE_URL;
  if (envWs) return `${envWs}/monitoring`;
  const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
  return `${proto}://${window.location.host}/api/ws/monitoring`;
}

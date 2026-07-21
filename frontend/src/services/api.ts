import { Finding, Scan, User } from '../types';

const API_URL = import.meta.env.VITE_API_URL ?? 'http://localhost:5000';

function token() {
  return localStorage.getItem('sentinelai_token');
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const response = await fetch(`${API_URL}${path}`, {
    ...options,
    headers: {
      ...(options.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
      ...(token() ? { Authorization: `Bearer ${token()}` } : {}),
      ...options.headers,
    },
  });
  if (!response.ok) throw new Error((await response.json()).error ?? 'Request failed');
  return response.json();
}

async function download(path: string, filename: string): Promise<void> {
  const response = await fetch(`${API_URL}${path}`, {
    headers: {
      ...(token() ? { Authorization: `Bearer ${token()}` } : {}),
    },
  });
  if (!response.ok) {
    const contentType = response.headers.get('content-type') ?? '';
    const message = contentType.includes('application/json') ? (await response.json()).error : await response.text();
    throw new Error(message || 'Download failed');
  }
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

export const api = {
  async register(payload: { name: string; email: string; password: string }) {
    return request<{ token: string; user: User }>('/register', { method: 'POST', body: JSON.stringify(payload) });
  },
  async login(payload: { email: string; password: string }) {
    return request<{ token: string; user: User }>('/login', { method: 'POST', body: JSON.stringify(payload) });
  },
  async uploadSample() {
    return request<{ project_path: string; project_name: string }>('/upload', { method: 'POST', body: JSON.stringify({ sample: true }) });
  },
  async uploadGithub(github_url: string) {
    return request<{ project_path: string; project_name: string }>('/upload', { method: 'POST', body: JSON.stringify({ github_url }) });
  },
  async uploadZip(file: File) {
    const body = new FormData();
    body.append('file', file);
    return request<{ project_path: string; project_name: string }>('/upload', { method: 'POST', body });
  },
  async scan(project_path: string) {
    return request<Scan & { scan_id: number }>('/scan', { method: 'POST', body: JSON.stringify({ project_path }) });
  },
  async history() {
    return request<Scan[]>('/history');
  },
  async fix(finding_id: number) {
    return request<{ before: string; after: string; explanation: string }>('/fix', { method: 'POST', body: JSON.stringify({ finding_id }) });
  },
  async chat(scan_id: number | undefined, messages: { role: string; content: string }[]) {
    return request<{ message: string }>('/chat', { method: 'POST', body: JSON.stringify({ scan_id, messages }) });
  },
  async settings(payload: { name?: string; api_key?: string }) {
    return request<{ user: User }>('/settings', { method: 'POST', body: JSON.stringify(payload) });
  },
  async models() {
    return request<{
      active_provider: string;
      available: { id: string; label: string; model: string; enabled: boolean; configured: boolean; note: string }[];
    }>('/models');
  },
  async deleteAccount() {
    return request<{ deleted: boolean }>('/account', { method: 'DELETE' });
  },
  async downloadReport(scanId: number) {
    return download(`/report?scan_id=${scanId}`, `sentinelai-scan-${scanId}.pdf`);
  },
};

export type { Finding, Scan, User };

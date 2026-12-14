import { PREVIEW_SESSION, readPreview } from './preview';

export type User = { id: string; email: string; display_name: string; role: 'admin' | 'analyst' | 'viewer' };
export type Detection = {
  id: string; rule_id: string; title: string; severity: string; status: string; summary: string;
  explanation: Record<string, unknown>; entities: Record<string, unknown>; event_ids: string[];
  mitre_techniques: string[]; first_seen: string; last_seen: string;
};
export type SecurityEvent = {
  id: string; event_code: string; category: string; outcome: string; occurred_at: string;
  actor_user: string | null; target_user: string | null; source_ip: string | null; hostname: string | null;
  logon_id: string | null; group_name: string | null; source_type: string;
  source_file_hash?: string | null; raw_payload?: Record<string, unknown>;
};
export type Investigation = {
  id: string; title: string; description: string; status: string; priority: string;
  detection_ids: string[]; event_ids: string[]; notes: Array<{ author: string; body: string; created_at: string }>;
  created_at: string; updated_at: string;
};
export type GraphPayload = { elements: { nodes: Array<{ data: Record<string, unknown> }>; edges: Array<{ data: Record<string, unknown> }> }; stats: { nodes: number; edges: number; event_count: number; entity_types: Record<string, number> } };

export async function api<T>(path: string, token: string, init: RequestInit = {}): Promise<T> {
  if (token === PREVIEW_SESSION) return await readPreview(path, init.method) as T;
  const headers = new Headers(init.headers);
  headers.set('Authorization', `Bearer ${token}`);
  if (init.body && !(init.body instanceof FormData) && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
  const response = await fetch(path.startsWith('/api') ? path : `/api/v1${path}`, { ...init, headers });
  if (!response.ok) {
    let message = `${response.status} ${response.statusText}`;
    try { const payload = await response.json(); message = payload.detail || message; } catch { /* non-JSON response */ }
    throw new Error(message);
  }
  return response.json() as Promise<T>;
}

export function formatTime(value?: string | null): string {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat(undefined, { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit' }).format(date);
}

export function relativeTime(value?: string | null): string {
  if (!value) return '—';
  const seconds = Math.max(0, Math.floor((Date.now() - new Date(value).getTime()) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

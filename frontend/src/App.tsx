import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import { PREVIEW_SESSION } from './lib/preview';
const IdentityGraph = lazy(() => import('./components/IdentityGraph'));
import { api, formatTime, relativeTime, type Detection, type GraphPayload, type Investigation, type SecurityEvent, type User } from './lib/api';

type View = 'overview' | 'graph' | 'detections' | 'events' | 'investigations' | 'evidence';
type Dashboard = {
  metrics: { total_events: number; failed_authentications: number; open_detections: number; critical_detections: number; open_investigations: number; ingestion_batches: number };
  severity: Record<string, number>; trend: Array<{ day: string; events: number }>; recent_detections: Detection[];
};

const nav: Array<{ id: View; label: string; icon: string; section?: string }> = [
  { id: 'overview', label: 'Overview', icon: '◫', section: 'WORKSPACE' },
  { id: 'graph', label: 'Identity graph', icon: '⌘' },
  { id: 'detections', label: 'Detections', icon: '◉' },
  { id: 'events', label: 'Event explorer', icon: '▤', section: 'INVESTIGATE' },
  { id: 'investigations', label: 'Investigations', icon: '⌕' },
  { id: 'evidence', label: 'Evidence & audit', icon: '⬡' },
];

function App() {
  const [token, setToken] = useState('');
  const [user, setUser] = useState<User | null>(null);
  const [view, setView] = useState<View>('overview');
  const [toast, setToast] = useState('');
  const [refreshKey, setRefreshKey] = useState(0);
  const [busy, setBusy] = useState(false);
  const [evidenceId, setEvidenceId] = useState('');
  const isPreview = token === PREVIEW_SESSION;
  const canEdit = Boolean(user && user.role !== 'viewer');
  const openPreview = () => {
    setToken(PREVIEW_SESSION);
    setUser({ id: 'preview', email: '', display_name: 'Portfolio visitor', role: 'viewer' });
  };

  const notify = useCallback((message: string) => {
    setToast(message);
    window.setTimeout(() => setToast(''), 3600);
  }, []);

  const signOut = () => { setToken(''); setUser(null); setEvidenceId(''); setView('overview'); };

  const loadDemo = async () => {
    if (!token) return;
    setBusy(true);
    try {
      const result = await api<{ events_added: number; detection: { new_detections: number } }>('/demo/load', token, { method: 'POST' });
      notify(`Scenario ready · ${result.events_added} events added · ${result.detection.new_detections} new detections`);
      setRefreshKey((n) => n + 1);
    } catch (error) { notify(error instanceof Error ? error.message : 'Unable to load scenario'); }
    finally { setBusy(false); }
  };

  if (!token || !user) return <Login onPreview={openPreview} onLogin={(access, profile) => { setToken(access); setUser(profile); }} />;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand-lockup"><div className="brand-mark"><span>aw</span><i /></div><div><div className="brand-name">authweave</div><div className="brand-sub">IDENTITY INTELLIGENCE</div></div></div>
        <div className="workspace-switch"><div className="workspace-avatar">A</div><div className="workspace-copy"><strong>Analyst workspace</strong><span>{isPreview ? 'SYNTHETIC PREVIEW' : 'SECURE WORKSPACE'}</span></div><span className="chevron">⌄</span></div>
        <nav className="side-nav">
          {nav.filter(item => !isPreview || item.id !== 'evidence').map((item) => <div key={item.id}>
            {item.section && <div className="nav-section">{item.section}</div>}
            <button aria-label={item.label} className={`nav-item ${view === item.id ? 'active' : ''}`} onClick={() => setView(item.id)}><span className="nav-icon">{item.icon}</span><span>{item.label}</span>{item.id === 'detections' && <span className="nav-dot" />}</button>
          </div>)}
        </nav>
        <div className="sidebar-bottom"><div className="system-status"><span className="pulse-dot" /><span>All systems operational</span></div><div className="side-profile"><div className="profile-avatar">{user.display_name.slice(0, 1).toUpperCase()}</div><div className="profile-copy"><strong>{user.display_name}</strong><span>{user.role.toUpperCase()}</span></div><button className="icon-button" title={isPreview ? "Exit preview" : "Sign out"} onClick={signOut}>↗</button></div></div>
      </aside>
      <main className="main-area">
        <header className="topbar"><div className="breadcrumb"><span>AuthWeave</span><b>/</b><strong>{nav.find((item) => item.id === view)?.label}</strong></div><div className="top-actions"><span className="environment-pill"><i /> {isPreview ? 'READ-ONLY PREVIEW' : 'WORKSPACE'}</span><button className="top-icon" title="Refresh" onClick={() => setRefreshKey((n) => n + 1)}>↻</button><div className="top-avatar">{user.display_name.slice(0, 1).toUpperCase()}</div></div></header>
        <div className="page-wrap">
          {view === 'overview' && <Overview token={token} refreshKey={refreshKey} onLoadDemo={canEdit ? loadDemo : undefined} preview={isPreview} busy={busy} onNavigate={setView} />}
          {view === 'graph' && <GraphPage token={token} refreshKey={refreshKey} onEvidence={setEvidenceId} />}
          {view === 'detections' && <DetectionsPage canEdit={canEdit} onEvidence={setEvidenceId} token={token} refreshKey={refreshKey} notify={notify} onChanged={() => setRefreshKey((n) => n + 1)} />}
          {view === 'events' && <EventsPage canEdit={canEdit} onEvidence={setEvidenceId} token={token} notify={notify} />}
          {view === 'investigations' && <InvestigationsPage canEdit={canEdit} preview={isPreview} onEvidence={setEvidenceId} token={token} refreshKey={refreshKey} notify={notify} />}
          {view === 'evidence' && <EvidencePage token={token} refreshKey={refreshKey} notify={notify} />}
        </div>
        <footer className="app-footer"><span>AUTHWEAVE <b>·</b> IDENTITY THREAT INTELLIGENCE</span><span>DEFENSIVE SECURITY RESEARCH <b>·</b> {new Date().getFullYear()}</span></footer>
      </main>
      {evidenceId && <EventEvidence key={evidenceId} id={evidenceId} token={token} onClose={() => setEvidenceId('')} />}
      {toast && <div className="toast"><span className="toast-check">✓</span>{toast}</div>}
    </div>
  );
}

function Login({ onLogin, onPreview }: { onLogin: (token: string, user: User) => void; onPreview: () => void }) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const submit = async (event: FormEvent) => {
    event.preventDefault(); setBusy(true); setError('');
    try {
      const response = await fetch('/api/v1/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, password }) });
      const data: any = await response.json().catch(() => ({}));
      if (!response.ok) {
        const detail = data?.detail;
        const message = Array.isArray(detail)
          ? detail.map((item: any) => {
              const location = Array.isArray(item?.loc) ? item.loc.join('.') : 'request';
              return `${location}: ${item?.msg ?? 'Invalid value'}`;
            }).join(' · ')
          : typeof detail === 'string' ? detail : 'Unable to sign in.';
        throw new Error(message);
      }
      onLogin(data.access_token, data.user as User);
    } catch (err) { setError(err instanceof Error ? err.message : 'Unable to sign in.'); }
    finally { setBusy(false); }
  };
  return <div className="login-screen">
    <div className="login-visual"><div className="login-brand brand-lockup"><div className="brand-mark"><span>aw</span><i /></div><div><div className="brand-name">authweave</div><div className="brand-sub">IDENTITY INTELLIGENCE</div></div></div>
      <div className="visual-grid" /><div className="visual-orbit orbit-one" /><div className="visual-orbit orbit-two" />
      <div className="login-hero"><div className="eyebrow"><span className="pulse-dot" /> DEFENSIVE SECURITY PLATFORM</div><h1>See the connections.<br/><em>Understand the threat.</em></h1><p>Review identity signals, trace findings to source events, and document your investigation.</p><div className="launch-preview"><button className="primary-button" onClick={onPreview}>Explore public demo <span aria-hidden="true">→</span></button><span>Read-only investigation with fictional data.</span></div></div>

    </div>
    <div className="login-panel"><div className="login-form-wrap"><div className="mobile-brand brand-lockup"><div className="brand-mark"><span>aw</span><i /></div><div><div className="brand-name">authweave</div><div className="brand-sub">IDENTITY INTELLIGENCE</div></div></div><div className="form-kicker">SECURE WORKSPACE</div><h2>Welcome back</h2><p className="form-subtitle">Sign in to access your investigation workspace.</p>
      <form onSubmit={submit}><label htmlFor="workspace-email">Work email</label><input id="workspace-email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required/><label htmlFor="workspace-password">Password</label><input id="workspace-password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required/>{error && <div className="form-error">{error}</div>}<button className="primary-button login-button" disabled={busy}>{busy ? 'Authenticating…' : 'Sign in to workspace'} <span>→</span></button></form>
      <button className="secondary-button mobile-preview" onClick={onPreview}>Explore public demo →</button><div className="login-note"><span className="lock-icon">⌑</span><span>Protected workspace · Role-based access · Audit logged</span></div><div className="login-help">Use the account assigned to you by your workspace administrator.</div>
    </div><div className="login-panel-footer">AUTHWEAVE <span>·</span> VERSION 1.0.0</div></div>
  </div>;
}

function PageHeading({ eyebrow, title, description, action }: { eyebrow: string; title: string; description: string; action?: ReactNode }) {
  return <div className="page-heading"><div><div className="eyebrow-text">{eyebrow}</div><h1>{title}</h1><p>{description}</p></div>{action && <div className="heading-action">{action}</div>}</div>;
}

function MetricCard({ label, value, meta, tone = 'blue', glyph }: { label: string; value: string | number; meta: string; tone?: string; glyph: string }) {
  return <div className="metric-card"><div className="metric-top"><span>{label}</span><span className={`metric-glyph ${tone}`}>{glyph}</span></div><div className="metric-value">{value.toLocaleString()}</div><div className="metric-meta"><span className={`metric-line ${tone}`} />{meta}</div></div>;
}

function Overview({ token, refreshKey, onLoadDemo, busy, onNavigate, preview }: { token: string; refreshKey: number; onLoadDemo?: () => void; preview: boolean; busy: boolean; onNavigate: (view: View) => void }) {
  const [data, setData] = useState<Dashboard | null>(null);
  const [loading, setLoading] = useState(true);
  useEffect(() => { setLoading(true); api<Dashboard>('/dashboard', token).then(setData).catch(() => setData(null)).finally(() => setLoading(false)); }, [token, refreshKey]);
  const max = Math.max(1, ...(data?.trend.map((item) => item.events) || [1]));
  return <>
    <PageHeading eyebrow="SECURITY OPERATIONS / OVERVIEW" title="Investigation overview" description="A connected view of identity activity, suspicious patterns and active investigations." action={onLoadDemo ? <button className="primary-button" onClick={onLoadDemo} disabled={busy}>{busy ? 'Loading scenario…' : '＋ Load demo scenario'}</button> : <button className="primary-button" onClick={() => onNavigate('investigations')}>{preview ? "Open sample investigation" : "Open investigations"} →</button>} />
    {preview && <div className="notice-bar"><span className="notice-icon">✦</span><div><strong>Investigation workspace</strong><span>Dataset contains synthetic events using documentation-only IP ranges. No real identities or attacker infrastructure.</span></div></div>}
    <div className="section-label"><span>ENVIRONMENT SNAPSHOT</span><span>{preview ? 'SYNTHETIC DATASET' : 'LIVE DATABASE COUNTS'}</span></div>
    <div className="metrics-grid">
      <MetricCard label="Security events" value={loading ? '—' : data?.metrics.total_events ?? 0} meta="Normalized records" glyph="▤" />
      <MetricCard label="Failed authentications" value={loading ? '—' : data?.metrics.failed_authentications ?? 0} meta="Across imported sources" tone="amber" glyph="↯" />
      <MetricCard label="Open detections" value={loading ? '—' : data?.metrics.open_detections ?? 0} meta="Awaiting analyst review" tone="purple" glyph="◎" />
      <MetricCard label="Critical findings" value={loading ? '—' : data?.metrics.critical_detections ?? 0} meta="Not dismissed" tone="red" glyph="⚑" />
    </div>
    <div className="overview-grid">
      <section className="panel trend-panel"><div className="panel-heading"><div><div className="eyebrow-text">TELEMETRY</div><h3>Event activity</h3><p>Normalized events by day · last 7 days</p></div><span className="panel-pill">7 DAY VIEW</span></div>
        <div className="chart-area"><div className="chart-y"><span>{max}</span><span>{Math.round(max * .66)}</span><span>{Math.round(max * .33)}</span><span>0</span></div><div className="chart-bars">{(data?.trend || []).map((item, index) => <div className="chart-column" key={`${item.day}-${index}`}><div className="bar-track"><div className="bar-fill" style={{ height: `${Math.max(2, (item.events / max) * 100)}%` }} /></div><span>{item.day}</span></div>)}</div></div>
        <div className="chart-legend"><i /> SECURITY EVENTS <span>·</span> INGESTION TREND</div>
      </section>
      <section className="panel severity-panel"><div className="panel-heading"><div><div className="eyebrow-text">DETECTION POSTURE</div><h3>Severity distribution</h3><p>Current detection records</p></div></div><div className="severity-list">{['critical', 'high', 'medium', 'low'].map((level) => { const count = data?.severity[level] || 0; const total = Object.values(data?.severity || {}).reduce((a, b) => a + b, 0) || 1; return <div className="severity-row" key={level}><div className={`severity-bullet ${level}`} /><span>{level}</span><div className="severity-track"><i className={level} style={{ width: `${(count / total) * 100}%` }} /></div><strong>{count}</strong></div>; })}</div><button className="text-button" onClick={() => onNavigate('detections')}>View all detections <span>→</span></button></section>
    </div>
    <section className="panel recent-panel"><div className="panel-heading"><div><div className="eyebrow-text">NEEDS ATTENTION</div><h3>Recent detections</h3><p>Latest findings from the correlation engine</p></div><button className="text-button" onClick={() => onNavigate('detections')}>Open detection queue <span>→</span></button></div>
      <DetectionTable items={data?.recent_detections || []} compact onEmpty="No detections yet. Load the demo scenario or import a dataset to get started." />
    </section>
    <div className="overview-footnote"><span className="info-circle">i</span> Detection rules are deterministic heuristics. Findings are investigation leads, not proof of compromise.</div>
  </>;
}

function DetectionTable({ items, compact = false, onEmpty = 'No detections found.', onSelect }: { items: Detection[]; compact?: boolean; onEmpty?: string; onSelect?: (item: Detection) => void }) {
  if (!items.length) return <div className="empty-state"><div className="empty-mark">◎</div><strong>Nothing to review</strong><span>{onEmpty}</span></div>;
  return <div className="table-scroll"><table className="data-table"><thead><tr><th>DETECTION</th><th>RULE</th><th>SEVERITY</th><th>STATUS</th><th>LAST SEEN</th>{!compact && <th>EVENTS</th>}{onSelect && <th>REVIEW</th>}</tr></thead><tbody>{items.map((item) => <tr key={item.id}><td><strong>{item.title}</strong><small>{item.summary}</small></td><td><code>{item.rule_id}</code></td><td><span className={`severity-pill ${item.severity}`}>{item.severity}</span></td><td><span className={`status-pill ${item.status}`}>{item.status.replace('_', ' ')}</span></td><td className="nowrap">{relativeTime(item.last_seen)}</td>{!compact && <td>{item.event_ids.length}</td>}{onSelect && <td><button className="row-review-button" onClick={() => onSelect(item)}>Review <span>→</span></button></td>}</tr>)}</tbody></table></div>;
}

function GraphPage({ token, refreshKey, onEvidence }: { token: string; refreshKey: number; onEvidence: (id: string) => void }) {
  const [graph, setGraph] = useState<GraphPayload | null>(null);
  const [selected, setSelected] = useState<Record<string, unknown> | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let active = true;
    setLoading(true);
    setLoadError(null);
    setSelected(null);
    api<GraphPayload>('/graph', token)
      .then((payload) => { if (active) setGraph(payload); })
      .catch((error: unknown) => {
        if (!active) return;
        setGraph(null);
        setLoadError(error instanceof Error ? error.message : String(error));
      })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [token, refreshKey, attempt]);

  const nodeCount = graph?.elements?.nodes?.length ?? 0;
  const edgeCount = graph?.elements?.edges?.length ?? 0;
  const eventCount = graph?.stats?.event_count ?? 0;

  return <><PageHeading eyebrow="RELATIONSHIP ANALYSIS / GRAPH EXPLORER" title="Identity graph" description="Explore relationships between identities, source addresses, devices, sessions and groups."  />
    <div className="graph-toolbar graph-toolbar-refined"><div className="graph-legend"><span><i className="user-dot"/>USER</span><span><i className="ip-dot"/>IP ADDRESS</span><span><i className="device-dot"/>DEVICE</span><span><i className="group-dot"/>GROUP</span><span><i className="session-dot"/>SESSION</span><span><i className="failed-edge" />FAILED LOGON</span></div><span className="graph-hint">Select an item to inspect its details</span></div>
    {loadError && <div className="graph-page-error" role="alert"><strong>Could not load identity graph</strong><span>{loadError}</span><button type="button" onClick={() => setAttempt((value) => value + 1)}>Retry graph request</button></div>}
    <div className="graph-layout graph-layout-refined"><section className="panel graph-panel graph-panel-refined">{loading ? <div className="loading-state">Loading identity relationships…</div> : graph && nodeCount > 0 ? <Suspense fallback={<div className="loading-state">Loading graph controls…</div>}><IdentityGraph graph={graph} onSelect={setSelected}/></Suspense> : !loadError ? <div className="empty-state"><div className="empty-mark">◎</div><strong>No relationships to display</strong><span>Load the demo scenario or import identity events to build the graph.</span></div> : null}
      {graph && <div className="graph-stats"><span><strong>{nodeCount}</strong> ENTITIES</span><span><strong>{edgeCount}</strong> RELATIONSHIPS</span><span><strong>{eventCount}</strong> EVENTS SCANNED</span></div>}
    </section>
    <aside className="panel graph-inspector graph-inspector-refined"><div className="eyebrow-text">INSPECTOR</div><h3>{selected ? String(selected.label || selected.relation || 'Selected element') : 'Relationship details'}</h3>{selected ? <div className="inspector-data">{Object.entries(selected).filter(([key]) => !['id', 'source', 'target', 'event_ids'].includes(key)).map(([key, value]) => <div className="inspector-row" key={key}><span>{key.replaceAll('_', ' ')}</span><strong>{Array.isArray(value) ? value.length > 4 ? `${value.length} linked records` : value.join(', ') : String(value ?? '—')}</strong></div>)}{Boolean(selected.source) && <div className="inspector-row"><span>source</span><strong>{String(selected.source)}</strong></div>}{Boolean(selected.target) && <div className="inspector-row"><span>target</span><strong>{String(selected.target)}</strong></div>}</div> : <p className="muted-copy">Select a node or relationship to inspect its attributes and linked evidence.</p>}<EvidenceLinks ids={Array.isArray(selected?.event_ids) ? selected.event_ids.map(String) : []} onOpen={onEvidence} /><div className="inspector-note">A displayed relationship is an investigative lead, not proof of malicious activity.</div></aside></div>
  </>;
}

function DetectionsPage({ token, refreshKey, notify, onChanged, canEdit, onEvidence }: { canEdit: boolean; onEvidence: (id: string) => void; token: string; refreshKey: number; notify: (message: string) => void; onChanged: () => void }) {
  const [items, setItems] = useState<Detection[]>([]);
  const [filter, setFilter] = useState('all');
  const [selected, setSelected] = useState<Detection | null>(null);
  const [busy, setBusy] = useState(false);
  const load = useCallback(() => api<Detection[]>('/detections', token).then(setItems).catch((e) => notify(e.message)), [token, notify]);
  useEffect(() => { load(); }, [load, refreshKey]);
  const filtered = useMemo(() => items.filter((item) => filter === 'all' || item.severity === filter), [items, filter]);
  const updateStatus = async (item: Detection, status: string) => { setBusy(true); try { await api(`/detections/${item.id}`, token, { method: 'PATCH', body: JSON.stringify({ status }) }); notify(`Detection marked ${status}.`); await load(); setSelected(null); onChanged(); } catch (e) { notify(e instanceof Error ? e.message : 'Update failed'); } finally { setBusy(false); } };
  const createCase = async (item: Detection) => { setBusy(true); try { await api('/investigations', token, { method: 'POST', body: JSON.stringify({ title: item.title, description: item.summary, priority: item.severity, detection_ids: [item.id] }) }); await updateStatus(item, 'investigating'); notify('Investigation created from detection.'); onChanged(); } catch (e) { notify(e instanceof Error ? e.message : 'Could not create investigation'); setBusy(false); } };
  return <><PageHeading eyebrow="DETECTION ENGINE / TRIAGE QUEUE" title="Detections" description="Explainable findings produced by deterministic identity correlation rules." action={<span className="panel-pill">{items.length} TOTAL FINDINGS</span>} />
    <div className="filter-row"><div className="filter-tabs">{['all', 'critical', 'high', 'medium', 'low'].map((item) => <button className={filter === item ? 'selected' : ''} onClick={() => setFilter(item)} key={item}>{item === 'all' ? 'All severities' : item}</button>)}</div><span className="muted-copy">Select a finding to review its evidence and explanation.</span></div>
    <section className="panel"><DetectionTable items={filtered} onEmpty="No findings match this filter. Import event data or load the demo scenario." onSelect={setSelected} /><div className="detection-cards-mobile">{filtered.map((item) => <button className="detection-mobile-card" onClick={() => setSelected(item)} key={item.id}><div><span className={`severity-pill ${item.severity}`}>{item.severity}</span><code>{item.rule_id}</code></div><strong>{item.title}</strong><span>{item.summary}</span></button>)}</div>
    </section>

    {selected && <div className="modal-backdrop" onClick={() => setSelected(null)}><div className="detail-modal" onClick={(e) => e.stopPropagation()}><button className="modal-close" onClick={() => setSelected(null)}>×</button><div className="eyebrow-text">{selected.rule_id} / DETECTION DETAIL</div><h2>{selected.title}</h2><div className="detail-badges"><span className={`severity-pill ${selected.severity}`}>{selected.severity}</span><span className={`status-pill ${selected.status}`}>{selected.status}</span></div><p>{selected.summary}</p><h4>Why this was flagged</h4><div className="explanation-box">{String(selected.explanation.matched_condition || 'Rule condition matched.')}</div><h4>Entities in scope</h4><div className="entity-chip-list">{Object.entries(selected.entities).map(([key, value]) => <span key={key}><small>{key.replaceAll('_', ' ')}</small>{Array.isArray(value) ? value.join(', ') : String(value ?? '—')}</span>)}</div><h4>MITRE ATT&CK references</h4><div className="entity-chip-list">{selected.mitre_techniques.map((technique) => <span key={technique}><small>TECHNIQUE</small>{technique}</span>)}</div><h4>Analyst caution</h4><p className="muted-copy">{String(selected.explanation.false_positive_notes || 'Validate each finding against the source environment.')}</p><EvidenceLinks ids={selected.event_ids} onOpen={onEvidence} />{canEdit && <div className="modal-actions"><button className="secondary-button" disabled={busy} onClick={() => updateStatus(selected, 'dismissed')}>Dismiss</button><button className="secondary-button" disabled={busy} onClick={() => updateStatus(selected, 'resolved')}>Resolve</button><button className="primary-button" disabled={busy} onClick={() => createCase(selected)}>Create investigation →</button></div>}</div></div>}
  </>;
}

function EventsPage({ token, notify, canEdit, onEvidence }: { canEdit: boolean; onEvidence: (id: string) => void; token: string; notify: (message: string) => void }) {
  const [items, setItems] = useState<SecurityEvent[]>([]);
  const [search, setSearch] = useState('');
  const [outcome, setOutcome] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [uploading, setUploading] = useState(false);
  const load = useCallback(async () => { setLoading(true); try { const params = new URLSearchParams(); if (search) params.set('search', search); if (outcome) params.set('outcome', outcome); const result = await api<{ items: SecurityEvent[]; total: number }>(`/events?${params}`, token); setItems(result.items); } catch (e) { notify(e instanceof Error ? e.message : 'Unable to load events'); } finally { setLoading(false); } }, [token, search, outcome, notify]);
  useEffect(() => { const t = window.setTimeout(load, 180); return () => window.clearTimeout(t); }, [load]);
  const upload = async () => { if (!file) return; setUploading(true); try { const form = new FormData(); form.append('file', file); const result = await api<{ accepted_events: number; duplicates: number; errors: number; detection_processing: string }>('/ingestion/upload', token, { method: 'POST', body: form }); notify(`Imported ${result.accepted_events} events · ${result.duplicates} duplicates · ${result.errors} invalid`); setFile(null); await load(); } catch (e) { notify(e instanceof Error ? e.message : 'Import failed'); } finally { setUploading(false); } };
  return <><PageHeading eyebrow="TELEMETRY / SOURCE EVENT EXPLORER" title="Event explorer" description="Search normalized security records and inspect their original payloads." />
    {canEdit && <section className="panel ingest-panel"><div className="ingest-copy"><div className="upload-icon">⇧</div><div><strong>Import evidence file</strong><span>Original uploads are retained in PostgreSQL and SHA-256 hashed. Supported: JSON, JSONL, CSV, EVTX.</span></div></div><div className="upload-controls"><label className="file-picker">{file ? file.name : 'Choose file'}<input type="file" accept=".json,.jsonl,.csv,.evtx" onChange={(e) => setFile(e.target.files?.[0] || null)}/></label><button className="primary-button" disabled={!file || uploading} onClick={upload}>{uploading ? 'Importing…' : 'Import & analyze'}</button></div></section>}
    <section className="panel events-panel"><div className="panel-heading"><div><div className="eyebrow-text">NORMALIZED RECORDS</div><h3>Security events</h3><p>Search across identities, source addresses, hosts and groups.</p></div><div className="table-controls"><input className="search-input" placeholder="Search events…" value={search} onChange={(e) => setSearch(e.target.value)}/><select value={outcome} onChange={(e) => setOutcome(e.target.value)}><option value="">All outcomes</option><option value="success">Success</option><option value="failure">Failure</option><option value="unknown">Unknown</option></select></div></div>
      {loading ? <div className="loading-state">Loading event records…</div> : <div className="table-scroll"><table className="data-table"><thead><tr><th>EVENT</th><th>IDENTITY</th><th>SOURCE</th><th>DEVICE</th><th>OUTCOME</th><th>TIME</th></tr></thead><tbody>{items.map((item) => <tr key={item.id}><td><button className="text-button evidence-event-button" onClick={() => onEvidence(item.id)}>Windows {item.event_code}</button><small>{item.category.replaceAll('_', ' ')}</small></td><td>{item.actor_user || item.target_user || '—'}{item.target_user && item.actor_user && item.target_user !== item.actor_user ? <small>Target: {item.target_user}</small> : null}</td><td><code>{item.source_ip || '—'}</code></td><td>{item.hostname || '—'}</td><td><span className={`outcome-pill ${item.outcome}`}>{item.outcome}</span></td><td className="nowrap">{formatTime(item.occurred_at)}</td></tr>)}</tbody></table>{!items.length && <div className="empty-state"><strong>No events found</strong><span>Load the demo scenario or import a security-event file.</span></div>}</div>}
    </section>

  </>;
}

function InvestigationsPage({ token, refreshKey, notify, canEdit, preview, onEvidence }: { canEdit: boolean; preview: boolean; onEvidence: (id: string) => void; token: string; refreshKey: number; notify: (message: string) => void }) {
  const [items, setItems] = useState<Investigation[]>([]);
  const [selected, setSelected] = useState<string>('');
  const [detail, setDetail] = useState<(Investigation & { detections: Detection[]; events: SecurityEvent[] }) | null>(null);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const load = useCallback(() => api<Investigation[]>('/investigations', token).then((rows) => { setItems(rows); if (!selected && rows[0]) setSelected(rows[0].id); }).catch((e) => notify(e.message)), [token, notify, selected]);
  useEffect(() => { load(); }, [load, refreshKey]);
  useEffect(() => { if (selected) api<Investigation & { detections: Detection[]; events: SecurityEvent[] }>(`/investigations/${selected}`, token).then(setDetail).catch(() => setDetail(null)); else setDetail(null); }, [selected, token, refreshKey]);
  const update = async (body: Record<string, unknown>) => { if (!selected) return; setBusy(true); try { await api(`/investigations/${selected}`, token, { method: 'PATCH', body: JSON.stringify(body) }); notify('Investigation updated.'); await load(); const updated = await api<Investigation & { detections: Detection[]; events: SecurityEvent[] }>(`/investigations/${selected}`, token); setDetail(updated); setNote(''); } catch (e) { notify(e instanceof Error ? e.message : 'Update failed'); } finally { setBusy(false); } };
  const exportReport = async () => { if (!selected) return; try { const response = await fetch(`/api/v1/investigations/${selected}/report`, { headers: { Authorization: `Bearer ${token}` } }); if (!response.ok) throw new Error('Report export failed'); const blob = await response.blob(); const url = URL.createObjectURL(blob); const a = document.createElement('a'); a.href = url; a.download = `authweave-${selected.slice(0, 8)}-report.json`; a.click(); URL.revokeObjectURL(url); notify('Integrity-manifest report exported.'); } catch (e) { notify(e instanceof Error ? e.message : 'Export failed'); } };
  return <><PageHeading eyebrow="CASE MANAGEMENT / ANALYST WORKSPACE" title="Investigations" description="Group detections into cases, document analyst decisions and export evidence-backed reports." action={<span className="panel-pill">{items.length} CASES</span>} />
    <div className="investigation-layout"><section className="panel case-list"><div className="panel-heading"><div><div className="eyebrow-text">CASE REGISTER</div><h3>All investigations</h3></div></div>{items.map((item) => <button className={`case-item ${selected === item.id ? 'active' : ''}`} onClick={() => setSelected(item.id)} key={item.id}><div className={`case-priority ${item.priority}`} /><div><strong>{item.title}</strong><span>{item.status.replace('_', ' ')} · {item.detection_ids.length} linked detections</span><small>{relativeTime(item.updated_at)}</small></div></button>)}{!items.length && <div className="empty-state"><strong>No investigations yet</strong><span>Create a case from a detection's detail view.</span></div>}</section>
      <section className="panel case-detail">{detail ? <><div className="case-detail-top"><div><div className="eyebrow-text">CASE / {detail.id.slice(0, 8).toUpperCase()}</div><h2>{detail.title}</h2><div className="detail-badges"><span className={`status-pill ${detail.status}`}>{detail.status.replace('_', ' ')}</span><span className={`severity-pill ${detail.priority}`}>{detail.priority} priority</span></div></div>{!preview && <button className="secondary-button" onClick={exportReport}>↓ Export report</button>}</div><p className="case-description">{detail.description || 'No case description provided.'}</p><div className="case-section-title">LINKED DETECTIONS <span>{detail.detections.length}</span></div>{detail.detections.map((detection) => <div className="linked-detection" key={detection.id}><span className={`severity-pill ${detection.severity}`}>{detection.severity}</span><div><strong>{detection.title}</strong><small>{detection.rule_id} · {detection.event_ids.length} evidence events</small></div></div>)}<div className="case-section-title">EVENT TIMELINE <span>{detail.events.length}</span></div><div className="timeline">{detail.events.map((event) => <div className="timeline-item" key={event.id}><i className={event.outcome} /><div><button className="text-button evidence-event-button" onClick={() => onEvidence(event.id)}>Event {event.event_code} · {event.actor_user || event.target_user || 'Unknown identity'}</button><span>{event.source_ip || 'No source IP'} · {event.hostname || 'No host'}</span></div><time>{formatTime(event.occurred_at)}</time></div>)}</div><div className="case-section-title">ANALYST NOTES <span>{detail.notes.length}</span></div><div className="note-list">{detail.notes.map((item, index) => <div className="note-item" key={index}><strong>{item.author}</strong><span>{item.body}</span><small>{formatTime(item.created_at)}</small></div>)}</div>{canEdit && <><div className="note-composer"><textarea value={note} onChange={(e) => setNote(e.target.value)} placeholder="Add an investigation note…" rows={2}/><button className="primary-button" disabled={!note.trim() || busy} onClick={() => update({ note })}>Add note</button></div><div className="case-footer-actions"><label>Status<select value={detail.status} onChange={(e) => update({ status: e.target.value })}><option value="open">Open</option><option value="in_progress">In progress</option><option value="closed">Closed</option></select></label><label>Priority<select value={detail.priority} onChange={(e) => update({ priority: e.target.value })}><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option></select></label></div></>}</> : <div className="empty-state"><div className="empty-mark">⌕</div><strong>Select an investigation</strong><span>Choose a case from the register to inspect linked evidence and analyst notes.</span></div>}</section></div>
  </>;
}

function EvidenceLinks({ ids, onOpen }: { ids: string[]; onOpen: (id: string) => void }) {
  if (!ids.length) return null;
  return <div className="evidence-links"><h4>Source events</h4><ul>
    {ids.map((id, index) => <li key={id}><button className="text-button" onClick={() => onOpen(id)}>
      Event {index + 1} <code>{id.slice(0, 8)}</code>
    </button></li>)}
  </ul></div>;
}

function EventEvidence({ id, token, onClose }: { id: string; token: string; onClose: () => void }) {
  const [event, setEvent] = useState<SecurityEvent | null>(null);
  const [error, setError] = useState('');
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    dialog.current?.showModal();
    let active = true;
    api<SecurityEvent>(`/events/${encodeURIComponent(id)}`, token)
      .then(value => { if (active) setEvent(value); })
      .catch(err => { if (active) setError(err.message); });
    return () => { active = false; };
  }, [id, token]);

  return <dialog ref={dialog} className="detail-modal event-detail evidence-dialog"
    aria-labelledby="event-heading" onCancel={e => { e.preventDefault(); onClose(); }}>
    <button className="modal-close" aria-label="Close event evidence" onClick={onClose}>×</button>
    <h2 id="event-heading">Event evidence{event && ` · Windows ${event.event_code}`}</h2>
    {error ? <p role="alert">{error}</p> : event ? <>
      <div className="event-facts">
        <span>Outcome<strong>{event.outcome}</strong></span>
        <span>Time<strong>{formatTime(event.occurred_at)}</strong></span>
        <span>Host<strong>{event.hostname || '—'}</strong></span>
      </div>
      <pre className="raw-json">{JSON.stringify(event.raw_payload, null, 2)}</pre>
      <div className="hash-row"><span>Source artifact SHA-256</span><code>{event.source_file_hash || 'Not available'}</code></div>
    </> : <p role="status">Loading event evidence…</p>}
  </dialog>;
}

function EvidencePage({ token, refreshKey, notify }: { token: string; refreshKey: number; notify: (message: string) => void }) {
  const [items, setItems] = useState<Array<{ id: string; filename: string; sha256: string; size_bytes: number; created_at: string }>>([]);
  const [audit, setAudit] = useState<{ valid: boolean; entries_checked: number; first_invalid_index: number | null } | null>(null);
  const [artifactChecks, setArtifactChecks] = useState<Record<string, boolean | null>>({});
  const [checking, setChecking] = useState(false);
  const load = useCallback(() => api<typeof items>('/evidence', token).then(setItems).catch((e) => notify(e.message)), [token, notify]);
  useEffect(() => { load(); }, [load, refreshKey]);
  const verify = async () => { setChecking(true); try { const result = await api<{ valid: boolean; entries_checked: number; first_invalid_index: number | null }>('/audit/verify', token); setAudit(result); notify(result.valid ? 'Audit hash chain verified.' : 'Audit chain integrity check failed.'); } catch (e) { notify(e instanceof Error ? e.message : 'Verification failed'); } finally { setChecking(false); } };
  const verifyArtifact = async (id: string) => { try { const result = await api<{ valid: boolean }>(`/evidence/${id}/verify`, token); setArtifactChecks((current) => ({ ...current, [id]: result.valid })); notify(result.valid ? 'Retained evidence bytes match the recorded SHA-256 digest.' : 'Evidence integrity check failed.'); } catch (e) { notify(e instanceof Error ? e.message : 'Evidence verification failed'); } };
  const downloadArtifact = async (id: string, filename: string) => { try { const response = await fetch(`/api/v1/evidence/${id}/download`, { headers: { Authorization: `Bearer ${token}` } }); if (!response.ok) throw new Error('Evidence download failed'); const blob = await response.blob(); const url = URL.createObjectURL(blob); const anchor = document.createElement('a'); anchor.href = url; anchor.download = filename; anchor.click(); URL.revokeObjectURL(url); } catch (e) { notify(e instanceof Error ? e.message : 'Evidence download failed'); } };
  return <><PageHeading eyebrow="FORENSIC READINESS / PROVENANCE" title="Evidence & audit" description="Review retained source artifacts, cryptographic hashes and the application audit-chain integrity check." action={<button className="secondary-button" onClick={verify} disabled={checking}>⌁ {checking ? 'Verifying…' : 'Verify audit chain'}</button>} />
    <div className="evidence-summary-grid"><div className="panel evidence-summary"><div className="eyebrow-text">RETAINED ARTIFACTS</div><strong>{items.length}</strong><span>Original source files retained in the database</span></div><div className="panel evidence-summary"><div className="eyebrow-text">INTEGRITY METHOD</div><strong>SHA-256</strong><span>Content digest recorded at ingestion</span></div><div className="panel evidence-summary"><div className="eyebrow-text">AUDIT MODEL</div><strong>Hash chain</strong><span>Each audit entry references its predecessor</span></div></div>
    {audit && <div className={`audit-result ${audit.valid ? 'valid' : 'invalid'}`}><span>{audit.valid ? '✓' : '!'}</span><div><strong>{audit.valid ? 'Audit chain verified' : 'Audit chain integrity issue'}</strong><small>{audit.entries_checked} entries checked{audit.first_invalid_index !== null ? ` · first invalid index ${audit.first_invalid_index}` : ''}</small></div></div>}
    <section className="panel evidence-panel"><div className="panel-heading"><div><div className="eyebrow-text">SOURCE REGISTER</div><h3>Evidence artifacts</h3><p>Uploaded source material and its retained integrity metadata.</p></div></div><div className="table-scroll"><table className="data-table"><thead><tr><th>ARTIFACT</th><th>SHA-256</th><th>SIZE</th><th>ADDED</th><th>ACTIONS</th></tr></thead><tbody>{items.map((item) => <tr key={item.id}><td><strong>{item.filename}</strong><small>{item.id.slice(0, 8)}</small></td><td><code className="hash-code">{item.sha256}</code></td><td>{(item.size_bytes / 1024).toFixed(1)} KB</td><td>{formatTime(item.created_at)}</td><td><div className="evidence-actions"><button className="text-button" onClick={() => verifyArtifact(item.id)}>Verify</button><button className="text-button" onClick={() => downloadArtifact(item.id, item.filename)}>Download</button>{artifactChecks[item.id] !== undefined && <small className={artifactChecks[item.id] ? 'check-valid' : 'check-invalid'}>{artifactChecks[item.id] ? 'Verified' : 'Mismatch'}</small>}</div></td></tr>)}</tbody></table>{!items.length && <div className="empty-state"><strong>No evidence artifacts</strong><span>Import a source file in Event Explorer. Original bytes and SHA-256 metadata are retained.</span></div>}</div></section>
    <div className="integrity-disclaimer"><strong>Integrity scope</strong><span>SHA-256 detects changes to retained bytes when compared with the recorded digest. The audit hash chain makes later edits detectable under normal operation, but a privileged database operator could rewrite the entire chain. This demo is not a certified forensic evidence vault or legal chain-of-custody system.</span></div>
  </>;
}

export default App;

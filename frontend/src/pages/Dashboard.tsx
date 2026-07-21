import { ChangeEvent, useEffect, useMemo, useState } from 'react';
import { AiReviewPanel } from '../components/AiReviewPanel';
import { BrainCircuit, Download, FileArchive, Play, UploadCloud } from 'lucide-react';
import { ChatPanel } from '../components/ChatPanel';
import { SeverityChart, ScoreTrend } from '../components/Charts';
import { FindingCard } from '../components/FindingCard';
import { ScoreGauge } from '../components/ScoreGauge';
import { api } from '../services/api';
import { Scan } from '../types';

export function Dashboard() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [active, setActive] = useState<Scan | null>(null);
  const [projectPath, setProjectPath] = useState('');
  const [githubUrl, setGithubUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [reportLoading, setReportLoading] = useState(false);
  const [modelStatus, setModelStatus] = useState<{ id: string; label: string; model: string; note: string } | null>(null);
  const latest = active ?? scans[0];
  const totals = useMemo(() => latest?.counts ?? { critical: 0, high: 0, medium: 0, low: 0 }, [latest]);
  useEffect(() => { api.history().then((data) => { setScans(data); setActive(data[0] ?? null); }).catch(() => undefined); }, []);
  useEffect(() => { api.models().then((data) => setModelStatus(data.available.find((model) => model.id === data.active_provider) ?? data.available[0])).catch(() => undefined); }, []);
  async function scanSample() {
    setLoading(true);
    try {
      const upload = await api.uploadSample();
      setProjectPath(upload.project_path);
      const result = await api.scan(upload.project_path);
      const next = { ...result, id: result.scan_id, counts: countFindings(result.findings), created_at: new Date().toISOString() };
      setScans([next, ...scans]);
      setActive(next);
    } finally { setLoading(false); }
  }
  async function upload(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    setLoading(true);
    try {
      const uploaded = await api.uploadZip(file);
      setProjectPath(uploaded.project_path);
    } finally { setLoading(false); }
  }
  async function runScan() {
    if (!projectPath) return;
    setLoading(true);
    try {
      const result = await api.scan(projectPath);
      const next = { ...result, id: result.scan_id, counts: countFindings(result.findings), created_at: new Date().toISOString() };
      setScans([next, ...scans]);
      setActive(next);
    } finally { setLoading(false); }
  }
  async function ingestGithub() {
    if (!githubUrl.trim()) return;
    setLoading(true);
    try {
      const uploaded = await api.uploadGithub(githubUrl.trim());
      setProjectPath(uploaded.project_path);
      const result = await api.scan(uploaded.project_path);
      const next = { ...result, id: result.scan_id, counts: countFindings(result.findings), created_at: new Date().toISOString() };
      setScans([next, ...scans]);
      setActive(next);
    } finally { setLoading(false); }
  }
  async function downloadReport() {
    if (!latest) return;
    setReportLoading(true);
    try {
      await api.downloadReport(latest.id);
    } finally {
      setReportLoading(false);
    }
  }
  return (
    <main className="mx-auto max-w-7xl px-4 py-8">
      <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
        <div><p className="text-sm font-semibold uppercase tracking-[0.18em] text-neon">Autonomous AI Security Engineer</p><h1 className="mt-2 text-3xl font-semibold">Security Dashboard</h1><p className="mt-1 text-slate-500">Understand architecture, model attack paths, prioritize fixes, and export executive-ready reports.</p></div>
        {latest && <button onClick={downloadReport} disabled={reportLoading} className="inline-flex items-center gap-2 rounded-md bg-ink px-4 py-2 text-white disabled:opacity-60 dark:bg-white dark:text-ink"><Download size={16} /> {reportLoading ? 'Preparing' : 'PDF Report'}</button>}
      </div>
      <section className="grid gap-4 lg:grid-cols-[1fr_2fr]">
        <div className="glass rounded-lg p-5"><ScoreGauge score={latest?.security_score ?? 100} /><p className="text-center text-sm text-slate-500">{latest?.summary ?? 'No scans yet. Start with the sample project.'}</p></div>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <Metric label="Total scans" value={scans.length} />
          <Metric label="High risk" value={totals.critical + totals.high} />
          <Metric label="Medium" value={totals.medium} />
          <Metric label="Low" value={totals.low} />
        </div>
      </section>
      <section className="mt-6 grid gap-4 lg:grid-cols-[.9fr_1.1fr]">
        <div className="glass rounded-lg p-5">
          <h2 className="text-lg font-semibold">Repository Upload</h2>
          <div className="mt-4 grid gap-3">
            <label className="flex cursor-pointer items-center justify-center gap-2 rounded-md border border-dashed border-slate-300 p-5 text-sm dark:border-white/20"><UploadCloud size={18} /> Upload ZIP<input className="hidden" type="file" accept=".zip" onChange={upload} /></label>
            <div className="flex gap-2">
              <input className="min-w-0 flex-1 rounded-md border border-slate-300 bg-white/80 px-3 py-3 text-sm dark:border-white/10 dark:bg-black/20" value={githubUrl} onChange={(event) => setGithubUrl(event.target.value)} placeholder="Paste public GitHub URL" />
              <button onClick={ingestGithub} className="rounded-md border border-slate-300 px-3 text-sm dark:border-white/20" disabled={loading}>Scan</button>
            </div>
            <button onClick={scanSample} className="inline-flex items-center justify-center gap-2 rounded-md bg-neon px-4 py-3 font-medium text-ink" disabled={loading}><FileArchive size={17} /> Scan sample project</button>
            <button onClick={runScan} className="inline-flex items-center justify-center gap-2 rounded-md bg-ink px-4 py-3 font-medium text-white disabled:opacity-50 dark:bg-white dark:text-ink" disabled={loading || !projectPath}><Play size={17} /> {loading ? 'Scanning' : 'Run scan'}</button>
          </div>
        </div>
        <div className="space-y-4">
          {modelStatus && <div className="glass rounded-lg p-5"><div className="flex items-start gap-3"><BrainCircuit className="mt-1 h-5 w-5 text-neon" /><div><h2 className="font-semibold">Active AI Route</h2><p className="mt-1 text-sm text-slate-600 dark:text-slate-300">{modelStatus.label} / {modelStatus.model}</p><p className="mt-2 text-xs leading-5 text-slate-500">{modelStatus.note}</p></div></div></div>}
          <ChatPanel scanId={latest?.id} />
        </div>
      </section>
      <section className="mt-6 grid gap-4 lg:grid-cols-2">
        <div className="glass rounded-lg p-5"><h2 className="mb-4 text-lg font-semibold">Severity Distribution</h2><SeverityChart scan={latest} /></div>
        <div className="glass rounded-lg p-5"><h2 className="mb-4 text-lg font-semibold">Score History</h2><ScoreTrend scans={scans} /></div>
      </section>
      <AiReviewPanel review={latest?.ai_review} />
      <section className="mt-6 space-y-4">
        <h2 className="text-xl font-semibold">Findings</h2>
        {loading && <div className="skeleton h-40 rounded-lg" />}
        {latest?.findings?.map((finding) => <FindingCard key={`${finding.title}-${finding.file_path}-${finding.line}`} finding={finding} />)}
      </section>
    </main>
  );
}

function Metric({ label, value }: { label: string; value: number }) {
  return <div className="glass rounded-lg p-5"><div className="text-sm text-slate-500">{label}</div><div className="mt-3 text-3xl font-semibold">{value}</div></div>;
}

function countFindings(findings: Scan['findings']) {
  return findings.reduce((acc, finding) => ({ ...acc, [finding.severity]: (acc[finding.severity] ?? 0) + 1 }), { critical: 0, high: 0, medium: 0, low: 0 });
}

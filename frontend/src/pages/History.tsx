import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../services/api';
import { Scan } from '../types';

export function History() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [downloadingId, setDownloadingId] = useState<number | null>(null);
  useEffect(() => { api.history().then(setScans); }, []);
  async function downloadReport(scanId: number) {
    setDownloadingId(scanId);
    try {
      await api.downloadReport(scanId);
    } finally {
      setDownloadingId(null);
    }
  }
  return (
    <main className="mx-auto max-w-7xl px-4 py-8">
      <h1 className="text-3xl font-semibold">Scan History</h1>
      <div className="mt-6 overflow-hidden rounded-lg border border-slate-200 bg-white/80 dark:border-white/10 dark:bg-white/5">
        {scans.map((scan) => (
          <div key={scan.id} className="grid gap-3 border-b border-slate-200 p-4 last:border-0 dark:border-white/10 md:grid-cols-[1fr_auto_auto]">
            <div><h2 className="font-semibold">{scan.project_name}</h2><p className="text-sm text-slate-500">{scan.summary}</p></div>
            <div className="text-sm">Score <b>{Math.round(scan.security_score)}</b></div>
            <button onClick={() => downloadReport(scan.id)} disabled={downloadingId === scan.id} className="rounded-md bg-ink px-3 py-2 text-center text-sm text-white disabled:opacity-60 dark:bg-white dark:text-ink">{downloadingId === scan.id ? 'Preparing' : 'Report'}</button>
          </div>
        ))}
        {!scans.length && <div className="p-6 text-sm text-slate-500">No scans yet. <Link className="text-neon" to="/dashboard">Run your first scan.</Link></div>}
      </div>
    </main>
  );
}

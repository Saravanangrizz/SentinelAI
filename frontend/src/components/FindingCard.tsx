import { useState } from 'react';
import { Code2, Sparkles } from 'lucide-react';
import { api } from '../services/api';
import { Finding } from '../types';

export function FindingCard({ finding }: { finding: Finding }) {
  const [fix, setFix] = useState<{ before: string; after: string; explanation: string } | null>(finding.fix_after ? { before: finding.fix_before ?? '', after: finding.fix_after, explanation: finding.fix_explanation ?? '' } : null);
  const [loading, setLoading] = useState(false);
  const severity = { critical: 'bg-red-600', high: 'bg-orange-500', medium: 'bg-amber-500', low: 'bg-emerald-500' }[finding.severity];
  async function generate() {
    if (!finding.id) return;
    setLoading(true);
    try { setFix(await api.fix(finding.id)); } finally { setLoading(false); }
  }
  return (
    <article className="glass rounded-lg p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <span className={`rounded px-2 py-1 text-xs font-semibold uppercase text-white ${severity}`}>{finding.severity}</span>
          <h3 className="mt-3 text-lg font-semibold">{finding.title}</h3>
          <p className="text-sm text-slate-500">{finding.file_path}:{finding.line} • {finding.owasp} • CVSS {finding.cvss}</p>
        </div>
        <button onClick={generate} className="inline-flex items-center gap-2 rounded-md bg-ink px-3 py-2 text-sm text-white disabled:opacity-60 dark:bg-white dark:text-ink" disabled={loading || !finding.id}><Sparkles size={16} /> {loading ? 'Generating' : 'Generate Secure Fix'}</button>
      </div>
      <p className="mt-4 text-sm leading-6 text-slate-700 dark:text-slate-300">{finding.explanation}</p>
      <p className="mt-2 text-sm leading-6 text-slate-700 dark:text-slate-300"><b>Impact:</b> {finding.impact}</p>
      <p className="mt-2 text-sm leading-6 text-slate-700 dark:text-slate-300"><b>Best practice:</b> {finding.recommendation}</p>
      <pre className="mt-4 overflow-x-auto rounded-md bg-[#10131f] p-4 text-xs text-slate-100"><Code2 className="mb-2 inline h-4 w-4" />{'\n'}{finding.code}</pre>
      {fix && <div className="mt-4 grid gap-3 md:grid-cols-2"><pre className="overflow-x-auto rounded-md bg-red-950/90 p-4 text-xs text-red-50">{fix.before}</pre><pre className="overflow-x-auto rounded-md bg-emerald-950/90 p-4 text-xs text-emerald-50">{fix.after}</pre><p className="md:col-span-2 text-sm text-slate-600 dark:text-slate-300">{fix.explanation}</p></div>}
    </article>
  );
}

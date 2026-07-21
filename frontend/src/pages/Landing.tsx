import { Link } from 'react-router-dom';
import { motion } from 'framer-motion';
import { ArrowRight, Bot, FileSearch, Shield, Wand2 } from 'lucide-react';

export function Landing() {
  return (
    <main>
      <section className="mx-auto grid max-w-7xl gap-10 px-4 py-16 lg:grid-cols-[1.05fr_.95fr] lg:py-24">
        <motion.div initial={{ opacity: 0, y: 18 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: .5 }}>
          <div className="mb-5 inline-flex rounded-md border border-neon/40 bg-neon/10 px-3 py-1 text-sm text-emerald-700 dark:text-emerald-200">Developer Tools track ready</div>
          <h1 className="text-5xl font-semibold leading-tight md:text-6xl">SentinelAI</h1>
          <p className="mt-5 max-w-2xl text-lg leading-8 text-slate-600 dark:text-slate-300">AI-powered secure code review for Python teams. Upload a project, run Bandit, Semgrep, pip-audit and Safety, then let GPT-5.6 and Codex explain risk and generate focused secure fixes.</p>
          <div className="mt-8 flex flex-wrap gap-3">
            <Link to="/register" className="inline-flex items-center gap-2 rounded-md bg-ink px-5 py-3 font-medium text-white dark:bg-white dark:text-ink">Start scanning <ArrowRight size={18} /></Link>
            <Link to="/login" className="rounded-md border border-slate-300 px-5 py-3 font-medium dark:border-white/20">View dashboard</Link>
          </div>
        </motion.div>
        <motion.div initial={{ opacity: 0, scale: .98 }} animate={{ opacity: 1, scale: 1 }} className="glass rounded-lg p-5">
          <div className="rounded-md bg-[#10131f] p-4 text-slate-100">
            <div className="mb-3 flex gap-2"><span className="h-3 w-3 rounded-full bg-red-400" /><span className="h-3 w-3 rounded-full bg-amber-400" /><span className="h-3 w-3 rounded-full bg-emerald-400" /></div>
            <pre className="overflow-hidden text-sm leading-6">{`HIGH  SQL Injection
 app.py:18 user input enters query string

 Codex fix
 cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))

 Score improved
 54 -> 88`}</pre>
          </div>
        </motion.div>
      </section>
      <section className="mx-auto grid max-w-7xl gap-4 px-4 pb-16 md:grid-cols-4">
        {[['Scanner', FileSearch], ['AI Analysis', Bot], ['Secure Fixes', Wand2], ['PDF Reports', Shield]].map(([label, Icon]) => (
          <div key={String(label)} className="glass rounded-lg p-5"><Icon className="mb-4 h-6 w-6 text-neon" /><h3 className="font-semibold">{String(label)}</h3><p className="mt-2 text-sm leading-6 text-slate-600 dark:text-slate-300">Production-oriented workflow with history, scoring, charts, and deployable services.</p></div>
        ))}
      </section>
      <section className="bg-white/50 py-16 dark:bg-white/5">
        <div className="mx-auto grid max-w-7xl gap-6 px-4 md:grid-cols-3">
          {['Upload ZIP or sample project', 'Run scanners and AI review', 'Export report and fix code'].map((step, index) => (
            <div key={step} className="rounded-lg border border-slate-200 bg-white p-6 dark:border-white/10 dark:bg-[#171c29]"><div className="text-sm font-semibold text-neon">0{index + 1}</div><h3 className="mt-3 text-xl font-semibold">{step}</h3></div>
          ))}
        </div>
      </section>
    </main>
  );
}

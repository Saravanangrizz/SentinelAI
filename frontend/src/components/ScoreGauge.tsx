import { motion } from 'framer-motion';

export function ScoreGauge({ score }: { score: number }) {
  const clamped = Math.max(0, Math.min(100, score));
  return (
    <div className="relative mx-auto grid h-44 w-44 place-items-center">
      <svg className="h-full w-full -rotate-90" viewBox="0 0 120 120">
        <circle cx="60" cy="60" r="50" fill="none" stroke="currentColor" className="text-slate-200 dark:text-slate-700" strokeWidth="12" />
        <motion.circle cx="60" cy="60" r="50" fill="none" stroke="#15c8a8" strokeWidth="12" strokeLinecap="round" pathLength="100" initial={{ strokeDasharray: '0 100' }} animate={{ strokeDasharray: `${clamped} 100` }} transition={{ duration: 1.1 }} />
      </svg>
      <div className="absolute text-center">
        <div className="text-4xl font-semibold">{Math.round(clamped)}</div>
        <div className="text-xs uppercase tracking-widest text-slate-500">Score</div>
      </div>
    </div>
  );
}

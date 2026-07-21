import { Link, NavLink, Outlet } from 'react-router-dom';
import { Activity, Github, History, LockKeyhole, LogOut, Settings, ShieldCheck } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';

export function Layout() {
  const { user, logout } = useAuth();
  return (
    <div className="min-h-screen bg-[#eef3f6] text-ink dark:bg-[#0f121a] dark:text-slate-100">
      <header className="sticky top-0 z-20 border-b border-white/40 bg-white/70 backdrop-blur-xl dark:border-white/10 dark:bg-[#10131f]/80">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-3">
          <Link to="/" className="flex items-center gap-2 font-semibold">
            <ShieldCheck className="h-7 w-7 text-neon" /> SentinelAI
          </Link>
          <nav className="hidden items-center gap-2 md:flex">
            {user && <Nav to="/dashboard" icon={<Activity size={16} />} label="Dashboard" />}
            {user && <Nav to="/history" icon={<History size={16} />} label="History" />}
            {user && <Nav to="/settings" icon={<Settings size={16} />} label="Settings" />}
            <a className="rounded-md p-2 hover:bg-black/5 dark:hover:bg-white/10" href="https://platform.openai.com/docs" aria-label="OpenAI docs"><Github size={18} /></a>
          </nav>
          <div className="flex items-center gap-2">
            {user ? (
              <button onClick={logout} className="inline-flex items-center gap-2 rounded-md bg-ink px-3 py-2 text-sm text-white dark:bg-white dark:text-ink"><LogOut size={16} /> Logout</button>
            ) : (
              <Link to="/login" className="inline-flex items-center gap-2 rounded-md bg-ink px-3 py-2 text-sm text-white dark:bg-white dark:text-ink"><LockKeyhole size={16} /> Login</Link>
            )}
          </div>
        </div>
      </header>
      <Outlet />
    </div>
  );
}

function Nav({ to, icon, label }: { to: string; icon: JSX.Element; label: string }) {
  return <NavLink to={to} className={({ isActive }) => `inline-flex items-center gap-2 rounded-md px-3 py-2 text-sm ${isActive ? 'bg-ink text-white dark:bg-white dark:text-ink' : 'hover:bg-black/5 dark:hover:bg-white/10'}`}>{icon}{label}</NavLink>;
}

import { FormEvent, useState } from 'react';
import { Navigate, useNavigate } from 'react-router-dom';
import { ShieldCheck } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';

export function Auth({ mode }: { mode: 'login' | 'register' }) {
  const { user, login, register } = useAuth();
  const navigate = useNavigate();
  const [form, setForm] = useState({ name: 'Security Engineer', email: 'demo@sentinelai.dev', password: 'sentinelai123' });
  const [error, setError] = useState('');
  if (user) return <Navigate to="/dashboard" replace />;
  async function submit(event: FormEvent) {
    event.preventDefault();
    setError('');
    try {
      if (mode === 'login') await login(form.email, form.password);
      else await register(form.name, form.email, form.password);
      navigate('/dashboard');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    }
  }
  return (
    <main className="grid min-h-[calc(100vh-64px)] place-items-center px-4 py-10">
      <form onSubmit={submit} className="glass w-full max-w-md rounded-lg p-6">
        <ShieldCheck className="mb-4 h-10 w-10 text-neon" />
        <h1 className="text-2xl font-semibold">{mode === 'login' ? 'Welcome back' : 'Create your SentinelAI account'}</h1>
        {mode === 'register' && <input className="mt-6 w-full rounded-md border border-slate-300 bg-white/80 px-3 py-3 dark:border-white/10 dark:bg-black/20" value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} placeholder="Name" />}
        <input className="mt-3 w-full rounded-md border border-slate-300 bg-white/80 px-3 py-3 dark:border-white/10 dark:bg-black/20" value={form.email} onChange={(event) => setForm({ ...form, email: event.target.value })} placeholder="Email" />
        <input className="mt-3 w-full rounded-md border border-slate-300 bg-white/80 px-3 py-3 dark:border-white/10 dark:bg-black/20" value={form.password} onChange={(event) => setForm({ ...form, password: event.target.value })} placeholder="Password" type="password" />
        {error && <p className="mt-3 rounded-md bg-red-100 p-3 text-sm text-red-700 dark:bg-red-950 dark:text-red-200">{error}</p>}
        <button className="mt-5 w-full rounded-md bg-ink px-4 py-3 font-medium text-white dark:bg-white dark:text-ink">{mode === 'login' ? 'Login' : 'Register'}</button>
      </form>
    </main>
  );
}

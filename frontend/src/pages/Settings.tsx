import { useEffect, useState } from 'react';
import { BrainCircuit, CheckCircle2, KeyRound, Moon, Sun } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import { api } from '../services/api';

export function Settings() {
  const { user } = useAuth();
  const [name, setName] = useState(user?.name ?? '');
  const [apiKey, setApiKey] = useState('');
  const [saved, setSaved] = useState('');
  const [models, setModels] = useState<{ id: string; label: string; model: string; enabled: boolean; configured: boolean; note: string }[]>([]);
  const [selectedModel, setSelectedModel] = useState(() => localStorage.getItem('sentinelai_model_provider') ?? 'gemini');
  const [dark, setDark] = useState(() => localStorage.getItem('sentinelai_theme') === 'dark');
  useEffect(() => { api.models().then((data) => { setModels(data.available); setSelectedModel(localStorage.getItem('sentinelai_model_provider') ?? data.active_provider); }); }, []);
  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark);
    localStorage.setItem('sentinelai_theme', dark ? 'dark' : 'light');
  }, [dark]);
  function selectModel(modelId: string) {
    setSelectedModel(modelId);
    localStorage.setItem('sentinelai_model_provider', modelId);
  }
  return (
    <main className="mx-auto max-w-5xl px-4 py-8">
      <div className="mb-6">
        <p className="text-sm font-semibold uppercase tracking-[0.18em] text-neon">Control Center</p>
        <h1 className="mt-2 text-3xl font-semibold">Settings</h1>
        <p className="mt-2 text-slate-500">Manage profile, model routing, API setup, and workspace preferences.</p>
      </div>
      <section className="glass mt-4 rounded-lg p-5">
        <div className="flex items-start gap-3">
          <BrainCircuit className="mt-1 h-6 w-6 text-neon" />
          <div>
            <h2 className="text-lg font-semibold">AI Model Switching</h2>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">Gemini 2.5 Flash is the only model wired for the current local setup. Claude and ChatGPT are shown for workflow planning and need their API setup before live calls are available.</p>
          </div>
        </div>
        <div className="mt-4 grid gap-3 md:grid-cols-3">
          {models.map((model) => (
            <button key={model.id} onClick={() => selectModel(model.id)} className={`rounded-lg border p-4 text-left transition ${selectedModel === model.id ? 'border-neon bg-neon/10' : 'border-slate-200 bg-white/50 hover:border-slate-300 dark:border-white/10 dark:bg-white/5'}`}>
              <div className="flex items-center justify-between gap-3">
                <div className="font-semibold">{model.label}</div>
                {selectedModel === model.id && <CheckCircle2 className="h-5 w-5 text-neon" />}
              </div>
              <div className="mt-1 text-sm text-slate-500">{model.model}</div>
              <div className={`mt-3 inline-flex rounded px-2 py-1 text-xs ${model.enabled ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-200' : 'bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-200'}`}>{model.enabled ? 'Available route' : 'Needs setup'}</div>
              <p className="mt-3 text-xs leading-5 text-slate-500">{model.note}</p>
            </button>
          ))}
        </div>
      </section>
      <section className="glass mt-6 rounded-lg p-5">
        <h2 className="text-lg font-semibold">Profile</h2>
        <input className="mt-4 w-full rounded-md border border-slate-300 bg-white/80 px-3 py-3 dark:border-white/10 dark:bg-black/20" value={name} onChange={(event) => setName(event.target.value)} />
        <input className="mt-3 w-full rounded-md border border-slate-300 bg-white/80 px-3 py-3 dark:border-white/10 dark:bg-black/20" value={user?.email ?? ''} readOnly />
        <button onClick={async () => { await api.settings({ name }); setSaved('Profile saved'); }} className="mt-4 rounded-md bg-ink px-4 py-2 text-white dark:bg-white dark:text-ink">Save profile</button>
      </section>
      <section className="glass mt-4 rounded-lg p-5">
        <h2 className="text-lg font-semibold">Preferences</h2>
        <button onClick={() => setDark(!dark)} className="mt-4 inline-flex items-center gap-2 rounded-md bg-ink px-4 py-2 text-white dark:bg-white dark:text-ink">{dark ? <Sun size={16} /> : <Moon size={16} />} {dark ? 'Light mode' : 'Dark mode'}</button>
      </section>
      <section className="glass mt-4 rounded-lg p-5">
        <h2 className="flex items-center gap-2 text-lg font-semibold"><KeyRound size={18} /> API Key Management</h2>
        <p className="mt-2 text-sm text-slate-500">For live Gemini calls set `GEMINI_API_KEY` on the backend. ChatGPT requires `OPENAI_API_KEY`; Claude requires Anthropic API setup and connector work.</p>
        <input className="mt-4 w-full rounded-md border border-slate-300 bg-white/80 px-3 py-3 dark:border-white/10 dark:bg-black/20" value={apiKey} onChange={(event) => setApiKey(event.target.value)} placeholder="Store account-level API key metadata" type="password" />
        <button onClick={async () => { await api.settings({ api_key: apiKey }); setSaved('API key metadata saved'); setApiKey(''); }} className="mt-4 rounded-md bg-ink px-4 py-2 text-white dark:bg-white dark:text-ink">Save API key</button>
        {saved && <p className="mt-3 text-sm text-emerald-600">{saved}</p>}
      </section>
      <section className="glass mt-4 rounded-lg p-5">
        <h2 className="text-lg font-semibold text-red-600">Danger Zone</h2>
        <button onClick={async () => { await api.deleteAccount(); localStorage.clear(); location.href = '/'; }} className="mt-4 rounded-md border border-red-300 px-4 py-2 text-red-600">Delete account</button>
      </section>
    </main>
  );
}

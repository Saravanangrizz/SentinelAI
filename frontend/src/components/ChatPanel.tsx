import { FormEvent, useState } from 'react';
import { Send } from 'lucide-react';
import { api } from '../services/api';

export function ChatPanel({ scanId }: { scanId?: number }) {
  const [messages, setMessages] = useState<{ role: string; content: string }[]>([{ role: 'assistant', content: 'Ask me about a finding, remediation strategy, or overall project risk.' }]);
  const [input, setInput] = useState('');
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!input.trim()) return;
    const next = [...messages, { role: 'user', content: input }];
    setMessages(next);
    setInput('');
    const response = await api.chat(scanId, next);
    setMessages([...next, { role: 'assistant', content: response.message }]);
  }
  return (
    <section className="glass rounded-lg p-5">
      <h2 className="text-lg font-semibold">AI Security Chat</h2>
      <div className="mt-4 max-h-80 space-y-3 overflow-y-auto">
        {messages.map((message, index) => <div key={index} className={`rounded-lg p-3 text-sm ${message.role === 'user' ? 'ml-8 bg-ink text-white dark:bg-white dark:text-ink' : 'mr-8 bg-white/70 dark:bg-white/10'}`}>{message.content}</div>)}
      </div>
      <form onSubmit={submit} className="mt-4 flex gap-2">
        <input className="min-w-0 flex-1 rounded-md border border-slate-300 bg-white/80 px-3 py-2 text-sm dark:border-white/10 dark:bg-black/20" value={input} onChange={(event) => setInput(event.target.value)} placeholder="Why is subprocess dangerous?" />
        <button className="rounded-md bg-neon p-2 text-ink" aria-label="Send"><Send size={18} /></button>
      </form>
    </section>
  );
}

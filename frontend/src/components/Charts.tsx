import { Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Scan } from '../types';

export function SeverityChart({ scan }: { scan?: Scan }) {
  const data = scan ? Object.entries(scan.counts).map(([name, value]) => ({ name, value })) : [];
  return <ResponsiveContainer width="100%" height={220}><BarChart data={data}><CartesianGrid strokeDasharray="3 3" /><XAxis dataKey="name" /><YAxis allowDecimals={false} /><Tooltip /><Bar dataKey="value" fill="#15c8a8" radius={[6, 6, 0, 0]} /></BarChart></ResponsiveContainer>;
}

export function ScoreTrend({ scans }: { scans: Scan[] }) {
  const data = scans.slice().reverse().map((scan) => ({ name: new Date(scan.created_at).toLocaleDateString(), score: scan.security_score }));
  return <ResponsiveContainer width="100%" height={220}><LineChart data={data}><CartesianGrid strokeDasharray="3 3" /><XAxis dataKey="name" /><YAxis domain={[0, 100]} /><Tooltip /><Line type="monotone" dataKey="score" stroke="#f9735b" strokeWidth={3} dot={{ r: 4 }} /></LineChart></ResponsiveContainer>;
}

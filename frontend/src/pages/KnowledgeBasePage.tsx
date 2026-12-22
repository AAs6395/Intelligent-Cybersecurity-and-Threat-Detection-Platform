import React, { useEffect, useState } from 'react';
import { BookOpen, Search, Upload } from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../hooks/useAuth';

export const KnowledgeBasePage: React.FC = () => {
  const { hasPermission } = useAuth();
  const [docs, setDocs] = useState<any[]>([]);
  const [query, setQuery] = useState('MITRE ATT&CK spearphishing T1566');
  const [results, setResults] = useState<any[]>([]);
  const [file, setFile] = useState<File | null>(null);
  const [statusMsg, setStatusMsg] = useState('');

  const loadDocs = async () => {
    const r = await api.get('/knowledge/documents');
    setDocs(r.data.items || []);
  };

  useEffect(() => {
    loadDocs().catch(() => {});
  }, []);

  const runSearch = async (e: React.FormEvent) => {
    e.preventDefault();
    const r = await api.post('/knowledge/search', { query, top_k: 5, use_hybrid: true });
    setResults(r.data.results || []);
  };

  const uploadDoc = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) return;
    const fd = new FormData();
    fd.append('file', file);
    const r = await api.post('/knowledge/upload', fd, { headers: { 'Content-Type': 'multipart/form-data' } });
    setStatusMsg(`Document '${r.data.title}' status: ${r.data.status}`);
    await loadDocs();
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold flex items-center gap-2"><BookOpen className="h-6 w-6 text-cyan-400" /> Security Knowledge Base (Qdrant + BM25)</h1>
        <p className="text-xs text-slate-400 mt-0.5">Hybrid vector &amp; keyword retrieval across MITRE, NIST, OWASP, CVEs, and Playbooks</p>
      </div>

      {hasPermission('knowledge:manage') && (
        <form onSubmit={uploadDoc} className="soc-card p-4 flex flex-wrap items-end gap-3">
          <div className="flex-1 min-w-[220px]">
            <label className="text-xs text-slate-400">Upload Security Document (.pdf, .docx, .txt, .md, .json)</label>
            <input type="file" accept=".pdf,.docx,.txt,.md,.json" className="soc-input mt-1" onChange={(e) => setFile(e.target.files?.[0] || null)} required />
          </div>
          <button type="submit" className="soc-btn-primary"><Upload className="h-4 w-4" /> Index Document</button>
        </form>
      )}
      {statusMsg && <div className="text-xs text-emerald-400">{statusMsg}</div>}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 soc-card p-5 space-y-3">
          <h2 className="text-sm font-semibold">Indexed Documents ({docs.length})</h2>
          <div className="space-y-2 max-h-96 overflow-y-auto">
            {docs.map((d) => (
              <div key={d.id} className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <p className="text-sm font-medium text-white">{d.title}</p>
                <p className="text-xs text-slate-400">{d.category} · {d.chunk_count} chunks · {d.filename}</p>
              </div>
            ))}
          </div>
        </div>

        <div className="lg:col-span-7 soc-card p-5 space-y-4">
          <form onSubmit={runSearch} className="flex gap-2">
            <input className="soc-input" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search security knowledge base..." />
            <button type="submit" className="soc-btn-primary"><Search className="h-4 w-4" /> Hybrid Search</button>
          </form>
          <div className="space-y-3">
            {results.map((r, i) => (
              <div key={i} className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs space-y-1">
                <div className="flex justify-between">
                  <span className="font-semibold text-sky-400">{r.title} ({r.category})</span>
                  <span className="font-mono text-slate-400">Score: {r.relevance_score}</span>
                </div>
                <p className="text-slate-300">{r.compressed_excerpt}</p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};

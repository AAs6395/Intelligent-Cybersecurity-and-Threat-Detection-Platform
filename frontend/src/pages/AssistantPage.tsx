import React, { useEffect, useState } from 'react';
import { BookOpen, Bot, Send } from 'lucide-react';
import { api } from '../services/api';
import { ChatMessage } from '../types';

export const AssistantPage: React.FC = () => {
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      role: 'assistant',
      content:
        'Hello! I am the CyberShield AI Defensive Security Assistant. Ask me about MITRE ATT&CK techniques, NIST incident playbooks, OWASP controls, uploaded logs, or active alerts.',
    },
  ]);
  const [conversations, setConversations] = useState<any[]>([]);
  const [convId, setConvId] = useState<string | null>(null);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    api.get('/chat/conversations').then((r) => setConversations(r.data.items || [])).catch(() => {});
  }, []);

  const loadConversation = async (id: string) => {
    const r = await api.get(`/chat/conversations/${id}`);
    setConvId(id);
    setMessages(r.data.messages || []);
  };

  const sendMessage = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!input.trim() || loading) return;
    const text = input.trim();
    setInput('');
    setMessages((prev) => [...prev, { role: 'user', content: text }]);
    setLoading(true);
    try {
      const r = await api.post('/chat', {
        conversation_id: convId,
        message: text,
        include_logs_context: true,
      });
      setConvId(r.data.conversation_id);
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          content: `${r.data.answer}\n\n_${r.data.uncertainty_note} (${r.data.provider_used})_`,
          citations: r.data.citations,
        },
      ]);
      api.get('/chat/conversations').then((res) => setConversations(res.data.items || [])).catch(() => {});
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 h-[calc(100vh-8rem)]">
      <div className="lg:col-span-3 soc-card p-4 flex flex-col">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-sm font-semibold">Conversations</h2>
          <button
            onClick={() => {
              setConvId(null);
              setMessages([{ role: 'assistant', content: 'Started a new defensive investigation chat session.' }]);
            }}
            className="text-xs text-sky-400 hover:underline"
          >
            + New
          </button>
        </div>
        <div className="space-y-1.5 overflow-y-auto flex-1">
          {conversations.map((c) => (
            <button
              key={c.id}
              onClick={() => loadConversation(c.id)}
              className={`w-full text-left rounded-lg px-3 py-2 text-xs truncate ${
                convId === c.id ? 'bg-sky-500/15 text-sky-400' : 'text-slate-400 hover:bg-slate-800/50'
              }`}
            >
              {c.title}
            </button>
          ))}
        </div>
      </div>

      <div className="lg:col-span-9 soc-card p-5 flex flex-col">
        <div className="flex items-center gap-2 pb-3 border-b border-slate-800">
          <Bot className="h-5 w-5 text-sky-400" />
          <div>
            <h1 className="text-base font-bold">AI Security Assistant (Hybrid RAG)</h1>
            <p className="text-[11px] text-slate-400">Defensive guidance grounded in MITRE, NIST, OWASP, CVEs &amp; live telemetry</p>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto py-4 space-y-4">
          {messages.map((m, idx) => (
            <div key={idx} className={`flex flex-col ${m.role === 'user' ? 'items-end' : 'items-start'}`}>
              <div
                className={`max-w-3xl rounded-xl px-4 py-3 text-sm whitespace-pre-wrap ${
                  m.role === 'user'
                    ? 'bg-sky-600 text-white'
                    : 'bg-slate-950/70 border border-slate-800 text-slate-200'
                }`}
              >
                {m.content}
              </div>
              {m.citations && m.citations.length > 0 && (
                <div className="mt-2 max-w-3xl flex flex-wrap gap-2">
                  {m.citations.map((c, cIdx) => (
                    <span key={cIdx} className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-cyan-300">
                      <BookOpen className="h-3 w-3" /> {c.title} ({c.category})
                    </span>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>

        <form onSubmit={sendMessage} className="pt-3 border-t border-slate-800 flex gap-2">
          <input
            placeholder="Ask e.g. 'What are the NIST response steps for a brute-force incident?'"
            className="soc-input"
            value={input}
            onChange={(e) => setInput(e.target.value)}
          />
          <button type="submit" disabled={loading} className="soc-btn-primary">
            <Send className="h-4 w-4" /> Send
          </button>
        </form>
      </div>
    </div>
  );
};

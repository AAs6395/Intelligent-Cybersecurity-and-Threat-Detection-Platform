import React from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, Bot, Cpu, FileSearch, Lock, Shield, Workflow } from 'lucide-react';
import { motion } from 'framer-motion';

export const LandingPage: React.FC = () => {
  const pillars = [
    { icon: Cpu, title: 'ML & Deep Learning Detection', desc: 'Isolation Forest, PyTorch Autoencoder, XGBoost & Random Forest with SHAP feature explanations.' },
    { icon: FileSearch, title: 'Centralized Log Engine', desc: 'Ingest JSON, CSV, and plain-text logs with automatic secret redaction and correlation.' },
    { icon: Bot, title: 'Hybrid RAG Security Assistant', desc: 'Qdrant vector + BM25 search grounded in MITRE ATT&CK, NIST CSF, OWASP & CVE advisories.' },
    { icon: Workflow, title: '10-Agent LangGraph Triage', desc: 'Coordinated investigation with strict verification and mandatory human approval for containment.' },
  ];

  return (
    <div className="min-h-screen bg-[#060a13] text-slate-100">
      <header className="border-b border-slate-800/80 bg-[#080d1a]/90 backdrop-blur">
        <div className="mx-auto max-w-7xl px-6 h-16 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="h-9 w-9 rounded-lg bg-sky-500/15 border border-sky-500/30 flex items-center justify-center text-sky-400">
              <Shield className="h-5 w-5" />
            </div>
            <span className="font-bold text-lg tracking-tight">CyberShield AI</span>
          </div>
          <div className="flex items-center gap-3">
            <Link to="/login" className="soc-btn-secondary">Sign In</Link>
            <Link to="/register" className="soc-btn-primary">Create Account</Link>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-6 py-16">
        <motion.div
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.35 }}
          className="max-w-3xl"
        >
          <span className="inline-flex items-center gap-2 rounded-full border border-sky-500/30 bg-sky-500/10 px-3 py-1 text-xs font-medium text-sky-400">
            <Lock className="h-3.5 w-3.5" /> Defensive SOC &amp; Authorized Telemetry Platform
          </span>
          <h1 className="mt-5 text-4xl sm:text-5xl font-extrabold tracking-tight text-white leading-tight">
            Intelligent Cybersecurity &amp; Threat Detection Platform
          </h1>
          <p className="mt-5 text-base sm:text-lg text-slate-400 leading-relaxed">
            Unify Machine Learning anomaly detection, NLP phishing analysis, Hybrid RAG knowledge retrieval,
            and human-governed LangGraph AI agents inside an enterprise Security Operations Center.
          </p>
          <div className="mt-8 flex flex-wrap gap-4">
            <Link to="/login" className="soc-btn-primary px-6 py-3 text-base">
              Launch SOC Console <ArrowRight className="h-4 w-4" />
            </Link>
            <Link to="/register" className="soc-btn-secondary px-6 py-3 text-base">
              Register Analyst Account
            </Link>
          </div>
        </motion.div>

        <section className="mt-16 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-5">
          {pillars.map((p) => {
            const Icon = p.icon;
            return (
              <div key={p.title} className="rounded-xl border border-slate-800 bg-[#0d1424] p-5">
                <div className="h-10 w-10 rounded-lg bg-sky-500/10 border border-sky-500/20 flex items-center justify-center text-sky-400">
                  <Icon className="h-5 w-5" />
                </div>
                <h3 className="mt-4 font-semibold text-white">{p.title}</h3>
                <p className="mt-2 text-sm text-slate-400 leading-relaxed">{p.desc}</p>
              </div>
            );
          })}
        </section>
      </main>
    </div>
  );
};

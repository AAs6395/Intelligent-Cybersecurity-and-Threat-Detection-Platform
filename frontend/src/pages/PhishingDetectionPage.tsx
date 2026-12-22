import React, { useState } from 'react';
import { MailWarning, ShieldCheck } from 'lucide-react';
import { api } from '../services/api';

export const PhishingDetectionPage: React.FC = () => {
  const [form, setForm] = useState({
    sender: 'payroll@hr-benefits-verify.example',
    reply_to_domain: 'external-bounce-7.example',
    subject: 'URGENT: Payroll Direct Deposit Re-Verification Required',
    body: 'Failure to confirm your password, MFA code, and routing number within 1 hour will freeze your paycheck. Verify at http://192.0.2.77/auth/login',
    attachment_ext: 'docm',
  });
  const [result, setResult] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  const analyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    try {
      const r = await api.post('/ml/phishing-detection', form);
      setResult(r.data);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2"><MailWarning className="h-6 w-6 text-amber-400" /> Phishing Email Detection</h1>
          <p className="text-xs text-slate-400 mt-0.5">Static NLP &amp; header inspection — URLs and attachments are never opened or executed</p>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() =>
              setForm({
                sender: 'pm@company-internal.example',
                reply_to_domain: 'company-internal.example',
                subject: 'Weekly Engineering Sprint Review',
                body: 'Hi team, please review the sprint agenda at https://intranet.company-internal.example/sprint before 10 AM.',
                attachment_ext: 'none',
              })
            }
            className="soc-btn-secondary text-xs"
          >
            Preset: Legitimate
          </button>
          <button
            type="button"
            onClick={() =>
              setForm({
                sender: 'payroll@hr-benefits-verify.example',
                reply_to_domain: 'external-bounce-7.example',
                subject: 'URGENT: Password Expires in 2 Hours - Verify Now',
                body: 'Verify your password and MFA token immediately at http://192.0.2.77/corp-sso-login to avoid account lock.',
                attachment_ext: 'docm',
              })
            }
            className="soc-btn-secondary text-xs"
          >
            Preset: Phishing
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <form onSubmit={analyze} className="lg:col-span-6 soc-card p-5 space-y-3.5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="text-xs text-slate-400">Sender Address</label>
              <input className="soc-input" value={form.sender} onChange={(e) => setForm({ ...form, sender: e.target.value })} required />
            </div>
            <div>
              <label className="text-xs text-slate-400">Reply-To Domain</label>
              <input className="soc-input" value={form.reply_to_domain} onChange={(e) => setForm({ ...form, reply_to_domain: e.target.value })} />
            </div>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2">
              <label className="text-xs text-slate-400">Subject</label>
              <input className="soc-input" value={form.subject} onChange={(e) => setForm({ ...form, subject: e.target.value })} required />
            </div>
            <div>
              <label className="text-xs text-slate-400">Attachment Ext</label>
              <input className="soc-input" value={form.attachment_ext} onChange={(e) => setForm({ ...form, attachment_ext: e.target.value })} />
            </div>
          </div>
          <div>
            <label className="text-xs text-slate-400">Email Body</label>
            <textarea rows={6} className="soc-input" value={form.body} onChange={(e) => setForm({ ...form, body: e.target.value })} required />
          </div>
          <button type="submit" disabled={loading} className="soc-btn-primary w-full">
            {loading ? 'Analyzing Email...' : 'Analyze Email Safely'}
          </button>
        </form>

        <div className="lg:col-span-6 soc-card p-5 space-y-4">
          {!result ? (
            <p className="text-sm text-slate-400 py-12 text-center">Submit an email payload to view phishing probability and responsible indicators.</p>
          ) : (
            <>
              <div className="flex items-center justify-between p-4 rounded-lg border border-slate-800 bg-slate-950/60">
                <div>
                  <p className="text-xs text-slate-400">Classification ({result.model_name})</p>
                  <p className={`text-xl font-bold mt-0.5 ${result.prediction === 'Legitimate' ? 'text-emerald-400' : result.prediction === 'Suspicious' ? 'text-amber-400' : 'text-red-400'}`}>
                    {result.prediction}
                  </p>
                </div>
                <div className="text-right">
                  <p className="text-xs text-slate-400">Phishing Probability</p>
                  <p className="text-2xl font-mono font-bold text-sky-400">{(result.phishing_probability * 100).toFixed(1)}%</p>
                </div>
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase text-slate-400 mb-2">Responsible Indicators</h3>
                <ul className="list-disc pl-5 space-y-1.5 text-sm text-slate-300">
                  {result.indicators.map((ind: string, i: number) => <li key={i}>{ind}</li>)}
                </ul>
              </div>

              <div className="flex items-center gap-2 rounded-lg border border-emerald-500/20 bg-emerald-500/10 p-3 text-xs text-emerald-300">
                <ShieldCheck className="h-4 w-4 shrink-0" />
                <span>{result.safety_notice}</span>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};

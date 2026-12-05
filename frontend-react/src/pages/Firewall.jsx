import { useEffect, useState } from 'react';
import { ShieldBan, ShieldCheck } from 'lucide-react';
import api, { apiErrorMessage } from '../api/axiosClient';

export default function Firewall() {
  const [records, setRecords] = useState([]);
  const [ipAddress, setIpAddress] = useState('');
  const [reason, setReason] = useState('');
  const [message, setMessage] = useState({ type: '', text: '' });

  const loadList = async () => {
    try {
      const res = await api.get('/firewall');
      setRecords(res.data || []);
    } catch (err) {
      setMessage({ type: 'error', text: apiErrorMessage(err, 'Could not load firewall list.') });
    }
  };

  useEffect(() => {
    loadList();
  }, []);

  const handleBlock = async (e) => {
    e.preventDefault();
    setMessage({ type: '', text: '' });
    try {
      const res = await api.post('/firewall/block', { ipAddress, reason });
      setMessage({ type: 'success', text: res.data.firewallMessage });
      setIpAddress('');
      setReason('');
      loadList();
    } catch (err) {
      setMessage({ type: 'error', text: apiErrorMessage(err, 'Block request failed.') });
    }
  };

  const handleUnblock = async (ip) => {
    setMessage({ type: '', text: '' });
    try {
      const res = await api.delete(`/firewall/unblock/${encodeURIComponent(ip)}`);
      setMessage({ type: 'success', text: `${ip}: ${res.data.firewallMessage}` });
      loadList();
    } catch (err) {
      setMessage({ type: 'error', text: apiErrorMessage(err, 'Unblock request failed.') });
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white">Firewall &amp; IP Blocklist</h2>
        <p className="text-sm text-slate-400">
          Block or unblock offending IPv4 addresses via OS firewall rules (run Spring Boot as Administrator for OS enforcement)
        </p>
      </div>

      <form
        onSubmit={handleBlock}
        className="bg-slate-900 border border-slate-800 rounded-xl p-5 grid grid-cols-1 md:grid-cols-3 gap-4 items-end"
      >
        <div>
          <label className="block text-xs text-slate-400 mb-1">IPv4 Address</label>
          <input
            type="text"
            placeholder="e.g. 192.168.56.101"
            value={ipAddress}
            onChange={(e) => setIpAddress(e.target.value)}
            required
            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white font-mono focus:outline-none focus:border-cyan-500"
          />
        </div>
        <div>
          <label className="block text-xs text-slate-400 mb-1">Reason</label>
          <input
            type="text"
            placeholder="Port scan / DoS source"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:outline-none focus:border-cyan-500"
          />
        </div>
        <button
          type="submit"
          className="flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-sm font-semibold text-white transition"
        >
          <ShieldBan className="w-4 h-4" />
          Block IP
        </button>
      </form>

      {message.text && (
        <div
          className={`p-3 rounded-lg text-sm border ${
            message.type === 'error'
              ? 'bg-red-500/15 border-red-500/40 text-red-300'
              : 'bg-cyan-500/15 border-cyan-500/40 text-cyan-200'
          }`}
        >
          {message.text}
        </div>
      )}

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 overflow-x-auto">
        <table className="w-full text-sm text-left">
          <thead className="text-xs uppercase text-slate-400 border-b border-slate-800">
            <tr>
              <th className="py-2">IP Address</th>
              <th className="py-2">Status</th>
              <th className="py-2">Reason</th>
              <th className="py-2">Rule Name</th>
              <th className="py-2">Blocked At</th>
              <th className="py-2 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {records.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-8 text-center text-slate-500">
                  No IP block rules recorded yet.
                </td>
              </tr>
            ) : (
              records.map((r) => (
                <tr key={r.id} className="hover:bg-slate-800/40">
                  <td className="py-2.5 font-mono text-xs text-white">{r.ipAddress}</td>
                  <td className="py-2.5">
                    <span
                      className={`px-2 py-0.5 rounded text-xs font-medium ${
                        r.status === 'BLOCKED'
                          ? 'bg-red-500/20 text-red-300'
                          : 'bg-slate-700 text-slate-300'
                      }`}
                    >
                      {r.status}
                    </span>
                  </td>
                  <td className="py-2.5 text-xs text-slate-300">{r.reason}</td>
                  <td className="py-2.5 font-mono text-xs text-slate-400">{r.ruleName}</td>
                  <td className="py-2.5 text-xs text-slate-400">
                    {new Date(r.blockedAt).toLocaleString()}
                  </td>
                  <td className="py-2.5 text-right">
                    {r.status === 'BLOCKED' && (
                      <button
                        onClick={() => handleUnblock(r.ipAddress)}
                        className="inline-flex items-center gap-1 px-3 py-1 rounded bg-emerald-600/80 hover:bg-emerald-500 text-xs text-white transition"
                      >
                        <ShieldCheck className="w-3.5 h-3.5" />
                        Unblock
                      </button>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
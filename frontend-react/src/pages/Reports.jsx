import { useEffect, useState } from 'react';
import { Download, Filter } from 'lucide-react';
import api from '../api/axiosClient';

const CATEGORIES = [
  'ALL',
  'Benign',
  'Exploits',
  'Fuzzers',
  'Generic',
  'Reconnaissance',
  'DoS',
  'Backdoor',
  'Shellcode',
  'Analysis',
  'Worms',
];

export default function Reports() {
  const [tab, setTab] = useState('alerts');
  const [alerts, setAlerts] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(0);
  const [forecasts, setForecasts] = useState([]);
  const [loading, setLoading] = useState(false);

  const [filters, setFilters] = useState({
    startDate: '',
    endDate: '',
    category: 'ALL',
    source: 'ALL',
    srcIp: '',
    onlyAttacks: false,
  });

  const loadAlerts = async (targetPage = 0) => {
    setLoading(true);
    try {
      const params = {
        page: targetPage,
        size: 25,
        category: filters.category,
        source: filters.source,
      };
      if (filters.startDate) params.startDate = new Date(filters.startDate).toISOString();
      if (filters.endDate) params.endDate = new Date(filters.endDate).toISOString();
      if (filters.srcIp.trim()) params.srcIp = filters.srcIp.trim();
      if (filters.onlyAttacks) params.onlyAttacks = true;

      const res = await api.get('/reports/alerts', { params });
      setAlerts(res.data.items || []);
      setTotal(res.data.total || 0);
      setPage(targetPage);
    } finally {
      setLoading(false);
    }
  };

  const loadForecasts = async () => {
    setLoading(true);
    try {
      const res = await api.get('/reports/forecasts');
      setForecasts([...(res.data || [])].reverse());
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (tab === 'alerts') {
      loadAlerts(0);
    } else {
      loadForecasts();
    }
  }, [tab]);

  const exportCsv = () => {
    if (alerts.length === 0) return;
    const headers = ['Timestamp', 'SrcIP', 'DstIP', 'SrcPort', 'DstPort', 'Protocol', 'Category', 'IsAttack', 'Confidence', 'Source'];
    const lines = [
      headers.join(','),
      ...alerts.map((a) =>
        [
          a.timestamp,
          a.srcIp,
          a.dstIp,
          a.srcPort,
          a.dstPort,
          a.protocol,
          a.attackCategory,
          a.isAttack,
          a.confidence,
          a.source,
        ].join(',')
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `netguard_alerts_page_${page + 1}.csv`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const totalPages = Math.max(1, Math.ceil(total / 25));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Security &amp; Forecast Reports</h2>
          <p className="text-sm text-slate-400">
            Filter historical MongoDB detections and saved 30-second forecast snapshots
          </p>
        </div>

        <div className="flex items-center gap-2 bg-slate-900 p-1 rounded-lg border border-slate-800">
          <button
            onClick={() => setTab('alerts')}
            className={`px-4 py-1.5 rounded-md text-sm font-medium transition ${
              tab === 'alerts' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            Detection Logs
          </button>
          <button
            onClick={() => setTab('forecasts')}
            className={`px-4 py-1.5 rounded-md text-sm font-medium transition ${
              tab === 'forecasts' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            Forecast History
          </button>
        </div>
      </div>

      {tab === 'alerts' ? (
        <>
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 grid grid-cols-1 md:grid-cols-6 gap-3 items-end">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Start Date</label>
              <input
                type="datetime-local"
                value={filters.startDate}
                onChange={(e) => setFilters({ ...filters, startDate: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">End Date</label>
              <input
                type="datetime-local"
                value={filters.endDate}
                onChange={(e) => setFilters({ ...filters, endDate: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Category</label>
              <select
                value={filters.category}
                onChange={(e) => setFilters({ ...filters, category: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:outline-none focus:border-cyan-500"
              >
                {CATEGORIES.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Source</label>
              <select
                value={filters.source}
                onChange={(e) => setFilters({ ...filters, source: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:outline-none focus:border-cyan-500"
              >
                <option value="ALL">ALL</option>
                <option value="LIVE">LIVE</option>
                <option value="CSV">CSV</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Source IP</label>
              <input
                type="text"
                placeholder="e.g. 192.168."
                value={filters.srcIp}
                onChange={(e) => setFilters({ ...filters, srcIp: e.target.value })}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white font-mono focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => loadAlerts(0)}
                className="flex-1 flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white"
              >
                <Filter className="w-3.5 h-3.5" />
                Apply
              </button>
              <button
                onClick={exportCsv}
                title="Export visible rows as CSV"
                className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200"
              >
                <Download className="w-4 h-4" />
              </button>
            </div>
            <label className="md:col-span-6 inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={filters.onlyAttacks}
                onChange={(e) => setFilters({ ...filters, onlyAttacks: e.target.checked })}
                className="rounded bg-slate-950 border-slate-700"
              />
              Show attack flows only
            </label>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
            <div className="overflow-x-auto">
              <table className="w-full text-sm text-left">
                <thead className="text-xs uppercase text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2">Timestamp</th>
                    <th className="py-2">Source IP</th>
                    <th className="py-2">Target IP</th>
                    <th className="py-2">Ports</th>
                    <th className="py-2">Category</th>
                    <th className="py-2">Confidence</th>
                    <th className="py-2">Source</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {loading ? (
                    <tr>
                      <td colSpan={7} className="py-8 text-center text-slate-500">
                        Loading records...
                      </td>
                    </tr>
                  ) : alerts.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="py-8 text-center text-slate-500">
                        No matching detection records found.
                      </td>
                    </tr>
                  ) : (
                    alerts.map((a) => (
                      <tr key={a.id} className="hover:bg-slate-800/40">
                        <td className="py-2 text-xs text-slate-400">
                          {new Date(a.timestamp).toLocaleString()}
                        </td>
                        <td className="py-2 font-mono text-xs">{a.srcIp}</td>
                        <td className="py-2 font-mono text-xs">{a.dstIp}</td>
                        <td className="py-2 font-mono text-xs text-slate-400">
                          {a.srcPort} &rarr; {a.dstPort}
                        </td>
                        <td className="py-2">
                          <span
                            className={`px-2 py-0.5 rounded text-xs ${
                              a.isAttack
                                ? 'bg-red-500/20 text-red-300'
                                : 'bg-emerald-500/20 text-emerald-300'
                            }`}
                          >
                            {a.attackCategory}
                          </span>
                        </td>
                        <td className="py-2 text-xs">{(a.confidence * 100).toFixed(1)}%</td>
                        <td className="py-2 text-xs text-slate-400">{a.source}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>

            <div className="flex items-center justify-between mt-4 pt-3 border-t border-slate-800 text-xs text-slate-400">
              <span>
                Total matches: <strong className="text-white">{total}</strong>
              </span>
              <div className="flex items-center gap-2">
                <button
                  disabled={page === 0}
                  onClick={() => loadAlerts(page - 1)}
                  className="px-3 py-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-white"
                >
                  Prev
                </button>
                <span>
                  Page {page + 1} / {totalPages}
                </span>
                <button
                  disabled={page + 1 >= totalPages}
                  onClick={() => loadAlerts(page + 1)}
                  className="px-3 py-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-white"
                >
                  Next
                </button>
              </div>
            </div>
          </div>
        </>
      ) : (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs uppercase text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2">Window End</th>
                <th className="py-2">Horizon</th>
                <th className="py-2">Probability</th>
                <th className="py-2">Risk Level</th>
                <th className="py-2">Likely Category</th>
                <th className="py-2">Top Drivers</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {forecasts.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-500">
                    No forecast snapshots recorded yet. Run Live Monitor to generate forecasts.
                  </td>
                </tr>
              ) : (
                forecasts.map((f) => (
                  <tr key={f.id} className="hover:bg-slate-800/40">
                    <td className="py-2 text-xs text-slate-400">
                      {new Date(f.windowEndTime).toLocaleString()}
                    </td>
                    <td className="py-2 text-xs">{f.horizonSeconds}s</td>
                    <td className="py-2 font-mono text-xs font-semibold">
                      {(f.attackProbability * 100).toFixed(1)}%
                    </td>
                    <td className="py-2">
                      <span
                        className={`px-2 py-0.5 rounded text-xs font-medium ${
                          f.riskLevel === 'CRITICAL' || f.riskLevel === 'HIGH'
                            ? 'bg-red-500/20 text-red-300'
                            : f.riskLevel === 'MEDIUM'
                            ? 'bg-yellow-500/20 text-yellow-300'
                            : 'bg-emerald-500/20 text-emerald-300'
                        }`}
                      >
                        {f.riskLevel}
                      </span>
                    </td>
                    <td className="py-2 text-xs">{f.likelyCategory}</td>
                    <td className="py-2 text-xs text-slate-400">
                      {(f.topDrivers || []).join('; ')}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
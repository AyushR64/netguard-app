import { useEffect, useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Activity, AlertTriangle, Cpu, RefreshCw, ShieldAlert, ShieldBan } from 'lucide-react';
import api, { apiErrorMessage } from '../api/axiosClient';

const PIE_COLORS = ['#ef4444', '#f97316', '#eab308', '#a855f7', '#ec4899', '#06b6d4'];

export default function Dashboard() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const fetchSummary = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.get('/dashboard/summary');
      setData(res.data);
    } catch (err) {
      setError(apiErrorMessage(err, 'Could not load dashboard metrics.'));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchSummary();
  }, []);

  if (loading && !data) {
    return (
      <div className="space-y-6 animate-pulse">
        <div className="flex items-center justify-between">
          <div className="space-y-2">
            <div className="h-7 w-56 bg-slate-800 rounded-lg" />
            <div className="h-4 w-80 bg-slate-800/70 rounded" />
          </div>
          <div className="h-8 w-32 bg-slate-800 rounded-lg" />
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="h-24 bg-slate-900 border border-slate-800 rounded-xl" />
          ))}
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 h-80 bg-slate-900 border border-slate-800 rounded-xl" />
          <div className="h-80 bg-slate-900 border border-slate-800 rounded-xl" />
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="p-4 rounded-lg bg-red-500/15 border border-red-500/40 text-red-300">
        {error}
      </div>
    );
  }

  const kpis = data.kpis || {};
  const forecast = data.latestForecast;
  const mlOnline = data.mlHealth?.status === 'ok';
  const modelChartData = (data.modelMetrics || []).map((m) => ({
    name: m.modelName,
    Accuracy: Number((m.accuracy * 100).toFixed(2)),
    F1: Number((m.f1Score * 100).toFixed(2)),
  }));

  const riskBadgeColor = (level) => {
    if (level === 'CRITICAL') return 'bg-red-500/20 text-red-300 border-red-500/40';
    if (level === 'HIGH') return 'bg-orange-500/20 text-orange-300 border-orange-500/40';
    if (level === 'MEDIUM') return 'bg-yellow-500/20 text-yellow-300 border-yellow-500/40';
    return 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40';
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Security Overview</h2>
          <p className="text-sm text-slate-400">
            NetFlow v3 intrusion detections, model benchmarks, and attack forecast status
          </p>
        </div>

        <div className="flex items-center gap-3">
          <span
            className={`flex items-center gap-2 px-3 py-1.5 rounded-full text-xs font-medium border ${
              mlOnline
                ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                : 'bg-red-500/15 text-red-300 border-red-500/30'
            }`}
          >
            <span
              className={`w-1.5 h-1.5 rounded-full ${
                mlOnline ? 'bg-emerald-400 animate-pulse-dot' : 'bg-red-400'
              }`}
            />
            ML Engine: {mlOnline ? 'Online' : 'Offline'}
          </span>
          <button
            onClick={fetchSummary}
            className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm text-slate-200 transition"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* KPI Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        <KpiCard
          title="Total Logged Flows"
          value={kpis.totalFlows ?? 0}
          icon={Activity}
          accent="text-cyan-400"
        />
        <KpiCard
          title="Threats Detected"
          value={kpis.totalThreats ?? 0}
          icon={ShieldAlert}
          accent="text-red-400"
        />
        <KpiCard
          title="Blocked IPs"
          value={kpis.blockedIps ?? 0}
          icon={ShieldBan}
          accent="text-amber-400"
        />
        <KpiCard
          title="Top Detector Accuracy"
          value={`${((kpis.topModelAccuracy || 0) * 100).toFixed(2)}%`}
          icon={Cpu}
          accent="text-emerald-400"
        />
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-slate-400 text-xs mb-2">
            <span>30s Forecast Risk</span>
            <AlertTriangle className="w-4 h-4 text-orange-400" />
          </div>
          {forecast ? (
            <div className="flex items-baseline justify-between">
              <span className="text-2xl font-bold text-white">
                <AnimatedNumber value={(forecast.attackProbability * 100).toFixed(1)} suffix="%" />
              </span>
              <span
                className={`text-xs px-2 py-0.5 rounded border ${riskBadgeColor(
                  forecast.riskLevel
                )}`}
              >
                {forecast.riskLevel}
              </span>
            </div>
          ) : (
            <p className="text-sm text-slate-500 mt-1">Start Live Monitor</p>
          )}
        </div>
      </div>

      {/* 24h Traffic + Attack Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h3 className="text-base font-semibold text-white mb-4">24-Hour Network Activity</h3>
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data.traffic24h || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="hour" stroke="#94a3b8" fontSize={13} />
                <YAxis stroke="#94a3b8" fontSize={13} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }}
                />
                <Legend />
                <Area
                  type="monotone"
                  dataKey="normal"
                  name="Normal Flows"
                  stroke="#06b6d4"
                  fill="#06b6d4"
                  fillOpacity={0.2}
                />
                <Area
                  type="monotone"
                  dataKey="attacks"
                  name="Attack Flows"
                  stroke="#ef4444"
                  fill="#ef4444"
                  fillOpacity={0.3}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h3 className="text-base font-semibold text-white mb-4">Attack Distribution</h3>
          {(data.attackDistribution || []).length === 0 ? (
            <div className="h-72 flex items-center justify-center text-sm text-slate-500">
              No attacks recorded yet. Upload a CSV or start Live Monitor.
            </div>
          ) : (
            <div className="h-72">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={data.attackDistribution}
                    dataKey="count"
                    nameKey="category"
                    cx="50%"
                    cy="50%"
                    outerRadius={85}
                    label
                  >
                    {data.attackDistribution.map((_, idx) => (
                      <Cell key={idx} fill={PIE_COLORS[idx % PIE_COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }}
                  />
                  <Legend />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Model Comparison + Recent Alerts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h3 className="text-base font-semibold text-white mb-4">
            Model Accuracy &amp; F1 Benchmark (%)
          </h3>
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={modelChartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={13} />
                <YAxis domain={[90, 100]} stroke="#94a3b8" fontSize={13} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }}
                />
                <Legend />
                <Bar dataKey="Accuracy" fill="#06b6d4" radius={[4, 4, 0, 0]} />
                <Bar dataKey="F1" fill="#8b5cf6" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h3 className="text-base font-semibold text-white mb-4">Recent Detections</h3>
          {(data.recentAlerts || []).length === 0 ? (
            <div className="h-72 flex items-center justify-center text-sm text-slate-500">
              No detections logged yet.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm text-left">
                <thead className="text-xs uppercase text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2">Time</th>
                    <th className="py-2">Source IP</th>
                    <th className="py-2">Category</th>
                    <th className="py-2">Conf.</th>
                    <th className="py-2">Source</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {data.recentAlerts.map((a) => (
                    <tr key={a.id} className="hover:bg-slate-800/40">
                      <td className="py-2 text-slate-400 text-xs">
                        {new Date(a.timestamp).toLocaleTimeString()}
                      </td>
                      <td className="py-2 font-mono text-xs">{a.srcIp}</td>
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
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function AnimatedNumber({ value, suffix = '' }) {
  const raw = `${value ?? 0}`;
  const numeric = parseFloat(raw);
  const canAnimate = Number.isFinite(numeric) && raw.trim() !== '';
  const clean = raw.replace(/%/g, '');
  const decimals = clean.includes('.') ? clean.split('.')[1].length : 0;
  const [display, setDisplay] = useState((0).toFixed(decimals));

  useEffect(() => {
    if (!canAnimate) return;
    let raf;
    const start = performance.now();
    const duration = 900;
    const tick = (now) => {
      const p = Math.min((now - start) / duration, 1);
      const eased = 1 - Math.pow(1 - p, 3);
      setDisplay((numeric * eased).toFixed(decimals));
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [raw, numeric, decimals, canAnimate]);

  if (!canAnimate) return <>{raw}</>;
  return <>{display}{suffix}</>;
}

function KpiCard({ title, value, icon: Icon, accent }) {
  return (
    <div className="group bg-slate-900 border border-slate-800 rounded-xl p-4">
      <div className="flex items-center justify-between text-slate-400 text-xs mb-2">
        <span>{title}</span>
        <span className={`p-1.5 rounded-lg bg-slate-800/80 transition-transform duration-200 group-hover:scale-110 ${accent}`}>
          <Icon className="w-4 h-4" />
        </span>
      </div>
      <p className="text-2xl font-bold text-white">
        <AnimatedNumber value={value} suffix={typeof value === 'string' && value.endsWith('%') ? '%' : ''} />
      </p>
    </div>
  );
}
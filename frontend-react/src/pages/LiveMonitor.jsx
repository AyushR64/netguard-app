import { useEffect, useRef, useState } from 'react';
import {
  CartesianGrid,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  Activity,
  AlertTriangle,
  Play,
  Radio,
  ShieldBan,
  Square,
  TrendingUp,
} from 'lucide-react';
import api, { apiErrorMessage } from '../api/axiosClient';
import { createStompClient } from '../api/wsClient';
import { useAuth } from '../context/AuthContext';

export default function LiveMonitor() {
  const { isAdmin } = useAuth();
  const [interfaces, setInterfaces] = useState([]);
  const [selectedIface, setSelectedIface] = useState('');
  const [running, setRunning] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState({ type: '', text: '' });

  const [alerts, setAlerts] = useState([]);
  const [forecastSeries, setForecastSeries] = useState([]);
  const [latestForecast, setLatestForecast] = useState(null);
  const [blockedIps, setBlockedIps] = useState(() => new Set());
  const [blockingIps, setBlockingIps] = useState(() => new Set());
  const [feedPaused, setFeedPaused] = useState(false);
  const [pausedCount, setPausedCount] = useState(0);

  const stompRef = useRef(null);
  const blockedIpsRef = useRef(new Set());
  const pausedRef = useRef(false);
  const pausedQueueRef = useRef([]);

  const updateBlockedIps = (nextSet) => {
    blockedIpsRef.current = nextSet;
    setBlockedIps(nextSet);
  };

  useEffect(() => {
    const init = async () => {
      try {
        const [ifaceRes, statusRes, histRes, fwRes] = await Promise.all([
          api.get('/monitor/interfaces'),
          api.get('/monitor/status'),
          api.get('/reports/forecasts'),
          api.get('/firewall').catch(() => null),
        ]);

        const list = ifaceRes.data.interfaces || [];
        setInterfaces(list);

        if (statusRes.data.interface) {
          setSelectedIface(statusRes.data.interface);
        } else if (list.length > 0) {
          const preferred =
            list.find((n) => n.toLowerCase().includes('wsl')) ||
            list.find((n) => n.toLowerCase().includes('virtualbox')) ||
            list.find((n) => n.toLowerCase().includes('wi-fi')) ||
            list[0];
          setSelectedIface(preferred);
        }

        setRunning(Boolean(statusRes.data.running));

        // Merge active blocked IPs from MongoDB (/api/firewall) and FastAPI (/monitor/status)
        const activeSet = new Set(statusRes.data.blockedIps || []);
        const fwRecords = Array.isArray(fwRes?.data) ? fwRes.data : [];
        fwRecords.forEach((record) => {
          if (record.status === 'BLOCKED' && record.ipAddress) {
            activeSet.add(record.ipAddress);
          }
        });
        updateBlockedIps(activeSet);

        const history = (histRes.data || []).map(formatForecastPoint);
        setForecastSeries(history.slice(-60));
        if (history.length > 0) {
          setLatestForecast(histRes.data[histRes.data.length - 1]);
        }
      } catch (err) {
        setFeedback({
          type: 'error',
          text: apiErrorMessage(err, 'Could not reach ML service. Confirm FastAPI is running on port 8000.'),
        });
      }
    };

    init();

    stompRef.current = createStompClient({
      onConnectChange: (connected) => setWsConnected(connected),
      onAlert: (alert) => {
        if (blockedIpsRef.current.has(alert.srcIp)) {
          return;
        }
        if (pausedRef.current) {
          if (pausedQueueRef.current.length < 500) {
            pausedQueueRef.current.push(alert);
            setPausedCount(pausedQueueRef.current.length);
          }
          return;
        }
        setAlerts((prev) => [alert, ...prev].slice(0, 100));
      },
      onForecast: (snapshot) => {
        setLatestForecast(snapshot);
        setForecastSeries((prev) => [...prev, formatForecastPoint(snapshot)].slice(-60));
      },
    });

    return () => {
      if (stompRef.current) {
        stompRef.current.deactivate();
      }
    };
  }, []);

  const handleStart = async () => {
    if (!selectedIface) return;
    setBusy(true);
    setFeedback({ type: '', text: '' });
    try {
      await api.post('/monitor/start', { interfaceName: selectedIface });
      setRunning(true);
      setFeedback({ type: 'success', text: `Live capture started on "${selectedIface}".` });
    } catch (err) {
      setFeedback({
        type: 'error',
        text: apiErrorMessage(err, 'Failed to start monitoring.'),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setBusy(true);
    setFeedback({ type: '', text: '' });
    try {
      await api.post('/monitor/stop');
      setRunning(false);
      setFeedback({ type: 'success', text: 'Live monitoring stopped.' });
    } catch (err) {
      setFeedback({
        type: 'error',
        text: apiErrorMessage(err, 'Failed to stop monitoring.'),
      });
    } finally {
      setBusy(false);
    }
  };

  const toggleFeedPause = () => {
    if (pausedRef.current) {
      pausedRef.current = false;
      const queued = pausedQueueRef.current;
      pausedQueueRef.current = [];
      setPausedCount(0);
      setFeedPaused(false);
      if (queued.length > 0) {
        setAlerts((prev) => [...queued.reverse(), ...prev].slice(0, 100));
      }
    } else {
      pausedRef.current = true;
      setFeedPaused(true);
    }
  };

  const clearFeed = () => {
    pausedQueueRef.current = [];
    setPausedCount(0);
    setAlerts([]);
  };

  const handleQuickBlock = async (ip, category) => {
    if (!ip || blockedIps.has(ip) || blockingIps.has(ip)) return;

    setBlockingIps((prev) => {
      const next = new Set(prev);
      next.add(ip);
      return next;
    });

    try {
      const res = await api.post('/firewall/block', {
        ipAddress: ip,
        reason: `Auto-blocked from Live Monitor (${category})`,
      });

      const nextBlocked = new Set(blockedIpsRef.current);
      nextBlocked.add(ip);
      updateBlockedIps(nextBlocked);

      setFeedback({
        type: 'success',
        text: `${ip}: ${res.data.firewallMessage}`,
      });
    } catch (err) {
      setFeedback({
        type: 'error',
        text: apiErrorMessage(err, `Failed to block ${ip}`),
      });
    } finally {
      setBlockingIps((prev) => {
        const next = new Set(prev);
        next.delete(ip);
        return next;
      });
    }
  };

  const probPct = latestForecast ? Number((latestForecast.attackProbability * 100).toFixed(1)) : 0;
  const highRisk = latestForecast && latestForecast.attackProbability >= 0.7;

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Live Monitor &amp; Attack Forecasting</h2>
          <p className="text-sm text-slate-400">
            Real-time NFStream flow inspection + 30-second ahead GRU cyberattack forecasting
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <span
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-medium border ${
              wsConnected
                ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                : 'bg-slate-800 text-slate-400 border-slate-700'
            }`}
          >
            <Radio className="w-3.5 h-3.5" />
            WebSocket: {wsConnected ? 'Connected' : 'Disconnected'}
          </span>

          <select
            value={selectedIface}
            onChange={(e) => setSelectedIface(e.target.value)}
            disabled={running || !isAdmin}
            className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-sm text-white focus:outline-none focus:border-cyan-500 disabled:opacity-50"
          >
            {interfaces.map((iface) => (
              <option key={iface} value={iface}>
                {iface}
              </option>
            ))}
          </select>

          {isAdmin &&
            (!running ? (
              <button
                onClick={handleStart}
                disabled={busy || !selectedIface}
                className="flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-sm font-semibold text-white transition"
              >
                <Play className="w-4 h-4" />
                Start Monitoring
              </button>
            ) : (
              <button
                onClick={handleStop}
                disabled={busy}
                className="flex items-center gap-2 px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-50 text-sm font-semibold text-white transition"
              >
                <Square className="w-4 h-4" />
                Stop Monitoring
              </button>
            ))}
        </div>
      </div>

      {feedback.text && (
        <div
          className={`p-3 rounded-lg text-sm border ${
            feedback.type === 'error'
              ? 'bg-red-500/15 border-red-500/40 text-red-300'
              : 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
          }`}
        >
          {feedback.text}
        </div>
      )}

      {/* Early Warning Banner */}
      {highRisk && (
        <div className="p-4 rounded-xl bg-red-500/15 border border-red-500/50 flex flex-wrap items-center justify-between gap-4 animate-pulse">
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-6 h-6 text-red-400 shrink-0 mt-0.5" />
            <div>
              <h3 className="font-bold text-red-200">
                EARLY WARNING: High Attack Probability ({probPct}%) in Next{' '}
                {latestForecast.horizonSeconds}s
              </h3>
              <p className="text-sm text-red-300 mt-0.5">
                Predicted Threat:{' '}
                <span className="font-semibold">{latestForecast.likelyCategory}</span>
                {latestForecast.topDrivers?.length > 0 &&
                  ` — Drivers: ${latestForecast.topDrivers.join(' • ')}`}
              </p>
            </div>
          </div>
          <span className="px-3 py-1 rounded-full bg-red-600 text-white text-xs font-bold">
            {latestForecast.riskLevel}
          </span>
        </div>
      )}

      {/* Forecasting Section */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-base font-semibold text-white flex items-center gap-2">
              <TrendingUp className="w-4 h-4 text-cyan-400" />
              Rolling 30-Second Attack Forecast Probability (%)
            </h3>
            <span className="text-xs text-slate-400">Updates every 5 seconds</span>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={forecastSeries}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="time" stroke="#94a3b8" fontSize={13} />
                <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={13} unit="%" />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }}
                />
                <ReferenceLine
                  y={70}
                  stroke="#ef4444"
                  strokeDasharray="4 4"
                  label={{ value: 'Warning 70%', fill: '#f87171', fontSize: 13 }}
                />
                <Line
                  type="monotone"
                  dataKey="probability"
                  name="Attack Risk %"
                  stroke="#06b6d4"
                  strokeWidth={2.5}
                  dot={false}
                  isAnimationActive={false}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Current Forecast Risk Panel */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between">
          <div>
            <h3 className="text-base font-semibold text-white mb-3">Current Forecast Window</h3>
            {latestForecast ? (
              <div className="space-y-4">
                <div className="flex items-baseline justify-between">
                  <span className="text-4xl font-bold text-white">{probPct}%</span>
                  <span
                    className={`px-2.5 py-1 rounded text-xs font-bold ${
                      latestForecast.riskLevel === 'CRITICAL'
                        ? 'bg-red-500/20 text-red-300'
                        : latestForecast.riskLevel === 'HIGH'
                        ? 'bg-orange-500/20 text-orange-300'
                        : latestForecast.riskLevel === 'MEDIUM'
                        ? 'bg-yellow-500/20 text-yellow-300'
                        : 'bg-emerald-500/20 text-emerald-300'
                    }`}
                  >
                    {latestForecast.riskLevel}
                  </span>
                </div>

                <div className="w-full h-2.5 rounded-full bg-slate-800 overflow-hidden">
                  <div
                    className={`h-full transition-all duration-500 ${
                      probPct >= 70
                        ? 'bg-red-500'
                        : probPct >= 40
                        ? 'bg-yellow-500'
                        : 'bg-emerald-500'
                    }`}
                    style={{ width: `${Math.min(probPct, 100)}%` }}
                  />
                </div>

                <div className="text-sm space-y-1.5">
                  <div className="flex justify-between">
                    <span className="text-slate-400">Likely Next Category</span>
                    <span className="font-semibold text-white">
                      {latestForecast.likelyCategory}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Flows in Last 5s</span>
                    <span className="font-mono text-slate-200">
                      {latestForecast.windowStats?.flowCount ?? 0}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Unique Dst Ports</span>
                    <span className="font-mono text-slate-200">
                      {latestForecast.windowStats?.uniqueDstPorts ?? 0}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">SYN Ratio</span>
                    <span className="font-mono text-slate-200">
                      {((latestForecast.windowStats?.synRatio ?? 0) * 100).toFixed(1)}%
                    </span>
                  </div>
                </div>

                <div className="pt-2 border-t border-slate-800">
                  <p className="text-xs font-semibold uppercase text-slate-400 mb-1.5">
                    Key Risk Drivers
                  </p>
                  <ul className="space-y-1 text-xs text-slate-300">
                    {(latestForecast.topDrivers || []).map((driver, i) => (
                      <li key={i} className="flex items-start gap-1.5">
                        <span className="text-cyan-400">•</span>
                        <span>{driver}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            ) : (
              <div className="h-52 flex items-center justify-center text-sm text-slate-500 text-center">
                Click &ldquo;Start Monitoring&rdquo; to begin 5-second rolling forecasts.
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Live Packet / Alert Feed */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-base font-semibold text-white flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-400" />
            Live Flow Detections (Latest {alerts.length} / 100)
            {feedPaused && pausedCount > 0 && (
              <span className="ml-2 text-xs font-normal text-amber-300">
                Paused — {pausedCount} queued
              </span>
            )}
          </h3>
          <div className="flex items-center gap-3">
            <button
              onClick={toggleFeedPause}
              className={`text-xs font-medium px-2.5 py-1 rounded border transition ${
                feedPaused
                  ? 'bg-amber-500/20 text-amber-300 border-amber-500/40 hover:bg-amber-500/30'
                  : 'text-slate-400 hover:text-white border-slate-700 hover:border-slate-500'
              }`}
            >
              {feedPaused ? 'Resume Feed' : 'Pause Feed'}
            </button>
            <button
              onClick={clearFeed}
              className="text-xs text-slate-400 hover:text-white"
            >
              Clear Feed
            </button>
          </div>
        </div>

        <div className="overflow-x-auto max-h-96 overflow-y-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs uppercase text-slate-400 border-b border-slate-800 sticky top-0 bg-slate-900">
              <tr>
                <th className="py-2.5 px-2">Time</th>
                <th className="py-2.5 px-2">Source IP : Port</th>
                <th className="py-2.5 px-2">Target IP : Port</th>
                <th className="py-2.5 px-2">Proto</th>
                <th className="py-2.5 px-2">Category</th>
                <th className="py-2.5 px-2">Confidence</th>
                {isAdmin && <th className="py-2.5 px-2 text-right">Action</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {alerts.length === 0 ? (
                <tr>
                  <td colSpan={isAdmin ? 7 : 6} className="py-10 text-center text-slate-500">
                    Waiting for live network flows...
                  </td>
                </tr>
              ) : (
                alerts.map((a, idx) => {
                  const isIpBlocked = blockedIps.has(a.srcIp);
                  const isBlocking = blockingIps.has(a.srcIp);

                  return (
                    <tr
                      key={a.id || idx}
                      className={
                        a.isAttack
                          ? 'bg-red-500/5 hover:bg-red-500/10'
                          : 'hover:bg-slate-800/40'
                      }
                    >
                      <td className="py-2 px-2 text-xs text-slate-400">
                        {new Date(a.timestamp).toLocaleTimeString()}
                      </td>
                      <td className="py-2 px-2 font-mono text-xs text-slate-200">
                        {a.srcIp}:{a.srcPort}
                      </td>
                      <td className="py-2 px-2 font-mono text-xs text-slate-300">
                        {a.dstIp}:{a.dstPort}
                      </td>
                      <td className="py-2 px-2 text-xs text-slate-400">{a.protocol}</td>
                      <td className="py-2 px-2">
                        <span
                          className={`px-2 py-0.5 rounded text-xs font-medium ${
                            a.isAttack
                              ? 'bg-red-500/20 text-red-300'
                              : 'bg-emerald-500/20 text-emerald-300'
                          }`}
                        >
                          {a.attackCategory}
                        </span>
                      </td>
                      <td className="py-2 px-2 text-xs">{(a.confidence * 100).toFixed(1)}%</td>
                      {isAdmin && (
                        <td className="py-2 px-2 text-right">
                          {a.isAttack &&
                            (isIpBlocked ? (
                              <span
                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 text-slate-400 border border-slate-700 text-xs font-medium cursor-not-allowed"
                                title="IP is blocked in OS Firewall"
                              >
                                <ShieldBan className="w-3 h-3" />
                                Blocked
                              </span>
                            ) : (
                              <button
                                onClick={() => handleQuickBlock(a.srcIp, a.attackCategory)}
                                disabled={isBlocking}
                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-red-600/80 hover:bg-red-500 disabled:opacity-50 text-xs text-white transition"
                              >
                                <ShieldBan className="w-3 h-3" />
                                {isBlocking ? 'Blocking...' : 'Block IP'}
                              </button>
                            ))}
                        </td>
                      )}
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

function formatForecastPoint(snapshot) {
  return {
    time: new Date(snapshot.windowEndTime).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    }),
    probability: Number((snapshot.attackProbability * 100).toFixed(1)),
    riskLevel: snapshot.riskLevel,
  };
}
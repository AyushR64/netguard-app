import { useEffect, useState } from 'react';
import { CheckCircle2, FileSpreadsheet, ShieldAlert, Upload } from 'lucide-react';
import api, { apiErrorMessage } from '../api/axiosClient';

export default function CsvAnalyzer() {
  const [file, setFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);
  const [filterText, setFilterText] = useState('');
  const [jobs, setJobs] = useState([]);

  const fetchJobs = async () => {
    try {
      const res = await api.get('/analysis/jobs');
      setJobs(res.data || []);
    } catch {
      // Ignore silent history fetch failure
    }
  };

  useEffect(() => {
    fetchJobs();
  }, []);

  const handleAnalyze = async (e) => {
    e.preventDefault();
    if (!file) return;
    setLoading(true);
    setError('');
    setResult(null);

    const formData = new FormData();
    formData.append('file', file);

    try {
      const res = await api.post('/analysis/csv', formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
      });
      setResult(res.data);
      fetchJobs();
    } catch (err) {
      setError(apiErrorMessage(err, 'CSV analysis failed.'));
    } finally {
      setLoading(false);
    }
  };

  const filteredRows = (result?.predictions || []).filter((row) => {
    if (!filterText.trim()) return true;
    const q = filterText.toLowerCase();
    return (
      row.attackCategory.toLowerCase().includes(q) ||
      row.srcIp.toLowerCase().includes(q) ||
      String(row.dstPort).includes(q)
    );
  });

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white">Offline NetFlow v3 CSV Analyzer</h2>
        <p className="text-sm text-slate-400">
          Upload a NetFlow v3 CSV file for batch Random Forest classification and MongoDB logging
        </p>
      </div>

      {/* Upload Box */}
      <form
        onSubmit={handleAnalyze}
        className="bg-slate-900 border border-slate-800 rounded-xl p-6 flex flex-wrap items-center justify-between gap-4"
      >
        <div className="flex items-center gap-4">
          <div className="p-3 rounded-xl bg-cyan-500/15 text-cyan-400">
            <FileSpreadsheet className="w-6 h-6" />
          </div>
          <div>
            <input
              type="file"
              accept=".csv"
              onChange={(e) => setFile(e.target.files?.[0] || null)}
              className="block text-sm text-slate-300 file:mr-4 file:py-2 file:px-4 file:rounded-lg file:border-0 file:text-sm file:font-semibold file:bg-slate-800 file:text-cyan-300 hover:file:bg-slate-700"
            />
            <p className="text-xs text-slate-500 mt-1">
              Test with <span className="font-mono">ml-service/data/processed/sample_test_upload.csv</span>
            </p>
          </div>
        </div>

        <button
          type="submit"
          disabled={!file || loading}
          className="flex items-center gap-2 px-5 py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-sm font-semibold text-white transition"
        >
          <Upload className="w-4 h-4" />
          {loading ? 'Analyzing...' : 'Run Analysis'}
        </button>
      </form>

      {error && (
        <div className="p-3 rounded-lg bg-red-500/15 border border-red-500/40 text-red-300 text-sm">
          {error}
        </div>
      )}

      {/* Results Section */}
      {result && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-4">
            <StatBox label="Total Rows" value={result.totalRows} color="text-white" />
            <StatBox label="Attack Rows" value={result.attackRows} color="text-red-400" />
            <StatBox label="Normal Rows" value={result.normalRows} color="text-emerald-400" />
            <StatBox
              label="Average Confidence"
              value={`${(result.avgConfidence * 100).toFixed(2)}%`}
              color="text-cyan-400"
            />
          </div>

          {result.categoryBreakdown && (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
              <h3 className="text-sm font-semibold text-slate-300 mb-3">Category Breakdown</h3>
              <div className="flex flex-wrap gap-2">
                {Object.entries(result.categoryBreakdown).map(([cat, count]) => (
                  <span
                    key={cat}
                    className={`px-3 py-1 rounded-full text-xs font-medium border ${
                      cat.toLowerCase() === 'benign'
                        ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                        : 'bg-red-500/15 text-red-300 border-red-500/30'
                    }`}
                  >
                    {cat}: {count}
                  </span>
                ))}
              </div>
            </div>
          )}

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
            <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
              <h3 className="text-base font-semibold text-white">
                Row-by-Row Predictions ({filteredRows.length})
              </h3>
              <input
                type="text"
                placeholder="Filter by category, IP, or port..."
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
                className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="overflow-x-auto max-h-96 overflow-y-auto">
              <table className="w-full text-sm text-left">
                <thead className="text-xs uppercase text-slate-400 border-b border-slate-800 sticky top-0 bg-slate-900">
                  <tr>
                    <th className="py-2 px-2">#</th>
                    <th className="py-2 px-2">Src Port</th>
                    <th className="py-2 px-2">Dst Port</th>
                    <th className="py-2 px-2">Protocol</th>
                    <th className="py-2 px-2">Verdict</th>
                    <th className="py-2 px-2">Confidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {filteredRows.map((row) => (
                    <tr key={row.rowIndex} className="hover:bg-slate-800/40">
                      <td className="py-2 px-2 text-slate-400 text-xs">{row.rowIndex}</td>
                      <td className="py-2 px-2 font-mono text-xs">{row.srcPort}</td>
                      <td className="py-2 px-2 font-mono text-xs">{row.dstPort}</td>
                      <td className="py-2 px-2 text-xs text-slate-400">{row.protocol}</td>
                      <td className="py-2 px-2">
                        <span
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium ${
                            row.isAttack
                              ? 'bg-red-500/20 text-red-300'
                              : 'bg-emerald-500/20 text-emerald-300'
                          }`}
                        >
                          {row.isAttack ? (
                            <ShieldAlert className="w-3 h-3" />
                          ) : (
                            <CheckCircle2 className="w-3 h-3" />
                          )}
                          {row.attackCategory}
                        </span>
                      </td>
                      <td className="py-2 px-2 text-xs">{(row.confidence * 100).toFixed(2)}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Recent CSV Jobs */}
      {jobs.length > 0 && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h3 className="text-base font-semibold text-white mb-3">Recent Analysis Jobs</h3>
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead className="text-xs uppercase text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2">File</th>
                  <th className="py-2">Uploaded By</th>
                  <th className="py-2">Total</th>
                  <th className="py-2">Attacks</th>
                  <th className="py-2">Normal</th>
                  <th className="py-2">Avg Conf.</th>
                  <th className="py-2">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {jobs.map((job) => (
                  <tr key={job.id} className="hover:bg-slate-800/40">
                    <td className="py-2 font-mono text-xs">{job.fileName}</td>
                    <td className="py-2 text-xs text-slate-300">{job.uploadedBy}</td>
                    <td className="py-2 text-xs">{job.totalRows}</td>
                    <td className="py-2 text-xs text-red-400">{job.attackRows}</td>
                    <td className="py-2 text-xs text-emerald-400">{job.normalRows}</td>
                    <td className="py-2 text-xs">{(job.avgConfidence * 100).toFixed(1)}%</td>
                    <td className="py-2 text-xs text-slate-400">
                      {new Date(job.createdAt).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

function StatBox({ label, value, color }) {
  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
      <p className="text-xs text-slate-400 mb-1">{label}</p>
      <p className={`text-2xl font-bold ${color}`}>{value}</p>
    </div>
  );
}
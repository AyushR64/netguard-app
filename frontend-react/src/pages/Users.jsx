import { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Clock,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
  Trash2,
  UserPlus,
  UserX,
  XCircle,
} from 'lucide-react';
import api from '../api/axiosClient';
import { useAuth } from '../context/AuthContext';

export default function Users() {
  const { user: currentUser } = useAuth();
  const [users, setUsers] = useState([]);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState('ANALYST');
  const [status, setStatus] = useState({ type: '', text: '' });
  const [busyId, setBusyId] = useState(null);
  const [loading, setLoading] = useState(false);

  const loadUsers = async () => {
    setLoading(true);
    try {
      const res = await api.get('/users');
      setUsers(res.data || []);
    } catch (err) {
      setStatus({
        type: 'error',
        text: err.response?.data?.error || err.response?.data?.message || 'Could not load users.',
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadUsers();
  }, []);

  const handleCreate = async (e) => {
    e.preventDefault();
    setStatus({ type: '', text: '' });
    try {
      await api.post('/users', { username: username.trim(), password, role });
      setStatus({
        type: 'success',
        text: `User "${username.trim()}" (${role}) created and approved immediately.`,
      });
      setUsername('');
      setPassword('');
      loadUsers();
    } catch (err) {
      setStatus({
        type: 'error',
        text: err.response?.data?.error || err.response?.data?.message || 'Could not create user.',
      });
    }
  };

  const handleApprove = async (target) => {
    setBusyId(target.id);
    setStatus({ type: '', text: '' });
    try {
      await api.put(`/users/${target.id}/approve`);
      setStatus({
        type: 'success',
        text: `Approved "${target.username}". They can now sign in as ${target.role}.`,
      });
      loadUsers();
    } catch (err) {
      setStatus({
        type: 'error',
        text:
          err.response?.data?.error ||
          err.response?.data?.message ||
          `Failed to approve "${target.username}".`,
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleReject = async (target, isRevoke = false) => {
    setBusyId(target.id);
    setStatus({ type: '', text: '' });
    try {
      await api.put(`/users/${target.id}/reject`);
      setStatus({
        type: 'success',
        text: isRevoke
          ? `Revoked access for "${target.username}". They can no longer sign in.`
          : `Rejected account request for "${target.username}".`,
      });
      loadUsers();
    } catch (err) {
      setStatus({
        type: 'error',
        text:
          err.response?.data?.error ||
          err.response?.data?.message ||
          `Failed to update "${target.username}".`,
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (target) => {
    const confirmed = window.confirm(
      `Permanently remove user "${target.username}"? This cannot be undone.`
    );
    if (!confirmed) return;

    setBusyId(target.id);
    setStatus({ type: '', text: '' });
    try {
      await api.delete(`/users/${target.id}`);
      setStatus({
        type: 'success',
        text: `Permanently removed user "${target.username}".`,
      });
      loadUsers();
    } catch (err) {
      setStatus({
        type: 'error',
        text:
          err.response?.data?.error ||
          err.response?.data?.message ||
          `Failed to remove "${target.username}".`,
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleRoleChange = async (target, nextRole) => {
    setBusyId(target.id);
    setStatus({ type: '', text: '' });
    try {
      await api.put(`/users/${target.id}/role`, { role: nextRole });
      setStatus({
        type: 'success',
        text: `Updated "${target.username}" role to ${nextRole}.`,
      });
      loadUsers();
    } catch (err) {
      setStatus({
        type: 'error',
        text:
          err.response?.data?.error ||
          err.response?.data?.message ||
          `Failed to change role for "${target.username}".`,
      });
    } finally {
      setBusyId(null);
    }
  };

  const pendingUsers = users.filter(
    (u) => (u.approvalStatus || 'APPROVED').toUpperCase() === 'PENDING'
  );

  const renderStatusBadge = (u) => {
    const approval = (u.approvalStatus || (u.active ? 'APPROVED' : 'PENDING')).toUpperCase();
    if (approval === 'PENDING') {
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium bg-amber-500/20 text-amber-300 border border-amber-500/30">
          <Clock className="w-3 h-3" />
          Pending
        </span>
      );
    }
    if (approval === 'REJECTED') {
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium bg-red-500/20 text-red-300 border border-red-500/30">
          <XCircle className="w-3 h-3" />
          Rejected
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium bg-emerald-500/20 text-emerald-300 border border-emerald-500/30">
        <CheckCircle2 className="w-3 h-3" />
        Approved
      </span>
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Access Control</h2>
          <p className="text-sm text-slate-400">
            Approve public Analyst sign-up requests, manage Admin promotions, revoke access, or remove accounts
          </p>
        </div>

        <button
          onClick={loadUsers}
          disabled={loading}
          className="inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 transition disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {status.text && (
        <div
          className={`p-3 rounded-lg text-sm border ${
            status.type === 'error'
              ? 'bg-red-500/15 border-red-500/40 text-red-300'
              : 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
          }`}
        >
          {status.text}
        </div>
      )}

      {/* Pending Approval Requests Queue */}
      {pendingUsers.length > 0 && (
        <div className="bg-amber-500/10 border border-amber-500/30 rounded-xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-base font-semibold text-amber-200 flex items-center gap-2">
              <Clock className="w-4 h-4 text-amber-400" />
              Pending Sign-Up Requests ({pendingUsers.length})
            </h3>
            <span className="text-xs text-amber-300/80">
              Users cannot sign in until approved
            </span>
          </div>

          <div className="divide-y divide-amber-500/20">
            {pendingUsers.map((u) => (
              <div
                key={u.id}
                className="py-3 flex flex-wrap items-center justify-between gap-3"
              >
                <div>
                  <p className="text-sm font-semibold text-white">
                    {u.username}{' '}
                    <span className="ml-2 px-2 py-0.5 rounded text-xs font-normal bg-slate-900 text-cyan-300 border border-slate-700">
                      {u.role}
                    </span>
                  </p>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Requested on {new Date(u.createdAt).toLocaleString()}
                  </p>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => handleApprove(u)}
                    disabled={busyId === u.id}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-xs font-semibold text-white transition"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    Approve
                  </button>
                  <button
                    onClick={() => handleReject(u, false)}
                    disabled={busyId === u.id}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-red-600/80 hover:bg-red-500 disabled:opacity-50 text-xs font-semibold text-white transition"
                  >
                    <XCircle className="w-3.5 h-3.5" />
                    Reject
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Direct Admin User Creation */}
      <form
        onSubmit={handleCreate}
        className="bg-slate-900 border border-slate-800 rounded-xl p-5 grid grid-cols-1 md:grid-cols-4 gap-4 items-end"
      >
        <div>
          <label className="block text-xs text-slate-400 mb-1">Username</label>
          <input
            type="text"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            required
            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:outline-none focus:border-cyan-500"
          />
        </div>
        <div>
          <label className="block text-xs text-slate-400 mb-1">Password (min 6 chars)</label>
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            minLength={6}
            required
            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:outline-none focus:border-cyan-500"
          />
        </div>
        <div>
          <label className="block text-xs text-slate-400 mb-1">Role</label>
          <select
            value={role}
            onChange={(e) => setRole(e.target.value)}
            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white focus:outline-none focus:border-cyan-500"
          >
            <option value="ANALYST">ANALYST</option>
            <option value="ADMIN">ADMIN</option>
          </select>
        </div>
        <button
          type="submit"
          className="flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-sm font-semibold text-white transition"
        >
          <UserPlus className="w-4 h-4" />
          Create User
        </button>
      </form>

      {/* All Users Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 overflow-x-auto">
        <table className="w-full text-sm text-left">
          <thead className="text-xs uppercase text-slate-400 border-b border-slate-800">
            <tr>
              <th className="py-2.5 px-2">Username</th>
              <th className="py-2.5 px-2">Role</th>
              <th className="py-2.5 px-2">Approval Status</th>
              <th className="py-2.5 px-2">Created At</th>
              <th className="py-2.5 px-2 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {users.map((u) => {
              const approval = (u.approvalStatus || (u.active ? 'APPROVED' : 'PENDING')).toUpperCase();
              const isSelf =
                currentUser?.username &&
                u.username.toLowerCase() === currentUser.username.toLowerCase();
              const isBusy = busyId === u.id;

              return (
                <tr key={u.id} className="hover:bg-slate-800/40">
                  <td className="py-2.5 px-2 font-medium text-white">
                    {u.username}
                    {isSelf && (
                      <span className="ml-2 px-1.5 py-0.5 rounded text-[10px] uppercase bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                        You
                      </span>
                    )}
                  </td>
                  <td className="py-2.5 px-2">
                    <span
                      className={`px-2 py-0.5 rounded text-xs font-medium ${
                        u.role === 'ADMIN'
                          ? 'bg-purple-500/20 text-purple-300 border border-purple-500/30'
                          : 'bg-slate-800 text-cyan-300'
                      }`}
                    >
                      {u.role}
                    </span>
                  </td>
                  <td className="py-2.5 px-2">{renderStatusBadge(u)}</td>
                  <td className="py-2.5 px-2 text-xs text-slate-400">
                    {new Date(u.createdAt).toLocaleString()}
                  </td>
                  <td className="py-2.5 px-2 text-right">
                    <div className="inline-flex flex-wrap items-center justify-end gap-2">
                      {approval === 'PENDING' && (
                        <>
                          <button
                            onClick={() => handleApprove(u)}
                            disabled={isBusy}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-600/80 hover:bg-emerald-500 disabled:opacity-50 text-xs text-white transition"
                          >
                            <CheckCircle2 className="w-3 h-3" />
                            Approve
                          </button>
                          <button
                            onClick={() => handleReject(u, false)}
                            disabled={isBusy}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-amber-600/80 hover:bg-amber-500 disabled:opacity-50 text-xs text-white transition"
                          >
                            <XCircle className="w-3 h-3" />
                            Reject
                          </button>
                          <button
                            onClick={() => handleDelete(u)}
                            disabled={isBusy}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-red-600/80 hover:bg-red-500 disabled:opacity-50 text-xs text-white transition"
                          >
                            <Trash2 className="w-3 h-3" />
                            Remove
                          </button>
                        </>
                      )}

                      {approval === 'REJECTED' && (
                        <>
                          <button
                            onClick={() => handleApprove(u)}
                            disabled={isBusy}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-600/80 hover:bg-emerald-500 disabled:opacity-50 text-xs text-white transition"
                          >
                            <CheckCircle2 className="w-3 h-3" />
                            Approve
                          </button>
                          <button
                            onClick={() => handleDelete(u)}
                            disabled={isBusy}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-red-600/80 hover:bg-red-500 disabled:opacity-50 text-xs text-white transition"
                          >
                            <Trash2 className="w-3 h-3" />
                            Remove
                          </button>
                        </>
                      )}

                      {approval === 'APPROVED' &&
                        (isSelf ? (
                          <span className="text-xs text-slate-500">Current Admin</span>
                        ) : (
                          <>
                            {u.role === 'ANALYST' ? (
                              <button
                                onClick={() => handleRoleChange(u, 'ADMIN')}
                                disabled={isBusy}
                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-purple-600/80 hover:bg-purple-500 disabled:opacity-50 text-xs text-white transition"
                              >
                                <ShieldCheck className="w-3 h-3" />
                                Promote to Admin
                              </button>
                            ) : (
                              <button
                                onClick={() => handleRoleChange(u, 'ANALYST')}
                                disabled={isBusy}
                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-700 hover:bg-slate-600 disabled:opacity-50 text-xs text-slate-200 transition"
                              >
                                <ShieldOff className="w-3 h-3" />
                                Demote to Analyst
                              </button>
                            )}
                            <button
                              onClick={() => handleReject(u, true)}
                              disabled={isBusy}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-amber-600/80 hover:bg-amber-500 disabled:opacity-50 text-xs text-white transition"
                            >
                              <UserX className="w-3 h-3" />
                              Revoke
                            </button>
                            <button
                              onClick={() => handleDelete(u)}
                              disabled={isBusy}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-red-600/80 hover:bg-red-500 disabled:opacity-50 text-xs text-white transition"
                            >
                              <Trash2 className="w-3 h-3" />
                              Remove
                            </button>
                          </>
                        ))}
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
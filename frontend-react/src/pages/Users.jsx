import { useEffect, useState } from 'react';
import { UserPlus } from 'lucide-react';
import api from '../api/axiosClient';

export default function Users() {
  const [users, setUsers] = useState([]);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState('ANALYST');
  const [status, setStatus] = useState({ type: '', text: '' });

  const loadUsers = async () => {
    try {
      const res = await api.get('/users');
      setUsers(res.data || []);
    } catch (err) {
      setStatus({ type: 'error', text: err.response?.data?.error || 'Could not load users.' });
    }
  };

  useEffect(() => {
    loadUsers();
  }, []);

  const handleCreate = async (e) => {
    e.preventDefault();
    setStatus({ type: '', text: '' });
    try {
      await api.post('/users', { username, password, role });
      setStatus({ type: 'success', text: `User "${username}" (${role}) created.` });
      setUsername('');
      setPassword('');
      loadUsers();
    } catch (err) {
      setStatus({ type: 'error', text: err.response?.data?.error || 'Could not create user.' });
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white">Access Control</h2>
        <p className="text-sm text-slate-400">
          Create Admin or Analyst accounts stored in MongoDB with BCrypt hashing
        </p>
      </div>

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
            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white"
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
            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white"
          />
        </div>
        <div>
          <label className="block text-xs text-slate-400 mb-1">Role</label>
          <select
            value={role}
            onChange={(e) => setRole(e.target.value)}
            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white"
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

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 overflow-x-auto">
        <table className="w-full text-sm text-left">
          <thead className="text-xs uppercase text-slate-400 border-b border-slate-800">
            <tr>
              <th className="py-2">Username</th>
              <th className="py-2">Role</th>
              <th className="py-2">Status</th>
              <th className="py-2">Created At</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {users.map((u) => (
              <tr key={u.id} className="hover:bg-slate-800/40">
                <td className="py-2.5 font-medium text-white">{u.username}</td>
                <td className="py-2.5">
                  <span className="px-2 py-0.5 rounded text-xs bg-slate-800 text-cyan-300">
                    {u.role}
                  </span>
                </td>
                <td className="py-2.5 text-xs text-emerald-400">
                  {u.active ? 'Active' : 'Disabled'}
                </td>
                <td className="py-2.5 text-xs text-slate-400">
                  {new Date(u.createdAt).toLocaleString()}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
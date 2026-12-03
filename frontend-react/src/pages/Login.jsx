import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Shield,
  ShieldCheck,
  Lock,
  User,
  UserPlus,
  LogIn,
  CheckCircle2,
  Info,
} from 'lucide-react';
import api from '../api/axiosClient';
import { useAuth } from '../context/AuthContext';

export default function Login() {
  const [mode, setMode] = useState('login'); // 'login' | 'signup'
  const [needsSetup, setNeedsSetup] = useState(false);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [loading, setLoading] = useState(false);

  const { login, register } = useAuth();
  const navigate = useNavigate();

  useEffect(() => {
    let active = true;
    const checkBootstrap = async () => {
      try {
        const { data } = await api.get('/auth/bootstrap-status');
        if (active && data?.needsSetup) {
          setNeedsSetup(true);
          setMode('signup');
        }
      } catch {
        // Ignore if backend is still starting up
      }
    };
    checkBootstrap();
    return () => {
      active = false;
    };
  }, []);

  const switchMode = (nextMode) => {
    setMode(nextMode);
    setError('');
    setSuccess('');
    setUsername('');
    setPassword('');
    setConfirmPassword('');
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSuccess('');

    const trimmedUser = username.trim();

    if (mode === 'signup') {
      if (trimmedUser.length < 3) {
        setError('Username must be at least 3 characters long.');
        return;
      }
      if (password.length < 6) {
        setError('Password must be at least 6 characters long.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }

      setLoading(true);
      try {
        const res = await register(trimmedUser, password);
        if (res.autoApproved) {
          setNeedsSetup(false);
        }
        setSuccess(
          res.message ||
            'Account request submitted. You can sign in once an administrator approves your account.'
        );
        setMode('login');
        setUsername(trimmedUser);
        setPassword('');
        setConfirmPassword('');
      } catch (err) {
        setError(
          err.response?.data?.error ||
            err.response?.data?.message ||
            'Sign up failed. Please try a different username.'
        );
      } finally {
        setLoading(false);
      }
      return;
    }

    setLoading(true);
    try {
      await login(trimmedUser, password);
      navigate('/dashboard');
    } catch (err) {
      setError(
        err.response?.data?.error ||
          err.response?.data?.message ||
          'Login failed. Check credentials or backend status.'
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="relative min-h-screen flex items-center justify-center bg-slate-950 p-4 overflow-hidden">
      {/* Ambient background glow */}
      <div className="absolute -top-32 -left-32 w-96 h-96 rounded-full bg-cyan-500/10 blur-3xl animate-float pointer-events-none" />
      <div
        className="absolute -bottom-32 -right-32 w-96 h-96 rounded-full bg-indigo-500/10 blur-3xl animate-float pointer-events-none"
        style={{ animationDelay: '2.5s' }}
      />
      <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_center,transparent_0%,#020617_75%)] pointer-events-none" />

      <div className="relative w-full max-w-md bg-slate-900/90 backdrop-blur border border-slate-800 rounded-2xl p-8 shadow-2xl page-enter transition-shadow duration-300 hover:shadow-cyan-500/10">
        <div className="flex flex-col items-center mb-6">
          <div className="p-3 rounded-xl bg-cyan-500/15 text-cyan-400 mb-3 animate-float">
            <Shield className="w-8 h-8" />
          </div>
          <h1 className="text-2xl font-bold text-white">NetGuard IDS</h1>
          <p className="text-sm text-slate-400 mt-1">
            NetFlow v3 Detection &amp; Cyberattack Forecasting
          </p>
        </div>

        {/* Mode Switcher */}
        <div className="grid grid-cols-2 gap-1 p-1 rounded-xl bg-slate-950 border border-slate-800 mb-6">
          <button
            type="button"
            onClick={() => switchMode('login')}
            className={`flex items-center justify-center gap-2 py-2 rounded-lg text-sm font-medium transition ${
              mode === 'login'
                ? 'bg-cyan-600 text-white'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            <LogIn className="w-4 h-4" />
            Sign In
          </button>
          <button
            type="button"
            onClick={() => switchMode('signup')}
            className={`flex items-center justify-center gap-2 py-2 rounded-lg text-sm font-medium transition ${
              mode === 'signup'
                ? 'bg-cyan-600 text-white'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            <UserPlus className="w-4 h-4" />
            Sign Up
          </button>
        </div>

        {error && (
          <div className="mb-4 p-3 rounded-lg bg-red-500/15 border border-red-500/40 text-red-300 text-sm">
            {error}
          </div>
        )}

        {success && (
          <div className="mb-4 p-3 rounded-lg bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 text-sm flex items-start gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{success}</span>
          </div>
        )}

        {mode === 'signup' &&
          (needsSetup ? (
            <div className="mb-4 p-3 rounded-lg bg-purple-500/15 border border-purple-500/40 text-purple-200 text-xs flex items-start gap-2">
              <ShieldCheck className="w-4 h-4 shrink-0 mt-0.5 text-purple-400" />
              <span>
                <strong>First-Time Setup:</strong> No accounts exist yet. This first account will
                automatically be approved as the primary <strong>ADMIN</strong>.
              </span>
            </div>
          ) : (
            <div className="mb-4 p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-200 text-xs flex items-start gap-2">
              <Info className="w-4 h-4 shrink-0 mt-0.5 text-cyan-400" />
              <span>
                New accounts are registered with the <strong>ANALYST</strong> role and require{' '}
                <strong>Administrator approval</strong> before signing in.
              </span>
            </div>
          ))}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-sm text-slate-300 mb-1.5">Username</label>
            <div className="relative">
              <User className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder={
                  mode === 'signup'
                    ? needsSetup
                      ? 'Choose primary admin username'
                      : 'Choose a username (min 3 chars)'
                    : 'Enter username'
                }
                className="w-full pl-10 pr-4 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-white placeholder-slate-600 transition focus:outline-none focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/30"
                required
              />
            </div>
          </div>

          <div>
            <label className="block text-sm text-slate-300 mb-1.5">Password</label>
            <div className="relative">
              <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={
                  mode === 'signup' ? 'Create a password (min 6 chars)' : 'Enter password'
                }
                className="w-full pl-10 pr-4 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-white placeholder-slate-600 transition focus:outline-none focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/30"
                required
              />
            </div>
          </div>

          {mode === 'signup' && (
            <div>
              <label className="block text-sm text-slate-300 mb-1.5">Confirm Password</label>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
                <input
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter your password"
                  className="w-full pl-10 pr-4 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-white placeholder-slate-600 transition focus:outline-none focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/30"
                  required
                />
              </div>
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 font-semibold text-white transition duration-200 hover:shadow-lg hover:shadow-cyan-500/25 active:scale-[0.98]"
          >
            {loading
              ? mode === 'signup'
                ? needsSetup
                  ? 'Creating Admin Account...'
                  : 'Submitting request...'
                : 'Signing in...'
              : mode === 'signup'
              ? needsSetup
                ? 'Create Admin Account'
                : 'Request Analyst Account'
              : 'Sign In'}
          </button>
        </form>
      </div>
    </div>
  );
}
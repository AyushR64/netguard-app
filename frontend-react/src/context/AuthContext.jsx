import { createContext, useContext, useState } from 'react';
import api from '../api/axiosClient';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(() => {
    const saved = localStorage.getItem('ng_user');
    return saved ? JSON.parse(saved) : null;
  });

  const login = async (username, password) => {
    const { data } = await api.post('/auth/login', { username, password });
    localStorage.setItem('ng_token', data.token);
    const userInfo = { username: data.username, role: data.role };
    localStorage.setItem('ng_user', JSON.stringify(userInfo));
    setUser(userInfo);
    return userInfo;
  };

  const register = async (username, password) => {
    const { data } = await api.post('/auth/register', { username, password });
    return data;
  };

  const logout = () => {
    localStorage.removeItem('ng_token');
    localStorage.removeItem('ng_user');
    setUser(null);
  };

  return (
    <AuthContext.Provider value={{ user, login, register, logout, isAdmin: user?.role === 'ADMIN' }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}
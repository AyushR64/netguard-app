import axios from 'axios';

const api = axios.create({
  baseURL: 'http://localhost:8080/api',
});

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('ng_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response && error.response.status === 401) {
      localStorage.removeItem('ng_token');
      localStorage.removeItem('ng_user');
      if (window.location.pathname !== '/login') {
        window.location.href = '/login';
      }
    }
    return Promise.reject(error);
  }
);

export function apiErrorMessage(err, fallback = 'Something went wrong.') {
  const data = err?.response?.data;
  const pick = (v) => (typeof v === 'string' ? v : v?.message);
  if (typeof data === 'string') return data;
  return pick(data?.error) || pick(data?.message) || pick(data?.detail) || fallback;
}

export default api;
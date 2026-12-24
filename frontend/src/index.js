import React from 'react';
import ReactDOM from 'react-dom/client';
import './index.css';
import App from './App';
import { installSessionTransport } from './utils/httpSession';

// Before anything renders: API calls carry the session cookie and CSRF token
installSessionTransport();

const root = ReactDOM.createRoot(document.getElementById('root'));
root.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
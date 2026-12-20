// SPDX-License-Identifier: MPL-2.0

import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import './styles/theme.css';

const rootEl = document.getElementById('root');
if (!rootEl) {
  throw new Error('METEOR dashboard root element #root not found');
}

createRoot(rootEl).render(
  <StrictMode>
    <App />
  </StrictMode>
);

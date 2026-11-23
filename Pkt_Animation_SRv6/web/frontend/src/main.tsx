import React from 'react';
import {createRoot} from 'react-dom/client';
import '@xyflow/react/dist/style.css';
// Windows 7 look: 7.css (scoped build, styles only elements inside .win7), then our own styles.
import '7.css/dist/7.scoped.css';
import './styles.css';
import App from './App';
createRoot(document.getElementById('root')!).render(<React.StrictMode><App/></React.StrictMode>);

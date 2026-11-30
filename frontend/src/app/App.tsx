import { useEffect } from 'react';
import { useStore } from '../shared/store';
import { bootSession, loadConfig, loadMe, sessionStore } from '../features/auth/session';
import { LocalPane } from '../features/local-flow/LocalPane';
import { RemotePane } from '../features/remote-flow/RemotePane';
import { SplitView } from '../features/split/SplitView';
import { Header } from './Header';
import './App.scss';

export function App() {
  useEffect(() => bootSession(), []);
  const backendError = useStore(sessionStore, (s) => s.backendError);

  return (
    <div className="app">
      <Header />
      {backendError && (
        <div className="app__banner" role="status">
          <span>
            Can't reach the backend ({backendError}). The walkthrough and the sample replays still work.
          </span>
          <button
            type="button"
            className="btn btn--sm"
            onClick={() => {
              void loadConfig();
              void loadMe();
            }}
          >
            Retry
          </button>
        </div>
      )}
      <main className="app__main">
        <SplitView
          left={{
            title: 'Local MCP (stdio)',
            subtitle: 'Static walkthrough · Claude Desktop runs the server on your computer',
            render: ({ collapsed }) => <LocalPane collapsed={collapsed} />,
          }}
          right={{
            title: 'Remote MCP (HTTPS)',
            subtitle: 'Live · every request to chuncheon.uz is captured',
            render: () => <RemotePane />,
          }}
        />
      </main>
    </div>
  );
}

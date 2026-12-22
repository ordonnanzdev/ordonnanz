import { useCallback, useEffect, useState } from "react";
import {
  describeError,
  listClientStats,
  listStats,
  type ApiConfig,
  type ClientStatsView,
  type InboundStatsView,
} from "../api";
import { formatBytes } from "../format";

const POLL_INTERVAL_MS = 3000;

export const StatsScreen = ({ config }: { config: ApiConfig }) => {
  const [stats, setStats] = useState<InboundStatsView[] | null>(null);
  const [clients, setClients] = useState<ClientStatsView[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null);

  const load = useCallback(async () => {
    try {
      const [inboundRows, clientRows] = await Promise.all([
        listStats(config),
        listClientStats(config),
      ]);
      setStats(inboundRows);
      setClients(clientRows);
      setError(null);
    } catch (caught) {
      setError(describeError(caught));
    } finally {
      setUpdatedAt(new Date());
    }
  }, [config]);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), POLL_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [load]);

  return (
    <>
      <header className="screen-header">
        <div>
          <h1>Stats</h1>
          <p className="screen-lead">
            Live engine counters, polled every {POLL_INTERVAL_MS / 1000} seconds. Bytes are
            recorded when a flow closes.
          </p>
        </div>
        <button type="button" className="button secondary" onClick={() => void load()}>
          Refresh
        </button>
      </header>

      {error && (
        <div className="banner-error" role="alert">
          {error}
        </div>
      )}

      <section className="card" aria-labelledby="stats-title">
        <h2 id="stats-title">Per-inbound counters</h2>
        {stats === null ? (
          <p className="loading">Loading counters…</p>
        ) : stats.length === 0 ? (
          <div className="empty-state">
            No counters yet. The API reports counters only for inbounds this server process
            is serving.
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Inbound</th>
                  <th scope="col">Uploaded</th>
                  <th scope="col">Downloaded</th>
                  <th scope="col">Connections</th>
                  <th scope="col">Rejected</th>
                </tr>
              </thead>
              <tbody>
                {stats.map((row) => (
                  <tr key={row.tag}>
                    <td>
                      <strong>{row.tag}</strong>
                    </td>
                    <td>{formatBytes(row.bytes_up)}</td>
                    <td>{formatBytes(row.bytes_down)}</td>
                    <td>{row.connections}</td>
                    <td>{row.rejected}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card" aria-labelledby="client-stats-title">
        <h2 id="client-stats-title">Per-client counters</h2>
        <p className="muted">
          A client appears once it authenticates a connection with its own credential.
        </p>
        {clients === null ? (
          <p className="loading">Loading client counters…</p>
        ) : clients.length === 0 ? (
          <div className="empty-state">No client traffic yet.</div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Client</th>
                  <th scope="col">Inbound</th>
                  <th scope="col">Uploaded</th>
                  <th scope="col">Downloaded</th>
                  <th scope="col">Connections</th>
                </tr>
              </thead>
              <tbody>
                {clients.map((row) => (
                  <tr key={`${row.inbound_tag}:${row.email}`}>
                    <td>
                      <strong>{row.email}</strong>
                    </td>
                    <td>{row.inbound_tag}</td>
                    <td>{formatBytes(row.bytes_up)}</td>
                    <td>{formatBytes(row.bytes_down)}</td>
                    <td>{row.connections}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {updatedAt && (
          <p className="muted" aria-live="polite">
            Last updated {updatedAt.toLocaleTimeString()}
          </p>
        )}
      </section>
    </>
  );
};
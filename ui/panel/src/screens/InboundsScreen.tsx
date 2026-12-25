import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  createInbound,
  deleteInbound,
  describeError,
  listInbounds,
  type ApiConfig,
  type InboundView,
} from "../api";
import { formatUnixTime } from "../format";
import { SecretInput } from "../components/SecretInput";

const PROTOCOLS = ["trojan", "ss"] as const;
const SS_METHODS = [
  "2022-blake3-aes-128-gcm",
  "2022-blake3-aes-256-gcm",
  "2022-blake3-chacha20-poly1305",
];

export const InboundsScreen = ({ config }: { config: ApiConfig }) => {
  const [inbounds, setInbounds] = useState<InboundView[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [deleting, setDeleting] = useState<string | null>(null);
  const [protocol, setProtocol] = useState<string>("trojan");

  const load = useCallback(async () => {
    try {
      setInbounds(await listInbounds(config));
      setError(null);
    } catch (caught) {
      setError(describeError(caught));
    }
  }, [config]);

  useEffect(() => {
    void load();
  }, [load]);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const formElement = event.currentTarget;
    const data = new FormData(formElement);
    const tag = String(data.get("tag") ?? "").trim();
    const listen = String(data.get("listen") ?? "").trim();
    const rawPort = String(data.get("port") ?? "").trim();
    const secret = String(data.get("secret") ?? "");
    const method = String(data.get("method") ?? "");

    let port: number | null = null;
    if (rawPort) {
      port = Number(rawPort);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        setError("invalid_request: port must be an integer between 1 and 65535");
        return;
      }
    }

    setPending(true);
    setError(null);
    try {
      await createInbound(config, {
        tag,
        protocol,
        listen: listen || null,
        port,
        secret: secret || null,
        settings: protocol === "ss" ? { method: method || null } : null,
      });
      formElement.reset();
      setProtocol("trojan");
      await load();
    } catch (caught) {
      setError(describeError(caught));
    } finally {
      setPending(false);
    }
  };

  const remove = async (tag: string) => {
    setDeleting(tag);
    setError(null);
    try {
      await deleteInbound(config, tag);
      await load();
    } catch (caught) {
      setError(describeError(caught));
    } finally {
      setDeleting(null);
    }
  };

  return (
    <>
      <header className="screen-header">
        <div>
          <h1>Inbounds</h1>
          <p className="screen-lead">
            Listeners the server opens. A Trojan inbound with a port and a credential is
            started by <code>serve</code>.
          </p>
        </div>
      </header>

      {error && (
        <div className="banner-error" role="alert">
          {error}
        </div>
      )}

      <section className="card" aria-labelledby="create-inbound-title">
        <h2 id="create-inbound-title">Add an inbound</h2>
        <form className="form-grid" onSubmit={submit}>
          <div className="field">
            <label htmlFor="inbound-tag">Tag</label>
            <input id="inbound-tag" name="tag" placeholder="trojan-in" required />
          </div>
          <div className="field">
            <label htmlFor="inbound-protocol">Protocol</label>
            <select
              id="inbound-protocol"
              name="protocol"
              value={protocol}
              onChange={(event) => setProtocol(event.target.value)}
            >
              {PROTOCOLS.map((value) => (
                <option key={value} value={value}>
                  {value}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="inbound-listen">Listen address</label>
            <input id="inbound-listen" name="listen" placeholder="0.0.0.0" />
          </div>
          <div className="field">
            <label htmlFor="inbound-port">Port</label>
            <input id="inbound-port" name="port" type="number" min={1} max={65535} placeholder="443" />
          </div>
          {protocol === "ss" && (
            <div className="field">
              <label htmlFor="inbound-method">Shadowsocks method</label>
              <select id="inbound-method" name="method" defaultValue={SS_METHODS[0]}>
                {SS_METHODS.map((method) => (
                  <option key={method} value={method}>
                    {method}
                  </option>
                ))}
              </select>
            </div>
          )}
          <div className="field">
            <label htmlFor="inbound-secret">Shared credential</label>
            <SecretInput
              id="inbound-secret"
              label="Shared credential"
              name="secret"
              placeholder="Stored, never returned"
            />
          </div>
          <div className="actions">
            <button type="submit" className="button primary" disabled={pending}>
              {pending ? "Creating…" : "Create inbound"}
            </button>
          </div>
        </form>
      </section>

      <section className="card" aria-labelledby="inbound-list-title">
        <h2 id="inbound-list-title">Configured inbounds</h2>
        {inbounds === null ? (
          <p className="loading">Loading inbounds…</p>
        ) : inbounds.length === 0 ? (
          <div className="empty-state">No inbounds yet. Create one above.</div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Tag</th>
                  <th scope="col">Protocol</th>
                  <th scope="col">Listen</th>
                  <th scope="col">Port</th>
                  <th scope="col">Created</th>
                  <th scope="col">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {inbounds.map((inbound) => (
                  <tr key={inbound.id}>
                    <td>
                      <strong>{inbound.tag}</strong>
                    </td>
                    <td>{inbound.protocol}</td>
                    <td className="mono">{inbound.listen ?? "any"}</td>
                    <td className="mono">{inbound.port ?? "—"}</td>
                    <td className="muted">{formatUnixTime(inbound.created_at)}</td>
                    <td>
                      <button
                        type="button"
                        className="button danger"
                        disabled={deleting === inbound.tag}
                        aria-label={`Delete inbound ${inbound.tag}`}
                        onClick={() => void remove(inbound.tag)}
                      >
                        {deleting === inbound.tag ? "Deleting…" : "Delete"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
};
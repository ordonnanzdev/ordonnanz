import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  createClient,
  deleteClient,
  describeError,
  listClients,
  listInbounds,
  type ApiConfig,
  type ClientView,
  type InboundView,
} from "../api";
import { formatBytes, formatUnixTime, subscriptionUrl } from "../format";
import { SecretInput } from "../components/SecretInput";

export const ClientsScreen = ({ config }: { config: ApiConfig }) => {
  const [clients, setClients] = useState<ClientView[] | null>(null);
  const [inbounds, setInbounds] = useState<InboundView[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [deleting, setDeleting] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [clientRows, inboundRows] = await Promise.all([
        listClients(config),
        listInbounds(config),
      ]);
      setClients(clientRows);
      setInbounds(inboundRows);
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
    const email = String(data.get("email") ?? "").trim();
    const inboundId = Number(String(data.get("inbound_id") ?? ""));
    const secret = String(data.get("secret") ?? "").trim();
    const rawLimit = String(data.get("total_bytes") ?? "").trim();
    const totalBytes = rawLimit ? Number(rawLimit) : 0;
    const rawExpiry = String(data.get("expires_at") ?? "").trim();
    const expiresAt = rawExpiry ? Math.floor(new Date(rawExpiry).getTime() / 1000) : null;

    if (!Number.isInteger(totalBytes) || totalBytes < 0) {
      setError("invalid_request: traffic limit must be a non-negative number of bytes");
      return;
    }
    if (expiresAt !== null && Number.isNaN(expiresAt)) {
      setError("invalid_request: expiry is not a valid time");
      return;
    }
    if (!Number.isInteger(inboundId)) {
      setError("invalid_request: choose an inbound first");
      return;
    }

    setPending(true);
    setError(null);
    try {
      await createClient(config, {
        email,
        inbound_id: inboundId,
        secret: secret || null,
        total_bytes: totalBytes > 0 ? totalBytes : null,
        expires_at: expiresAt,
      });
      formElement.reset();
      await load();
    } catch (caught) {
      setError(describeError(caught));
    } finally {
      setPending(false);
    }
  };

  const remove = async (email: string) => {
    setDeleting(email);
    setError(null);
    try {
      await deleteClient(config, email);
      await load();
    } catch (caught) {
      setError(describeError(caught));
    } finally {
      setDeleting(null);
    }
  };

  const inboundTag = (id: number): string =>
    inbounds.find((inbound) => inbound.id === id)?.tag ?? `#${id}`;

  const hasInbounds = inbounds.length > 0;

  return (
    <>
      <header className="screen-header">
        <div>
          <h1>Clients</h1>
          <p className="screen-lead">
            Typed client rows. Each secret authenticates its own inbound and feeds the
            client's subscription link; secrets are never returned by the API.
          </p>
        </div>
      </header>

      {error && (
        <div className="banner-error" role="alert">
          {error}
        </div>
      )}

      <section className="card" aria-labelledby="create-client-title">
        <h2 id="create-client-title">Add a client</h2>
        {!hasInbounds && clients !== null && (
          <div className="empty-state">Create an inbound first, then add clients to it.</div>
        )}
        <form className="form-grid" onSubmit={submit}>
          <div className="field">
            <label htmlFor="client-email">Email</label>
            <input
              id="client-email"
              name="email"
              type="email"
              placeholder="alice@example.com"
              required
            />
          </div>
          <div className="field">
            <label htmlFor="client-inbound">Inbound</label>
            <select id="client-inbound" name="inbound_id" required defaultValue="">
              <option value="" disabled>
                Choose an inbound
              </option>
              {inbounds.map((inbound) => (
                <option key={inbound.id} value={inbound.id}>
                  {inbound.tag} ({inbound.protocol})
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="client-secret">Credential</label>
            <SecretInput
              id="client-secret"
              label="Credential"
              name="secret"
              placeholder="Generated if empty"
            />
          </div>
          <div className="field">
            <label htmlFor="client-limit">Traffic limit (bytes)</label>
            <input
              id="client-limit"
              name="total_bytes"
              type="number"
              min={0}
              placeholder="0 = unlimited"
            />
          </div>
          <div className="field">
            <label htmlFor="client-expiry">Expires at</label>
            <input id="client-expiry" name="expires_at" type="datetime-local" />
          </div>
          <div className="actions">
            <button type="submit" className="button primary" disabled={pending || !hasInbounds}>
              {pending ? "Creating…" : "Create client"}
            </button>
          </div>
        </form>
      </section>

      <section className="card" aria-labelledby="client-list-title">
        <h2 id="client-list-title">Configured clients</h2>
        {clients === null ? (
          <p className="loading">Loading clients…</p>
        ) : clients.length === 0 ? (
          <div className="empty-state">No clients yet.</div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Email</th>
                  <th scope="col">Inbound</th>
                  <th scope="col">Status</th>
                  <th scope="col">Usage</th>
                  <th scope="col">Expires</th>
                  <th scope="col">Subscription</th>
                  <th scope="col">Created</th>
                  <th scope="col">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {clients.map((client) => (
                  <tr key={client.email}>
                    <td>
                      <strong>{client.email}</strong>
                    </td>
                    <td>{inboundTag(client.inbound_id)}</td>
                    <td>
                      <span className={`status-pill${client.enabled ? "" : " disabled"}`}>
                        {client.enabled ? "enabled" : "disabled"}
                      </span>
                    </td>
                    <td>
                      {formatBytes(client.used_bytes)} /{" "}
                      {client.total_bytes > 0
                        ? formatBytes(client.total_bytes)
                        : "unlimited"}
                    </td>
                    <td className="muted">
                      {client.expires_at == null
                        ? "never"
                        : formatUnixTime(client.expires_at)}
                    </td>
                    <td>
                      <div className="subscription-cell">
                        <a
                          href={subscriptionUrl(config.baseUrl, client.subscription_id)}
                          target="_blank"
                          rel="noreferrer"
                        >
                          Open feed
                        </a>
                        <span className="mono muted">
                          /sub/{client.subscription_id.slice(0, 8)}…
                        </span>
                      </div>
                    </td>
                    <td className="muted">{formatUnixTime(client.created_at)}</td>
                    <td>
                      <button
                        type="button"
                        className="button danger"
                        disabled={deleting === client.email}
                        aria-label={`Delete client ${client.email}`}
                        onClick={() => void remove(client.email)}
                      >
                        {deleting === client.email ? "Deleting…" : "Delete"}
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
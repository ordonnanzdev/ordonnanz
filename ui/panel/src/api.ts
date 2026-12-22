import type { components } from "../../shared/api";

export type InboundView = components["schemas"]["InboundView"];
export type ClientView = components["schemas"]["ClientView"];
export type InboundStatsView = components["schemas"]["InboundStatsView"];
export type ClientStatsView = components["schemas"]["ClientStatsView"];
export type CreateInboundRequest = components["schemas"]["CreateInboundRequest"];
export type CreateClientRequest = components["schemas"]["CreateClientRequest"];

/// Connection settings the panel sends with every request.
export interface ApiConfig {
  baseUrl: string;
  token: string;
}

/// An error response from the control API, or a transport failure.
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

export const parseError = (status: number, raw: string): ApiError => {
  try {
    const parsed = JSON.parse(raw) as {
      error?: { code?: string; message?: string };
    };
    const code = parsed.error?.code ?? `http_${status}`;
    const message = parsed.error?.message ?? (raw || `request failed with ${status}`);
    return new ApiError(status, code, message);
  } catch {
    return new ApiError(status, `http_${status}`, raw || `request failed with ${status}`);
  }
};

const joinUrl = (baseUrl: string, path: string): string =>
  `${baseUrl.replace(/\/+$/, "")}${path}`;

const request = async <T>(
  config: ApiConfig,
  method: string,
  path: string,
  body?: unknown,
): Promise<T> => {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (config.token) {
    headers.Authorization = `Bearer ${config.token}`;
  }
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  let response: Response;
  try {
    response = await fetch(joinUrl(config.baseUrl, path), {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (error) {
    throw new ApiError(
      0,
      "network_error",
      error instanceof Error ? error.message : "network request failed",
    );
  }

  const text = await response.text();
  if (!response.ok) {
    throw parseError(response.status, text);
  }
  if (response.status === 204 || text.length === 0) {
    return undefined as T;
  }
  return JSON.parse(text) as T;
};

export const describeError = (error: unknown): string => {
  if (error instanceof ApiError) {
    return `${error.code}: ${error.message}`;
  }
  return error instanceof Error ? error.message : "unexpected error";
};

export const verifyToken = (config: ApiConfig): Promise<InboundView[]> =>
  request<InboundView[]>(config, "GET", "/api/v1/inbounds");

export const listInbounds = (config: ApiConfig): Promise<InboundView[]> =>
  request<InboundView[]>(config, "GET", "/api/v1/inbounds");

export const createInbound = (
  config: ApiConfig,
  inbound: CreateInboundRequest,
): Promise<InboundView> =>
  request<InboundView>(config, "POST", "/api/v1/inbounds", inbound);

export const deleteInbound = (config: ApiConfig, tag: string): Promise<void> =>
  request<void>(config, "DELETE", `/api/v1/inbounds/${encodeURIComponent(tag)}`);

export const listClients = (config: ApiConfig): Promise<ClientView[]> =>
  request<ClientView[]>(config, "GET", "/api/v1/clients");

export const createClient = (
  config: ApiConfig,
  client: CreateClientRequest,
): Promise<ClientView> =>
  request<ClientView>(config, "POST", "/api/v1/clients", client);

export const deleteClient = (config: ApiConfig, email: string): Promise<void> =>
  request<void>(config, "DELETE", `/api/v1/clients/${encodeURIComponent(email)}`);

export const listStats = (config: ApiConfig): Promise<InboundStatsView[]> =>
  request<InboundStatsView[]>(config, "GET", "/api/v1/stats");

export const listClientStats = (config: ApiConfig): Promise<ClientStatsView[]> =>
  request<ClientStatsView[]>(config, "GET", "/api/v1/stats/clients");
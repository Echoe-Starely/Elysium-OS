import { t } from "./language";
import {
  isLiveTraffic,
  type LiveTraffic,
  isSystemSnapshot,
  isSystemStatusSnapshot,
  type SystemSnapshot,
  type SystemStatusSnapshot,
} from "@elysium/os-contracts";
import { systemSnapshotFixture, systemStatusFixture } from "../fixtures/systemSnapshot";
import { GatewayHttpError } from "./authGateway";

export interface SystemGateway {
  readSnapshot(): Promise<SystemSnapshot>;
  readTraffic(since: number | undefined, signal: AbortSignal): Promise<LiveTraffic>;
  readStatus(): Promise<SystemStatusSnapshot>;
}

type SnapshotFetcher = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

const defaultSnapshotFetcher: SnapshotFetcher = (input, init) => fetch(input, init);

export class HttpSystemGateway implements SystemGateway {
  constructor(
    private readonly fetcher: SnapshotFetcher = defaultSnapshotFetcher,
    private readonly snapshotEndpoint = "/api/v1/system/snapshot",
    private readonly statusEndpoint = "/api/v1/system/status?coverage=1",
  ) {}

  async readSnapshot(): Promise<SystemSnapshot> {
    const response = await this.fetcher(this.snapshotEndpoint, {
      headers: { Accept: "application/json" },
      method: "GET",
      credentials: "same-origin",
      signal: AbortSignal.timeout(3_500),
    });

    if (!response.ok) {
      let detail = t(`elysiumd 返回 HTTP ${response.status}`, `elysiumd returned HTTP ${response.status}`);
      let code: string | null = null;
      try {
        const payload = await response.json() as { message?: unknown; error?: unknown };
        if (typeof payload.message === "string") detail = payload.message;
        if (typeof payload.error === "string") code = payload.error;
      } catch {
        // Preserve the status-based error when the server body is not JSON.
      }
      throw new GatewayHttpError(detail, response.status, code);
    }

    const payload: unknown = await response.json();
    if (!isSystemSnapshot(payload)) {
      throw new Error(t('elysiumd 返回了不兼容的 SystemSnapshot', 'Incompatible system snapshot'));
    }
    return payload;
  }

  async readTraffic(since: number | undefined, signal: AbortSignal): Promise<LiveTraffic> {
    const url = "/api/v1/system/traffic" + (since === undefined ? "" : "?since=" + since);
    const response = await this.fetcher(url, {
      credentials: "same-origin", cache: "no-store", signal,
      headers: { Accept: "application/json" }, method: "GET",
    });
    if (!response.ok) throw await gatewayError(response);
    const payload: unknown = await response.json();
    if (!isLiveTraffic(payload)) throw new Error(t("无法识别网络速率数据", "Invalid network traffic sample"));
    return payload;
  }

  async readStatus(): Promise<SystemStatusSnapshot> {
    const response = await this.fetcher(this.statusEndpoint, {
      headers: { Accept: "application/json" },
      method: "GET",
      credentials: "same-origin",
      signal: AbortSignal.timeout(3_500),
    });
    if (!response.ok) throw await gatewayError(response);
    const payload: unknown = await response.json();
    if (!isSystemStatusSnapshot(payload)) {
      throw new Error(t('elysiumd 返回了不兼容的 SystemStatusSnapshot', 'Incompatible system status'));
    }
    return payload;
  }
}

export class DevelopmentFallbackSystemGateway implements SystemGateway {
  constructor(private readonly remote: SystemGateway) {}

  async readSnapshot(): Promise<SystemSnapshot> {
    try {
      return await this.remote.readSnapshot();
    } catch (error) {
      if (error instanceof GatewayHttpError && ![404, 502, 503].includes(error.status)) throw error;
      console.warn("elysiumd unavailable; using the explicit development fixture", error);
      return structuredClone(systemSnapshotFixture);
    }
  }

  readTraffic(since: number | undefined, signal: AbortSignal) {
    // A development fixture cannot provide real counter readings.
    return this.remote.readTraffic(since, signal);
  }

  async readStatus(): Promise<SystemStatusSnapshot> {
    try {
      return await this.remote.readStatus();
    } catch (error) {
      if (error instanceof GatewayHttpError && ![404, 502, 503].includes(error.status)) throw error;
      console.warn("elysiumd status unavailable; using the explicit development fixture", error);
      return structuredClone(systemStatusFixture);
    }
  }
}

async function gatewayError(response: Response): Promise<GatewayHttpError> {
  let detail = t(`elysiumd 返回 HTTP ${response.status}`, `elysiumd returned HTTP ${response.status}`);
  let code: string | null = null;
  try {
    const payload = await response.json() as { message?: unknown; error?: unknown };
    if (typeof payload.message === "string") detail = payload.message;
    if (typeof payload.error === "string") code = payload.error;
  } catch {
    // Preserve the status-based error when the server body is not JSON.
  }
  return new GatewayHttpError(detail, response.status, code);
}

export function createSystemGateway(
  fetcher: SnapshotFetcher = defaultSnapshotFetcher,
  allowDevelopmentFallback = import.meta.env.DEV,
): SystemGateway {
  const remote = new HttpSystemGateway(fetcher);
  return import.meta.env.DEV && allowDevelopmentFallback
    ? new DevelopmentFallbackSystemGateway(remote)
    : remote;
}

export const systemGateway: SystemGateway = createSystemGateway();

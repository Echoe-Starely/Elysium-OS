import { t } from "./language";
import {
  isNetworkChangeSnapshot,
  isMultiUplinkPolicy,
  isNetworkPortInventory,
  isUplinkRuntimeSnapshot,
  isUplinkProbe,
  isHomeNetworkSnapshot,
  isNetworkAccessSnapshot,
  type NetworkChangeSnapshot,
  type NetworkPortInventory,
  type NetworkRoleAssignment,
  type MultiUplinkPolicy,
  type UplinkConnectionProfile,
  type UplinkRuntimeSnapshot,
  type UplinkProbe,
  type HomeNetworkSettings,
  type HomeNetworkSnapshot,
  type NetworkAccessSettings,
  type NetworkAccessSnapshot,
} from "@elysium/os-contracts";
import { networkPortInventoryFixture } from "../fixtures/networkPortInventory";
import { authGateway, GatewayHttpError } from "./authGateway";
import { physicalPortId } from "./networkUplinks";

export interface NetworkGateway {
  readInventory(): Promise<NetworkPortInventory>;
  readChange(): Promise<NetworkChangeSnapshot>;
  readUplinks(): Promise<UplinkRuntimeSnapshot>;
  readHomeNetwork(): Promise<HomeNetworkSnapshot>;
  readNetworkAccess(): Promise<NetworkAccessSnapshot>;
  applyRoles(roles: NetworkRoleAssignment[], profile?: UplinkConnectionProfile): Promise<NetworkChangeSnapshot>;
  applyConnection(profile: UplinkConnectionProfile): Promise<NetworkChangeSnapshot>;
  applyUplinks(
    roles: NetworkRoleAssignment[],
    policy: MultiUplinkPolicy,
    connections: UplinkConnectionProfile[],
  ): Promise<NetworkChangeSnapshot>;
  applyHomeNetwork(settings: HomeNetworkSettings): Promise<NetworkChangeSnapshot>;
  applyNetworkAccess(settings: NetworkAccessSettings): Promise<NetworkChangeSnapshot>;
  undo(transactionId: string): Promise<NetworkChangeSnapshot>;
  complete(transactionId: string): Promise<NetworkChangeSnapshot>;
  reconnectUplink(stableHardwareId: string): Promise<UplinkRuntimeSnapshot>;
}

type GatewayFetcher = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
const defaultFetcher: GatewayFetcher = (input, init) => fetch(input, init);

export interface UplinkProbeGateway {
  readProbe(): Promise<UplinkProbe>;
  startProbe(stableHardwareId: string, speedTest: boolean): Promise<UplinkProbe>;
  cancelProbe(id: number): Promise<UplinkProbe>;
}

const probeEndpoint = "/api/v1/network/uplinks/probe";

export class HttpNetworkGateway implements NetworkGateway, UplinkProbeGateway {
  constructor(
    private readonly fetcher: GatewayFetcher = defaultFetcher,
    private readonly csrfTokenProvider: () => string | null = () => authGateway.csrfToken(),
  ) {}

  readInventory(): Promise<NetworkPortInventory> {
    return this.request("/api/v1/network/ports", { method: "GET" }, isNetworkPortInventory);
  }

  readChange(): Promise<NetworkChangeSnapshot> {
    return this.request("/api/v1/network/change", { method: "GET" }, isNetworkChangeSnapshot);
  }

  readUplinks(): Promise<UplinkRuntimeSnapshot> {
    return this.request("/api/v1/network/uplinks", { method: "GET" }, isUplinkRuntimeSnapshot);
  }

  readProbe(): Promise<UplinkProbe> {
    return this.request(probeEndpoint, { method: "GET", cache: "no-store" }, isUplinkProbe);
  }

  startProbe(stableHardwareId: string, speedTest: boolean): Promise<UplinkProbe> {
    return this.request(probeEndpoint, this.mutationRequest({ stableHardwareId, speedTest }), isUplinkProbe, 10_000);
  }

  cancelProbe(id: number): Promise<UplinkProbe> {
    return this.request(probeEndpoint + "/cancel", this.mutationRequest({ id }), isUplinkProbe, 10_000);
  }

  readHomeNetwork(): Promise<HomeNetworkSnapshot> {
    return this.request("/api/v1/network/home", { method: "GET" }, isHomeNetworkSnapshot);
  }

  readNetworkAccess(): Promise<NetworkAccessSnapshot> {
    return this.request("/api/v1/network/access", { method: "GET" }, isNetworkAccessSnapshot);
  }

  applyRoles(roles: NetworkRoleAssignment[], profile?: UplinkConnectionProfile): Promise<NetworkChangeSnapshot> {
    return this.request(
      "/api/v1/network/change",
      this.mutationRequest(profile ? { roles, profile } : { roles }),
      isNetworkChangeSnapshot,
      35_000,
    );
  }

  applyConnection(profile: UplinkConnectionProfile): Promise<NetworkChangeSnapshot> {
    return this.request(
      "/api/v1/network/change/connection",
      this.mutationRequest({ profile }),
      isNetworkChangeSnapshot,
      35_000,
    );
  }

  applyUplinks(
    roles: NetworkRoleAssignment[],
    policy: MultiUplinkPolicy,
    connections: UplinkConnectionProfile[],
  ): Promise<NetworkChangeSnapshot> {
    return this.request(
      "/api/v1/network/change/uplinks",
      this.mutationRequest({ roles, policy, connections }),
      isNetworkChangeSnapshot,
      35_000,
    );
  }

  applyHomeNetwork(settings: HomeNetworkSettings): Promise<NetworkChangeSnapshot> {
    return this.request(
      "/api/v1/network/home",
      this.mutationRequest({ settings }),
      isNetworkChangeSnapshot,
      35_000,
    );
  }

  applyNetworkAccess(settings: NetworkAccessSettings): Promise<NetworkChangeSnapshot> {
    return this.request(
      "/api/v1/network/access",
      this.mutationRequest({ settings }),
      isNetworkChangeSnapshot,
      35_000,
    );
  }

  undo(transactionId: string): Promise<NetworkChangeSnapshot> {
    return this.request(
      `/api/v1/network/change/${encodeURIComponent(transactionId)}/undo`,
      this.mutationRequest({}),
      isNetworkChangeSnapshot,
    );
  }

  complete(transactionId: string): Promise<NetworkChangeSnapshot> {
    return this.request(
      `/api/v1/network/change/${encodeURIComponent(transactionId)}/complete`,
      this.mutationRequest({}),
      isNetworkChangeSnapshot,
    );
  }

  reconnectUplink(stableHardwareId: string): Promise<UplinkRuntimeSnapshot> {
    return this.request(
      "/api/v1/network/uplinks/reconnect",
      this.mutationRequest({ stableHardwareId }),
      isUplinkRuntimeSnapshot,
    );
  }

  private mutationRequest(body: unknown): RequestInit {
    const csrfToken = this.csrfTokenProvider();
    if (!csrfToken) {
      throw new GatewayHttpError(t('登录状态已经失效，请重新登录', 'Session expired. Sign in again.'), 401, "authentication_required");
    }
    return {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Elysium-CSRF": csrfToken,
      },
      body: JSON.stringify(body),
    };
  }

  private async request<T>(
    endpoint: string,
    init: RequestInit,
    guard: (value: unknown) => value is T,
    timeoutMs = 3_500,
  ): Promise<T> {
    const response = await this.fetcher(endpoint, {
      ...init,
      headers: { Accept: "application/json", ...init.headers },
      signal: AbortSignal.timeout(timeoutMs),
      credentials: "same-origin",
    });
    let payload: unknown;
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }
    if (!response.ok) {
      let message = t(`网络服务返回 HTTP ${response.status}`, `Network service returned HTTP ${response.status}`);
      const errorPayload = typeof payload === "object" && payload !== null
        ? payload as { message?: unknown; error?: unknown }
        : {};
      if (typeof errorPayload.message === "string") message = errorPayload.message;
      const code = typeof errorPayload.error === "string" ? errorPayload.error : null;
      throw new GatewayHttpError(message, response.status, code);
    }
    if (!guard(payload)) throw new Error(t('网络服务返回了不兼容的数据', 'Incompatible network service response'));
    return payload;
  }
}

class DevelopmentNetworkGateway implements NetworkGateway {
  private inventory = structuredClone(networkPortInventoryFixture);
  private change: NetworkChangeSnapshot["change"] = null;
  private reconnectAttempts = new Map<string, number>();
  private connectionTypes = new Map<string, UplinkRuntimeSnapshot["uplinks"][number]["connection"]>();
  private policy: MultiUplinkPolicy | null = null;
  private previousPolicy: MultiUplinkPolicy | null = null;
  private previousConnectionTypes: typeof this.connectionTypes | null = null;
  private previousInventory: NetworkPortInventory | null = null;
  private homeNetwork: HomeNetworkSnapshot = {
    schemaVersion: 1,
    source: "simulation",
    settings: {
      routerAddress: "192.168.1.1",
      prefixLength: 24,
      addressAssignment: { mode: "automatic", start: "192.168.1.100", end: "192.168.1.249", leaseHours: 12 },
      dns: { mode: "router" },
      ipv6: "automatic",
    },
  };
  private previousHomeNetwork: HomeNetworkSnapshot | null = null;
  private networkAccess: NetworkAccessSnapshot = {
    schemaVersion: 1,
    source: "simulation",
    firewallProtection: "standard",
    routes: [],
    portForwards: [],
    dynamicDns: [],
    vpn: [],
  };
  private previousNetworkAccess: NetworkAccessSnapshot | null = null;

  async readInventory(): Promise<NetworkPortInventory> {
    return structuredClone(this.inventory);
  }

  async readChange(): Promise<NetworkChangeSnapshot> {
    return this.snapshot();
  }

  async readUplinks(): Promise<UplinkRuntimeSnapshot> {
    const now = Math.floor(Date.now() / 1000);
    const uplinks = this.inventory.ports
      .filter((port) => port.currentRole === "WAN")
      .flatMap(port => [port.hardwareId, ...Array.from(this.connectionTypes.keys()).filter(
        id => id !== port.hardwareId && physicalPortId(id) === port.hardwareId,
      )].map(stableHardwareId => ({ port, stableHardwareId })))
      .map(({ port, stableHardwareId }, index) => ({
        stableHardwareId,
        kernelName: port.kernelName,
        interfaceName: index === 0 ? "wan" : `ely_w${String(index + 1).padStart(3, "0")}`,
        connection: this.connectionTypes.get(stableHardwareId) ?? "dhcp",
        state: "online" as const,
        reason: "none" as const,
        physicalLink: "connected" as const,
        health: "online" as const,
        ipv4Address: `192.0.2.${index + 2}`,
        uptimeSeconds: 3_600,
        canReconnect: true,
        automaticReconnect: {
          enabled: true,
          state: "notNeeded" as const,
          attempts: this.reconnectAttempts.get(stableHardwareId) ?? 0,
          nextAttemptAt: null,
        },
      }));
    return { schemaVersion: 1, source: "simulation", observedAtEpochSeconds: now, uplinks, policy: structuredClone(this.policy) };
  }

  async readHomeNetwork(): Promise<HomeNetworkSnapshot> {
    return structuredClone(this.homeNetwork);
  }

  async readNetworkAccess(): Promise<NetworkAccessSnapshot> {
    return structuredClone(this.networkAccess);
  }

  async applyRoles(roles: NetworkRoleAssignment[], profile?: UplinkConnectionProfile): Promise<NetworkChangeSnapshot> {
    if (roles.length !== this.inventory.ports.length
      || roles.filter((role) => role.role === "WAN").length !== 1
      || (profile && !roles.some((role) => role.role === "WAN" && role.stableHardwareId === profile.stableHardwareId))) {
      throw new Error(t('单线路设置必须完整覆盖端口并保留一个外网端口', 'Assign every port and keep one WAN port'));
    }
    return this.applySimulation(roles, profile ? [profile] : []);
  }

  async applyConnection(profile: UplinkConnectionProfile): Promise<NetworkChangeSnapshot> {
    return this.applyRoles(this.inventory.ports.map((port) => ({ stableHardwareId: port.hardwareId, role: port.currentRole })), profile);
  }

  async applyUplinks(
    roles: NetworkRoleAssignment[],
    policy: MultiUplinkPolicy,
    connections: UplinkConnectionProfile[],
  ): Promise<NetworkChangeSnapshot> {
    const wanIds = roles.filter((role) => role.role === "WAN")
      .map((role) => role.stableHardwareId);
    const ids = new Set(connections.map(profile => profile.stableHardwareId));
    if (roles.length !== this.inventory.ports.length || !roles.some(role => role.role === "LAN")
      || connections.length !== ids.size || !isMultiUplinkPolicy(policy, ids)
      || !wanIds.every(id => ids.has(id))
      || connections.some(profile => !wanIds.includes(physicalPortId(profile.stableHardwareId)))) {
      throw new Error(t('多线路设置必须完整覆盖端口和每条外网的连接方式', 'Assign every port and configure each WAN connection'));
    }
    return this.applySimulation(roles, connections, policy);
  }

  async applyHomeNetwork(settings: HomeNetworkSettings): Promise<NetworkChangeSnapshot> {
    this.previousHomeNetwork = structuredClone(this.homeNetwork);
    this.homeNetwork = { schemaVersion: 1, source: "simulation", settings: structuredClone(settings) };
    return this.startSimulationChange();
  }

  async applyNetworkAccess(settings: NetworkAccessSettings): Promise<NetworkChangeSnapshot> {
    this.previousNetworkAccess = structuredClone(this.networkAccess);
    this.previousHomeNetwork = null;
    this.networkAccess = {
      schemaVersion: 1,
      source: "simulation",
      firewallProtection: "standard",
      routes: structuredClone(settings.routes),
      portForwards: structuredClone(settings.portForwards),
      dynamicDns: settings.dynamicDns.map(({ secret, ...profile }) => ({
        ...structuredClone(profile),
        secretConfigured: secret.mode === "replace" || this.networkAccess.dynamicDns
          .some((value) => value.id === profile.id && value.secretConfigured),
      })),
      vpn: settings.vpn.map(({ privateKey, peerPresharedKey, ...profile }) => ({
        ...structuredClone(profile),
        privateKeyConfigured: privateKey.mode === "replace" || this.networkAccess.vpn
          .some((value) => value.id === profile.id && value.privateKeyConfigured),
        presharedKeyConfigured: peerPresharedKey?.mode === "replace" || this.networkAccess.vpn
          .some((value) => value.id === profile.id && value.presharedKeyConfigured),
      })),
    };
    return this.startSimulationChange();
  }

  private applySimulation(roles: NetworkRoleAssignment[], profiles: UplinkConnectionProfile[], policy: MultiUplinkPolicy | null = null): NetworkChangeSnapshot {
    const types = new Map<string, UplinkRuntimeSnapshot["uplinks"][number]["connection"]>();
    for (const { stableHardwareId: id, connection } of profiles) {
      types.set(id, connection.type === "existingInterface" ? this.connectionTypes.get(id) ?? "dhcp"
        : connection.type === "reusePppoe" ? "pppoe" : connection.type);
    }
    if (!profiles.length) {
      const id = roles.find(role => role.role === "WAN")!.stableHardwareId;
      types.set(id, this.connectionTypes.get(id) ?? "dhcp");
    }
    for (const [id, type] of types) {
      const parent = physicalPortId(id);
      if (id !== parent && (type !== "pppoe" || types.get(parent) !== "pppoe")) {
        throw new Error(t("单线多拨需要宽带拨号。", "Additional sessions require PPPoE."));
      }
    }
    const snapshot = this.startSimulationChange();
    this.previousHomeNetwork = null;
    this.previousInventory = structuredClone(this.inventory);
    this.previousConnectionTypes = this.connectionTypes;
    this.previousPolicy = this.policy;
    this.connectionTypes = types;
    this.policy = structuredClone(policy);
    this.inventory.ports = this.inventory.ports.map((port) => ({
      ...port,
      currentRole: roles.find((role) => role.stableHardwareId === port.hardwareId)?.role
        ?? port.currentRole,
    }));
    return snapshot;
  }

  private startSimulationChange(): NetworkChangeSnapshot {
    const id = `simulation-${Date.now()}`;
    this.change = {
      transactionId: id,
      state: "saved",
      secondsRemaining: 0,
      canUndo: false,
      automaticSaveAt: null,
    };
    return this.snapshot();
  }

  async undo(transactionId: string): Promise<NetworkChangeSnapshot> {
    if (this.change?.transactionId !== transactionId || !this.change.canUndo) {
      throw new Error(t('这次网络更改已经不能撤销', 'This change can no longer be undone'));
    }
    if (this.previousInventory) this.inventory = this.previousInventory;
    this.previousInventory = null;
    if (this.previousHomeNetwork) this.homeNetwork = this.previousHomeNetwork;
    if (this.previousNetworkAccess) this.networkAccess = this.previousNetworkAccess;
    if (this.previousConnectionTypes) {
      this.connectionTypes = this.previousConnectionTypes;
      this.policy = this.previousPolicy;
    }
    this.previousConnectionTypes = null;
    this.previousHomeNetwork = null;
    this.previousNetworkAccess = null;
    this.change = { ...this.change, state: "reverted", secondsRemaining: 0, canUndo: false };
    return this.snapshot();
  }

  async complete(transactionId: string): Promise<NetworkChangeSnapshot> {
    if (this.change?.transactionId !== transactionId) throw new Error(t('网络更改已经发生变化', 'Network settings have changed'));
    this.change = { ...this.change, state: "saved", secondsRemaining: 0, canUndo: false };
    this.previousInventory = null;
    this.previousConnectionTypes = null;
    return this.snapshot();
  }

  async reconnectUplink(stableHardwareId: string): Promise<UplinkRuntimeSnapshot> {
    if (!this.inventory.ports.some(
      (port) => port.hardwareId === physicalPortId(stableHardwareId) && port.currentRole === "WAN",
    )) {
      throw new Error(t('只能重新连接当前外网线路', 'Only the current WAN connection can reconnect'));
    }
    this.reconnectAttempts.set(
      stableHardwareId,
      (this.reconnectAttempts.get(stableHardwareId) ?? 0) + 1,
    );
    return this.readUplinks();
  }

  private snapshot(): NetworkChangeSnapshot {
    if (this.change?.state === "stabilizing" && this.change.automaticSaveAt !== null) {
      this.change.secondsRemaining = Math.max(
        0,
        this.change.automaticSaveAt - Math.floor(Date.now() / 1000),
      );
    }
    return { schemaVersion: 1, source: "simulation", change: structuredClone(this.change) };
  }
}

export class DevelopmentFallbackNetworkGateway implements NetworkGateway {
  private readonly simulation = new DevelopmentNetworkGateway();
  private useSimulation = false;

  constructor(private readonly remote: NetworkGateway) {}

  readInventory(): Promise<NetworkPortInventory> {
    return this.fallback(() => this.remote.readInventory(), () => this.simulation.readInventory());
  }

  readChange(): Promise<NetworkChangeSnapshot> {
    return this.fallback(() => this.remote.readChange(), () => this.simulation.readChange());
  }

  readUplinks(): Promise<UplinkRuntimeSnapshot> {
    return this.fallback(() => this.remote.readUplinks(), () => this.simulation.readUplinks());
  }

  readHomeNetwork(): Promise<HomeNetworkSnapshot> {
    return this.fallback(
      () => this.remote.readHomeNetwork(),
      () => this.simulation.readHomeNetwork(),
    );
  }

  readNetworkAccess(): Promise<NetworkAccessSnapshot> {
    return this.fallback(
      () => this.remote.readNetworkAccess(),
      () => this.simulation.readNetworkAccess(),
    );
  }

  applyRoles(roles: NetworkRoleAssignment[], profile?: UplinkConnectionProfile): Promise<NetworkChangeSnapshot> {
    return this.fallback(
      () => this.remote.applyRoles(roles, profile),
      () => this.simulation.applyRoles(roles, profile),
    );
  }

  applyConnection(profile: UplinkConnectionProfile): Promise<NetworkChangeSnapshot> {
    return this.fallback(() => this.remote.applyConnection(profile), () => this.simulation.applyConnection(profile));
  }

  applyUplinks(
    roles: NetworkRoleAssignment[],
    policy: MultiUplinkPolicy,
    connections: UplinkConnectionProfile[],
  ): Promise<NetworkChangeSnapshot> {
    return this.fallback(
      () => this.remote.applyUplinks(roles, policy, connections),
      () => this.simulation.applyUplinks(roles, policy, connections),
    );
  }

  applyHomeNetwork(settings: HomeNetworkSettings): Promise<NetworkChangeSnapshot> {
    return this.fallback(
      () => this.remote.applyHomeNetwork(settings),
      () => this.simulation.applyHomeNetwork(settings),
    );
  }

  applyNetworkAccess(settings: NetworkAccessSettings): Promise<NetworkChangeSnapshot> {
    return this.fallback(
      () => this.remote.applyNetworkAccess(settings),
      () => this.simulation.applyNetworkAccess(settings),
    );
  }

  undo(transactionId: string): Promise<NetworkChangeSnapshot> {
    return this.fallback(
      () => this.remote.undo(transactionId),
      () => this.simulation.undo(transactionId),
    );
  }

  complete(transactionId: string): Promise<NetworkChangeSnapshot> {
    return this.fallback(
      () => this.remote.complete(transactionId),
      () => this.simulation.complete(transactionId),
    );
  }

  reconnectUplink(stableHardwareId: string): Promise<UplinkRuntimeSnapshot> {
    return this.fallback(
      () => this.remote.reconnectUplink(stableHardwareId),
      () => this.simulation.reconnectUplink(stableHardwareId),
    );
  }

  private async fallback<T>(remote: () => Promise<T>, simulation: () => Promise<T>): Promise<T> {
    if (this.useSimulation) return simulation();
    try {
      return await remote();
    } catch (error) {
      if (error instanceof GatewayHttpError && ![404, 502, 503].includes(error.status)) throw error;
      this.useSimulation = true;
      console.warn("network gateway unavailable; using explicit development simulation", error);
      return simulation();
    }
  }
}

export function createNetworkGateway(
  fetcher: GatewayFetcher = defaultFetcher,
  allowDevelopmentFallback = import.meta.env.DEV,
): NetworkGateway {
  const remote = new HttpNetworkGateway(fetcher);
  return import.meta.env.DEV && allowDevelopmentFallback
    ? new DevelopmentFallbackNetworkGateway(remote)
    : remote;
}

export const networkGateway = createNetworkGateway();
// Diagnostics must never report a synthetic result if the router is unreachable.
export const uplinkProbeGateway: UplinkProbeGateway = new HttpNetworkGateway();

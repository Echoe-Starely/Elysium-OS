import {
  isContainerEngineConfiguration, isContainerRuntimeSnapshot,
  type ContainerEngineConfiguration, type ContainerRuntimeSnapshot,
} from "@elysium/os-contracts";
import { GatewayHttpError } from "./authGateway";

export class HttpContainerGateway {
  constructor(
    private readonly fetcher: typeof fetch = (input, init) => fetch(input, init),
    private readonly endpoint = "/api/v1/containers/status",
    private readonly engineEndpoint = "/api/v1/containers/engine",
  ) {}
  async readStatus(): Promise<ContainerRuntimeSnapshot> {
    const response = await this.fetcher(this.endpoint, {
      method: "GET", credentials: "same-origin", cache: "no-store",
      headers: { Accept: "application/json" }, signal: AbortSignal.timeout(3_500),
    });
    const payload: unknown = await response.json();
    if (!response.ok) throw new GatewayHttpError("容器服务状态暂时无法读取", response.status, null);
    if (!isContainerRuntimeSnapshot(payload)) throw new Error("容器状态格式不兼容");
    return payload;
  }

  async setEnabled(enabled: boolean, csrfToken: string): Promise<ContainerEngineConfiguration> {
    const response = await this.fetcher(this.engineEndpoint, {
      method: "PUT", credentials: "same-origin", cache: "no-store",
      headers: { Accept: "application/json", "Content-Type": "application/json", "X-Elysium-CSRF": csrfToken },
      body: JSON.stringify({ enabled }), signal: AbortSignal.timeout(25_000),
    });
    const payload: unknown = await response.json();
    if (!response.ok) throw new GatewayHttpError("无法更改容器引擎状态", response.status, null);
    if (!isContainerEngineConfiguration(payload) || payload.enabled !== enabled) {
      throw new Error("容器引擎返回的配置与请求不一致");
    }
    return payload;
  }
}

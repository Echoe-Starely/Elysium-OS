import { t } from "./language";
import { isAuthSession, type AuthSession } from "@elysium/os-contracts";

export class GatewayHttpError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code: string | null,
  ) {
    super(message);
  }
}

export interface AuthGateway {
  readSetup(): Promise<boolean>;
  setInitialPassword(password: string, confirmation: string): Promise<void>;
  readSession(): Promise<AuthSession>;
  login(username: string, password: string): Promise<AuthSession>;
  changeLogin(change: LoginChange): Promise<AuthSession>;
  logout(): Promise<AuthSession>;
  csrfToken(): string | null;
}

export interface LoginChange {
  currentPassword: string;
  username?: string;
  newPassword?: string;
}

type GatewayFetcher = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
const defaultFetcher: GatewayFetcher = (input, init) => fetch(input, init);

export class HttpAuthGateway implements AuthGateway {
  private session: AuthSession | null = null;

  constructor(private readonly fetcher: GatewayFetcher = defaultFetcher) {}

  async readSetup(): Promise<boolean> {
    try {
      const status = await this.request("/api/v1/auth/setup", { method: "GET" });
      if (typeof status.setupRequired !== "boolean") throw new Error(t('无法读取登录密码设置状态', 'Could not read setup status'));
      return status.setupRequired;
    } catch (error) {
      if (error instanceof GatewayHttpError && error.status === 404) return false;
      throw error;
    }
  }

  async setInitialPassword(password: string, confirmation: string): Promise<void> {
    await this.request("/api/v1/auth/setup", jsonRequest({ password, confirmation }));
  }

  async readSession(): Promise<AuthSession> {
    return this.requestSession("/api/v1/auth/session", { method: "GET" });
  }

  async login(username: string, password: string): Promise<AuthSession> {
    return this.requestSession("/api/v1/auth/login", jsonRequest({ username, password }));
  }

  async logout(): Promise<AuthSession> {
    return this.writeSession("/api/v1/auth/logout", {});
  }

  async changeLogin(change: LoginChange): Promise<AuthSession> {
    return this.writeSession("/api/v1/auth/credentials", change);
  }

  private writeSession(endpoint: string, body: unknown): Promise<AuthSession> {
    const csrf = this.csrfToken();
    if (!csrf) throw new GatewayHttpError(t('登录状态已经失效', 'Session expired'), 401, "authentication_required");
    return this.requestSession(endpoint, {
      ...jsonRequest(body),
      headers: { "Content-Type": "application/json", "X-Elysium-CSRF": csrf },
    });
  }

  csrfToken(): string | null {
    return this.session?.csrfToken ?? null;
  }

  private async requestSession(endpoint: string, init: RequestInit): Promise<AuthSession> {
    const payload = await this.request(endpoint, init);
    if (!isAuthSession(payload)) throw new Error(t('登录服务返回了不兼容的数据', 'Incompatible sign-in response'));
    this.session = payload;
    return payload;
  }

  private async request(endpoint: string, init: RequestInit): Promise<Record<string, unknown>> {
    const response = await this.fetcher(endpoint, {
      ...init,
      credentials: "same-origin",
      headers: { Accept: "application/json", ...init.headers },
      signal: AbortSignal.timeout(3_500),
    });
    const payload = await readPayload(response);
    if (!response.ok) {
      throw new GatewayHttpError(
        authErrorMessage(
          typeof payload.error === "string" ? payload.error : null,
          response.status,
        ),
        response.status,
        typeof payload.error === "string" ? payload.error : null,
      );
    }
    return payload;
  }
}

class DevelopmentAuthGateway {
  private session: AuthSession = {
    schemaVersion: 1,
    enabled: true,
    authenticated: true,
    username: '开发预览',
    capabilities: ["system.read", "network.read", "network.write"],
    csrfToken: "development-csrf",
    expiresAt: null,
  };

  async readSession(): Promise<AuthSession> {
    return structuredClone(this.session);
  }

  async login(_username: string, _password: string): Promise<AuthSession> {
    this.session = {
      schemaVersion: 1,
      enabled: true,
      authenticated: true,
      username: '开发预览',
      capabilities: ["system.read", "network.read", "network.write"],
      csrfToken: "development-csrf",
      expiresAt: null,
    };
    return structuredClone(this.session);
  }

  async logout(): Promise<AuthSession> {
    this.session = {
      schemaVersion: 1,
      enabled: true,
      authenticated: false,
      username: null,
      capabilities: [],
      csrfToken: null,
      expiresAt: null,
    };
    return structuredClone(this.session);
  }

  csrfToken(): string | null {
    return this.session.csrfToken;
  }
}

class DevelopmentFallbackAuthGateway implements AuthGateway {
  private readonly simulation = new DevelopmentAuthGateway();
  private useSimulation = false;

  constructor(private readonly remote: AuthGateway) {}

  async readSetup(): Promise<boolean> {
    try {
      return await this.remote.readSetup();
    } catch (error) {
      if (error instanceof GatewayHttpError && ![404, 502, 503].includes(error.status)) throw error;
      return false;
    }
  }

  setInitialPassword(password: string, confirmation: string): Promise<void> {
    return this.remote.setInitialPassword(password, confirmation);
  }

  async readSession(): Promise<AuthSession> {
    if (this.useSimulation) return this.simulation.readSession();
    try {
      const session = await this.remote.readSession();
      if (!session.enabled) {
        this.useSimulation = true;
        return this.simulation.readSession();
      }
      return session;
    } catch (error) {
      if (error instanceof GatewayHttpError && ![404, 502, 503].includes(error.status)) throw error;
      this.useSimulation = true;
      console.warn("authentication unavailable; using explicit development session", error);
      return this.simulation.readSession();
    }
  }

  login(username: string, password: string): Promise<AuthSession> {
    return this.useSimulation
      ? this.simulation.login(username, password)
      : this.remote.login(username, password);
  }

  logout(): Promise<AuthSession> {
    return this.useSimulation ? this.simulation.logout() : this.remote.logout();
  }

  async changeLogin(change: LoginChange): Promise<AuthSession> {
    if (this.useSimulation) throw new Error(t('当前预览未连接登录服务', 'Preview is not connected to the sign-in service'));
    return this.remote.changeLogin(change);
  }

  csrfToken(): string | null {
    return this.useSimulation ? this.simulation.csrfToken() : this.remote.csrfToken();
  }
}

function jsonRequest(body: unknown): RequestInit {
  return {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  };
}

async function readPayload(response: Response): Promise<Record<string, unknown>> {
  try {
    const value: unknown = await response.json();
    return typeof value === "object" && value !== null ? value as Record<string, unknown> : {};
  } catch {
    return {};
  }
}

function authErrorMessage(code: string | null, status: number): string {
  switch (code) {
    case "invalid_credentials": return t('用户名或密码不正确', 'Incorrect username or password');
    case "invalid_current_password": return t('当前密码不正确', 'Incorrect current password');
    case "invalid_password": return t('密码至少需要 6 个字符，且不能包含换行', 'Use at least 6 characters without line breaks');
    case "invalid_login_change": return t('请检查用户名和当前密码', 'Check your username and current password');
    case "setup_already_complete": return t('登录密码已设置，请登录', 'Already set up. Please sign in');
    case "login_temporarily_blocked": return t('登录尝试过多，请稍后再试', 'Too many attempts. Try again later');
    case "authentication_required": return t('登录状态已失效，请重新登录', 'Session expired. Sign in again');
    case "capability_required": return t('当前账号没有执行此操作的权限', 'This account lacks permission');
    case "csrf_rejected":
    case "origin_rejected": return t('请求校验失败，请刷新页面后重试', 'Request rejected. Refresh the page and retry');
    case "authentication_unavailable": return t('本机登录服务暂时不可用', 'Sign-in unavailable');
    default: return t(`登录服务返回 HTTP ${status}`, `Sign-in service returned HTTP ${status}`);
  }
}

export function createAuthGateway(
  fetcher: GatewayFetcher = defaultFetcher,
  allowDevelopmentFallback = import.meta.env.DEV,
): AuthGateway {
  const remote = new HttpAuthGateway(fetcher);
  return import.meta.env.DEV && allowDevelopmentFallback ? new DevelopmentFallbackAuthGateway(remote) : remote;
}

export const authGateway = createAuthGateway();

export const xSessionLabels = {
  authorized: "已登录", signed_out: "未登录", unknown: "登录待确认", unavailable: "账号服务暂不可用",
};

export type XSession =
  { status: "authorized"; account: string; reading?: boolean } |
  { status: Exclude<keyof typeof xSessionLabels, "authorized">; account?: never };

export function isXSession(value: unknown): value is XSession {
  if (!value || typeof value !== "object") return false;
  const data = value as Record<string, unknown>;
  return typeof data.status === "string" && Object.hasOwn(xSessionLabels, data.status) &&
    (data.status === "authorized"
      ? typeof data.account === "string" && /^[a-z0-9_]{1,15}$/.test(data.account) &&
        (data.reading === undefined || typeof data.reading === "boolean")
      : data.account === undefined);
}

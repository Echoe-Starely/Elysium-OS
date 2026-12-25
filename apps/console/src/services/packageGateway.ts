import { isPackageInventory, isPackageIntent, isPackagePreflight, type PackageInventory, type PackageIntent, type PackagePreflight } from "@elysium/os-contracts";
import { authGateway, GatewayHttpError } from "./authGateway";
import { isPackageRecoveryStatus, isPackageReleaseStatus, isPackageTaskStatus, type PackageRecoveryStatus, type PackageReleaseStatus, type PackageTaskStatus } from "@elysium/os-contracts";
import { isPackageOperationHistory, type PackageOperationHistory } from "@elysium/os-contracts";
import { isPackagePlanId, isPackagePlanReviewRequest, isPackagePlanReview, type PackagePlanReviewRequest, type PackagePlanReview } from "@elysium/os-contracts";
import { isPackagePreviewPlan, isPackagePreviewSnapshot, isPackagePreviewTask, type PackagePreviewPlan, type PackagePreviewSnapshot, type PackagePreviewTask } from "@elysium/os-contracts";
import { isPackageTaskAccepted, isPackageTaskSubmissionRequest, type PackageTaskAccepted, type PackageTaskSubmissionRequest } from "@elysium/os-contracts";
import { isPackageExecutionCapabilities, type PackageExecutionCapabilities } from "@elysium/os-contracts";
import { isNativeApplicationCatalogue, type NativeApplicationCatalogue } from "@elysium/os-contracts";
import { isNativeApplicationId, isNativeApplicationReviewRequest, isNativeApplicationReview, type NativeApplicationReviewRequest, type NativeApplicationReview } from "@elysium/os-contracts";
import { isNativeApplicationRuntime, type NativeApplicationRuntime } from "@elysium/os-contracts";
import { isPackageTaskList, type PackageTaskList } from "@elysium/os-contracts";

type PackageFetcher = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export class PackageTaskSubmissionError extends GatewayHttpError {
  constructor(readonly taskId: string, status: number, code: string | null, readonly outcome: "rejected" | "unconfirmed") {
    super(outcome === "unconfirmed" ? "提交结果尚未确认，请按原任务编号查询。" : "升级任务未接纳，请核对当前状态。", status, code);
  }
}

export class HttpPackageGateway {
  constructor(private readonly fetcher: PackageFetcher = (input, init) => fetch(input, init), private readonly csrfTokenProvider: () => string | null = () => authGateway.csrfToken()) {}

  async readTaskList(): Promise<PackageTaskList> {
    const response = await this.fetcher("/api/v1/ecosystem/tasks", {
      method: "GET", credentials: "same-origin", headers: { Accept: "application/json" }, signal: AbortSignal.timeout(5_000),
    });
    if (!response.ok) throw new GatewayHttpError(response.status === 401 ? "登录状态已失效" : "软件包任务列表暂时无法读取。", response.status, null);
    const payload: unknown = await response.json();
    if (!isPackageTaskList(payload)) throw new Error("软件包任务列表格式不兼容。");
    return payload;
  }

  async readNativeApplicationRuntime(id: string): Promise<NativeApplicationRuntime> {
    if (!isNativeApplicationId(id)) throw new Error("原生应用编号无效。");
    const response = await this.fetcher(`/api/v1/ecosystem/native-applications/${id}/runtime`, {
      method: "GET", credentials: "same-origin", headers: { Accept: "application/json" }, signal: AbortSignal.timeout(10_000),
    });
    if (!response.ok) throw new GatewayHttpError(response.status === 401 ? "登录状态已失效" : "应用服务运行状态暂时无法读取。", response.status, null);
    const payload: unknown = await response.json();
    if (!isNativeApplicationRuntime(payload) || payload.application.id !== id) throw new Error("应用服务运行状态格式不兼容。");
    return payload;
  }

  async reviewNativeApplicationUpgrade(id: string, request: NativeApplicationReviewRequest): Promise<NativeApplicationReview> {
    if (!isNativeApplicationId(id) || !isNativeApplicationReviewRequest(request)) throw new Error("原生应用升级核验参数无效。");
    const csrf = this.csrfTokenProvider();
    if (!csrf) throw new GatewayHttpError("登录状态已失效", 401, "authentication_required");
    const response = await this.fetcher(`/api/v1/ecosystem/native-applications/${id}/upgrade-review`, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", Accept: "application/json", "X-Elysium-CSRF": csrf },
      body: JSON.stringify(request), signal: AbortSignal.timeout(25_000),
    });
    if (!response.ok) {
      const error: unknown = await response.json().catch(() => null);
      const code = response.status === 409 && typeof error === "object" && error !== null && "error" in error
        && (error.error === "native_application_changed" || error.error === "package_plan_changed" || error.error === "native_application_not_installed") ? error.error : null;
      throw new GatewayHttpError(response.status === 409 ? "应用或升级计划已变化，请重新核对。" : "原生应用升级暂时无法核验。", response.status, code);
    }
    const payload: unknown = await response.json();
    if (!isNativeApplicationReview(payload) || payload.application.id !== id || (request.expected !== null
      && (payload.applicationRevision !== request.expected.applicationRevision || payload.review.planId !== request.expected.planId))) {
      throw new Error("原生应用升级核验结果不兼容。");
    }
    return payload;
  }

  async readNativeApplications(): Promise<NativeApplicationCatalogue> {
    const response = await this.fetcher("/api/v1/ecosystem/native-applications", {
      method: "GET", credentials: "same-origin", headers: { Accept: "application/json" }, signal: AbortSignal.timeout(5_000),
    });
    if (!response.ok) throw new GatewayHttpError(response.status === 401 ? "登录状态已失效" : "原生应用声明暂时无法读取。", response.status, null);
    const payload: unknown = await response.json();
    if (!isNativeApplicationCatalogue(payload)) throw new Error("原生应用声明格式不兼容。");
    return payload;
  }

  async readExecutionCapabilities(): Promise<PackageExecutionCapabilities> {
    const response = await this.fetcher("/api/v1/ecosystem/capabilities", {
      method: "GET", credentials: "same-origin", headers: { Accept: "application/json" }, signal: AbortSignal.timeout(5_000),
    });
    if (!response.ok) throw new GatewayHttpError(response.status === 401 ? "登录状态已失效" : "应用操作能力暂时无法读取。", response.status, null);
    const payload: unknown = await response.json();
    if (!isPackageExecutionCapabilities(payload)) throw new Error("应用操作能力格式不兼容。");
    return payload;
  }

  async submitTask(request: PackageTaskSubmissionRequest): Promise<PackageTaskAccepted> {
    if (!isPackageTaskSubmissionRequest(request)) throw new Error("升级提交参数无效，请先核对计划。");
    const taskId = request.expectedPlanId;
    const csrf = this.csrfTokenProvider();
    if (!csrf) throw new PackageTaskSubmissionError(taskId, 401, "authentication_required", "rejected");
    let response: Response;
    try {
      response = await this.fetcher("/api/v1/ecosystem/tasks", {
        method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json", Accept: "application/json", "X-Elysium-CSRF": csrf },
        body: JSON.stringify(request), signal: AbortSignal.timeout(25_000),
      });
    } catch {
      throw new PackageTaskSubmissionError(taskId, 0, "package_submission_unconfirmed", "unconfirmed");
    }
    if (response.status !== 202) {
      let code: string | null = null;
      try {
        const error: unknown = await response.json();
        if (typeof error === "object" && error !== null && "error" in error && typeof error.error === "string"
          && error.error.length <= 80 && error.error.trim() === error.error && /^[a-z][a-z0-9_]*$/.test(error.error)) code = error.error;
      } catch { /* An unavailable error body does not establish an execution outcome. */ }
      const rejected = [400, 401, 403, 404, 405, 409, 415].includes(response.status) && code !== "package_task_already_known";
      throw new PackageTaskSubmissionError(taskId, response.status, code, rejected ? "rejected" : "unconfirmed");
    }
    let payload: unknown;
    try { payload = await response.json(); } catch {
      throw new PackageTaskSubmissionError(taskId, 202, "invalid_package_task_receipt", "unconfirmed");
    }
    if (!isPackageTaskAccepted(payload) || payload.taskId !== taskId) {
      throw new PackageTaskSubmissionError(taskId, 202, "invalid_package_task_receipt", "unconfirmed");
    }
    return payload;
  }

  async readPreview(): Promise<PackagePreviewSnapshot> {
    const payload = await this.previewRequest("");
    if (!isPackagePreviewSnapshot(payload)) throw new Error("示例软件包状态格式不兼容。");
    return payload;
  }

  async preflightPreview(intent: PackageIntent): Promise<PackagePreviewPlan> {
    if (!isPackageIntent(intent)) throw new Error("示例软件包操作参数无效。");
    const payload = await this.previewRequest("/preflight", intent);
    if (!isPackagePreviewPlan(payload) || payload.intent.package !== intent.package || payload.intent.action !== intent.action) {
      throw new Error("示例预检结果格式不兼容。");
    }
    return payload;
  }

  async submitPreview(plan: PackagePreviewPlan, simulateFailure: boolean): Promise<PackagePreviewTask> {
    if (!isPackagePreviewPlan(plan) || plan.blocker !== null) throw new Error("请先通过预检。");
    const payload = await this.previewRequest("/tasks", { intent: plan.intent, planId: plan.planId, simulateFailure });
    if (!isPackagePreviewTask(payload) || payload.action !== plan.intent.action || payload.state !== "queued"
      || payload.fromVersion !== plan.fromVersion || payload.toVersion !== plan.toVersion) {
      throw new Error("无法确认任务是否接纳，请刷新模拟任务。");
    }
    return payload;
  }

  private async previewRequest(suffix: string, body?: object): Promise<unknown> {
    const csrf = body ? this.csrfTokenProvider() : null;
    if (body && !csrf) throw new GatewayHttpError("登录状态已失效", 401, "authentication_required");
    const response = await this.fetcher(`/api/v1/ecosystem/preview${suffix}`, {
      method: body ? "POST" : "GET", credentials: "same-origin",
      headers: { Accept: "application/json", ...(csrf && { "Content-Type": "application/json", "X-Elysium-CSRF": csrf }) },
      ...(body && { body: JSON.stringify(body) }), signal: AbortSignal.timeout(5_000),
    });
    const payload: unknown = await response.json().catch(() => null);
    if (!response.ok) {
      const message = response.status === 409 ? "示例软件包状态已变化，请重新预检。"
        : response.status === 403 ? "当前账号无法执行这项模拟操作。" : "示例软件包服务暂时不可用。";
      throw new GatewayHttpError(message, response.status, null);
    }
    return payload;
  }

  async reviewPlan(request: PackagePlanReviewRequest): Promise<PackagePlanReview> {
    if (!isPackagePlanReviewRequest(request)) throw new Error("软件包计划参数无效。");
    const csrf = this.csrfTokenProvider();
    if (!csrf) throw new GatewayHttpError("登录状态已失效", 401, "authentication_required");
    const response = await this.fetcher("/api/v1/ecosystem/plan-review", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", Accept: "application/json", "X-Elysium-CSRF": csrf },
      body: JSON.stringify(request), signal: AbortSignal.timeout(25_000),
    });
    if (!response.ok) {
      // A stale comparison must never become a replacement plan or automatic retry.
      const code = response.status === 409 ? "package_plan_changed" : null;
      throw new GatewayHttpError(response.status === 409 ? "软件包计划已变化，请重新查看影响。" : "软件包计划暂时无法核验。", response.status, code);
    }
    const payload: unknown = await response.json();
    if (!isPackagePlanReview(payload) || payload.preflight.intent.action !== request.intent.action
      || payload.preflight.intent.package !== request.intent.package
      || (request.expectedPlanId !== null && payload.planId !== request.expectedPlanId)) throw new Error("软件包计划核验结果不兼容。");
    return payload;
  }

  async readOperationHistory(): Promise<PackageOperationHistory> {
    const response = await this.fetcher("/api/v1/ecosystem/transactions", {
      method: "GET", credentials: "same-origin", headers: { Accept: "application/json" }, signal: AbortSignal.timeout(5_000),
    });
    if (!response.ok) throw new GatewayHttpError(response.status === 401 ? "登录状态已失效" : "应用操作记录暂时无法读取。", response.status, null);
    const payload: unknown = await response.json();
    if (!isPackageOperationHistory(payload)) throw new Error("应用操作记录格式不兼容。");
    return payload;
  }

  async readTaskStatus(taskId: string): Promise<PackageTaskStatus> {
    if (!isPackagePlanId(taskId) || taskId.length !== 67) throw new Error("软件包任务编号无效。");
    const response = await this.fetcher(`/api/v1/ecosystem/tasks/${taskId}`, {
      method: "GET", credentials: "same-origin", headers: { Accept: "application/json" }, signal: AbortSignal.timeout(5_000),
    });
    if (!response.ok) {
      const message = response.status === 401 ? "登录状态已失效"
        : response.status === 404 ? "找不到此软件包任务。" : "软件包任务状态暂时无法读取。";
      throw new GatewayHttpError(message, response.status, null);
    }
    const payload: unknown = await response.json();
    if (!isPackageTaskStatus(payload) || payload.taskId !== taskId) throw new Error("软件包任务状态格式不兼容。");
    return payload;
  }

  async readRecoveryStatus(): Promise<PackageRecoveryStatus> {
    const response = await this.fetcher("/api/v1/ecosystem/recovery", {
      method: "GET", credentials: "same-origin", headers: { Accept: "application/json" }, signal: AbortSignal.timeout(5_000),
    });
    if (!response.ok) throw new GatewayHttpError(response.status === 401 ? "登录状态已失效" : "软件包恢复状态暂时无法读取。", response.status, null);
    const payload: unknown = await response.json();
    if (!isPackageRecoveryStatus(payload)) throw new Error("软件包恢复状态格式不兼容。");
    return payload;
  }

  async readReleaseStatus(): Promise<PackageReleaseStatus> {
    const response = await this.fetcher("/api/v1/ecosystem/release", {
      method: "GET", credentials: "same-origin", headers: { Accept: "application/json" }, signal: AbortSignal.timeout(5_000),
    });
    if (!response.ok) throw new GatewayHttpError(response.status === 401 ? "登录状态已失效" : "服务版本状态暂时无法读取。", response.status, null);
    const payload: unknown = await response.json();
    if (!isPackageReleaseStatus(payload)) throw new Error("服务版本状态格式不兼容。");
    return payload;
  }

  async preflight(intent: PackageIntent): Promise<PackagePreflight> {
    if (!isPackageIntent(intent)) throw new Error("软件包操作参数无效。");
    const csrf = this.csrfTokenProvider();
    if (!csrf) throw new GatewayHttpError("登录状态已失效", 401, "authentication_required");
    const response = await this.fetcher("/api/v1/ecosystem/preflight", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", Accept: "application/json", "X-Elysium-CSRF": csrf },
      body: JSON.stringify(intent), signal: AbortSignal.timeout(25_000),
    });
    if (!response.ok) throw new GatewayHttpError("软件包预检暂时无法完成。", response.status, null);
    const payload: unknown = await response.json();
    if (!isPackagePreflight(payload) || payload.intent.action !== intent.action || payload.intent.package !== intent.package) throw new Error("软件包预检结果不兼容。");
    return payload;
  }

  async readInventory(): Promise<PackageInventory> {
    const response = await this.fetcher("/api/v1/ecosystem/packages", {
      method: "GET",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(5_000),
    });
    if (!response.ok) {
      // No implicit fixture fallback: an unavailable database is not an empty inventory.
      throw new GatewayHttpError(
        response.status === 401 ? "登录状态已失效" : "软件包清单暂时无法读取，请稍后刷新。",
        response.status,
        null,
      );
    }
    const payload: unknown = await response.json();
    if (!isPackageInventory(payload)) throw new Error("软件包清单格式不兼容，请检查系统服务版本。");
    return payload;
  }
}

export const packageGateway = new HttpPackageGateway();

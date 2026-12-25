export interface PackageExecutionCapabilities {
  schemaVersion: 1;
  source: "openwrt" | "mock";
  submissionEnabled: boolean;
  supportedIntents: { action: "upgrade"; package: "rpcd" }[];
  requiresCapability: "package.write";
  requiresReviewedPlan: true;
}

export function isPackageExecutionCapabilities(value: unknown): value is PackageExecutionCapabilities {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const row = value as Record<string, unknown>;
  const keys = ["schemaVersion", "source", "submissionEnabled", "supportedIntents", "requiresCapability", "requiresReviewedPlan"];
  if (Object.keys(row).length !== keys.length || Object.keys(row).some((key) => !keys.includes(key))
    || row.schemaVersion !== 1 || (row.source !== "openwrt" && row.source !== "mock") || typeof row.submissionEnabled !== "boolean"
    || row.requiresCapability !== "package.write" || row.requiresReviewedPlan !== true || !Array.isArray(row.supportedIntents)) return false;
  if (!row.submissionEnabled) return row.supportedIntents.length === 0;
  const [intent] = row.supportedIntents;
  return row.source === "openwrt" && row.supportedIntents.length === 1 && typeof intent === "object" && intent !== null && !Array.isArray(intent)
    && Object.keys(intent).length === 2 && Object.keys(intent).every((key) => key === "action" || key === "package")
    && intent.action === "upgrade" && intent.package === "rpcd";
}

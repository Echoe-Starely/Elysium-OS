export interface PartitionSizes {
  systemBytes: number;
  applicationsBytes: number;
  unallocatedBytes: number;
}

interface DiskDraft {
  original: PartitionSizes & { diskId: string; geometry: string };
  target: PartitionSizes;
  rejectedPlanId: string;
}

const storageKey = (guid: string) => `elysium.storage.partition-draft.v1.${guid}`;
const validSizes = (item: PartitionSizes | undefined) => !!item
  && [item.systemBytes, item.applicationsBytes, item.unallocatedBytes].every(value => Number.isSafeInteger(value) && value >= 0)
  && item.systemBytes > 0 && item.applicationsBytes > 0;
const total = (item: PartitionSizes) => item.systemBytes + item.applicationsBytes + item.unallocatedBytes;

export function readPartitionDraft(guid: string): DiskDraft | undefined {
  try {
    const saved = sessionStorage.getItem(storageKey(guid));
    if (!saved) return;
    const draft = JSON.parse(saved) as DiskDraft;
    if (validSizes(draft.original) && validSizes(draft.target)
      && typeof draft.original.diskId === "string" && typeof draft.original.geometry === "string"
      && total(draft.original) === total(draft.target)
      && typeof draft.rejectedPlanId === "string" && /^(?:[a-f0-9]{64})?$/.test(draft.rejectedPlanId)) return draft;
  } catch { /* A blocked or invalid browser cache leaves the device state authoritative. */ }
}

export function savePartitionDraft(guid: string, draft?: DiskDraft) {
  try {
    if (draft) sessionStorage.setItem(storageKey(guid), JSON.stringify(draft));
    else sessionStorage.removeItem(storageKey(guid));
  } catch { /* The in-memory editor still works when browser storage is unavailable. */ }
}

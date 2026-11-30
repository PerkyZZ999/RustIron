// W890 (item 129): split from plan-workflow.tsx. The plan draft and its context.
import {
  createContext,
  type ReactNode,
  useCallback,
  use,
  useEffect,
  useMemo,
  useState,
} from "react";
import { type AppRuntimeProfile, type CredentialRotateTarget } from "./cli-commands";

export type PlanAction = "config" | "backup" | "probe" | "provision" | "credential" | "app";

export const planActionList: [PlanAction, string, string][] = [
  ["config", "Config activation", "Apply approved settings to a site’s owned include."],
  ["backup", "Backup capture", "Create an encrypted snapshot with retention lock."],
  ["probe", "Recovery probe", "Test restore in an isolated sandbox and emit a receipt."],
  ["provision", "Site provision", "Create an isolated site account, database, and skeleton."],
  [
    "credential",
    "Credential rotation",
    "Rotate a website's MariaDB password locally with zero downtime.",
  ],
  ["app", "Modern app deploy", "Deploy a prebuilt Node.js 22, Bun 1.4, or EmDash 1.6.0 release."],
];

export type PlanDraft = {
  action: PlanAction;
  siteId: string;
  hostname: string;
  phpWorkers: string;
  cacheRecipe: string;
  backupMode: "marker" | "frozen";
  snapshotId: string;
  newSiteId: string;
  newHostname: string;
  quotaMib: string;
  credentialTarget: CredentialRotateTarget;
  appReleaseId: string;
  appRuntime: AppRuntimeProfile;
  appBlueGreen: boolean;
  appMigrating: boolean;
  reason: string;
};

const STORAGE_KEY = "ri-plan-draft-v1";

const defaultDraft: PlanDraft = {
  action: "config",
  siteId: "",
  hostname: "",
  phpWorkers: "4",
  cacheRecipe: "litespeed_cache_793_cache_on_v1",
  backupMode: "marker",
  snapshotId: "",
  newSiteId: "site_new",
  newHostname: "new.example.test",
  quotaMib: "2048",
  credentialTarget: "mariadb_user_password",
  appReleaseId: "rel-20261124-01",
  appRuntime: "node_22_v1",
  appBlueGreen: false,
  appMigrating: false,
  reason: "",
};

function loadDraft(): PlanDraft {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY);
    if (!raw) return defaultDraft;
    const parsed = JSON.parse(raw) as Partial<PlanDraft>;
    return { ...defaultDraft, ...parsed };
  } catch {
    return defaultDraft;
  }
}

type DraftContextValue = {
  draft: PlanDraft;
  patchDraft: (patch: Partial<PlanDraft>) => void;
  resetDraft: () => void;
};

const DraftContext = createContext<DraftContextValue>({
  draft: defaultDraft,
  patchDraft: () => {},
  resetDraft: () => {},
});

export function PlanDraftProvider({ children }: { children: ReactNode }) {
  const [draft, setDraft] = useState<PlanDraft>(loadDraft);

  // W682: persist after the state commits; a state updater must stay pure.
  useEffect(() => {
    try {
      if (draft === defaultDraft) sessionStorage.removeItem(STORAGE_KEY);
      else sessionStorage.setItem(STORAGE_KEY, JSON.stringify(draft));
    } catch {
      // Keep in-memory state if sessionStorage is unavailable.
    }
  }, [draft]);

  const patchDraft = useCallback((patch: Partial<PlanDraft>) => {
    setDraft((prev) => ({ ...prev, ...patch }));
  }, []);
  const resetDraft = useCallback(() => setDraft(defaultDraft), []);
  const value = useMemo(() => ({ draft, patchDraft, resetDraft }), [draft, patchDraft, resetDraft]);

  return <DraftContext.Provider value={value}>{children}</DraftContext.Provider>;
}

/** W684: consumers read the draft through this hook, not the context object. */
export function usePlanDraft(): DraftContextValue {
  return use(DraftContext);
}

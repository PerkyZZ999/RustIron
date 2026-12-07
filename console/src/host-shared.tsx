// Shared host overview/metrics/services helpers kept free of Recharts and lucide-animated.
import { useState } from "react";
import { usageTone } from "@/components/console/calm-motion";
import type { Tone } from "@/components/console/simple";
import { isRealHost, type useData } from "./data";
import { clockSyncText, liveOverviewMetrics, type Machine, type OverviewMetrics } from "./live";

const ranges = ["1 hour", "6 hours", "24 hours", "7 days"] as const;

export function Range({ extra = false }: { extra?: boolean }) {
  const [current, setCurrent] = useState("24 hours");
  const items = extra ? [...ranges, "30 days" as const] : ranges;
  return (
    <div className="seg" role="group" aria-label="Time range">
      {items.map((item) => (
        <button
          key={item}
          type="button"
          aria-pressed={current === item}
          onClick={() => setCurrent(item)}
        >
          {item}
        </button>
      ))}
    </div>
  );
}

const fixtureOverviewMetrics: OverviewMetrics = {
  cpu: { value: "24", unit: "%", detail: "5-min average · 4 vCPU", width: "24%" },
  memory: { value: "56", unit: "%", detail: "4.5 GiB of 8 GiB in use", width: "56%" },
  disk: {
    extra: "/var",
    value: "71",
    unit: "%",
    detail: "113 GiB of 160 GiB · inodes 18%",
    width: "71%",
  },
  uptime: {
    value: "23",
    unit: " days",
    detail: "Booted 1 Oct 2026, 09:12 UTC",
    kernel: "Kernel 6.12.0-55",
  },
};

const unobservedOverviewMetrics: OverviewMetrics = {
  cpu: { value: "—", unit: "", detail: "Not observed in this snapshot", width: "0%" },
  memory: { value: "—", unit: "", detail: "Not observed in this snapshot", width: "0%" },
  disk: {
    extra: "/var",
    value: "—",
    unit: "",
    detail: "Not observed in this snapshot",
    width: "0%",
  },
  uptime: {
    value: "—",
    unit: "",
    detail: "Run rustiron-control --host-status",
    kernel: "Not observed",
  },
};

/**
 * W732 (QA-01): the host status chip. Only a live or sample source may claim a
 * connection; loading and unavailable sources say so.
 */
export function hostSubtitle(
  machine: ReturnType<typeof useData>["machine"],
  source: ReturnType<typeof useData>["source"],
) {
  if (!machine) {
    return isRealHost(source)
      ? "Host status not observed"
      : "Profile almalinux10-ols-lsphp84 · rev 3";
  }
  const os = `${machine.os.name ?? "Unknown OS"} ${machine.os.version ?? ""}`.trim();
  return `${os} · SELinux ${machine.selinux ?? "not checked"} · ${clockSyncText(machine.clock)}`;
}

export function resolveOverviewMetrics(isLive: boolean, machine: Machine | null): OverviewMetrics {
  if (machine) return liveOverviewMetrics(machine);
  return isLive ? unobservedOverviewMetrics : fixtureOverviewMetrics;
}

/** W787 (v0.3 item 58): the plain-language word and tone for a usage percentage. */
export function usageWord(value: string): { percent: number | null; word: string; tone: Tone } {
  const percent = Number.parseFloat(value);
  if (!Number.isFinite(percent)) return { percent: null, word: "Not observed", tone: "unknown" };
  const tone = usageTone(percent);
  const word = tone === "err" ? "High" : tone === "warn" ? "Busy" : "Normal";
  return { percent, word, tone };
}

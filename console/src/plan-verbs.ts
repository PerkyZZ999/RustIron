// What each plan type does, in plain words, by the `verb` in plan.json
// (W825, shared with the agent drafts of W829). An unknown type is High risk.
import type { Risk } from "@/components/console/plan-parts";

/** What each plan type does, by the `verb` in plan.json; unknown types are High. */
const verbs: Record<string, { label: string; risk: Risk; why: string }> = {
  backup_capture: { label: "Back up", risk: "low", why: "It only reads the website." },
  restore_probe: {
    label: "Test a restore",
    risk: "low",
    why: "It restores into a separate place, not over the website.",
  },
  app_lifecycle: {
    label: "Start, stop, or restart an app",
    risk: "medium",
    why: "Visitors of this one app may wait.",
  },
  site_credential_rotate: {
    label: "Change a database password",
    risk: "medium",
    why: "It changes how this one website runs.",
  },
  site_quota: {
    label: "Change storage limits",
    risk: "medium",
    why: "It changes how this one website runs.",
  },
  certificate_issue: {
    label: "Issue or renew HTTPS",
    risk: "medium",
    why: "It changes this website's certificate.",
  },
  site_update: {
    label: "Update WordPress",
    risk: "medium",
    why: "It changes this website's code and database.",
  },
  app_deploy: {
    label: "Deploy an app release",
    risk: "medium",
    why: "It replaces this app's code.",
  },
  site_clone: {
    label: "Copy a website",
    risk: "medium",
    why: "It creates a copy next to the website.",
  },
  site_provision: {
    label: "Create a website",
    risk: "high",
    why: "It creates a new website and its database.",
  },
  app_provision: { label: "Create an app", risk: "high", why: "It creates a new app." },
  site_restore: {
    label: "Restore a website",
    risk: "high",
    why: "It replaces the website with an older copy.",
  },
  site_eject: {
    label: "Stop managing a website",
    risk: "high",
    why: "RustIron gives the website back to you.",
  },
  site_readopt: {
    label: "Manage a website again",
    risk: "high",
    why: "RustIron takes the website back.",
  },
  config_activate: {
    label: "Activate configuration",
    risk: "high",
    why: "It reloads the web server for every website.",
  },
};

export function describeVerb(verb: string) {
  return (
    verbs[verb] ?? {
      label: verb || "Unknown change",
      risk: "high" as Risk,
      why: "RustIron does not know this kind of change.",
    }
  );
}

// W893 (item 132): split from live.test.tsx. The fixture observation the live tests share.
import { type Observation } from "./live";

const pass = { status: "pass" };
export const observation: Observation = {
  schema: "rustiron-lab-observation/1",
  machine: {
    schema: "rustiron-host-status/1",
    observed_at: 1793046400,
    os: { name: "AlmaLinux", version: "10.2", kernel: "6.12.0-211.7.3.el10_2.x86_64" },
    uptime_seconds: 172800,
    cpu: { count: 4, load: [0.2, 1.0, 0.5] },
    memory: { total_bytes: 8 * 1073741824, available_bytes: 6 * 1073741824 },
    disk: { path: "/", total_bytes: 40 * 1073741824, available_bytes: 30 * 1073741824 },
    selinux: "enforcing",
    samples: [
      { t: 1793046325, cpu: 10, mem: 20, disk: 20 },
      { t: 1793046340, cpu: 15, mem: 22, disk: 22 },
      { t: 1793046355, cpu: 20, mem: 24, disk: 24 },
      { t: 1793046400, cpu: 25, mem: 25, disk: 25 },
    ],
    services: [
      {
        unit: "lshttpd.service",
        label: "OpenLiteSpeed web server",
        active: "active",
        sub: "running",
        since: 1793000000,
      },
      {
        unit: "rustiron-s02-lab-executor.service",
        label: "Rustiron executor (lab)",
        active: "active",
        sub: "running",
        since: 1793040000,
      },
    ],
  },
  host: {
    host_id: "rustiron_alma10_lab",
    host_epoch: "epoch_test",
    issuer: "lab_agent",
    signer_policy_epoch: "policy_3",
    ols_listener: "192.168.122.186:8090",
    backup_destination: "lab_pc_store",
    backup_retention_days: 30,
  },
  journal_last_time: 1793046321,
  sites: [
    {
      site_id: "blog13",
      hostname: "blog13.example.test",
      operation_id: "prov_blog13",
      state: "succeeded",
      steps_done: 8,
      steps_recorded: 8,
      http_status: 200,
      ejected: false,
    },
    {
      site_id: "blog7",
      hostname: "blog7.example.test",
      operation_id: "prov_blog7",
      state: "quarantined",
      steps_done: 0,
      steps_recorded: 1,
      failed_step: "account",
      host_account: "absent",
      host_directory: "absent",
      ejected: false,
    },
  ],
  operations: [
    {
      operation_id: "op_ej1",
      kind: "site_eject",
      resource_id: "ols_lab_listener",
      site_id: "blog9",
      state: "failed_compensated",
      effect_attempted: true,
    },
  ],
  captures: [
    {
      operation_id: "op_cap1",
      site_id: "blog13",
      state: "succeeded",
      snapshot_id: "05810d1450fd4377bea966dbc1c159609a191bd943abe952c3b39867880876a2",
      started_at: 1793046319,
      finished_at: 1793046321,
      fields: {
        artifacts_complete: { status: "unknown", observed_at: 1793046321, evidence_refs: [] },
        repository_integrity_checked: {
          status: "pass",
          observed_at: 1793046321,
          evidence_refs: [],
        },
        decryption_tested: { status: "not_run", observed_at: 1793046321, evidence_refs: [] },
        application_consistency_assessed: {
          status: "unknown",
          observed_at: 1793046321,
          evidence_refs: [],
        },
        restored_in_isolation: { status: "not_run", observed_at: 1793046321, evidence_refs: [] },
        health_checks_passed: { status: "not_run", observed_at: 1793046321, evidence_refs: [] },
        independent_copy_confirmed: {
          status: "unknown",
          observed_at: 1793046321,
          evidence_refs: [],
        },
      },
    },
    {
      operation_id: "op_cap2",
      site_id: "blog13",
      state: "running",
      snapshot_id: null,
      started_at: 1793046400,
      finished_at: null,
    },
  ],
  probes: [
    {
      operation_id: "op_pr1",
      site_id: "blog13",
      snapshot_id: "05810d1450fd4377bea966dbc1c159609a191bd943abe952c3b39867880876a2",
      state: "passed",
      started_at: 1793046330,
      finished_at: 1793046390,
      fields: {
        artifacts_complete: pass,
        repository_integrity_checked: pass,
        decryption_tested: pass,
        application_consistency_assessed: pass,
        restored_in_isolation: pass,
        health_checks_passed: pass,
        independent_copy_confirmed: {
          status: "fail",
          scope: "local-PC lab destination, not an independent off-host copy",
        },
      },
    },
    {
      operation_id: "op_pr2",
      site_id: "blog13",
      snapshot_id: "05810d1450fd4377bea966dbc1c159609a191bd943abe952c3b39867880876a2",
      state: "failed",
      started_at: 1793046395,
      finished_at: 1793046399,
      fields: null,
    },
  ],
};

export function only<T>(rows: T[], index: number): T {
  const row = rows[index];
  if (row === undefined) throw new Error(`missing row ${index}`);
  return row;
}

/** The fixture observation's machine block, which these tests require. */
export function fixtureMachine() {
  if (!observation.machine) throw new Error("fixture observation has no machine block");
  return observation.machine;
}

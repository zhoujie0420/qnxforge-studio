import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  analyzeBuildFile,
  analyzeNeutrinoSchedule,
  SAMPLE_BUILD_SCRIPTS,
} from "../src/qnx-analyzer.mjs";

describe("QNXForge Studio — SDP 8.0 Build Linter & Neutrino RTOS Analyzer", () => {
  it("flags QNX 7.1 io-pkt and libc.so.5 migration errors in legacy .build scripts", () => {
    const rep = analyzeBuildFile(SAMPLE_BUILD_SCRIPTS.legacy_71);
    assert.equal(rep.qnx8Ready, false);
    assert.ok(rep.findings.some((f) => f.rule === "QNX8-NET-001"));
    assert.ok(rep.findings.some((f) => f.rule === "QNX8-ABI-001"));
  });

  it("passes clean QNX SDP 8.0 io-sock + libc.so.6 .build scripts with 100/100 score", () => {
    const rep = analyzeBuildFile(SAMPLE_BUILD_SCRIPTS.clean_80);
    assert.equal(rep.qnx8Ready, true);
    assert.equal(rep.errors, 0);
    assert.equal(rep.score, 100);
  });

  it("computes Liu-Layland RMS utilization and detects Neutrino IPC priority inversion", () => {
    const res = analyzeNeutrinoSchedule([
      { name: "lidar_ctrl", priority: 60, policy: "SCHED_FIFO", periodMs: 10, wcetMs: 2.5, callsServer: "can_broker" },
      { name: "can_broker", priority: 20, policy: "SCHED_FIFO", periodMs: 20, wcetMs: 3.0, priorityInheritance: false },
      { name: "telemetry_log", priority: 10, policy: "SCHED_RR", periodMs: 50, wcetMs: 5.0 },
    ]);
    assert.equal(res.utilizationPct, 50);
    assert.equal(res.meetsLiuLaylandBound, true);
    assert.equal(res.inversions.length, 1);
    assert.equal(res.inversions[0].client, "lidar_ctrl");
    assert.equal(res.schedulable, false);
  });
});

/**
 * QNXForge Studio — Host-side QNX SDP 8.0 build-file linter & Neutrino RTOS
 * real-time schedulability / IPC priority-inversion analyzer.
 * Zero external dependencies; runs identically in CLI (Node.js) and browser.
 */

export const SAMPLE_BUILD_SCRIPTS = {
  legacy_71: `# Legacy QNX 7.1 x86_64 image needing SDP 8.0 migration
[virtual=x86_64,uefi] .bootstrap = {
  startup-x86 -v
  PATH=/proc/boot:/bin:/usr/bin LD_LIBRARY_PATH=/proc/boot:/lib:/usr/lib procnto-smp-instr -v
}
[+script] .script = {
  procmgr_symlink ../../proc/boot/libc.so.5 /usr/lib/ldqnx-64.so.2
  slogger2 &
  waitfor /dev/slog2
  io-pkt-v6-hc -d e1000
  devc-ser8250 -e -b115200 &
  /proc/boot/ksh
}
[type=link] /bin/sh=/proc/boot/ksh
libc.so
libm.so
`,
  clean_80: `# Production QNX SDP 8.0 QEMU/x86_64 real-time image
[virtual=x86_64,uefi] .bootstrap = {
  startup-x86 -v
  PATH=/proc/boot:/bin:/usr/bin LD_LIBRARY_PATH=/proc/boot:/lib:/usr/lib procnto-smp-instr -v
}
[+script] .script = {
  procmgr_symlink ../../proc/boot/libc.so.6 /usr/lib/ldqnx-64.so.2
  slogger2 &
  waitfor /dev/slog2
  io-sock -m pci -d igc &
  waitfor /dev/socket
  devc-ser8250 -e -b115200 &
  reopen /dev/ser1
  [+session] /proc/boot/ksh &
}
[type=link] /bin/sh=/proc/boot/ksh
libc.so.6
libsocket.so
`,
};

/**
 * Validates a QNX mkifs .build script for QNX SDP 8.0 compatibility,
 * boot reliability, and security best practices.
 */
export function analyzeBuildFile(source) {
  const lines = String(source || "").split(/\r?\n/);
  const findings = [];
  const full = lines.join("\n");

  const hasBootstrap = /\[virtual=/.test(full) && /\.bootstrap/.test(full);
  const hasProcnto = /procnto-smp/.test(full);
  const hasStartup = /startup-[a-zA-Z0-9_-]+/.test(full);
  const hasScript = /\[\+script\]/.test(full);
  const hasSlogger2 = /\bslogger2\b/.test(full);

  if (!hasBootstrap) {
    findings.push({
      severity: "ERROR",
      rule: "QNX8-BOOT-001",
      line: 1,
      message: "Missing [virtual=...] .bootstrap section required by mkifs.",
      fix: "Add [virtual=x86_64,uefi] .bootstrap = { startup-x86; procnto-smp-instr }",
    });
  }
  if (!hasStartup) {
    findings.push({
      severity: "ERROR",
      rule: "QNX8-BOOT-002",
      line: 1,
      message: "No startup-* binary found in .bootstrap.",
      fix: "Include startup-x86 (for x86_64/QEMU) or startup-bcm2712-rpi5 (for Raspberry Pi 5).",
    });
  }
  if (!hasProcnto) {
    findings.push({
      severity: "ERROR",
      rule: "QNX8-KERN-001",
      line: 1,
      message: "Missing QNX 8.0 SMP microkernel (procnto-smp-instr).",
      fix: "Add procnto-smp-instr -v inside .bootstrap with PATH and LD_LIBRARY_PATH.",
    });
  }
  if (!hasScript) {
    findings.push({
      severity: "WARN",
      rule: "QNX8-SCRIPT-001",
      line: 1,
      message: "No [+script] .script boot sequence found.",
      fix: "Add [+script] .script = { ... } to launch system services deterministically.",
    });
  }
  if (!hasSlogger2) {
    findings.push({
      severity: "WARN",
      rule: "QNX8-OBS-001",
      line: 1,
      message: "slogger2 is not started — runtime diagnostic logs will be lost.",
      fix: "Start slogger2 & followed by waitfor /dev/slog2 early in [+script].",
    });
  }

  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;

    if (/\bio-pkt(-v[46](-hc)?)?\b/.test(line)) {
      findings.push({
        severity: "ERROR",
        rule: "QNX8-NET-001",
        line: lineNo,
        message: "Deprecated QNX 7.1 io-pkt networking stack detected (removed in QNX SDP 8.0).",
        fix: "Migrate to FreeBSD-based io-sock (e.g., `io-sock -m pci -d igc &` + `waitfor /dev/socket`).",
      });
    }
    if (/libc\.so\.5\b/.test(line)) {
      findings.push({
        severity: "ERROR",
        rule: "QNX8-ABI-001",
        line: lineNo,
        message: "QNX 7.1 libc.so.5 symlink detected — QNX SDP 8.0 uses libc.so.6 ABI.",
        fix: "Update symlink to `procmgr_symlink ../../proc/boot/libc.so.6 /usr/lib/ldqnx-64.so.2`.",
      });
    }
    if (/\b(io-sock|devc-ser8250|slogger2)\b/.test(line) && !line.endsWith("&") && !line.startsWith("waitfor")) {
      findings.push({
        severity: "WARN",
        rule: "QNX8-BOOT-003",
        line: lineNo,
        message: `Service started synchronously without '&' — may block the rest of [+script].`,
        fix: `Append '&' and follow with a waitfor check for its /dev/ resource.`,
      });
    }
    if (/\/proc\/boot\/ksh\b/.test(line) && !/\[\+session\]/.test(line) && !/\[type=link\]/.test(line)) {
      findings.push({
        severity: "INFO",
        rule: "QNX8-SHELL-001",
        line: lineNo,
        message: "Shell launched without [+session] attribute (job control / Ctrl+C may not attach).",
        fix: "Use `[+session] /proc/boot/ksh &` after `reopen /dev/ser1`.",
      });
    }
  });

  const errors = findings.filter((f) => f.severity === "ERROR").length;
  const warnings = findings.filter((f) => f.severity === "WARN").length;
  const score = Math.max(0, 100 - errors * 25 - warnings * 10 - findings.filter((f) => f.severity === "INFO").length * 3);

  return {
    qnx8Ready: errors === 0,
    score,
    errors,
    warnings,
    findings,
  };
}

/**
 * Analyzes QNX Neutrino real-time threads (Rate-Monotonic Scheduling + IPC priority inversion).
 * Each task: { name, priority (1-255), policy, periodMs, wcetMs, callsServer? }
 */
export function analyzeNeutrinoSchedule(tasks = []) {
  const n = tasks.length;
  if (n === 0) {
    return { utilizationPct: 0, rmsBoundPct: 100, schedulable: true, inversions: [], recommendations: [] };
  }

  const util = tasks.reduce((sum, t) => sum + Number(t.wcetMs) / Math.max(0.001, Number(t.periodMs)), 0);
  const rmsBound = n * (Math.pow(2, 1 / n) - 1);
  const utilizationPct = Number((util * 100).toFixed(2));
  const rmsBoundPct = Number((rmsBound * 100).toFixed(2));

  const byName = new Map(tasks.map((t) => [t.name, t]));
  const inversions = [];

  // Detect Rate-Monotonic priority violations & IPC MsgSend priority inversions
  for (const t of tasks) {
    if (t.callsServer && byName.has(t.callsServer)) {
      const srv = byName.get(t.callsServer);
      if (t.priority > srv.priority && !srv.priorityInheritance) {
        inversions.push({
          client: t.name,
          clientPrio: t.priority,
          server: srv.name,
          serverPrio: srv.priority,
          detail: `High-priority client ${t.name} (prio ${t.priority}) sends IPC MsgSend() to lower-priority server ${srv.name} (prio ${srv.priority}) without _NTO_CHF_FIXED_PRIORITY disabled.`,
          fix: `Enable QNX Neutrino default IPC priority inheritance on ${srv.name}'s channel (avoid _NTO_CHF_FIXED_PRIORITY) or raise ${srv.name} ceiling >= ${t.priority}.`,
        });
      }
    }
  }

  // Check RMS ordering: shorter period should have >= priority
  const rmsWarnings = [];
  const sortedByPeriod = [...tasks].sort((a, b) => a.periodMs - b.periodMs);
  for (let i = 0; i < sortedByPeriod.length - 1; i++) {
    const faster = sortedByPeriod[i];
    const slower = sortedByPeriod[i + 1];
    if (faster.periodMs < slower.periodMs && faster.priority < slower.priority) {
      rmsWarnings.push(
        `RMS violation: ${faster.name} (T=${faster.periodMs}ms, prio ${faster.priority}) has lower priority than slower task ${slower.name} (T=${slower.periodMs}ms, prio ${slower.priority}).`
      );
    }
  }

  return {
    utilizationPct,
    rmsBoundPct,
    schedulable: util <= 1.0 && inversions.length === 0,
    meetsLiuLaylandBound: util <= rmsBound,
    inversions,
    rmsWarnings,
  };
}

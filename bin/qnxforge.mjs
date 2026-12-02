#!/usr/bin/env node
import fs from "node:fs";
import { analyzeBuildFile, SAMPLE_BUILD_SCRIPTS } from "../src/qnx-analyzer.mjs";

const arg = process.argv[2];
const source = arg && fs.existsSync(arg) ? fs.readFileSync(arg, "utf8") : SAMPLE_BUILD_SCRIPTS.legacy_71;
const report = analyzeBuildFile(source);

console.log(`QNXForge SDP 8.0 Analyzer — Score: ${report.score}/100 | QNX 8.0 Ready: ${report.qnx8Ready}`);
for (const f of report.findings) {
  console.log(`  [${f.severity}] ${f.rule} (L${f.line}): ${f.message}`);
  console.log(`          Fix: ${f.fix}`);
}
process.exit(report.qnx8Ready ? 0 : 1);

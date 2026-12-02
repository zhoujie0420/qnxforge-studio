# ⚙️ QNXForge Studio

**QNX Global Hackathon 2026** (Track: **Developer Tooling and Host Tools** + Bonus: **Best Codelab or Tutorial**)

- **Live Host Workbench & Codelab**: https://zhoujie0420.github.io/qnxforge-studio/

## What It Does
1. **QNX SDP 8.0 `mkifs` `.build` Linter (`src/qnx-analyzer.mjs` & `bin/qnxforge.mjs`)**: Catches QNX 7.1 → SDP 8.0 migration blockers (`io-pkt` → `io-sock`, `libc.so.5` → `libc.so.6`, missing `procnto-smp-instr`, missing `slogger2`, synchronous blocking services).
2. **Neutrino RTOS Schedulability & IPC Priority-Inversion Analyzer**: Computes Rate-Monotonic Scheduling (RMS) CPU utilization vs the Liu-Layland bound and flags `MsgSend()` priority inversions across Neutrino IPC channels.
3. **Interactive QNX 8.0 Codelab**: Step-by-step zero-hardware QEMU migration guide built right into the workbench.

## Usage & Tests
```bash
npm test
node bin/qnxforge.mjs
```

## License
MIT

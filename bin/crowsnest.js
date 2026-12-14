#!/usr/bin/env node
import { main } from "../src/cli.js";

// `crowsnest rules | head` closes the pipe early; that is not an error.
process.stdout.on("error", (e) => { if (e.code === "EPIPE") process.exit(process.exitCode ?? 0); throw e; });

main(process.argv.slice(2)).then(
  (code) => { process.exitCode = code; },
  (e) => { process.stderr.write(`crowsnest: internal error: ${e?.stack || e}\n`); process.exitCode = 2; },
);

import assert from "node:assert/strict";
import test from "node:test";

import {
  buildServerCommand,
  checkServerCompatibility,
  classifyStartFailure,
  RestartBudget,
  startFailureMessage,
  validateExecutable,
  validateServerArguments,
  withTimeout,
} from "../dist/src/launch.js";

const capabilities = {
  completionProvider: {},
  definitionProvider: true,
  documentFormattingProvider: true,
  documentSymbolProvider: true,
  experimental: {
    flowContracts: {
      authoringDiagnostic: "1.0",
      formatter: "1.0",
      languageService: "1.0",
      lsp: "1.0",
    },
  },
  hoverProvider: true,
  referencesProvider: true,
  textDocumentSync: 1,
};

test("server command reserves stdio and never enables a shell", () => {
  assert.deepEqual(buildServerCommand("flow", []), {
    command: "flow",
    args: ["lsp", "--stdio"],
    options: { shell: false },
  });
});

test("launch validation rejects empty executables and every unsupported argument", () => {
  assert.throws(() => validateExecutable("  "), /invalid-executable/);
  assert.throws(() => validateExecutable("flow\0run"), /invalid-executable/);
  assert.throws(() => validateServerArguments("--stdio"), /invalid-server-arguments/);
  assert.throws(() => validateServerArguments(["--tcp", "127.0.0.1"]), /unsupported/);
  assert.throws(() => validateServerArguments(["run"]), /unsupported/);
  assert.throws(() => validateServerArguments(new Array(9).fill("value")), /invalid/);
});

test("compatibility requires Flow contract 1.0 and every advertised feature", () => {
  assert.deepEqual(
    checkServerCompatibility({ capabilities, serverInfo: { name: "flow", version: "2.2.0b1" } }),
    { compatible: true, category: "compatible" },
  );
  const mismatchedContracts = structuredClone(capabilities);
  mismatchedContracts.experimental.flowContracts.formatter = "2.0";
  assert.deepEqual(
    checkServerCompatibility({
      capabilities: mismatchedContracts,
      serverInfo: { name: "flow", version: "2.2.0b1" },
    }),
    { compatible: false, category: "missing-contract" },
  );
  const missingHover = { ...capabilities };
  delete missingHover.hoverProvider;
  assert.deepEqual(
    checkServerCompatibility({
      capabilities: missingHover,
      serverInfo: { name: "flow", version: "2.2.0b1" },
    }),
    { compatible: false, category: "missing-capability" },
  );
});

test("restart budget stops a crash loop and recovers after its bounded window", () => {
  const budget = new RestartBudget(2, 1_000);
  assert.equal(budget.allow(1_000), true);
  assert.equal(budget.allow(1_100), true);
  assert.equal(budget.allow(1_200), false);
  assert.equal(budget.allow(2_001), true);
  budget.reset();
  assert.equal(budget.allow(2_002), true);
});

test("start failures are stable and reveal no raw exception text", () => {
  assert.equal(classifyStartFailure({ code: "ENOENT", message: "C:\\private\\flow missing" }), "missing-executable");
  assert.equal(classifyStartFailure(new Error("secret token")), "server-start-failed");
  for (const category of [
    "incompatible-server",
    "invalid-configuration",
    "missing-executable",
    "server-start-failed",
  ]) {
    const message = startFailureMessage(category);
    assert.ok(message.length < 180);
    assert.doesNotMatch(message, /private|secret token|C:\\/i);
  }
});

test("startup timeout is bounded and rejects invalid limits", async () => {
  await assert.rejects(withTimeout(new Promise(() => {}), 5), /operation-timeout/);
  await assert.rejects(withTimeout(Promise.resolve(), 0), /invalid-timeout/);
  assert.equal(await withTimeout(Promise.resolve("ready"), 50), "ready");
});

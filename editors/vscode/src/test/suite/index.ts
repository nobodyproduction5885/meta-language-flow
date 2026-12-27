import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import * as fs from "node:fs/promises";
import * as path from "node:path";

import * as vscode from "vscode";

import { installExtensionInitiationSentinel } from "./sentinels";

const STARTUP_TIMEOUT_MS = 20_000;
const REFRESH_TIMEOUT_MS = 10_000;
const MAX_DIAGNOSTICS = 256;
const MAX_COMPLETIONS = 256;
const MAX_REFERENCES = 256;

async function waitFor<T>(
  operation: () => Thenable<T> | Promise<T> | T,
  predicate: (value: T) => boolean,
  timeoutMs: number,
  label: string,
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let value = await operation();
  while (!predicate(value)) {
    if (Date.now() >= deadline) {
      const detail =
        Array.isArray(value) && value.every((item) => typeof item === "string")
          ? `:${value.slice(0, 32).join(",")}`
          : "";
      throw new Error(`bounded Extension Host wait expired: ${label}${detail}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
    value = await operation();
  }
  return value;
}

function diagnosticCodes(uri: vscode.Uri): string[] {
  return vscode.languages
    .getDiagnostics(uri)
    .map((diagnostic) => String(diagnostic.code ?? ""));
}

async function replaceFileAndWait(
  filePath: string,
  replacement: string,
  mainUri: vscode.Uri,
  code: string,
): Promise<void> {
  const original = await fs.readFile(filePath, "utf8");
  const uri = vscode.Uri.file(filePath);
  const watcher = vscode.workspace.createFileSystemWatcher(
    new vscode.RelativePattern(path.dirname(filePath), path.basename(filePath)),
  );
  let observedChanges = 0;
  const listener = watcher.onDidChange(() => {
    observedChanges += 1;
  });
  try {
    await vscode.workspace.fs.writeFile(uri, new TextEncoder().encode(replacement));
    await waitFor(
      () => observedChanges,
      (count) => count > 0,
      REFRESH_TIMEOUT_MS,
      `${code}-native-watcher`,
    );
  } finally {
    listener.dispose();
    watcher.dispose();
  }
  await waitFor(
    () => diagnosticCodes(mainUri),
    (codes) => codes.includes(code),
    REFRESH_TIMEOUT_MS,
    `${code}-appear`,
  );
  await vscode.workspace.fs.writeFile(uri, new TextEncoder().encode(original));
  await waitFor(
    () => diagnosticCodes(mainUri),
    (codes) => !codes.includes(code),
    REFRESH_TIMEOUT_MS,
    `${code}-clear`,
  );
}

function completionItems(
  result: vscode.CompletionList | vscode.CompletionItem[] | undefined,
): vscode.CompletionItem[] {
  if (result === undefined) {
    return [];
  }
  return Array.isArray(result) ? result : result.items;
}

export async function run(): Promise<void> {
  const workspace = vscode.workspace.workspaceFolders?.[0];
  assert(workspace !== undefined, "one disposable workspace is required");
  const expectedFlowPath = process.env.FLOW_EH_EXPECTED_FLOW_PATH;
  const expectedFlowVersion = process.env.FLOW_EH_EXPECTED_FLOW_VERSION;
  const expectedM11Sha256 = process.env.FLOW_EH_EXPECTED_M11_SHA256;
  const m11RelativePath = process.env.FLOW_EH_M11_RELATIVE_PATH;
  assert(
    expectedFlowPath !== undefined &&
      expectedFlowVersion !== undefined &&
      expectedM11Sha256 !== undefined &&
      m11RelativePath !== undefined,
  );
  assert.equal(
    vscode.workspace.getConfiguration("flow").get<string>("executablePath"),
    expectedFlowPath,
  );
  const sentinel = installExtensionInitiationSentinel(
    expectedFlowPath,
    ["lsp", "--stdio"],
    3,
  );
  const sentinelRequest = path.join(workspace.uri.fsPath, ".flow-sentinel-request");
  const sentinelReady = path.join(workspace.uri.fsPath, ".flow-sentinel-ready");
  await fs.writeFile(sentinelRequest, "ready\n", "utf8");
  await waitFor(
    async () => {
      try {
        await fs.access(sentinelReady);
        return true;
      } catch {
        return false;
      }
    },
    (ready) => ready,
    STARTUP_TIMEOUT_MS,
    "owned-process-sentinel-ready",
  );

  const extension = vscode.extensions.all.find(
    (candidate) => candidate.packageJSON.name === "flow-language-tools-private",
  );
  assert(extension !== undefined, "tracked private extension was not loaded");
  await sentinel.observe(() => extension.activate());
  assert.equal(extension.isActive, true);

  const root = workspace.uri.fsPath;
  const mainUri = vscode.Uri.file(path.join(root, "flows", "main.flow"));
  const diagnosticUri = vscode.Uri.file(path.join(root, "flows", "diagnostic.flow"));
  const formatUri = vscode.Uri.file(path.join(root, "flows", "format.flow"));
  const main = await vscode.workspace.openTextDocument(mainUri);
  await vscode.window.showTextDocument(main, { preview: false });
  await vscode.workspace.openTextDocument(diagnosticUri);
  const formatDocument = await vscode.workspace.openTextDocument(formatUri);

  const diagnostics = await waitFor(
    () => vscode.languages.getDiagnostics(diagnosticUri),
    (items) => items.some((item) => String(item.code) === "undefined-workflow"),
    STARTUP_TIMEOUT_MS,
    "initial-diagnostics",
  );
  assert(diagnostics.length <= MAX_DIAGNOSTICS);

  const completions = completionItems(
    await waitFor(
      () =>
        vscode.commands.executeCommand<vscode.CompletionList | vscode.CompletionItem[]>(
          "vscode.executeCompletionItemProvider",
          mainUri,
          new vscode.Position(4, 10),
        ),
      (items) => completionItems(items).some((item) => item.label === "read"),
      STARTUP_TIMEOUT_MS,
      "initial-completions",
    ),
  );
  assert(completions.length <= MAX_COMPLETIONS);

  const hovers = await vscode.commands.executeCommand<vscode.Hover[]>(
    "vscode.executeHoverProvider",
    mainUri,
    new vscode.Position(4, 10),
  );
  assert((hovers?.length ?? 0) > 0);

  const definitions = await vscode.commands.executeCommand<
    vscode.Location | vscode.Location[] | vscode.LocationLink[]
  >("vscode.executeDefinitionProvider", mainUri, new vscode.Position(3, 11));
  assert(definitions !== undefined);

  const references = await vscode.commands.executeCommand<vscode.Location[]>(
    "vscode.executeReferenceProvider",
    mainUri,
    new vscode.Position(0, 10),
  );
  assert((references?.length ?? 0) > 0 && (references?.length ?? 0) <= MAX_REFERENCES);

  const symbols = await vscode.commands.executeCommand<
    vscode.DocumentSymbol[] | vscode.SymbolInformation[]
  >("vscode.executeDocumentSymbolProvider", mainUri);
  assert((symbols?.length ?? 0) > 0);

  const edits = await vscode.commands.executeCommand<vscode.TextEdit[]>(
    "vscode.executeFormatDocumentProvider",
    formatUri,
    { insertSpaces: true, tabSize: 2 },
  );
  assert((edits?.length ?? 0) === 1);
  assert.equal(formatDocument.isDirty, false);

  let mainDiagnosticEvents = 0;
  const diagnosticListener = vscode.languages.onDidChangeDiagnostics((event) => {
    if (event.uris.some((uri) => uri.toString() === mainUri.toString())) {
      mainDiagnosticEvents += 1;
    }
  });
  try {
    await vscode.workspace.fs.writeFile(
      diagnosticUri,
      new TextEncoder().encode('print "ready"\n'),
    );
    await waitFor(
      () => diagnosticCodes(diagnosticUri),
      (codes) => !codes.includes("undefined-workflow"),
      REFRESH_TIMEOUT_MS,
      "flow-diagnostic-clear",
    );

    await replaceFileAndWait(
      path.join(root, "flow.toml"),
      "not valid toml = [",
      mainUri,
      "project-context-error",
    );
    await replaceFileAndWait(
      path.join(root, "flow.project.lock.json"),
      "not-json",
      mainUri,
      "project-lock-malformed",
    );
    await replaceFileAndWait(
      path.join(root, "flow.extensions.lock.json"),
      "not-json",
      mainUri,
      "extension-lock-error",
    );
    await replaceFileAndWait(
      path.join(root, "flow.policy.toml"),
      "not valid toml = [",
      mainUri,
      "policy-context-error",
    );

    const beforeUnrelated = mainDiagnosticEvents;
    await vscode.workspace.fs.writeFile(
      vscode.Uri.file(path.join(root, "unrelated.txt")),
      new TextEncoder().encode("bounded\n"),
    );
    await new Promise((resolve) => setTimeout(resolve, 750));
    assert(mainDiagnosticEvents <= beforeUnrelated + 1);
  } finally {
    diagnosticListener.dispose();
  }

  await sentinel.observe(() =>
    vscode.commands.executeCommand("flow.restartLanguageServer"),
  );
  const restartInitiation = sentinel.evidence();
  const restartLabel = [
    "restart-completions",
    `launches-${restartInitiation.flowLanguageServerLaunches}`,
    `active-${restartInitiation.activeFlowLanguageServers}`,
    `peak-${restartInitiation.maxConcurrentFlowLanguageServers}`,
    `diagnostics-${diagnosticCodes(mainUri).slice(0, 16).join(",") || "none"}`,
  ].join(":");
  const restartCompletions = completionItems(
    await waitFor(
      () =>
        vscode.commands.executeCommand<vscode.CompletionList | vscode.CompletionItem[]>(
          "vscode.executeCompletionItemProvider",
          mainUri,
          new vscode.Position(4, 10),
        ),
      (items) => completionItems(items).some((item) => item.label === "read"),
      STARTUP_TIMEOUT_MS,
      restartLabel,
    ),
  );
  assert(restartCompletions.length <= MAX_COMPLETIONS);
  await vscode.commands.executeCommand("flow.showLanguageServerOutput");

  const initiationEvidence = sentinel.evidence();
  assert.deepEqual(initiationEvidence, {
    activeFlowLanguageServers: 1,
    flowLanguageServerLaunches: 2,
    maxConcurrentFlowLanguageServers: 1,
    tcpListenerAttempts: 0,
    udpListenerAttempts: 0,
    unexpectedChildProcessAttempts: 0,
  });

  await sentinel.observe(() =>
    vscode.workspace
      .getConfiguration("flow")
      .update("serverArguments", ["--tcp", "127.0.0.1"], vscode.ConfigurationTarget.Workspace),
  );
  const failureCleanupEvidence = await waitFor(
    () => sentinel.evidence(),
    (evidence) => evidence.activeFlowLanguageServers === 0,
    STARTUP_TIMEOUT_MS,
    "unsupported-restart-cleanup",
  );
  assert.equal(failureCleanupEvidence.flowLanguageServerLaunches, 2);
  assert.equal(failureCleanupEvidence.maxConcurrentFlowLanguageServers, 1);
  assert.equal(failureCleanupEvidence.tcpListenerAttempts, 0);
  assert.equal(failureCleanupEvidence.udpListenerAttempts, 0);
  assert.equal(failureCleanupEvidence.unexpectedChildProcessAttempts, 0);

  const recoveryEvidence = await (async () => {
    const endObservation = sentinel.beginObservation();
    try {
      await vscode.workspace
        .getConfiguration("flow")
        .update("serverArguments", [], vscode.ConfigurationTarget.Workspace);
      return await waitFor(
        () => sentinel.evidence(),
        (evidence) =>
          evidence.flowLanguageServerLaunches === 3 &&
          evidence.activeFlowLanguageServers === 1,
        STARTUP_TIMEOUT_MS,
        "valid-configuration-recovery",
      );
    } finally {
      endObservation();
    }
  })();
  assert.deepEqual(recoveryEvidence, {
    activeFlowLanguageServers: 1,
    flowLanguageServerLaunches: 3,
    maxConcurrentFlowLanguageServers: 1,
    tcpListenerAttempts: 0,
    udpListenerAttempts: 0,
    unexpectedChildProcessAttempts: 0,
  });

  const m11Path = path.join(root, ...m11RelativePath.split("/"));
  const m11Bytes = await fs.readFile(m11Path);
  const m11Sha256 = createHash("sha256").update(m11Bytes).digest("hex");
  assert.equal(m11Sha256, expectedM11Sha256);
  const m11Uri = vscode.Uri.file(m11Path);
  const m11Document = await vscode.workspace.openTextDocument(m11Uri);
  await vscode.window.showTextDocument(m11Document, { preview: false });
  const m11Symbols = await waitFor(
    () =>
      vscode.commands.executeCommand<vscode.DocumentSymbol[] | vscode.SymbolInformation[]>(
        "vscode.executeDocumentSymbolProvider",
        m11Uri,
      ),
    (items) => (items ?? []).some((item) => item.name === "greeting"),
    STARTUP_TIMEOUT_MS,
    "m11-document-symbols-after-recovery",
  );
  assert((m11Symbols?.length ?? 0) > 0);

  for (const marker of [
    "extension-import.marker",
    "runtime-output.marker",
    "secret-resolution.marker",
  ]) {
    try {
      await fs.access(path.join(root, marker));
    } catch {
      continue;
    }
    throw new Error("static editor activity crossed a non-execution sentinel");
  }

  console.log(
    `FLOW_EXTENSION_HOST_RESULT=${JSON.stringify({
      activation: true,
      candidateFlowVersion: expectedFlowVersion,
      diagnostics: true,
      extensionVersion: String(extension.packageJSON.version),
      failedRestartCleanup: true,
      formatting: true,
      flowLanguageServerLaunches: recoveryEvidence.flowLanguageServerLaunches,
      languageFeatures: 6,
      maxConcurrentFlowLanguageServers:
        recoveryEvidence.maxConcurrentFlowLanguageServers,
      m11DocumentSha256: m11Sha256,
      m11Provider: "document-symbols",
      nonExecution: true,
      outputCommand: true,
      recovery: true,
      restart: true,
      serverActiveAfterRecovery: recoveryEvidence.activeFlowLanguageServers,
      serverActiveAfterFailedRestart: failureCleanupEvidence.activeFlowLanguageServers,
      tcpListenerAttempts: recoveryEvidence.tcpListenerAttempts,
      udpListenerAttempts: recoveryEvidence.udpListenerAttempts,
      unexpectedChildProcessAttempts:
        recoveryEvidence.unexpectedChildProcessAttempts,
      vscodeVersion: vscode.version,
      watchedRefreshes: 5,
    })}`,
  );
}

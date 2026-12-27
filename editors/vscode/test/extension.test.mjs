import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import Module, { createRequire } from "node:module";
import test from "node:test";

const require = createRequire(import.meta.url);
const commands = new Map();
const configurationListeners = [];
const trustListeners = [];
const messages = [];
const outputs = [];
const clients = [];
const fileWatchers = [];
const serverSpawns = [];
const settings = new Map([
  ["executablePath", "flow"],
  ["serverArguments", []],
  ["format.enable", true],
  ["previewCompletions", true],
]);

let nextInitializeResult;
let nextStartError;
let nextStartAfterSpawnError;
let nextStopBehavior;
let nextProcessId = 1000;

class FakeServerProcess extends EventEmitter {
  constructor() {
    super();
    this.exitCode = null;
    this.signalCode = null;
    this.pid = nextProcessId;
    nextProcessId += 1;
    this.killCount = 0;
  }

  finish(exitCode = 0, signalCode = null) {
    if (this.exitCode !== null || this.signalCode !== null) return;
    this.exitCode = exitCode;
    this.signalCode = signalCode;
    this.emit("exit", exitCode, signalCode);
  }

  kill() {
    this.killCount += 1;
    setTimeout(() => this.finish(null, "SIGTERM"), 1);
    return true;
  }
}

const childProcess = {
  spawn: (command, args, options) => {
    assert.equal(
      serverSpawns.some(({ process }) => process.exitCode === null && process.signalCode === null),
      false,
      "server processes must be sequential",
    );
    const process = new FakeServerProcess();
    serverSpawns.push({ args, command, options, process });
    return process;
  },
};

class FakeFileSystemWatcher {
  constructor(globPattern) {
    this.globPattern = globPattern;
    this.disposed = false;
    this.disposeCount = 0;
    this.listeners = {
      create: new Set(),
      change: new Set(),
      delete: new Set(),
    };
  }

  addListener(kind, listener) {
    this.listeners[kind].add(listener);
    return { dispose: () => this.listeners[kind].delete(listener) };
  }

  onDidCreate(listener) {
    return this.addListener("create", listener);
  }

  onDidChange(listener) {
    return this.addListener("change", listener);
  }

  onDidDelete(listener) {
    return this.addListener("delete", listener);
  }

  fire(kind, uri) {
    if (this.disposed) return;
    for (const listener of this.listeners[kind]) listener(uri);
  }

  dispose() {
    this.disposeCount += 1;
    this.disposed = true;
    for (const listeners of Object.values(this.listeners)) listeners.clear();
  }
}

const validInitializeResult = {
  capabilities: {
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
  },
  serverInfo: { name: "flow", version: "2.2.0b1" },
};

class FakeLanguageClient {
  constructor(id, name, serverOptions, clientOptions) {
    this.id = id;
    this.name = name;
    this.serverOptions = serverOptions;
    this.clientOptions = clientOptions;
    this.initializeResult = nextInitializeResult ?? validInitializeResult;
    this.listeners = [];
    this.notifications = [];
    this.stopCount = 0;
    this.stopBehavior = nextStopBehavior ?? { kind: "delayed-exit", delayMs: 5 };
    nextStopBehavior = undefined;
    clients.push(this);
  }

  onDidChangeState(listener) {
    this.listeners.push(listener);
    return { dispose: () => { this.listeners = this.listeners.filter((item) => item !== listener); } };
  }

  async start() {
    if (nextStartError !== undefined) {
      const error = nextStartError;
      nextStartError = undefined;
      throw error;
    }
    if (typeof this.serverOptions === "function") {
      this.process = await this.serverOptions();
    }
    if (nextStartAfterSpawnError !== undefined) {
      const error = nextStartAfterSpawnError;
      nextStartAfterSpawnError = undefined;
      throw error;
    }
    for (const listener of this.listeners) listener({ newState: 2 });
  }

  async sendNotification(method, params) {
    this.notifications.push({ method, params });
  }

  async stop() {
    this.stopCount += 1;
    for (const listener of this.listeners) listener({ newState: 3 });
    const process = this.process;
    if (this.stopBehavior.kind === "throw-active") {
      throw new Error("private stop output must not escape");
    }
    if (process === undefined) {
      return;
    }
    if (this.stopBehavior.kind === "return-active") {
      setTimeout(() => process.emit("error", new Error("private child output")), 0);
      return;
    }
    setTimeout(() => process.finish(), this.stopBehavior.delayMs);
  }
}

const vscode = {
  commands: {
    registerCommand: (name, callback) => {
      commands.set(name, callback);
      return { dispose: () => commands.delete(name) };
    },
  },
  window: {
    createOutputChannel: (name) => {
      const channel = {
        disposed: false,
        lines: [],
        name,
        appendLine(value) { this.lines.push(value); },
        dispose() { this.disposed = true; },
        show() {},
      };
      outputs.push(channel);
      return channel;
    },
    showWarningMessage: async (message) => { messages.push(message); },
  },
  workspace: {
    isTrusted: true,
    getConfiguration: () => ({ get: (name, fallback) => settings.get(name) ?? fallback }),
    onDidChangeConfiguration: (callback) => {
      configurationListeners.push(callback);
      return { dispose() {} };
    },
    onDidGrantWorkspaceTrust: (callback) => {
      trustListeners.push(callback);
      return { dispose() {} };
    },
    createFileSystemWatcher: (globPattern) => {
      const watcher = new FakeFileSystemWatcher(globPattern);
      fileWatchers.push(watcher);
      return watcher;
    },
  },
};

const languageClient = {
  CloseAction: { DoNotRestart: 1, Restart: 2 },
  ErrorAction: { Continue: 1 },
  LanguageClient: FakeLanguageClient,
  State: { Running: 2, Stopped: 3 },
};

const originalLoad = Module._load;
Module._load = function load(request, parent, isMain) {
  if (request === "vscode") return vscode;
  if (request === "vscode-languageclient/node") return languageClient;
  if (request === "node:child_process") return childProcess;
  return originalLoad.call(this, request, parent, isMain);
};
const extension = require("../dist/src/extension.js");
Module._load = originalLoad;

function context() {
  return { subscriptions: [] };
}

test("activation connects, registers commands, bounds restarts, degrades, and shuts down", async () => {
  const firstContext = context();
  await extension.activate(firstContext);
  assert.equal(clients.length, 1);
  const first = clients[0];
  assert.equal(typeof first.serverOptions, "function");
  assert.deepEqual(serverSpawns[0], {
    process: serverSpawns[0].process,
    command: "flow",
    args: ["lsp", "--stdio"],
    options: { shell: false, windowsHide: true },
  });
  assert.equal(first.clientOptions.documentSelector[0].language, "flow");
  assert.equal(first.clientOptions.synchronize.fileEvents, undefined);
  const firstWatchers = fileWatchers.slice(0, 3);
  assert.deepEqual(
    firstWatchers.map((watcher) => watcher.globPattern),
    ["**/*.flow", "**/*.toml", "**/*.json"],
  );
  assert.deepEqual(firstWatchers, fileWatchers.slice(0, 3));
  for (const [watcherIndex, kind, uri, type] of [
    [0, "change", "file:///workspace/flows/main.flow", 2],
    [1, "change", "file:///workspace/flow.toml", 2],
    [1, "create", "file:///workspace/policies/review.toml", 1],
    [2, "change", "file:///workspace/flow.project.lock.json", 2],
    [2, "delete", "file:///workspace/flow.extensions.lock.json", 3],
    [2, "change", "file:///workspace/policies/review.json", 2],
  ]) {
    firstWatchers[watcherIndex].fire(kind, { toString: () => uri });
    assert.deepEqual(first.notifications.at(-1), {
      method: "workspace/didChangeWatchedFiles",
      params: { changes: [{ type, uri }] },
    });
  }
  assert.equal(commands.has("flow.restartLanguageServer"), true);
  assert.equal(commands.has("flow.showLanguageServerOutput"), true);

  const closed = first.clientOptions.errorHandler.closed;
  assert.deepEqual(closed(), { action: 2 });
  assert.equal(firstWatchers.some((watcher) => watcher.disposed), false);
  assert.deepEqual(closed(), { action: 2 });
  assert.equal(firstWatchers.some((watcher) => watcher.disposed), false);
  assert.deepEqual(closed(), { action: 1 });
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(first.stopCount, 1);
  assert.equal(firstWatchers.every((watcher) => watcher.disposed), true);
  assert.equal(firstWatchers.every((watcher) => watcher.disposeCount === 1), true);
  const notificationCount = first.notifications.length;
  firstWatchers[0].fire("change", { toString: () => "file:///workspace/later.flow" });
  assert.equal(first.notifications.length, notificationCount);

  await commands.get("flow.restartLanguageServer")();
  assert.equal(first.stopCount, 1);
  assert.equal(clients.length, 2);
  const second = clients[1];
  assert.equal(serverSpawns[0].process.exitCode, 0);
  assert.equal(serverSpawns[1].process.exitCode, null);
  const secondWatchers = fileWatchers.slice(-3);
  await extension.deactivate();
  assert.equal(second.stopCount, 1);
  assert.equal(serverSpawns[1].process.exitCode, 0);
  assert.equal(secondWatchers.every((watcher) => watcher.disposed), true);
  assert.equal(outputs.at(-1).disposed, true);

  nextInitializeResult = {
    ...validInitializeResult,
    capabilities: {
      ...validInitializeResult.capabilities,
      experimental: {
        flowContracts: {
          ...validInitializeResult.capabilities.experimental.flowContracts,
          lsp: "2.0",
        },
      },
    },
  };
  await extension.activate(context());
  const incompatible = clients.at(-1);
  assert.equal(incompatible.stopCount, 1);
  assert.match(messages.at(-1), /incompatible/i);
  await extension.deactivate();

  nextInitializeResult = validInitializeResult;
  nextStartError = { code: "ENOENT", message: "private path must not escape" };
  const watchersBeforeFailedStart = fileWatchers.length;
  await extension.activate(context());
  assert.match(messages.at(-1), /executable was not found/i);
  assert.doesNotMatch(messages.at(-1), /private path/i);
  assert.equal(
    fileWatchers.slice(watchersBeforeFailedStart).every((watcher) => watcher.disposed),
    true,
  );
  await extension.deactivate();

  vscode.workspace.isTrusted = false;
  const countBeforeUntrusted = clients.length;
  const watchersBeforeUntrusted = fileWatchers.length;
  await extension.activate(context());
  assert.equal(clients.length, countBeforeUntrusted);
  assert.equal(fileWatchers.length, watchersBeforeUntrusted);
  assert.match(outputs.at(-1).lines.at(-1), /disabled until this workspace is trusted/i);
  vscode.workspace.isTrusted = true;
  await trustListeners.at(-1)();
  assert.equal(clients.length, countBeforeUntrusted + 1);
  await extension.deactivate();
});

test("spawned-child startup rejection completes exact cleanup with no retained state", async () => {
  const spawnsBefore = serverSpawns.length;
  const watchersBefore = fileWatchers.length;
  nextStartAfterSpawnError = new Error("private startup output must not escape");
  nextStopBehavior = { kind: "return-active" };

  await extension.activate(context());

  const failedClient = clients.at(-1);
  const failedSpawn = serverSpawns.at(-1);
  assert.equal(serverSpawns.length, spawnsBefore + 1);
  assert.equal(failedClient.stopCount, 1);
  assert.equal(failedSpawn.process.killCount, 1);
  assert.equal(failedSpawn.process.signalCode, "SIGTERM");
  assert.equal(
    fileWatchers.slice(watchersBefore).every((watcher) => watcher.disposed),
    true,
  );
  assert.match(messages.at(-1), /could not start/i);
  assert.doesNotMatch(messages.at(-1), /private startup output/i);

  await extension.deactivate();
  assert.equal(failedClient.stopCount, 1);

  await extension.activate(context());
  assert.equal(serverSpawns.length, spawnsBefore + 2);
  await extension.deactivate();
});

test("stop failure reaps only the retained child and delayed normal exit stays bounded", async () => {
  const unrelatedProcess = new FakeServerProcess();
  nextStopBehavior = { kind: "throw-active" };
  await extension.activate(context());
  const failedStopSpawn = serverSpawns.at(-1);

  await extension.deactivate();

  assert.equal(failedStopSpawn.process.killCount, 1);
  assert.equal(failedStopSpawn.process.signalCode, "SIGTERM");
  assert.equal(unrelatedProcess.killCount, 0);
  assert.equal(unrelatedProcess.exitCode, null);
  assert.equal(unrelatedProcess.signalCode, null);
  assert.equal(
    outputs.at(-1).lines.some((line) => line.includes("private stop output")),
    false,
  );

  nextStopBehavior = { kind: "delayed-exit", delayMs: 25 };
  await extension.activate(context());
  const delayedSpawn = serverSpawns.at(-1);
  const started = Date.now();
  await extension.deactivate();
  const elapsed = Date.now() - started;

  assert.equal(delayedSpawn.process.exitCode, 0);
  assert.equal(delayedSpawn.process.killCount, 0);
  assert.equal(unrelatedProcess.killCount, 0);
  assert.ok(elapsed < 1_000, `delayed shutdown exceeded the test bound: ${elapsed}`);
});

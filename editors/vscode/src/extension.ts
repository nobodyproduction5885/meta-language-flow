import childProcess, { type ChildProcess } from "node:child_process";

import * as vscode from "vscode";
import {
  CloseAction,
  ErrorAction,
  LanguageClient,
  State,
  type LanguageClientOptions,
  type ServerOptions,
} from "vscode-languageclient/node";

import {
  buildServerCommand,
  checkServerCompatibility,
  classifyStartFailure,
  RestartBudget,
  startFailureMessage,
  withTimeout,
} from "./launch";

const CLIENT_ID = "flow";
const CLIENT_NAME = "Flow Language Server";
const STARTUP_TIMEOUT_MS = 15_000;
const SHUTDOWN_TIMEOUT_MS = 5_000;
// Canonical policy paths are project-relative and may use any TOML or JSON
// filename. Three non-overlapping watchers cover them together with the
// manifest, both lock formats, and Flow source without duplicate events.
const WATCH_GLOBS = ["**/*.flow", "**/*.toml", "**/*.json"] as const;

let client: LanguageClient | undefined;
let serverProcess: ChildProcess | undefined;
let output: vscode.OutputChannel | undefined;
let synchronizedWatchers: vscode.FileSystemWatcher[] = [];
const stateDisposables: vscode.Disposable[] = [];
let transition: Promise<void> = Promise.resolve();
let deactivating = false;
const restartBudget = new RestartBudget();

function showFailure(category: Parameters<typeof startFailureMessage>[0]): void {
  const message = startFailureMessage(category);
  output?.appendLine(message);
  void vscode.window.showWarningMessage(message);
}

function disposeStateListeners(): void {
  for (const disposable of stateDisposables.splice(0, stateDisposables.length)) {
    disposable.dispose();
  }
}

function createSynchronizedWatchers(): vscode.FileSystemWatcher[] {
  return WATCH_GLOBS.map((pattern) => vscode.workspace.createFileSystemWatcher(pattern));
}

function disposeSynchronizedWatchers(watchers: vscode.FileSystemWatcher[]): void {
  for (const watcher of watchers.splice(0, watchers.length)) {
    watcher.dispose();
  }
}

function processExited(process: ChildProcess): boolean {
  return process.exitCode !== null || process.signalCode !== null;
}

async function waitForServerProcessExit(process: ChildProcess | undefined): Promise<void> {
  if (process === undefined || processExited(process)) {
    return;
  }
  await new Promise<void>((resolve, reject) => {
    const cleanup = (): void => {
      clearTimeout(timer);
      process.off("exit", onExit);
      process.off("error", onError);
    };
    const onExit = (): void => {
      cleanup();
      resolve();
    };
    const onError = (): void => {
      cleanup();
      reject(new Error("server-process-error"));
    };
    const onTimeout = (): void => {
      cleanup();
      reject(new Error("server-process-exit-timeout"));
    };
    const timer = setTimeout(onTimeout, SHUTDOWN_TIMEOUT_MS);
    process.once("exit", onExit);
    process.once("error", onError);
    if (processExited(process)) {
      onExit();
    }
  });
}

async function cleanupRetainedServerProcess(
  retainedProcess: ChildProcess | undefined,
  forceImmediately: boolean,
): Promise<boolean> {
  if (retainedProcess === undefined) {
    return false;
  }

  let forced = forceImmediately;
  if (!forced && !processExited(retainedProcess)) {
    try {
      await waitForServerProcessExit(retainedProcess);
    } catch {
      forced = true;
    }
  }

  if (forced && !processExited(retainedProcess)) {
    try {
      retainedProcess.kill();
    } catch {
      // The exact retained handle is rechecked below; raw process errors stay private.
    }
    try {
      await waitForServerProcessExit(retainedProcess);
    } catch {
      // The final exact-exit check supplies one stable bounded failure category.
    }
  }

  if (!processExited(retainedProcess)) {
    throw new Error("server-process-still-active");
  }
  if (serverProcess === retainedProcess) {
    serverProcess = undefined;
  }
  return forced;
}

function exactServerOptions(command: ReturnType<typeof buildServerCommand>): ServerOptions {
  return async () => {
    if (serverProcess !== undefined && !processExited(serverProcess)) {
      throw new Error("overlapping-server-process");
    }
    const nextProcess = childProcess.spawn(command.command, command.args, {
      shell: false,
      windowsHide: true,
    });
    serverProcess = nextProcess;
    const clearExitedProcess = (): void => {
      if (serverProcess === nextProcess) {
        serverProcess = undefined;
      }
    };
    nextProcess.once("exit", clearExitedProcess);
    nextProcess.once("error", () => {
      if (nextProcess.pid === undefined) {
        clearExitedProcess();
      }
    });
    return nextProcess;
  };
}

function forwardWatchedFile(
  current: LanguageClient,
  uri: vscode.Uri,
  type: 1 | 2 | 3,
): void {
  void current
    .sendNotification("workspace/didChangeWatchedFiles", {
      changes: [{ type, uri: uri.toString() }],
    })
    .catch(() => {
      output?.appendLine("Flow metadata refresh notification failed with a bounded client error.");
    });
}

function bindWatchedFileNotifications(
  current: LanguageClient,
  watchers: vscode.FileSystemWatcher[],
): vscode.Disposable[] {
  const disposables: vscode.Disposable[] = [];
  for (const watcher of watchers) {
    disposables.push(
      watcher.onDidCreate((uri) => forwardWatchedFile(current, uri, 1)),
      watcher.onDidChange((uri) => forwardWatchedFile(current, uri, 2)),
      watcher.onDidDelete((uri) => forwardWatchedFile(current, uri, 3)),
    );
  }
  return disposables;
}

function cleanupStoppedClient(expected: LanguageClient | undefined): void {
  if (expected === undefined) {
    return;
  }
  void enqueue(async () => {
    if (client === expected) {
      await stopServer();
    }
  });
}

async function stopServer(): Promise<void> {
  const current = client;
  const currentProcess = serverProcess;
  const currentWatchers = synchronizedWatchers;
  client = undefined;
  synchronizedWatchers = [];
  disposeStateListeners();
  let clientStopFailed = false;
  if (current !== undefined) {
    try {
      await withTimeout(current.stop(SHUTDOWN_TIMEOUT_MS), SHUTDOWN_TIMEOUT_MS);
    } catch {
      clientStopFailed = true;
      output?.appendLine("Flow language server stopped with a bounded client error.");
    }
  }
  try {
    const forced = await cleanupRetainedServerProcess(currentProcess, clientStopFailed);
    if (forced) {
      output?.appendLine("Flow language server required bounded exact-process cleanup.");
    }
  } catch {
    output?.appendLine(
      "Flow language server exact-process cleanup failed within the bounded shutdown window.",
    );
    throw new Error("server-process-still-active");
  } finally {
    disposeSynchronizedWatchers(currentWatchers);
  }
  if (clientStopFailed) {
    output?.appendLine("Flow language server shutdown completed with a bounded error.");
  }
}

function clientOptions(): LanguageClientOptions {
  return {
    documentSelector: [
      { language: "flow", scheme: "file" },
      { language: "flow", scheme: "untitled" },
    ],
    errorHandler: {
      closed: () => {
        if (!deactivating && restartBudget.allow()) {
          output?.appendLine("Flow language server exited; attempting a bounded restart.");
          return { action: CloseAction.Restart };
        }
        if (!deactivating) {
          const stoppedClient = client;
          showFailure("server-start-failed");
          // Let LanguageClient consume DoNotRestart before stopping the stale
          // instance. The identity guard cannot stop a replacement client.
          cleanupStoppedClient(stoppedClient);
        }
        return { action: CloseAction.DoNotRestart };
      },
      error: () => ({ action: ErrorAction.Continue }),
    },
    initializationOptions: {
      format: vscode.workspace.getConfiguration("flow").get<boolean>("format.enable", true),
      previewCompletions: vscode.workspace
        .getConfiguration("flow")
        .get<boolean>("previewCompletions", true),
    },
    middleware: {
      provideDocumentFormattingEdits: (document, options, token, next) => {
        if (!vscode.workspace.getConfiguration("flow").get<boolean>("format.enable", true)) {
          return null;
        }
        return next(document, options, token);
      },
    },
    outputChannel: output,
    synchronize: {
      configurationSection: "flow",
    },
    traceOutputChannel: output,
  };
}

async function startServer(): Promise<void> {
  if (deactivating || client !== undefined) {
    return;
  }
  if (!vscode.workspace.isTrusted) {
    output?.appendLine("Flow language server is disabled until this workspace is trusted.");
    return;
  }

  const configuration = vscode.workspace.getConfiguration("flow");
  let serverOptions: ServerOptions;
  try {
    const command = buildServerCommand(
      configuration.get<unknown>("executablePath", "flow"),
      configuration.get<unknown>("serverArguments", []),
    );
    serverOptions = exactServerOptions(command);
  } catch {
    showFailure("invalid-configuration");
    return;
  }

  output?.appendLine("Starting the local Flow language server over stdio.");
  const nextWatchers = createSynchronizedWatchers();
  let nextClient: LanguageClient;
  try {
    nextClient = new LanguageClient(
      CLIENT_ID,
      CLIENT_NAME,
      serverOptions,
      clientOptions(),
    );
  } catch {
    disposeSynchronizedWatchers(nextWatchers);
    showFailure("server-start-failed");
    return;
  }
  client = nextClient;
  synchronizedWatchers = nextWatchers;
  stateDisposables.push(
    nextClient.onDidChangeState(({ newState }) => {
      if (newState === State.Running) {
        output?.appendLine("Flow language server is running.");
      } else if (newState === State.Stopped) {
        output?.appendLine("Flow language server is stopped.");
      }
    }),
  );

  try {
    await withTimeout(nextClient.start(), STARTUP_TIMEOUT_MS);
  } catch (error: unknown) {
    try {
      await stopServer();
    } catch {
      output?.appendLine("Flow startup cleanup failed with a bounded exact-process error.");
    }
    showFailure(classifyStartFailure(error));
    return;
  }

  if (client !== nextClient) {
    return;
  }
  stateDisposables.push(...bindWatchedFileNotifications(nextClient, nextWatchers));
  const compatibility = checkServerCompatibility(nextClient.initializeResult);
  if (!compatibility.compatible) {
    showFailure("incompatible-server");
    await stopServer();
  }
}

async function restartServer(): Promise<void> {
  if (!vscode.workspace.isTrusted) {
    void vscode.window.showWarningMessage(
      "Trust this workspace before starting the local Flow language server; syntax highlighting remains active.",
    );
    return;
  }
  restartBudget.reset();
  await stopServer();
  await startServer();
}

function enqueue(operation: () => Promise<void>): Promise<void> {
  transition = transition.then(operation, operation);
  return transition;
}

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  deactivating = false;
  output = vscode.window.createOutputChannel(CLIENT_NAME);
  context.subscriptions.push(
    vscode.commands.registerCommand("flow.restartLanguageServer", () => {
      return enqueue(restartServer);
    }),
    vscode.commands.registerCommand("flow.showLanguageServerOutput", () => {
      output?.show(true);
    }),
    vscode.workspace.onDidChangeConfiguration((event) => {
      if (
        event.affectsConfiguration("flow.executablePath") ||
        event.affectsConfiguration("flow.serverArguments")
      ) {
        return enqueue(restartServer);
      }
      return undefined;
    }),
    vscode.workspace.onDidGrantWorkspaceTrust(() => {
      return enqueue(startServer);
    }),
  );
  await startServer();
}

export async function deactivate(): Promise<void> {
  deactivating = true;
  await transition;
  await stopServer();
  output?.dispose();
  output = undefined;
}

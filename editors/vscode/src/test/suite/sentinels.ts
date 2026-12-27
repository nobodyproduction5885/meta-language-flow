import { AsyncLocalStorage } from "node:async_hooks";
import childProcess from "node:child_process";
import dgram from "node:dgram";
import net from "node:net";
import path from "node:path";

export interface ExtensionInitiationEvidence {
  readonly activeFlowLanguageServers: number;
  readonly flowLanguageServerLaunches: number;
  readonly maxConcurrentFlowLanguageServers: number;
  readonly tcpListenerAttempts: number;
  readonly udpListenerAttempts: number;
  readonly unexpectedChildProcessAttempts: number;
}

export interface ExtensionInitiationSentinel {
  readonly beginObservation: () => () => void;
  readonly evidence: () => ExtensionInitiationEvidence;
  readonly dispose: () => void;
  readonly observe: <T>(operation: () => T) => T;
}

function executableIdentity(value: string): string {
  const identity = path.normalize(path.resolve(value));
  return process.platform === "win32" ? identity.toLocaleLowerCase("en-US") : identity;
}

function exactArguments(actual: readonly string[], expected: readonly string[]): boolean {
  return actual.length === expected.length && actual.every((value, index) => value === expected[index]);
}

export function installExtensionInitiationSentinel(
  expectedExecutable: string,
  expectedArguments: readonly string[],
  maxLaunches = 2,
): ExtensionInitiationSentinel {
  if (!Number.isSafeInteger(maxLaunches) || maxLaunches <= 0) {
    throw new Error("invalid-flow-language-server-launch-limit");
  }
  const expectedIdentity = executableIdentity(expectedExecutable);
  const originalSpawn = childProcess.spawn;
  const originalListen = net.Server.prototype.listen;
  const originalBind = dgram.Socket.prototype.bind;
  let activeFlowLanguageServers = 0;
  let flowLanguageServerLaunches = 0;
  let maxConcurrentFlowLanguageServers = 0;
  let tcpListenerAttempts = 0;
  let udpListenerAttempts = 0;
  let unexpectedChildProcessAttempts = 0;
  let activeFlowChild: childProcess.ChildProcess | undefined;
  let intervalObservations = 0;
  let disposed = false;
  const observation = new AsyncLocalStorage<boolean>();
  const isObserved = (): boolean =>
    observation.getStore() === true || intervalObservations > 0;

  const spawnExact = originalSpawn as unknown as (
    command: string,
    args: readonly string[],
    options: childProcess.SpawnOptions,
  ) => childProcess.ChildProcess;
  const spawnUnmonitored = originalSpawn as unknown as (
    ...arguments_: unknown[]
  ) => childProcess.ChildProcess;
  const monitoredSpawn = ((...values: unknown[]): childProcess.ChildProcess => {
    if (!isObserved()) {
      return spawnUnmonitored(...values);
    }
    const command = values[0];
    const args = values[1];
    const options = values[2];
    const actualArguments = Array.isArray(args) ? args.filter((value) => typeof value === "string") : [];
    const actualOptions = (Array.isArray(args) ? options : args) as
      | childProcess.SpawnOptions
      | undefined;
    if (
      typeof command !== "string" ||
      actualArguments.length !== (Array.isArray(args) ? args.length : 0) ||
      executableIdentity(command) !== expectedIdentity ||
      !exactArguments(actualArguments, expectedArguments) ||
      actualOptions?.shell !== false
    ) {
      unexpectedChildProcessAttempts += 1;
      throw new Error("unexpected-extension-child-process");
    }
    if (flowLanguageServerLaunches >= maxLaunches) {
      throw new Error("flow-language-server-launch-limit");
    }
    if (activeFlowChild !== undefined) {
      if (activeFlowChild.exitCode === null && activeFlowChild.signalCode === null) {
        throw new Error("overlapping-flow-language-server-process");
      }
      activeFlowChild = undefined;
      activeFlowLanguageServers = 0;
    }
    const child = spawnExact(command, [...actualArguments], actualOptions);
    activeFlowChild = child;
    flowLanguageServerLaunches += 1;
    activeFlowLanguageServers += 1;
    maxConcurrentFlowLanguageServers = Math.max(
      maxConcurrentFlowLanguageServers,
      activeFlowLanguageServers,
    );
    let finished = false;
    const finish = (): void => {
      if (!finished) {
        finished = true;
        if (activeFlowChild === child) {
          activeFlowChild = undefined;
          activeFlowLanguageServers -= 1;
        }
      }
    };
    child.once("error", finish);
    child.once("exit", finish);
    return child;
  }) as typeof childProcess.spawn;

  const listenUnmonitored = originalListen as unknown as (
    this: net.Server,
    ...arguments_: unknown[]
  ) => net.Server;
  const monitoredListen = function (this: net.Server, ...values: unknown[]): net.Server {
    if (!isObserved()) {
      return listenUnmonitored.apply(this, values);
    }
    tcpListenerAttempts += 1;
    throw new Error("unexpected-extension-tcp-listener");
  } as typeof net.Server.prototype.listen;

  const bindUnmonitored = originalBind as unknown as (
    this: dgram.Socket,
    ...arguments_: unknown[]
  ) => dgram.Socket;
  const monitoredBind = function (this: dgram.Socket, ...values: unknown[]): dgram.Socket {
    if (!isObserved()) {
      return bindUnmonitored.apply(this, values);
    }
    udpListenerAttempts += 1;
    throw new Error("unexpected-extension-udp-listener");
  } as typeof dgram.Socket.prototype.bind;

  childProcess.spawn = monitoredSpawn;
  net.Server.prototype.listen = monitoredListen;
  dgram.Socket.prototype.bind = monitoredBind;

  return {
    beginObservation: () => {
      if (disposed) {
        throw new Error("disposed-extension-initiation-sentinel");
      }
      intervalObservations += 1;
      let ended = false;
      return () => {
        if (!ended) {
          ended = true;
          intervalObservations -= 1;
        }
      };
    },
    dispose: () => {
      if (disposed) {
        return;
      }
      disposed = true;
      intervalObservations = 0;
      childProcess.spawn = originalSpawn;
      net.Server.prototype.listen = originalListen;
      dgram.Socket.prototype.bind = originalBind;
    },
    evidence: () => ({
      activeFlowLanguageServers,
      flowLanguageServerLaunches,
      maxConcurrentFlowLanguageServers,
      tcpListenerAttempts,
      udpListenerAttempts,
      unexpectedChildProcessAttempts,
    }),
    observe: <T>(operation: () => T): T => observation.run(true, operation),
  };
}

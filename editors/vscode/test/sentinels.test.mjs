import assert from "node:assert/strict";
import childProcess from "node:child_process";
import dgram from "node:dgram";
import net from "node:net";
import test from "node:test";

import { installExtensionInitiationSentinel } from "../dist/src/test/suite/sentinels.js";

test("sentinel rejects an unapproved transient child before it starts", () => {
  const sentinel = installExtensionInitiationSentinel(process.execPath, ["--approved"], 2);
  try {
    assert.throws(
      () =>
        sentinel.observe(() =>
          childProcess.spawn(process.execPath, ["--unapproved"], { shell: false }),
        ),
      /unexpected-extension-child-process/,
    );
    assert.equal(sentinel.evidence().unexpectedChildProcessAttempts, 1);
  } finally {
    sentinel.dispose();
  }
});

test("sentinel rejects TCP and UDP listeners before bind", () => {
  const sentinel = installExtensionInitiationSentinel(process.execPath, ["--approved"], 2);
  try {
    const server = net.createServer();
    const socket = dgram.createSocket("udp4");
    assert.throws(
      () => sentinel.observe(() => server.listen(0)),
      /unexpected-extension-tcp-listener/,
    );
    assert.throws(
      () => sentinel.observe(() => socket.bind(0)),
      /unexpected-extension-udp-listener/,
    );
    assert.equal(sentinel.evidence().tcpListenerAttempts, 1);
    assert.equal(sentinel.evidence().udpListenerAttempts, 1);
  } finally {
    sentinel.dispose();
  }
});

test("observation interval rejects asynchronous TCP and UDP initiation", async () => {
  const sentinel = installExtensionInitiationSentinel(process.execPath, ["--approved"], 2);
  const server = net.createServer();
  const socket = dgram.createSocket("udp4");
  const endObservation = sentinel.beginObservation();
  try {
    await Promise.resolve();
    assert.throws(() => server.listen(0), /unexpected-extension-tcp-listener/);
    await new Promise((resolve) => setImmediate(resolve));
    assert.throws(() => socket.bind(0), /unexpected-extension-udp-listener/);
    assert.equal(sentinel.evidence().tcpListenerAttempts, 1);
    assert.equal(sentinel.evidence().udpListenerAttempts, 1);
  } finally {
    endObservation();
    sentinel.dispose();
  }
});

test("listeners outside every Flow observation interval remain unattributed", async () => {
  const sentinel = installExtensionInitiationSentinel(process.execPath, ["--approved"], 2);
  const server = net.createServer();
  const socket = dgram.createSocket("udp4");
  try {
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", resolve);
    });
    await new Promise((resolve, reject) => {
      socket.once("error", reject);
      socket.bind(0, "127.0.0.1", resolve);
    });
    assert.equal(sentinel.evidence().tcpListenerAttempts, 0);
    assert.equal(sentinel.evidence().udpListenerAttempts, 0);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    socket.close();
    sentinel.dispose();
  }
});

test("sentinel enforces sequential launch and total process bounds", async () => {
  const args = ["-e", "setTimeout(() => {}, 10_000)"];
  const sentinel = installExtensionInitiationSentinel(process.execPath, args, 1);
  try {
    const child = sentinel.observe(() =>
      childProcess.spawn(process.execPath, args, { shell: false }),
    );
    assert.throws(
      () =>
        sentinel.observe(() =>
          childProcess.spawn(process.execPath, args, { shell: false }),
        ),
      /flow-language-server-launch-limit|overlapping-flow-language-server-process/,
    );
    child.kill();
    await new Promise((resolve) => child.once("exit", resolve));
    assert.throws(
      () =>
        sentinel.observe(() =>
          childProcess.spawn(process.execPath, args, { shell: false }),
        ),
      /flow-language-server-launch-limit/,
    );
    assert.deepEqual(sentinel.evidence(), {
      activeFlowLanguageServers: 0,
      flowLanguageServerLaunches: 1,
      maxConcurrentFlowLanguageServers: 1,
      tcpListenerAttempts: 0,
      udpListenerAttempts: 0,
      unexpectedChildProcessAttempts: 0,
    });
  } finally {
    sentinel.dispose();
  }
});

test("sentinel accepts an exited child before its delayed exit listener", async () => {
  const args = ["-e", "setTimeout(() => {}, 10_000)"];
  const sentinel = installExtensionInitiationSentinel(process.execPath, args, 2);
  try {
    const first = sentinel.observe(() =>
      childProcess.spawn(process.execPath, args, { shell: false }),
    );
    first.removeAllListeners("exit");
    first.kill();
    await new Promise((resolve) => first.once("close", resolve));
    assert(first.exitCode !== null || first.signalCode !== null);

    const second = sentinel.observe(() =>
      childProcess.spawn(process.execPath, args, { shell: false }),
    );
    second.kill();
    await new Promise((resolve) => second.once("exit", resolve));
    assert.deepEqual(sentinel.evidence(), {
      activeFlowLanguageServers: 0,
      flowLanguageServerLaunches: 2,
      maxConcurrentFlowLanguageServers: 1,
      tcpListenerAttempts: 0,
      udpListenerAttempts: 0,
      unexpectedChildProcessAttempts: 0,
    });
  } finally {
    sentinel.dispose();
  }
});

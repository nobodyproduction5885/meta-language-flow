import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const root = new URL("../", import.meta.url);

async function json(path) {
  return JSON.parse(await readFile(new URL(path, root), "utf8"));
}

test("manifest is private, unpublished, and narrowly activated", async () => {
  const manifest = await json("package.json");
  assert.equal(manifest.private, true);
  assert.equal(manifest.license, "UNLICENSED");
  assert.match(manifest.version, /private/);
  for (const publicationField of ["publisher", "repository", "bugs", "homepage"] ) {
    assert.equal(manifest[publicationField], undefined);
  }
  assert.deepEqual(manifest.activationEvents, [
    "onLanguage:flow",
    "onCommand:flow.restartLanguageServer",
    "onCommand:flow.showLanguageServerOutput",
  ]);
  assert.deepEqual(manifest.contributes.languages[0].extensions, [".flow"]);
  assert.equal(manifest.contributes.grammars[0].scopeName, "source.flow");
});

test("manifest contributes only the two non-executing commands", async () => {
  const manifest = await json("package.json");
  assert.deepEqual(
    manifest.contributes.commands.map(({ command }) => command),
    ["flow.restartLanguageServer", "flow.showLanguageServerOutput"],
  );
  assert.equal(JSON.stringify(manifest.contributes.commands).includes("flow.run"), false);
});

test("configuration is bounded and never enables formatting on save", async () => {
  const manifest = await json("package.json");
  const properties = manifest.contributes.configuration.properties;
  assert.equal(properties["flow.executablePath"].default, "flow");
  assert.deepEqual(properties["flow.serverArguments"].default, []);
  assert.equal(properties["flow.serverArguments"].maxItems, 8);
  assert.deepEqual(properties["flow.trace.server"].enum, ["off", "messages", "verbose"]);
  assert.equal(properties["editor.formatOnSave"], undefined);
  assert.equal(manifest.scripts["test:extension-host"], "node ./scripts/run-extension-host.mjs");
});

test("language configuration reflects real line comments, pairs, and blocks", async () => {
  const configuration = await json("language-configuration.json");
  assert.equal(configuration.comments.lineComment, "#");
  assert.equal(configuration.comments.blockComment, undefined);
  for (const pair of configuration.autoClosingPairs) {
    assert.ok(pair.notIn.includes("string"));
    assert.ok(pair.notIn.includes("comment"));
  }
  assert.doesNotThrow(() => new RegExp(configuration.indentationRules.increaseIndentPattern));
  assert.doesNotThrow(() => new RegExp(configuration.indentationRules.decreaseIndentPattern));
  assert.doesNotThrow(() => new RegExp(configuration.wordPattern));
  assert.match("workflow sample(value):", new RegExp(configuration.indentationRules.increaseIndentPattern));
  assert.equal(configuration.onEnterRules[0].action.indentAction, "indent");
  assert.match("content |", new RegExp(configuration.onEnterRules[0].beforeText));
  assert.match("  | replace(\"a\", \"b\")", new RegExp(configuration.onEnterRules[2].beforeText));
});

test("extension source owns only the exact LanguageClient server process", async () => {
  const source = await readFile(new URL("src/extension.ts", root), "utf8");
  const launch = await readFile(new URL("src/launch.ts", root), "utf8");
  assert.match(source, /new LanguageClient\(/);
  assert.match(source, /flow\.restartLanguageServer/);
  assert.match(source, /flow\.showLanguageServerOutput/);
  assert.match(source, /workspace\.isTrusted/);
  assert.match(source, /childProcess\.spawn\(command\.command, command\.args/);
  assert.match(source, /waitForServerProcessExit/);
  assert.match(source, /cleanupRetainedServerProcess/);
  assert.match(source, /retainedProcess\.kill\(\)/);
  assert.match(source, /server-process-still-active/);
  assert.doesNotMatch(source, /if \(current === undefined\) \{\s*disposeSynchronizedWatchers/);
  assert.match(launch, /options: \{ shell: false \}/);
  for (const forbidden of ["flow run", "createConnection", "fetch(", "http.request", "https.request"] ) {
    assert.equal(`${source}\n${launch}`.includes(forbidden), false, forbidden);
  }
});

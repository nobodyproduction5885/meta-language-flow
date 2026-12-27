import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import test from "node:test";

import oniguruma from "vscode-oniguruma";
import textmate from "vscode-textmate";

const { loadWASM, OnigScanner, OnigString } = oniguruma;
const { parseRawGrammar, Registry } = textmate;

const require = createRequire(import.meta.url);
const root = new URL("../", import.meta.url);

async function loadGrammar() {
  const wasm = await readFile(require.resolve("vscode-oniguruma/release/onig.wasm"));
  await loadWASM(wasm.buffer.slice(wasm.byteOffset, wasm.byteOffset + wasm.byteLength));
  const grammarPath = new URL("syntaxes/flow.tmLanguage.json", root);
  const rawGrammar = parseRawGrammar(await readFile(grammarPath, "utf8"), grammarPath.pathname);
  const registry = new Registry({
    onigLib: Promise.resolve({
      createOnigScanner: (sources) => new OnigScanner(sources),
      createOnigString: (text) => new OnigString(text),
    }),
    loadGrammar: async (scopeName) => scopeName === "source.flow" ? rawGrammar : null,
  });
  return registry.loadGrammar("source.flow");
}

test("TextMate golden fixtures preserve strings and highlight stable syntax", async () => {
  const grammar = await loadGrammar();
  assert.ok(grammar);
  const cases = JSON.parse(await readFile(new URL("test/fixtures/grammar-cases.json", root), "utf8"));
  for (const fixture of cases) {
    let ruleStack = null;
    const tokensByLine = [];
    for (const line of fixture.lines) {
      const result = grammar.tokenizeLine(line, ruleStack);
      ruleStack = result.ruleStack;
      tokensByLine.push(result.tokens.map((token) => ({
        scopes: token.scopes,
        text: line.slice(token.startIndex, token.endIndex),
      })));
    }
    for (const expectation of fixture.expect) {
      const tokens = tokensByLine[expectation.line];
      const scopedText = tokens
        .filter((token) => token.scopes.includes(expectation.scope))
        .map((token) => token.text)
        .join("");
      assert.ok(
        scopedText.includes(expectation.text),
        `${fixture.name}: expected ${JSON.stringify(expectation)}, got ${JSON.stringify(tokens)}`,
      );
    }
  }
});

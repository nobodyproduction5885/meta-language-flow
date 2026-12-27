import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const directory = path.dirname(fileURLToPath(import.meta.url));
const repository = path.resolve(directory, "../../..");
const argumentsList = process.argv.slice(2);
const pythonIndex = argumentsList.indexOf("--python");
if (pythonIndex < 0 || pythonIndex + 1 >= argumentsList.length) {
  console.error("Extension Host acceptance requires --python <exact-python-executable>.");
  process.exit(2);
}
const python = path.resolve(argumentsList[pythonIndex + 1]);
if (!existsSync(python)) {
  console.error("The supplied Python executable does not exist.");
  process.exit(2);
}
argumentsList.splice(pythonIndex, 2);
const runner = path.join(repository, "scripts", "run_vscode_extension_host.py");
const completed = spawnSync(python, [runner, ...argumentsList], {
  cwd: repository,
  env: process.env,
  shell: false,
  stdio: "inherit",
  windowsHide: true,
});
if (completed.error !== undefined) {
  console.error("The Extension Host acceptance runner could not start.");
  process.exit(1);
}
process.exit(completed.status ?? 1);

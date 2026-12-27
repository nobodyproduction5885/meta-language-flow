export const AUTHORING_DIAGNOSTIC_CONTRACT_VERSION = "1.0";
export const FORMATTER_CONTRACT_VERSION = "1.0";
export const LANGUAGE_SERVICE_CONTRACT_VERSION = "1.0";
export const LSP_CAPABILITY_CONTRACT_VERSION = "1.0";
export const MAX_CONFIGURED_ARGUMENTS = 8;
export const MAX_CONFIGURED_ARGUMENT_LENGTH = 128;
export const DEFAULT_RESTART_LIMIT = 2;
export const DEFAULT_RESTART_WINDOW_MS = 60_000;

export interface ServerCommand {
  readonly command: string;
  readonly args: string[];
  readonly options: {
    readonly shell: false;
  };
}

export type StartFailure =
  | "incompatible-server"
  | "invalid-configuration"
  | "missing-executable"
  | "server-start-failed";

export interface CompatibilityResult {
  readonly compatible: boolean;
  readonly category: "compatible" | "missing-capability" | "missing-contract";
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function validateExecutable(value: unknown): string {
  if (typeof value !== "string") {
    throw new Error("invalid-executable");
  }
  const executable = value.trim();
  if (executable.length === 0 || executable.length > 32_767 || executable.includes("\0")) {
    throw new Error("invalid-executable");
  }
  return executable;
}

export function validateServerArguments(value: unknown): string[] {
  if (!Array.isArray(value) || value.length > MAX_CONFIGURED_ARGUMENTS) {
    throw new Error("invalid-server-arguments");
  }
  for (const argument of value) {
    if (
      typeof argument !== "string" ||
      argument.length === 0 ||
      argument.length > MAX_CONFIGURED_ARGUMENT_LENGTH ||
      argument.includes("\0")
    ) {
      throw new Error("invalid-server-arguments");
    }
  }

  // The v1 CLI has no optional LSP flags. In particular, callers cannot change
  // the transport or smuggle another Flow command into the launch request.
  if (value.length !== 0) {
    throw new Error("unsupported-server-argument");
  }
  return [];
}

export function buildServerCommand(executableValue: unknown, argumentsValue: unknown): ServerCommand {
  const executable = validateExecutable(executableValue);
  const additionalArguments = validateServerArguments(argumentsValue);
  return {
    command: executable,
    args: ["lsp", ...additionalArguments, "--stdio"],
    options: { shell: false },
  };
}

function hasTextSynchronization(value: unknown): boolean {
  if (value === 1) {
    return true;
  }
  return isRecord(value) && value.change === 1;
}

export function checkServerCompatibility(value: unknown): CompatibilityResult {
  if (!isRecord(value)) {
    return { compatible: false, category: "missing-contract" };
  }
  const serverInfo = value.serverInfo;
  if (
    !isRecord(serverInfo) ||
    serverInfo.name !== "flow" ||
    typeof serverInfo.version !== "string" ||
    serverInfo.version.length === 0
  ) {
    return { compatible: false, category: "missing-contract" };
  }
  const capabilities = value.capabilities;
  if (!isRecord(capabilities)) {
    return { compatible: false, category: "missing-capability" };
  }
  const requiredProviders = [
    "completionProvider",
    "definitionProvider",
    "documentFormattingProvider",
    "documentSymbolProvider",
    "hoverProvider",
    "referencesProvider",
  ] as const;
  const hasProviders = requiredProviders.every((name) => Boolean(capabilities[name]));
  if (!hasProviders || !hasTextSynchronization(capabilities.textDocumentSync)) {
    return { compatible: false, category: "missing-capability" };
  }
  const experimental = capabilities.experimental;
  const contracts = isRecord(experimental) ? experimental.flowContracts : undefined;
  if (
    !isRecord(contracts) ||
    contracts.authoringDiagnostic !== AUTHORING_DIAGNOSTIC_CONTRACT_VERSION ||
    contracts.formatter !== FORMATTER_CONTRACT_VERSION ||
    contracts.languageService !== LANGUAGE_SERVICE_CONTRACT_VERSION ||
    contracts.lsp !== LSP_CAPABILITY_CONTRACT_VERSION
  ) {
    return { compatible: false, category: "missing-contract" };
  }
  return { compatible: true, category: "compatible" };
}

export function classifyStartFailure(error: unknown): StartFailure {
  if (isRecord(error) && error.code === "ENOENT") {
    return "missing-executable";
  }
  return "server-start-failed";
}

export function startFailureMessage(category: StartFailure): string {
  switch (category) {
    case "incompatible-server":
      return "The installed Flow server is incompatible with editor contract 1.0. Syntax highlighting remains active.";
    case "invalid-configuration":
      return "Flow server configuration is invalid. Syntax highlighting remains active.";
    case "missing-executable":
      return "The Flow executable was not found. Configure flow.executablePath; syntax highlighting remains active.";
    case "server-start-failed":
      return "The Flow language server could not start. Syntax highlighting remains active.";
  }
}

export async function withTimeout<T>(operation: Promise<T>, timeoutMs: number): Promise<T> {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) {
    throw new Error("invalid-timeout");
  }
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      operation,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error("operation-timeout")), timeoutMs);
      }),
    ]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

export class RestartBudget {
  readonly #attempts: number[] = [];
  readonly #limit: number;
  readonly #windowMs: number;

  public constructor(limit = DEFAULT_RESTART_LIMIT, windowMs = DEFAULT_RESTART_WINDOW_MS) {
    if (!Number.isSafeInteger(limit) || limit < 0 || !Number.isSafeInteger(windowMs) || windowMs <= 0) {
      throw new Error("invalid-restart-budget");
    }
    this.#limit = limit;
    this.#windowMs = windowMs;
  }

  public allow(now = Date.now()): boolean {
    while (this.#attempts.length > 0 && (this.#attempts[0] ?? now) <= now - this.#windowMs) {
      this.#attempts.shift();
    }
    if (this.#attempts.length >= this.#limit) {
      return false;
    }
    this.#attempts.push(now);
    return true;
  }

  public reset(): void {
    this.#attempts.splice(0, this.#attempts.length);
  }
}

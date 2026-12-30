#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import {
  buildReceipt,
  computeDefaultOutputPath,
  formatReceiptJson,
  formatReceiptTable,
  InvalidHarError,
  scrubContent,
  type InputFormat
} from "./index.js";

const VERSION = "1.0.0";

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
}

const defaultIo: CliIo = {
  stdout: (text: string) => {
    process.stdout.write(text);
  },
  stderr: (text: string) => {
    process.stderr.write(text);
  }
};

interface ParsedCliArgs {
  inputPath?: string;
  outputPath?: string;
  toStdout: boolean;
  asJson: boolean;
  quiet: boolean;
  help: boolean;
  version: boolean;
  format?: InputFormat;
  error?: string;
}

function getHelpText(): string {
  return [
    "noretain-har-scrub - Local zero-dependency HAR and .env secret scrubber",
    "",
    "Usage:",
    "  npx noretain-har-scrub <file.har|file.env> [options]",
    "",
    "Options:",
    "  --stdout             Write scrubbed content to stdout (receipt goes to stderr)",
    "  -o, --output <path>  Write scrubbed content to a custom output file path",
    "  --json               Print the redaction receipt as JSON",
    "  --format <har|env>   Force parser format (auto-detected from filename/content)",
    "  -q, --quiet          Suppress the redaction receipt",
    "  -h, --help           Show this help message",
    "  -v, --version        Show CLI version",
    "",
    "Exit Codes:",
    "  0  Scrubbed successfully",
    "  1  File I/O or HAR parse error",
    "  2  Invalid CLI arguments",
    "",
    "Browser UI (100% local, zero egress): https://noretain.com/tools/"
  ].join("\n");
}

export function parseCliArgs(argv: string[]): ParsedCliArgs {
  const result: ParsedCliArgs = {
    toStdout: false,
    asJson: false,
    quiet: false,
    help: false,
    version: false
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === undefined) {
      continue;
    }

    if (arg === "-h" || arg === "--help") {
      result.help = true;
      continue;
    }
    if (arg === "-v" || arg === "--version") {
      result.version = true;
      continue;
    }
    if (arg === "--stdout") {
      result.toStdout = true;
      continue;
    }
    if (arg === "--json") {
      result.asJson = true;
      continue;
    }
    if (arg === "-q" || arg === "--quiet") {
      result.quiet = true;
      continue;
    }
    if (arg === "-o" || arg === "--output") {
      const next = argv[i + 1];
      if (!next || next.startsWith("-")) {
        result.error = `Missing file path after ${arg}.`;
        return result;
      }
      result.outputPath = next;
      i += 1;
      continue;
    }
    if (arg.startsWith("--output=")) {
      const val = arg.slice("--output=".length);
      if (!val) {
        result.error = "Missing file path in --output=<path>.";
        return result;
      }
      result.outputPath = val;
      continue;
    }
    if (arg === "--format") {
      const next = argv[i + 1]?.toLowerCase();
      if (next !== "har" && next !== "env") {
        result.error = 'Invalid value for --format. Expected "har" or "env".';
        return result;
      }
      result.format = next;
      i += 1;
      continue;
    }
    if (arg.startsWith("--format=")) {
      const val = arg.slice("--format=".length).toLowerCase();
      if (val !== "har" && val !== "env") {
        result.error = 'Invalid value for --format. Expected "har" or "env".';
        return result;
      }
      result.format = val;
      continue;
    }
    if (arg.startsWith("-")) {
      result.error = `Unknown option: ${arg}`;
      return result;
    }

    if (result.inputPath !== undefined) {
      result.error = `Unexpected extra positional argument: ${arg}`;
      return result;
    }
    result.inputPath = arg;
  }

  if (result.toStdout && result.outputPath !== undefined) {
    result.error = "Cannot combine --stdout with --output.";
    return result;
  }

  return result;
}

export function runCli(argv: string[], io: CliIo = defaultIo): number {
  const parsed = parseCliArgs(argv);

  if (parsed.help) {
    io.stdout(`${getHelpText()}\n`);
    return 0;
  }

  if (parsed.version) {
    io.stdout(`${VERSION}\n`);
    return 0;
  }

  if (parsed.error) {
    io.stderr(`Error: ${parsed.error}\nRun "noretain-har-scrub --help" for usage.\n`);
    return 2;
  }

  if (!parsed.inputPath) {
    io.stderr(
      'Error: Missing input file path (<file.har|file.env>).\nRun "noretain-har-scrub --help" for usage.\n'
    );
    return 2;
  }

  let rawContent: string;
  try {
    const stat = fs.statSync(parsed.inputPath);
    if (stat.isDirectory()) {
      io.stderr(`Error: Input path is a directory, expected a .har or .env file: ${parsed.inputPath}\n`);
      return 1;
    }
    rawContent = fs.readFileSync(parsed.inputPath, "utf8");
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code === "ENOENT") {
      io.stderr(`Error: Input file not found: ${parsed.inputPath}\n`);
    } else if (code === "EACCES" || code === "EPERM") {
      io.stderr(`Error: Permission denied reading file: ${parsed.inputPath}\n`);
    } else {
      io.stderr(`Error: Unable to read input file: ${parsed.inputPath}\n`);
    }
    return 1;
  }

  let scrubResult;
  try {
    scrubResult = scrubContent(
      rawContent,
      parsed.inputPath,
      parsed.format ? { format: parsed.format } : undefined
    );
  } catch (err) {
    if (err instanceof InvalidHarError) {
      io.stderr(`Error: ${err.message}\n`);
    } else {
      io.stderr("Error: Failed to parse and scrub input file.\n");
    }
    return 1;
  }

  const destinationLabel = parsed.toStdout
    ? "stdout"
    : (parsed.outputPath ?? computeDefaultOutputPath(parsed.inputPath, scrubResult.format));

  if (parsed.toStdout) {
    io.stdout(scrubResult.content);
  } else {
    try {
      const parentDir = path.dirname(destinationLabel);
      if (parentDir && parentDir !== ".") {
        fs.mkdirSync(parentDir, { recursive: true });
      }
      fs.writeFileSync(destinationLabel, scrubResult.content, "utf8");
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (code === "EACCES" || code === "EPERM") {
        io.stderr(`Error: Permission denied writing output file: ${destinationLabel}\n`);
      } else {
        io.stderr(`Error: Unable to write output file: ${destinationLabel}\n`);
      }
      return 1;
    }
  }

  if (!parsed.quiet) {
    const receiptParams: Parameters<typeof buildReceipt>[0] = {
      format: scrubResult.format,
      input: parsed.inputPath,
      output: destinationLabel,
      totalRedactions: scrubResult.totalRedactions,
      counts: scrubResult.counts
    };
    if (scrubResult.entriesScanned !== undefined) {
      receiptParams.entriesScanned = scrubResult.entriesScanned;
    }
    const receipt = buildReceipt(receiptParams);
    const formatted = parsed.asJson ? formatReceiptJson(receipt) : formatReceiptTable(receipt);
    const targetStream = parsed.toStdout ? io.stderr : io.stdout;
    targetStream(`${formatted}\n`);
  }

  return 0;
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (!entry) {
    return false;
  }
  try {
    return fs.realpathSync(entry) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return path.resolve(entry) === path.resolve(fileURLToPath(import.meta.url));
  }
}

if (isMainModule()) {
  process.exitCode = runCli(process.argv.slice(2));
}

import {
  REDACTION_CATEGORIES,
  type InputFormat,
  type RedactionCategory,
  type RedactionReceipt
} from "./types.js";

const CATEGORY_LABELS: Record<RedactionCategory, string> = {
  auth_header: "HTTP Auth / API Key Header",
  cookie: "HTTP Cookie / Set-Cookie",
  query_param: "Sensitive URL Query Param",
  body_secret: "Sensitive Body / Form Field",
  env_secret: "Sensitive .env Variable",
  stripe_key: "Stripe Secret / Webhook Key",
  github_pat: "GitHub Personal Access Token",
  aws_key: "AWS Access / Secret Key",
  slack_token: "Slack Token / Webhook",
  jwt: "JSON Web Token (JWT)",
  pem_private_key: "PEM Private Key",
  db_uri: "Database / Cache URI Credentials",
  pan: "Payment Card Number (Luhn PAN)",
  high_entropy_secret: "High-Entropy Secret Token"
};

export class ReceiptTracker {
  private readonly map = new Map<RedactionCategory, number>();

  public record(category: RedactionCategory, count = 1): void {
    if (count <= 0) {
      return;
    }
    this.map.set(category, (this.map.get(category) ?? 0) + count);
  }

  public get totalRedactions(): number {
    let sum = 0;
    for (const value of this.map.values()) {
      sum += value;
    }
    return sum;
  }

  public toCounts(): Partial<Record<RedactionCategory, number>> {
    const out: Partial<Record<RedactionCategory, number>> = {};
    for (const category of REDACTION_CATEGORIES) {
      const value = this.map.get(category);
      if (value !== undefined && value > 0) {
        out[category] = value;
      }
    }
    return out;
  }

  public firstCategory(): RedactionCategory | undefined {
    for (const category of REDACTION_CATEGORIES) {
      if ((this.map.get(category) ?? 0) > 0) {
        return category;
      }
    }
    return undefined;
  }
}

export function buildReceipt(params: {
  format: InputFormat;
  input: string;
  output: string;
  entriesScanned?: number;
  totalRedactions: number;
  counts: Partial<Record<RedactionCategory, number>>;
}): RedactionReceipt {
  const receipt: RedactionReceipt = {
    tool: "noretain-har-scrub",
    format: params.format,
    input: params.input,
    output: params.output,
    totalRedactions: params.totalRedactions,
    counts: params.counts
  };
  if (params.entriesScanned !== undefined) {
    receipt.entriesScanned = params.entriesScanned;
  }
  return receipt;
}

export function formatReceiptJson(receipt: RedactionReceipt): string {
  return JSON.stringify(receipt, null, 2);
}

export function formatReceiptTable(receipt: RedactionReceipt): string {
  const lines: string[] = [];
  lines.push("noretain-har-scrub Redaction Receipt");
  lines.push(`Input:   ${receipt.input} (${receipt.format.toUpperCase()})`);
  lines.push(`Output:  ${receipt.output}`);
  if (receipt.entriesScanned !== undefined) {
    lines.push(`Entries: ${receipt.entriesScanned}`);
  }
  lines.push("");

  const activeRows: Array<{ key: RedactionCategory; label: string; count: string }> = [];
  for (const category of REDACTION_CATEGORIES) {
    const count = receipt.counts[category];
    if (count !== undefined && count > 0) {
      activeRows.push({
        key: category,
        label: CATEGORY_LABELS[category],
        count: String(count)
      });
    }
  }

  if (activeRows.length === 0) {
    lines.push("No secrets or credentials detected (0 redactions).");
    return lines.join("\n");
  }

  const headerType = "Secret Type";
  const headerId = "Category ID";
  const headerCount = "Count";

  const labelWidth = Math.max(
    headerType.length,
    ...activeRows.map((row) => row.label.length)
  );
  const idWidth = Math.max(
    headerId.length,
    ...activeRows.map((row) => row.key.length)
  );
  const countWidth = Math.max(
    headerCount.length,
    String(receipt.totalRedactions).length,
    ...activeRows.map((row) => row.count.length)
  );

  const rule = `${"-".repeat(labelWidth)}  ${"-".repeat(idWidth)}  ${"-".repeat(countWidth)}`;
  lines.push(
    `${headerType.padEnd(labelWidth)}  ${headerId.padEnd(idWidth)}  ${headerCount.padStart(countWidth)}`
  );
  lines.push(rule);

  for (const row of activeRows) {
    lines.push(
      `${row.label.padEnd(labelWidth)}  ${row.key.padEnd(idWidth)}  ${row.count.padStart(countWidth)}`
    );
  }

  lines.push(rule);
  lines.push(
    `${"Total Redactions".padEnd(labelWidth + 2 + idWidth)}  ${String(receipt.totalRedactions).padStart(countWidth)}`
  );

  return lines.join("\n");
}

export const REDACTION_CATEGORIES = [
  "auth_header",
  "cookie",
  "query_param",
  "body_secret",
  "env_secret",
  "stripe_key",
  "github_pat",
  "aws_key",
  "slack_token",
  "jwt",
  "pem_private_key",
  "db_uri",
  "pan",
  "high_entropy_secret"
] as const;

export type RedactionCategory = (typeof REDACTION_CATEGORIES)[number];

export type InputFormat = "har" | "env";

export interface RedactionReceipt {
  tool: "noretain-har-scrub";
  format: InputFormat;
  input: string;
  output: string;
  entriesScanned?: number;
  totalRedactions: number;
  counts: Partial<Record<RedactionCategory, number>>;
}

export interface ScrubResult {
  content: string;
  format: InputFormat;
  entriesScanned?: number;
  totalRedactions: number;
  counts: Partial<Record<RedactionCategory, number>>;
}

export interface ScrubOptions {
  format?: InputFormat;
}

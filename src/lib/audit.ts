import crypto from "node:crypto";
import { isIP } from "node:net";
import { db } from "@/db";
import { auditLogs, type AuditOutcome } from "@/db/schema";

const MAX_USER_AGENT_LENGTH = 512;

export interface AuditLogInput {
  eventType: string;
  actorUserId?: string | null;
  targetUserId?: string | null;
  appId?: string | null;
  ipAddress?: string | null;
  userAgent?: string | null;
  outcome: AuditOutcome;
  metadata?: Record<string, unknown>;
}

function extractFirstValidIp(headerValue: string | null): string | null {
  if (!headerValue) {
    return null;
  }
  for (const rawPart of headerValue.split(",")) {
    const candidate = rawPart.trim();
    if (candidate.length > 0 && isIP(candidate) !== 0) {
      return candidate;
    }
  }
  return null;
}

function sanitizeUserAgent(headerValue: string | null): string | null {
  if (!headerValue) {
    return null;
  }
  const cleaned = headerValue
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .trim()
    .slice(0, MAX_USER_AGENT_LENGTH);
  return cleaned.length > 0 ? cleaned : null;
}

export function getRequestMeta(headers: Headers): {
  ipAddress: string | null;
  userAgent: string | null;
} {
  const ipAddress =
    extractFirstValidIp(headers.get("x-forwarded-for")) ??
    extractFirstValidIp(headers.get("x-real-ip"));
  const userAgent = sanitizeUserAgent(headers.get("user-agent"));
  return { ipAddress, userAgent };
}

export async function writeAuditLog(entry: AuditLogInput): Promise<void> {
  try {
    await db.insert(auditLogs).values({
      id: crypto.randomUUID(),
      eventType: entry.eventType,
      actorUserId: entry.actorUserId ?? null,
      targetUserId: entry.targetUserId ?? null,
      appId: entry.appId ?? null,
      ipAddress: entry.ipAddress ?? null,
      userAgent: entry.userAgent ?? null,
      outcome: entry.outcome,
      metadata: entry.metadata ?? {},
    });
  } catch (err) {
    const code =
      err instanceof Error && "code" in err && typeof err.code === "string"
        ? err.code
        : undefined;
    console.error("[audit] Failed to persist audit log entry", {
      eventType: entry.eventType,
      outcome: entry.outcome,
      errorName: err instanceof Error ? err.name : "UnknownError",
      ...(code ? { code } : {}),
    });
  }
}

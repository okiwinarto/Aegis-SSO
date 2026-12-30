import type { NextRequest } from "next/server";
import { AUDIT_OUTCOMES, type AuditOutcome } from "@/db/schema";
import { noStoreJson } from "@/lib/account/api-guard";
import {
  DEFAULT_AUDIT_LOG_LIMIT,
  MAX_AUDIT_LOG_LIMIT,
  listAuditLogs,
} from "@/lib/admin/queries";
import { handleAdminRouteError, requireAdminApi } from "@/lib/auth/admin-guard";

export const dynamic = "force-dynamic";

const EVENT_TYPE_RE = /^[a-zA-Z0-9._-]{1,100}$/;
const APP_ID_RE = /^[a-zA-Z0-9._:-]{1,128}$/;
const POSITIVE_INT_RE = /^\d+$/;
const DATE_ONLY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const ISO_DATETIME_TZ_RE =
  /^(\d{4})-(\d{2})-(\d{2})T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:\d{2})$/;
const MAX_QUERY_LENGTH = 120;
const MAX_PAGE = 100_000;

function isValidCalendarDate(year: number, month: number, day: number): boolean {
  if (month < 1 || month > 12 || day < 1 || day > 31) {
    return false;
  }
  const dt = new Date(Date.UTC(year, month - 1, day));
  return (
    dt.getUTCFullYear() === year &&
    dt.getUTCMonth() === month - 1 &&
    dt.getUTCDate() === day
  );
}

function parseDateParam(raw: string, bound: "from" | "to"): Date | null {
  const dateOnlyMatch = DATE_ONLY_RE.exec(raw);
  if (dateOnlyMatch) {
    const year = Number(dateOnlyMatch[1]);
    const month = Number(dateOnlyMatch[2]);
    const day = Number(dateOnlyMatch[3]);
    if (!isValidCalendarDate(year, month, day)) {
      return null;
    }
    const suffix =
      bound === "from" ? "T00:00:00.000+07:00" : "T23:59:59.999+07:00";
    const parsed = new Date(`${raw}${suffix}`);
    return Number.isNaN(parsed.getTime()) ? null : parsed;
  }

  const isoMatch = ISO_DATETIME_TZ_RE.exec(raw);
  if (isoMatch) {
    const year = Number(isoMatch[1]);
    const month = Number(isoMatch[2]);
    const day = Number(isoMatch[3]);
    if (!isValidCalendarDate(year, month, day)) {
      return null;
    }
    const parsed = new Date(raw);
    return Number.isNaN(parsed.getTime()) ? null : parsed;
  }

  return null;
}

export async function GET(request: NextRequest) {
  try {
    await requireAdminApi(request, "admin");

    const { searchParams } = new URL(request.url);
    const rawEventType = searchParams.get("eventType")?.trim() ?? "";
    const rawOutcome = searchParams.get("outcome")?.trim() ?? "";
    const rawAppId = searchParams.get("appId")?.trim() ?? "";
    const rawQ = searchParams.get("q")?.trim() ?? "";
    const rawFrom = searchParams.get("from")?.trim() ?? "";
    const rawTo = searchParams.get("to")?.trim() ?? "";
    const rawPage = searchParams.get("page")?.trim() ?? "";
    const rawLimit = searchParams.get("limit")?.trim() ?? "";

    let eventType: string | undefined;
    if (rawEventType) {
      if (!EVENT_TYPE_RE.test(rawEventType)) {
        return noStoreJson({ error: "Parameter eventType tidak valid." }, 400);
      }
      eventType = rawEventType;
    }

    let outcome: AuditOutcome | undefined;
    if (rawOutcome) {
      if (!(AUDIT_OUTCOMES as readonly string[]).includes(rawOutcome)) {
        return noStoreJson(
          { error: "Parameter outcome harus success, denied, atau failed." },
          400,
        );
      }
      outcome = rawOutcome as AuditOutcome;
    }

    let appId: string | undefined;
    if (rawAppId) {
      if (!APP_ID_RE.test(rawAppId)) {
        return noStoreJson({ error: "Parameter appId tidak valid." }, 400);
      }
      appId = rawAppId;
    }

    let q: string | undefined;
    if (rawQ) {
      if (rawQ.length > MAX_QUERY_LENGTH) {
        return noStoreJson(
          { error: `Parameter pencarian maksimal ${MAX_QUERY_LENGTH} karakter.` },
          400,
        );
      }
      q = rawQ;
    }

    let from: Date | undefined;
    if (rawFrom) {
      const parsedFrom = parseDateParam(rawFrom, "from");
      if (!parsedFrom) {
        return noStoreJson(
          { error: "Parameter tanggal awal (from) tidak valid." },
          400,
        );
      }
      from = parsedFrom;
    }

    let to: Date | undefined;
    if (rawTo) {
      const parsedTo = parseDateParam(rawTo, "to");
      if (!parsedTo) {
        return noStoreJson(
          { error: "Parameter tanggal akhir (to) tidak valid." },
          400,
        );
      }
      to = parsedTo;
    }

    if (from && to && from.getTime() > to.getTime()) {
      return noStoreJson(
        { error: "Tanggal awal tidak boleh melebihi tanggal akhir." },
        400,
      );
    }

    let page = 1;
    if (rawPage) {
      if (!POSITIVE_INT_RE.test(rawPage)) {
        return noStoreJson(
          { error: "Parameter page harus berupa bilangan bulat positif." },
          400,
        );
      }
      const parsedPage = Number.parseInt(rawPage, 10);
      if (parsedPage < 1 || parsedPage > MAX_PAGE) {
        return noStoreJson(
          { error: `Parameter page harus antara 1 dan ${MAX_PAGE}.` },
          400,
        );
      }
      page = parsedPage;
    }

    let limit = DEFAULT_AUDIT_LOG_LIMIT;
    if (rawLimit) {
      if (!POSITIVE_INT_RE.test(rawLimit)) {
        return noStoreJson(
          { error: "Parameter limit harus berupa bilangan bulat positif." },
          400,
        );
      }
      const parsedLimit = Number.parseInt(rawLimit, 10);
      if (parsedLimit < 1) {
        return noStoreJson(
          { error: "Parameter limit harus minimal 1." },
          400,
        );
      }
      limit = Math.min(parsedLimit, MAX_AUDIT_LOG_LIMIT);
    }

    const result = await listAuditLogs({
      eventType,
      outcome,
      appId,
      q,
      from,
      to,
      page,
      limit,
    });

    return noStoreJson({
      items: result.items,
      pagination: result.pagination,
    });
  } catch (err) {
    return handleAdminRouteError(err, "admin-audit-logs-get");
  }
}

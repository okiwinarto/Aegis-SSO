import { APIError } from "better-auth/api";
import { exportJWK, generateKeyPair, jwtVerify } from "jose";
import { NextRequest } from "next/server";
import { getTableColumns, getTableName, is, SQL, type Column } from "drizzle-orm";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  account,
  appGroupAssignments,
  appUserAssignments,
  auditLogs,
  authSettings,
  groupMembers,
  groups,
  jwks,
  oauthAccessToken,
  oauthClient,
  oauthRefreshToken,
  portalApps,
  rateLimit,
  session,
  sessionAppGrants,
  user,
  userInvites,
} from "@/db/schema";

const APP_URL = "https://sso.oki.test";

type Row = Record<string, unknown>;

interface MemoryStore {
  user: Row[];
  account: Row[];
  session: Row[];
  user_invites: Row[];
  groups: Row[];
  group_members: Row[];
  portal_apps: Row[];
  app_user_assignments: Row[];
  app_group_assignments: Row[];
  oauth_client: Row[];
  oauth_access_token: Row[];
  oauth_refresh_token: Row[];
  session_app_grants: Row[];
  jwks: Row[];
  audit_logs: Row[];
  auth_settings: Row[];
  rate_limits: Row[];
}

function createEmptyStore(): MemoryStore {
  return {
    user: [],
    account: [],
    session: [],
    user_invites: [],
    groups: [],
    group_members: [],
    portal_apps: [],
    app_user_assignments: [],
    app_group_assignments: [],
    oauth_client: [],
    oauth_access_token: [],
    oauth_refresh_token: [],
    session_app_grants: [],
    jwks: [],
    audit_logs: [],
    auth_settings: [],
    rate_limits: [],
  };
}

function getColumnPropMap(table: unknown): Map<string, string> {
  const map = new Map<string, string>();
  const cols = getTableColumns(table as Parameters<typeof getTableColumns>[0]);
  for (const [prop, col] of Object.entries(cols)) {
    map.set(col.name, prop);
  }
  return map;
}

const TABLE_PROP_MAPS: Record<string, Map<string, string>> = {
  user: getColumnPropMap(user),
  account: getColumnPropMap(account),
  session: getColumnPropMap(session),
  user_invites: getColumnPropMap(userInvites),
  groups: getColumnPropMap(groups),
  group_members: getColumnPropMap(groupMembers),
  portal_apps: getColumnPropMap(portalApps),
  app_user_assignments: getColumnPropMap(appUserAssignments),
  app_group_assignments: getColumnPropMap(appGroupAssignments),
  oauth_client: getColumnPropMap(oauthClient),
  oauth_access_token: getColumnPropMap(oauthAccessToken),
  oauth_refresh_token: getColumnPropMap(oauthRefreshToken),
  session_app_grants: getColumnPropMap(sessionAppGrants),
  jwks: getColumnPropMap(jwks),
  audit_logs: getColumnPropMap(auditLogs),
  auth_settings: getColumnPropMap(authSettings),
  rate_limits: getColumnPropMap(rateLimit),
};

function getTableAliasName(table: unknown): string {
  const aliased = table as { [sym: symbol]: unknown; getSQL?: () => unknown };
  const sym = Object.getOwnPropertySymbols(table as object).find(
    (s) => s.description === "drizzle:Name" || String(s).includes("OriginalName"),
  );
  if (sym && typeof aliased[sym] === "string") {
    return aliased[sym] as string;
  }
  return getTableName(table as Parameters<typeof getTableName>[0]);
}

function getBaseTableName(table: unknown): keyof MemoryStore {
  const raw = table as { [sym: symbol]: unknown };
  const origSym = Object.getOwnPropertySymbols(table as object).find((s) =>
    String(s).includes("OriginalName"),
  );
  if (origSym && typeof raw[origSym] === "string") {
    return raw[origSym] as keyof MemoryStore;
  }
  return getTableName(table as Parameters<typeof getTableName>[0]) as keyof MemoryStore;
}

function getColumnKeyFromObject(col: Column): {
  tableAlias: string;
  prop: string;
  colName: string;
} {
  const table = col.table;
  const tableAlias = getTableName(table as Parameters<typeof getTableName>[0]);
  const baseTable = getBaseTableName(table);
  const propMap = TABLE_PROP_MAPS[baseTable];
  const prop = propMap?.get(col.name) ?? col.name;
  return { tableAlias, prop, colName: col.name };
}

function isColumn(value: unknown): value is Column {
  return (
    value !== null &&
    typeof value === "object" &&
    "name" in value &&
    "table" in value &&
    "dataType" in value
  );
}

function isParam(value: unknown): value is { value: unknown } {
  return (
    value !== null &&
    typeof value === "object" &&
    "value" in value &&
    "encoder" in value
  );
}

function likePatternToRegex(pattern: string, escapeChar = "\\"): RegExp {
  let out = "^";
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i]!;
    if (ch === escapeChar && i + 1 < pattern.length) {
      const next = pattern[i + 1]!;
      out += next.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      i += 1;
    } else if (ch === "%") {
      out += "[\\s\\S]*";
    } else if (ch === "_") {
      out += "[\\s\\S]";
    } else {
      out += ch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    }
  }
  out += "$";
  return new RegExp(out, "i");
}

interface SqlToken {
  kind: "str" | "col" | "val";
  text?: string;
  col?: { tableAlias: string; prop: string; colName: string };
  val?: unknown;
}

function flattenSql(sqlObj: SQL, out: SqlToken[] = []): SqlToken[] {
  for (const chunk of sqlObj.queryChunks) {
    if (is(chunk, SQL)) {
      flattenSql(chunk, out);
    } else if (isColumn(chunk)) {
      out.push({ kind: "col", col: getColumnKeyFromObject(chunk) });
    } else if (Array.isArray(chunk)) {
      const innerVals = chunk.map((item) =>
        isParam(item) ? item.value : item,
      );
      out.push({ kind: "val", val: innerVals });
    } else if (isParam(chunk)) {
      out.push({ kind: "val", val: chunk.value });
    } else if (
      chunk &&
      typeof chunk === "object" &&
      "value" in chunk &&
      Array.isArray((chunk as { value: unknown[] }).value)
    ) {
      const str = (chunk as { value: string[] }).value.join("");
      out.push({ kind: "str", text: str });
    } else if (chunk !== null && chunk !== undefined) {
      out.push({ kind: "val", val: chunk });
    }
  }
  return out;
}

function getRowValue(
  joined: Record<string, Row | null>,
  col: { tableAlias: string; prop: string; colName: string },
): unknown {
  const row = joined[col.tableAlias];
  if (!row) {
    return null;
  }
  if (col.prop in row) {
    return row[col.prop];
  }
  return row[col.colName] ?? null;
}

function compareValues(a: unknown, b: unknown): number {
  if (a instanceof Date || b instanceof Date) {
    const am = a instanceof Date ? a.getTime() : Date.parse(String(a));
    const bm = b instanceof Date ? b.getTime() : Date.parse(String(b));
    return am - bm;
  }
  if (typeof a === "number" && typeof b === "number") {
    return a - b;
  }
  const as = String(a ?? "");
  const bs = String(b ?? "");
  return as < bs ? -1 : as > bs ? 1 : 0;
}

function evalPredicate(
  expr: SQL | undefined,
  joined: Record<string, Row | null>,
): boolean {
  if (!expr) {
    return true;
  }
  const tokens = flattenSql(expr);
  let pos = 0;

  function peek(): SqlToken | undefined {
    return tokens[pos];
  }

  function peekText(): string {
    const tok = tokens[pos];
    return tok?.kind === "str" ? (tok.text ?? "") : "";
  }

  function skipEmpty() {
    while (pos < tokens.length) {
      const tok = tokens[pos]!;
      if (tok.kind === "str" && (tok.text ?? "").trim() === "") {
        pos += 1;
      } else {
        break;
      }
    }
  }

  function serializeFrom(startIdx: number): string {
    return tokens
      .slice(startIdx)
      .map((t) =>
        t.kind === "str"
          ? t.text ?? ""
          : t.kind === "col"
            ? `<COL:${t.col!.tableAlias}.${t.col!.prop}>`
            : `<VAL:${String(t.val)}>`,
      )
      .join("");
  }

  // Recursive descent on top-level parentheses, OR, AND
  function splitByKeyword(
    slice: SqlToken[],
    keyword: "and" | "or",
  ): SqlToken[][] {
    const parts: SqlToken[][] = [];
    let current: SqlToken[] = [];
    let depth = 0;
    const re = new RegExp(`^\\s*${keyword}\\s*$`, "i");

    for (const tok of slice) {
      if (tok.kind === "str") {
        const text = tok.text ?? "";
        let seg = "";
        let i = 0;
        while (i < text.length) {
          const ch = text[i]!;
          if (ch === "(") {
            depth += 1;
            seg += ch;
            i += 1;
          } else if (ch === ")") {
            depth -= 1;
            seg += ch;
            i += 1;
          } else if (depth === 0) {
            const rest = text.slice(i);
            const kwMatch = rest.match(
              new RegExp(`^(\\s+)(${keyword})(\\s+)`, "i"),
            );
            const kwStartMatch =
              seg.trim() === "" &&
              current.length > 0 &&
              rest.match(new RegExp(`^(${keyword})(\\s+)`, "i"));
            if (kwMatch) {
              if (seg.trim() !== "") {
                current.push({ kind: "str", text: seg });
              }
              parts.push(current);
              current = [];
              seg = "";
              i += kwMatch[0].length;
              continue;
            }
            if (kwStartMatch) {
              parts.push(current);
              current = [];
              seg = "";
              i += kwStartMatch[0].length;
              continue;
            }
            seg += ch;
            i += 1;
          } else {
            seg += ch;
            i += 1;
          }
        }
        if (seg.length > 0) {
          if (depth === 0 && re.test(seg) && current.length > 0) {
            parts.push(current);
            current = [];
          } else {
            current.push({ kind: "str", text: seg });
          }
        }
      } else {
        current.push(tok);
      }
    }
    if (current.length > 0) {
      parts.push(current);
    }
    return parts;
  }

  function stripOuterParens(slice: SqlToken[]): SqlToken[] {
    let items = slice.filter(
      (t) => !(t.kind === "str" && (t.text ?? "").trim() === ""),
    );
    while (items.length >= 2) {
      const first = items[0]!;
      const last = items[items.length - 1]!;
      const firstTrim = first.kind === "str" ? (first.text ?? "").trim() : "";
      const lastTrim = last.kind === "str" ? (last.text ?? "").trim() : "";
      if (!firstTrim.startsWith("(") || !lastTrim.endsWith(")")) {
        break;
      }
      // Verify the opening paren matches the very last closing paren
      let depth = 0;
      let wrapsWhole = true;
      for (let i = 0; i < items.length; i += 1) {
        const tok = items[i]!;
        if (tok.kind === "str") {
          const t = tok.text ?? "";
          for (let j = 0; j < t.length; j += 1) {
            if (t[j] === "(") depth += 1;
            if (t[j] === ")") {
              depth -= 1;
              if (depth === 0) {
                const restAfter = t.slice(j + 1).trim();
                const hasMore = i < items.length - 1 || restAfter.length > 0;
                if (hasMore) {
                  wrapsWhole = false;
                }
              }
            }
          }
        }
      }
      if (!wrapsWhole) {
        break;
      }
      const next: SqlToken[] = [];
      const firstIdx = first.text!.indexOf("(");
      const beforeFirst = first.text!.slice(firstIdx + 1);
      if (beforeFirst.length > 0) {
        next.push({ kind: "str", text: beforeFirst });
      }
      next.push(...items.slice(1, -1));
      const lastIdx = last.text!.lastIndexOf(")");
      const afterLast = last.text!.slice(0, lastIdx);
      if (afterLast.length > 0) {
        next.push({ kind: "str", text: afterLast });
      }
      items = next.filter(
        (t) => !(t.kind === "str" && (t.text ?? "").trim() === ""),
      );
    }
    return items;
  }

  function evalSlice(rawSlice: SqlToken[]): boolean {
    const slice = stripOuterParens(rawSlice);
    if (slice.length === 0) {
      return true;
    }

    const orParts = splitByKeyword(slice, "or");
    if (orParts.length > 1) {
      return orParts.some((part) => evalSlice(part));
    }

    const andParts = splitByKeyword(slice, "and");
    if (andParts.length > 1) {
      return andParts.every((part) => evalSlice(part));
    }

    const compactText = slice
      .map((t) => (t.kind === "str" ? (t.text ?? "") : t.kind === "col" ? "__COL__" : "__VAL__"))
      .join("")
      .replace(/\s+/g, " ")
      .trim()
      .toLowerCase();

    const cols = slice.filter((t) => t.kind === "col").map((t) => t.col!);
    const vals = slice.filter((t) => t.kind === "val").map((t) => t.val);

    // Handle lower(trim(col)) = val
    if (compactText === "lower(trim(__col__)) = __val__" && cols[0]) {
      const lhs = String(getRowValue(joined, cols[0]) ?? "").trim().toLowerCase();
      return lhs === String(vals[0] ?? "").trim().toLowerCase();
    }

    // Handle lower(col) = val
    if (compactText === "lower(__col__) = __val__" && cols[0]) {
      const lhs = String(getRowValue(joined, cols[0]) ?? "").toLowerCase();
      return lhs === String(vals[0] ?? "").toLowerCase();
    }

    // Handle col ILIKE val ESCAPE '\'
    if (
      compactText.startsWith("__col__ ilike __val__ escape") &&
      cols[0]
    ) {
      const rawVal = getRowValue(joined, cols[0]);
      if (rawVal === null || rawVal === undefined) {
        return false;
      }
      const pattern = String(vals[0] ?? "");
      return likePatternToRegex(pattern, "\\").test(String(rawVal));
    }

    // Handle col is null / col is not null
    if (compactText === "__col__ is null" && cols[0]) {
      const val = getRowValue(joined, cols[0]);
      return val === null || val === undefined;
    }
    if (compactText === "__col__ is not null" && cols[0]) {
      const val = getRowValue(joined, cols[0]);
      return val !== null && val !== undefined;
    }

    // Handle col in (v1, v2, ...) or col in [v1, v2, ...]
    if (
      ((compactText.startsWith("__col__ in (") && compactText.endsWith(")")) ||
        compactText === "__col__ in __val__") &&
      cols[0]
    ) {
      const lhs = getRowValue(joined, cols[0]);
      const list =
        vals.length === 1 && Array.isArray(vals[0]) ? vals[0] : vals;
      return list.some((v) => v === lhs);
    }

    // Handle col = col (join condition)
    if (compactText === "__col__ = __col__" && cols.length === 2) {
      const a = getRowValue(joined, cols[0]!);
      const b = getRowValue(joined, cols[1]!);
      return a !== null && a !== undefined && a === b;
    }

    // Handle simple binary comparisons: =, <>, !=, >, >=, <, <=
    const cmpMatch = compactText.match(/^__col__ (=|<>|!=|>=|<=|>|<) __val__$/);
    if (cmpMatch && cols[0]) {
      const op = cmpMatch[1]!;
      const lhs = getRowValue(joined, cols[0]);
      const rhs = vals[0];
      if (op === "=") {
        if (lhs instanceof Date && rhs instanceof Date) {
          return lhs.getTime() === rhs.getTime();
        }
        return lhs === rhs;
      }
      if (op === "<>" || op === "!=") {
        return lhs !== rhs;
      }
      if (lhs === null || lhs === undefined || rhs === null || rhs === undefined) {
        return false;
      }
      const cmp = compareValues(lhs, rhs);
      if (op === ">") return cmp > 0;
      if (op === ">=") return cmp >= 0;
      if (op === "<") return cmp < 0;
      if (op === "<=") return cmp <= 0;
    }

    // Silence unused helpers lint while preserving easy debug messages
    void peek;
    void peekText;
    void skipEmpty;
    throw new Error(
      `Unsupported SQL predicate in in-memory DB: ${compactText} | ${serializeFrom(0)}`,
    );
  }

  return evalSlice(tokens);
}

function projectRow(
  selection: Record<string, unknown> | undefined,
  joined: Record<string, Row | null>,
  baseAlias: string,
): Row {
  if (!selection) {
    return { ...(joined[baseAlias] ?? {}) };
  }
  const out: Row = {};
  for (const [key, spec] of Object.entries(selection)) {
    if (isColumn(spec)) {
      out[key] = getRowValue(joined, getColumnKeyFromObject(spec));
    } else if (is(spec, SQL)) {
      out[key] = spec;
    } else {
      out[key] = null;
    }
  }
  return out;
}

function createInMemoryDb(store: MemoryStore) {
  function applyWhereAndProject(params: {
    baseTable: unknown;
    joins: Array<{ type: "inner" | "left"; table: unknown; on: SQL }>;
    whereExpr?: SQL;
    orderByExprs: SQL[];
    selection?: Record<string, unknown>;
    limitNum?: number;
    offsetNum?: number;
    distinct?: boolean;
  }): Row[] {
    const baseName = getBaseTableName(params.baseTable);
    const baseAlias = getTableAliasName(params.baseTable);

    let rows: Array<Record<string, Row | null>> = store[baseName].map((r) => ({
      [baseAlias]: r,
    }));

    for (const join of params.joins) {
      const joinName = getBaseTableName(join.table);
      const joinAlias = getTableAliasName(join.table);
      const next: Array<Record<string, Row | null>> = [];
      for (const existing of rows) {
        let matched = false;
        for (const candidate of store[joinName]) {
          const combined = { ...existing, [joinAlias]: candidate };
          if (evalPredicate(join.on, combined)) {
            matched = true;
            next.push(combined);
          }
        }
        if (!matched && join.type === "left") {
          next.push({ ...existing, [joinAlias]: null });
        }
      }
      rows = next;
    }

    if (params.whereExpr) {
      rows = rows.filter((j) => evalPredicate(params.whereExpr, j));
    }

    // Detect count(*) aggregate queries
    if (params.selection) {
      const entries = Object.entries(params.selection);
      const isCountQuery =
        entries.length === 1 &&
        is(entries[0]![1], SQL) &&
        flattenSql(entries[0]![1] as SQL)
          .map((t) => (t.kind === "str" ? (t.text ?? "") : ""))
          .join("")
          .toLowerCase()
          .includes("count(");
      if (isCountQuery) {
        return [{ [entries[0]![0]]: rows.length }];
      }
    }

    if (params.orderByExprs.length > 0) {
      const specs = params.orderByExprs.map((expr) => {
        const tokens = flattenSql(expr);
        const colTok = tokens.find((t) => t.kind === "col");
        const dirText = tokens
          .filter((t) => t.kind === "str")
          .map((t) => t.text ?? "")
          .join("")
          .toLowerCase();
        return {
          col: colTok?.col,
          desc: dirText.includes("desc"),
        };
      });

      rows.sort((a, b) => {
        for (const spec of specs) {
          if (!spec.col) continue;
          const va = getRowValue(a, spec.col);
          const vb = getRowValue(b, spec.col);
          if (va === vb) continue;
          const cmp = compareValues(va, vb);
          if (cmp !== 0) {
            return spec.desc ? -cmp : cmp;
          }
        }
        return 0;
      });
    }

    let projected = rows.map((j) =>
      projectRow(params.selection, j, baseAlias),
    );

    if (params.distinct) {
      const seen = new Set<string>();
      projected = projected.filter((r) => {
        const key = JSON.stringify(r);
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      });
    }

    const start = params.offsetNum ?? 0;
    const end =
      params.limitNum !== undefined ? start + params.limitNum : undefined;
    return projected.slice(start, end);
  }

  function makeSelectBuilder(
    selection: Record<string, unknown> | undefined,
    distinct = false,
  ) {
    let baseTable: unknown;
    const joins: Array<{ type: "inner" | "left"; table: unknown; on: SQL }> = [];
    let whereExpr: SQL | undefined;
    let orderByExprs: SQL[] = [];
    let limitNum: number | undefined;
    let offsetNum: number | undefined;

    const execute = () =>
      applyWhereAndProject({
        baseTable,
        joins,
        whereExpr,
        orderByExprs,
        selection,
        limitNum,
        offsetNum,
        distinct,
      });

    const builder = {
      from(table: unknown) {
        baseTable = table;
        return builder;
      },
      innerJoin(table: unknown, on: SQL) {
        joins.push({ type: "inner", table, on });
        return builder;
      },
      leftJoin(table: unknown, on: SQL) {
        joins.push({ type: "left", table, on });
        return builder;
      },
      where(expr: SQL | undefined) {
        whereExpr = expr;
        return builder;
      },
      orderBy(...exprs: SQL[]) {
        orderByExprs = exprs;
        return builder;
      },
      limit(n: number) {
        limitNum = n;
        return builder;
      },
      offset(n: number) {
        offsetNum = n;
        return builder;
      },
      then(
        onFulfilled?: (val: Row[]) => unknown,
        onRejected?: (err: unknown) => unknown,
      ) {
        try {
          return Promise.resolve(execute()).then(onFulfilled, onRejected);
        } catch (err) {
          return Promise.reject(err).then(onFulfilled, onRejected);
        }
      },
    };
    return builder;
  }

  function applyDefaults(tableName: keyof MemoryStore, values: Row): Row {
    const now = new Date();
    const row: Row = { ...values };
    if (tableName === "audit_logs") {
      row.metadata ??= {};
      row.createdAt ??= now;
    } else if (tableName === "user_invites") {
      row.presetGroupIds ??= [];
      row.presetAppRoles ??= [];
      row.createdAt ??= now;
    } else if (tableName === "user") {
      row.createdAt ??= now;
      row.updatedAt ??= now;
      row.emailVerified ??= false;
      row.twoFactorEnabled ??= false;
    } else if (tableName === "group_members") {
      row.createdAt ??= now;
    } else if (tableName === "app_user_assignments" || tableName === "app_group_assignments") {
      row.createdAt ??= now;
      row.updatedAt ??= now;
    } else if (tableName === "session_app_grants") {
      row.grantedAt ??= now;
    }
    return row;
  }

  function getUniqueConflictKey(tableName: keyof MemoryStore, row: Row): string | null {
    if (tableName === "group_members") {
      return `${row.groupId}\0${row.userId}`;
    }
    if (tableName === "app_user_assignments") {
      return `${row.appId}\0${row.userId}`;
    }
    if (tableName === "session_app_grants") {
      return `${row.sessionId}\0${row.appId}`;
    }
    if (tableName === "user") {
      return String(row.email).toLowerCase();
    }
    return null;
  }

  const dbApi = {
    select: (selection?: Record<string, unknown>) =>
      makeSelectBuilder(selection, false),
    selectDistinct: (selection?: Record<string, unknown>) =>
      makeSelectBuilder(selection, true),
    insert: (table: unknown) => {
      const tableName = getBaseTableName(table);
      let pendingRows: Row[] = [];
      let conflictMode: "error" | "nothing" | "update" = "error";
      let updateSet: Row | null = null;

      const execInsert = () => {
        const inserted: Row[] = [];
        for (const raw of pendingRows) {
          const next = applyDefaults(tableName, raw);
          const key = getUniqueConflictKey(tableName, next);
          const existingIdx =
            key !== null
              ? store[tableName].findIndex(
                  (r) => getUniqueConflictKey(tableName, r) === key,
                )
              : -1;
          if (existingIdx !== -1) {
            if (conflictMode === "nothing") {
              continue;
            }
            if (conflictMode === "update" && updateSet) {
              const merged = { ...store[tableName][existingIdx]!, ...updateSet };
              store[tableName][existingIdx] = merged;
              inserted.push(merged);
              continue;
            }
            const err = new Error("duplicate key value violates unique constraint") as Error & {
              code: string;
            };
            err.code = "23505";
            throw err;
          }
          store[tableName].push(next);
          inserted.push(next);
        }
        return inserted;
      };

      const chain = {
        values(vals: Row | Row[]) {
          pendingRows = Array.isArray(vals) ? vals : [vals];
          return chain;
        },
        onConflictDoNothing() {
          conflictMode = "nothing";
          return chain;
        },
        onConflictDoUpdate(cfg: { target: unknown; set: Row }) {
          conflictMode = "update";
          updateSet = cfg.set;
          return chain;
        },
        returning() {
          return Promise.resolve(execInsert());
        },
        then(
          onFulfilled?: (val: Row[]) => unknown,
          onRejected?: (err: unknown) => unknown,
        ) {
          try {
            return Promise.resolve(execInsert()).then(onFulfilled, onRejected);
          } catch (err) {
            return Promise.reject(err).then(onFulfilled, onRejected);
          }
        },
      };
      return chain;
    },
    update: (table: unknown) => {
      const tableName = getBaseTableName(table);
      const tableAlias = getTableAliasName(table);
      let patch: Row = {};
      let whereExpr: SQL | undefined;

      const execUpdate = () => {
        const updated: Row[] = [];
        store[tableName] = store[tableName].map((row) => {
          if (evalPredicate(whereExpr, { [tableAlias]: row })) {
            const next = { ...row, ...patch };
            updated.push(next);
            return next;
          }
          return row;
        });
        return updated;
      };

      const chain = {
        set(values: Row) {
          patch = values;
          return chain;
        },
        where(expr: SQL | undefined) {
          whereExpr = expr;
          return chain;
        },
        returning() {
          return Promise.resolve(execUpdate());
        },
        then(
          onFulfilled?: (val: Row[]) => unknown,
          onRejected?: (err: unknown) => unknown,
        ) {
          try {
            return Promise.resolve(execUpdate()).then(onFulfilled, onRejected);
          } catch (err) {
            return Promise.reject(err).then(onFulfilled, onRejected);
          }
        },
      };
      return chain;
    },
    delete: (table: unknown) => {
      const tableName = getBaseTableName(table);
      const tableAlias = getTableAliasName(table);
      let whereExpr: SQL | undefined;

      const execDelete = () => {
        const removed: Row[] = [];
        const kept: Row[] = [];
        for (const row of store[tableName]) {
          if (evalPredicate(whereExpr, { [tableAlias]: row })) {
            removed.push(row);
          } else {
            kept.push(row);
          }
        }
        store[tableName] = kept;
        return removed;
      };

      const chain = {
        where(expr: SQL | undefined) {
          whereExpr = expr;
          return chain;
        },
        returning() {
          return Promise.resolve(execDelete());
        },
        then(
          onFulfilled?: (val: Row[]) => unknown,
          onRejected?: (err: unknown) => unknown,
        ) {
          try {
            return Promise.resolve(execDelete()).then(onFulfilled, onRejected);
          } catch (err) {
            return Promise.reject(err).then(onFulfilled, onRejected);
          }
        },
      };
      return chain;
    },
    execute: vi.fn().mockResolvedValue({ rows: [] }),
    transaction: async <T>(fn: (tx: unknown) => Promise<T>): Promise<T> => {
      const snapshot = structuredClone(store);
      try {
        return await fn(dbApi);
      } catch (err) {
        for (const key of Object.keys(snapshot) as Array<keyof MemoryStore>) {
          store[key] = snapshot[key];
        }
        throw err;
      }
    },
  };

  return dbApi;
}

const activeStore = vi.hoisted<MemoryStore>(() => ({
  user: [],
  account: [],
  session: [],
  user_invites: [],
  groups: [],
  group_members: [],
  portal_apps: [],
  app_user_assignments: [],
  app_group_assignments: [],
  oauth_client: [],
  oauth_access_token: [],
  oauth_refresh_token: [],
  session_app_grants: [],
  jwks: [],
  audit_logs: [],
  auth_settings: [],
  rate_limits: [],
}));

const sharedDbRef = vi.hoisted<{ current: ReturnType<typeof createInMemoryDb> | null }>(() => ({
  current: null,
}));

const mockGetVerifiedSession = vi.hoisted(() => vi.fn());
const mockGetEnv = vi.hoisted(() => vi.fn());

vi.mock("@/lib/env", () => ({
  getEnv: mockGetEnv,
}));

vi.mock("@/lib/auth/mfa-gate", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/auth/mfa-gate")>();
  return {
    ...actual,
    getVerifiedSession: mockGetVerifiedSession,
  };
});

vi.mock("@/db", async () => {
  const schema = await import("@/db/schema");
  return {
    schema,
    db: new Proxy(
      {},
      {
        get(_target, prop) {
          if (!sharedDbRef.current) {
            throw new Error("In-memory DB not initialized");
          }
          return (sharedDbRef.current as Record<string | symbol, unknown>)[prop];
        },
      },
    ),
  };
});

import { GET as getAuditLogsRoute } from "@/app/api/admin/audit-logs/route";
import { redactAuditMetadata } from "@/lib/admin/queries";
import { PolicyError } from "@/lib/access/policy";
import { listPortalAppsForUser, recordSessionAppGrant } from "@/lib/access/service";
import { writeAuditLog } from "@/lib/audit";
import { OidcAccessDeniedError, buildOidcUserClaims, getAuth } from "@/lib/auth";
import { getVerifiedSession } from "@/lib/auth/mfa-gate";
import {
  BACKCHANNEL_LOGOUT_EVENT_URI,
  revokeUserAppAccess,
  revokeUserCompletely,
} from "@/lib/auth/revocation";
import { acceptInvite, createInvite, InviteError } from "@/lib/invites/service";

function resetStore(target: MemoryStore) {
  const fresh = createEmptyStore();
  for (const key of Object.keys(fresh) as Array<keyof MemoryStore>) {
    target[key] = fresh[key];
  }
}

function makeAdminSession(
  overrides: Partial<{
    state:
      | "unauthenticated"
      | "suspended"
      | "needs_mfa_setup"
      | "needs_mfa_verify"
      | "authenticated";
    userType: "internal" | "external";
    systemRole: "super_admin" | "admin" | "user";
    userId: string;
  }> = {},
) {
  const state = overrides.state ?? "authenticated";
  if (state === "unauthenticated") {
    return { state };
  }
  return {
    state,
    session: {
      id: "sess-admin-1",
      userId: overrides.userId ?? "admin-1",
      token: "tok-admin",
      expiresAt: new Date(Date.now() + 3_600_000),
      mfaVerifiedAt: state === "authenticated" ? new Date() : null,
    },
    user: {
      id: overrides.userId ?? "admin-1",
      email: "admin@team.id",
      name: "Super Admin",
      userType: overrides.userType ?? "internal",
      systemRole: overrides.systemRole ?? "super_admin",
      status: overrides.state === "suspended" ? "suspended" : "active",
      twoFactorEnabled: true,
    },
  };
}

function seedCoreFixtures() {
  const now = new Date("2026-12-30T03:00:00.000Z");
  activeStore.user.push(
    {
      id: "admin-1",
      name: "Super Admin",
      email: "admin@team.id",
      emailVerified: true,
      userType: "internal",
      systemRole: "super_admin",
      status: "active",
      twoFactorEnabled: true,
      createdAt: now,
      updatedAt: now,
    },
    {
      id: "staff-1",
      name: "Staff Internal",
      email: "staff@team.id",
      emailVerified: true,
      userType: "internal",
      systemRole: "user",
      status: "active",
      twoFactorEnabled: true,
      createdAt: now,
      updatedAt: now,
    },
  );

  activeStore.groups.push(
    {
      id: "grp-core-eng",
      slug: "core-eng",
      name: "Core Engineering",
      groupType: "internal",
      createdAt: now,
      updatedAt: now,
    },
    {
      id: "grp-client-acme",
      slug: "client-acme",
      name: "Klien Acme",
      groupType: "external",
      createdAt: now,
      updatedAt: now,
    },
    {
      id: "grp-client-other",
      slug: "client-other",
      name: "Klien Lain",
      groupType: "external",
      createdAt: now,
      updatedAt: now,
    },
  );

  activeStore.oauth_client.push(
    {
      id: "oc-a",
      clientId: "client-app-a",
      backchannelLogoutUri: "https://app-a.oki.test/api/backchannel-logout",
      redirectUris: ["https://app-a.oki.test/callback"],
    },
    {
      id: "oc-b",
      clientId: "client-app-b",
      backchannelLogoutUri: "https://app-b.oki.test/api/backchannel-logout",
      redirectUris: ["https://app-b.oki.test/callback"],
    },
    {
      id: "oc-c",
      clientId: "client-app-c",
      backchannelLogoutUri: "https://app-c.oki.test/api/backchannel-logout",
      redirectUris: ["https://app-c.oki.test/callback"],
    },
    {
      id: "oc-d",
      clientId: "client-app-d",
      backchannelLogoutUri: "https://app-d.oki.test/api/backchannel-logout",
      redirectUris: ["https://app-d.oki.test/callback"],
    },
  );

  activeStore.portal_apps.push(
    {
      id: "app-a",
      slug: "app-a",
      name: "Operasional Portal",
      description: "Portal kolaborasi proyek",
      category: "Operasional",
      stackLabel: "Next.js 16 + Drizzle",
      iconText: "OP",
      iconUrl: null,
      accentColor: "#0F5132",
      mode: "sso",
      audience: "external_allowed",
      launchUrl: "https://app-a.oki.test",
      oauthClientId: "client-app-a",
      allowOfflineAccess: false,
      availableRoles: ["admin", "member", "viewer"],
      defaultRole: "member",
      status: "active",
      sortOrder: 1,
      createdAt: now,
      updatedAt: now,
    },
    {
      id: "app-b",
      slug: "app-b",
      name: "Keuangan Internal",
      description: "Laporan keuangan internal",
      category: "Internal",
      stackLabel: "Internal ERP",
      iconText: "KU",
      iconUrl: null,
      accentColor: "#146C43",
      mode: "sso",
      audience: "internal_only",
      launchUrl: "https://app-b.oki.test",
      oauthClientId: "client-app-b",
      allowOfflineAccess: false,
      availableRoles: ["admin", "member"],
      defaultRole: "member",
      status: "active",
      sortOrder: 2,
      createdAt: now,
      updatedAt: now,
    },
    {
      id: "app-c",
      slug: "app-c",
      name: "Analitik Risiko",
      description: "Dashboard khusus tim risiko",
      category: "Internal",
      stackLabel: "Python BI",
      iconText: "AR",
      iconUrl: null,
      accentColor: "#D97706",
      mode: "sso",
      audience: "internal_only",
      launchUrl: "https://app-c.oki.test",
      oauthClientId: "client-app-c",
      allowOfflineAccess: false,
      availableRoles: ["admin", "analyst"],
      defaultRole: "analyst",
      status: "active",
      sortOrder: 3,
      createdAt: now,
      updatedAt: now,
    },
    {
      id: "app-d",
      slug: "app-d",
      name: "Arsip Dokumen",
      description: "Arsip dokumen internal",
      category: "Arsip",
      stackLabel: "Go MinIO",
      iconText: "AD",
      iconUrl: null,
      accentColor: "#0F5132",
      mode: "sso",
      audience: "internal_only",
      launchUrl: "https://app-d.oki.test",
      oauthClientId: "client-app-d",
      allowOfflineAccess: false,
      availableRoles: ["admin", "member"],
      defaultRole: "member",
      status: "active",
      sortOrder: 4,
      createdAt: now,
      updatedAt: now,
    },
  );

  // Assign external & internal groups to App A so scoping privacy is actually tested
  activeStore.app_group_assignments.push(
    {
      id: "aga-1",
      appId: "app-a",
      groupId: "grp-client-acme",
      role: "viewer",
      assignedBy: "admin-1",
      createdAt: now,
      updatedAt: now,
    },
    {
      id: "aga-2",
      appId: "app-a",
      groupId: "grp-client-other",
      role: "viewer",
      assignedBy: "admin-1",
      createdAt: now,
      updatedAt: now,
    },
    {
      id: "aga-3",
      appId: "app-a",
      groupId: "grp-core-eng",
      role: "admin",
      assignedBy: "admin-1",
      createdAt: now,
      updatedAt: now,
    },
  );
}

describe("GET /api/admin/audit-logs", () => {
  beforeEach(() => {
    resetStore(activeStore);
    sharedDbRef.current = createInMemoryDb(activeStore);
    mockGetEnv.mockReturnValue({
      APP_URL,
      SSO_BRAND_NAME: "Aegis",
      NODE_ENV: "production",
      BETTER_AUTH_SECRET: "test-secret-must-be-at-least-32-characters-long",
      SESSION_MAX_AGE_SECONDS: 604_800,
    });
    seedCoreFixtures();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("enforces requireAdminApi (401 for unauth/MFA-pending, 403 for non-admin/external)", async () => {
    for (const state of [
      "unauthenticated",
      "needs_mfa_setup",
      "needs_mfa_verify",
    ] as const) {
      mockGetVerifiedSession.mockResolvedValueOnce(makeAdminSession({ state }));
      const res = await getAuditLogsRoute(
        new NextRequest(`${APP_URL}/api/admin/audit-logs`),
      );
      expect(res.status).toBe(401);
      expect(res.headers.get("cache-control")).toBe("no-store");
    }

    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAdminSession({ userType: "internal", systemRole: "user" }),
    );
    expect(
      (
        await getAuditLogsRoute(
          new NextRequest(`${APP_URL}/api/admin/audit-logs`),
        )
      ).status,
    ).toBe(403);

    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAdminSession({ userType: "external", systemRole: "admin" }),
    );
    expect(
      (
        await getAuditLogsRoute(
          new NextRequest(`${APP_URL}/api/admin/audit-logs`),
        )
      ).status,
    ).toBe(403);
  });

  it("validates invalid filter params (400) and caps limit <= 100", async () => {
    const invalidUrls = [
      `${APP_URL}/api/admin/audit-logs?limit=0`,
      `${APP_URL}/api/admin/audit-logs?limit=-5`,
      `${APP_URL}/api/admin/audit-logs?limit=abc`,
      `${APP_URL}/api/admin/audit-logs?page=0`,
      `${APP_URL}/api/admin/audit-logs?page=xyz`,
      `${APP_URL}/api/admin/audit-logs?outcome=unknown`,
      `${APP_URL}/api/admin/audit-logs?from=not-a-date`,
      `${APP_URL}/api/admin/audit-logs?to=2026-02-31`,
      `${APP_URL}/api/admin/audit-logs?from=2026-12-31&to=2026-12-01`,
      `${APP_URL}/api/admin/audit-logs?eventType=${encodeURIComponent("bad event!")}`,
      `${APP_URL}/api/admin/audit-logs?q=${encodeURIComponent("a".repeat(121))}`,
    ];

    for (const url of invalidUrls) {
      mockGetVerifiedSession.mockResolvedValueOnce(
        makeAdminSession({ systemRole: "admin" }),
      );
      const res = await getAuditLogsRoute(new NextRequest(url));
      expect(res.status, `expected 400 for ${url}`).toBe(400);
      expect(res.headers.get("cache-control")).toBe("no-store");
    }

    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAdminSession({ systemRole: "admin" }),
    );
    const cappedRes = await getAuditLogsRoute(
      new NextRequest(`${APP_URL}/api/admin/audit-logs?limit=500&page=1`),
    );
    expect(cappedRes.status).toBe(200);
    expect(cappedRes.headers.get("cache-control")).toBe("no-store");
    const cappedBody = await cappedRes.json();
    expect(cappedBody.pagination.limit).toBe(100);
  });

  it("filters by eventType, outcome, appId, q (with LIKE escaping), date range, and returns joined emails/app names with secret redaction", async () => {
    activeStore.audit_logs.push(
      {
        id: "log-1",
        eventType: "oidc.authorize.granted",
        actorUserId: "admin-1",
        targetUserId: "staff-1",
        appId: "app-a",
        ipAddress: "10.0.0.1",
        userAgent: "Mozilla/5.0",
        outcome: "success",
        metadata: {
          role: "admin",
          revokedTokens: 0,
          clientSecret: "should-never-leak",
        },
        createdAt: new Date("2026-12-10T02:00:00.000Z"), // 09:00 WIB
      },
      {
        id: "log-2",
        eventType: "oidc.backchannel_logout.sent",
        actorUserId: "admin-1",
        targetUserId: "staff-1",
        appId: "app-b",
        ipAddress: "10.0.0.1",
        userAgent: "Mozilla/5.0",
        outcome: "failed",
        metadata: { error: "timeout" },
        createdAt: new Date("2026-12-20T18:00:00.000Z"), // 2026-12-21 01:00 WIB
      },
      {
        id: "log-3",
        eventType: "oidc.authorize.denied",
        actorUserId: "staff-1",
        targetUserId: "staff-1",
        appId: "app-c",
        ipAddress: "10.0.0.2",
        userAgent: "Chrome",
        outcome: "denied",
        metadata: { reason: "not_assigned" },
        createdAt: new Date("2026-12-25T05:00:00.000Z"), // 12:00 WIB
      },
    );

    // Filter by eventType + outcome + appId
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAdminSession({ systemRole: "admin" }),
    );
    const filtered = await getAuditLogsRoute(
      new NextRequest(
        `${APP_URL}/api/admin/audit-logs?eventType=oidc.authorize.granted&outcome=success&appId=app-a`,
      ),
    );
    expect(filtered.status).toBe(200);
    const filteredBody = await filtered.json();
    expect(filteredBody.pagination).toEqual({
      page: 1,
      limit: 25,
      total: 1,
      totalPages: 1,
    });
    expect(filteredBody.items[0]).toMatchObject({
      id: "log-1",
      eventType: "oidc.authorize.granted",
      outcome: "success",
      actorEmail: "admin@team.id",
      targetEmail: "staff@team.id",
      appName: "Operasional Portal",
      appSlug: "app-a",
      metadata: {
        role: "admin",
        revokedTokens: 0,
        clientSecret: "[REDACTED]",
      },
    });

    // LIKE wildcards % and _ must be escaped so q=% and q=_ return 0 rows
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAdminSession({ systemRole: "admin" }),
    );
    const wildcardRes = await getAuditLogsRoute(
      new NextRequest(`${APP_URL}/api/admin/audit-logs?q=${encodeURIComponent("%")}`),
    );
    const wildcardBody = await wildcardRes.json();
    expect(wildcardBody.items).toHaveLength(0);
    expect(wildcardBody.pagination.total).toBe(0);

    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAdminSession({ systemRole: "admin" }),
    );
    const underscoreRes = await getAuditLogsRoute(
      new NextRequest(`${APP_URL}/api/admin/audit-logs?q=${encodeURIComponent("_")}`),
    );
    const underscoreBody = await underscoreRes.json();
    expect(underscoreBody.items).toHaveLength(0);
    expect(underscoreBody.pagination.total).toBe(0);

    // Positive case-insensitive q matching against actorEmail, targetEmail, and appName
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAdminSession({ systemRole: "admin" }),
    );
    const actorEmailRes = await getAuditLogsRoute(
      new NextRequest(
        `${APP_URL}/api/admin/audit-logs?q=${encodeURIComponent("ADMIN@TEAM.ID")}`,
      ),
    );
    const actorEmailBody = await actorEmailRes.json();
    expect(actorEmailBody.items.map((row: { id: string }) => row.id)).toEqual([
      "log-2",
      "log-1",
    ]);

    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAdminSession({ systemRole: "admin" }),
    );
    const targetEmailRes = await getAuditLogsRoute(
      new NextRequest(
        `${APP_URL}/api/admin/audit-logs?q=${encodeURIComponent("STAFF@TEAM.ID")}`,
      ),
    );
    const targetEmailBody = await targetEmailRes.json();
    expect(targetEmailBody.items.map((row: { id: string }) => row.id)).toEqual([
      "log-3",
      "log-2",
      "log-1",
    ]);

    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAdminSession({ systemRole: "admin" }),
    );
    const appNameRes = await getAuditLogsRoute(
      new NextRequest(
        `${APP_URL}/api/admin/audit-logs?q=${encodeURIComponent("ANALITIK risiko")}`,
      ),
    );
    const appNameBody = await appNameRes.json();
    expect(appNameBody.items.map((row: { id: string }) => row.id)).toEqual([
      "log-3",
    ]);

    // redactAuditMetadata redacts expanded sensitive keys while sparing counters
    // and truncates objects/arrays nested deeper than 6 levels
    expect(
      redactAuditMetadata({
        revokedTokens: 3,
        tokenCount: 5,
        sessionToken: "sess-val",
        session_token: "sess-snake",
        invite_token: "inv-snake",
        inviteToken: "inv-camel",
        reset_token: "rst-snake",
        resetToken: "rst-camel",
        verification_token: "ver-snake",
        verificationToken: "ver-camel",
        csrf_token: "csrf-snake",
        csrfToken: "csrf-camel",
        bearer: "Bearer abc",
        "api-key": "k-1",
        "x-api-key": "k-2",
        l1: {
          l2: {
            l3: {
              l4: {
                l5: {
                  l6: {
                    secret: "at-depth-7-key-redacted",
                    deepObj: { secret: "must-truncate" },
                    deepArr: [{ secret: "must-truncate-arr" }],
                  },
                },
              },
            },
          },
        },
      }),
    ).toEqual({
      revokedTokens: 3,
      tokenCount: 5,
      sessionToken: "[REDACTED]",
      session_token: "[REDACTED]",
      invite_token: "[REDACTED]",
      inviteToken: "[REDACTED]",
      reset_token: "[REDACTED]",
      resetToken: "[REDACTED]",
      verification_token: "[REDACTED]",
      verificationToken: "[REDACTED]",
      csrf_token: "[REDACTED]",
      csrfToken: "[REDACTED]",
      bearer: "[REDACTED]",
      "api-key": "[REDACTED]",
      "x-api-key": "[REDACTED]",
      l1: {
        l2: {
          l3: {
            l4: {
              l5: {
                l6: {
                  secret: "[REDACTED]",
                  deepObj: "[TRUNCATED]",
                  deepArr: "[TRUNCATED]",
                },
              },
            },
          },
        },
      },
    });

    // Date range in Asia/Jakarta: log-2 is 2026-12-21 01:00 WIB (2026-12-20T18:00Z)
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAdminSession({ systemRole: "admin" }),
    );
    const dateRes = await getAuditLogsRoute(
      new NextRequest(
        `${APP_URL}/api/admin/audit-logs?from=2026-12-21&to=2026-12-21`,
      ),
    );
    const dateBody = await dateRes.json();
    expect(dateBody.items.map((row: { id: string }) => row.id)).toEqual(["log-2"]);

    // Pagination check
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAdminSession({ systemRole: "admin" }),
    );
    const pageRes = await getAuditLogsRoute(
      new NextRequest(`${APP_URL}/api/admin/audit-logs?limit=2&page=2`),
    );
    const pageBody = await pageRes.json();
    expect(pageBody.pagination).toEqual({
      page: 2,
      limit: 2,
      total: 3,
      totalPages: 2,
    });
    expect(pageBody.items.map((row: { id: string }) => row.id)).toEqual(["log-1"]);
  });
});

describe("Aegis end-to-end OIDC & security lifecycle", () => {
  beforeEach(() => {
    resetStore(activeStore);
    sharedDbRef.current = createInMemoryDb(activeStore);
    mockGetEnv.mockReturnValue({
      APP_URL,
      SSO_BRAND_NAME: "Aegis",
      NODE_ENV: "production",
      BETTER_AUTH_SECRET: "test-secret-must-be-at-least-32-characters-long",
      SESSION_MAX_AGE_SECONDS: 604_800,
    });
    seedCoreFixtures();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("Scenario 1: invite mixed-case email -> atomic accept (replay 409) -> mandatory TOTP gate -> multi-app OIDC independence", async () => {
    const invite = await createInvite(
      {
        email: " Rina@Team.ID ",
        name: "Rina Pratama",
        userType: "internal",
        systemRole: "user",
        presetAppRoles: [
          { appId: "app-a", role: "admin" },
          { appId: "app-b", role: "member" },
        ],
      },
      { userId: "admin-1", systemRole: "super_admin" },
      { ipAddress: "127.0.0.1", userAgent: "vitest" },
      {
        db: sharedDbRef.current as never,
        writeAuditLog,
        hashPassword: async (pw) => `hashed:${pw.length}`,
      },
    );

    const accepted = await acceptInvite(
      invite.rawToken,
      { name: "Rina Pratama", password: "Str0ng!Password#2026" },
      { ipAddress: "127.0.0.1", userAgent: "vitest" },
      {
        db: sharedDbRef.current as never,
        writeAuditLog,
        hashPassword: async (pw) => `hashed:${pw.length}`,
      },
    );

    expect(accepted.email).toBe("rina@team.id");

    // Replaying the same invite token must fail with 409
    await expect(
      acceptInvite(
        invite.rawToken,
        { name: "Rina Replay", password: "Str0ng!Password#2026" },
        { ipAddress: "127.0.0.1", userAgent: "vitest" },
        {
          db: sharedDbRef.current as never,
          writeAuditLog,
          hashPassword: async (pw) => `hashed:${pw.length}`,
        },
      ),
    ).rejects.toMatchObject({
      name: InviteError.name,
      status: 409,
      code: "INVITE_ALREADY_ACCEPTED",
    });

    // Real mandatory MFA gate transitions: needs_mfa_setup -> needs_mfa_verify -> authenticated
    const actualMfaGate = await vi.importActual<typeof import("@/lib/auth/mfa-gate")>(
      "@/lib/auth/mfa-gate",
    );
    const beforeTotp = await actualMfaGate.getVerifiedSession(new Headers(), {
      getSession: async () => ({
        session: {
          id: "sess-rina",
          userId: accepted.userId,
          token: "tok-rina",
          createdAt: new Date(),
          expiresAt: new Date(Date.now() + 3_600_000),
          mfaVerifiedAt: null,
        },
        user: {
          id: accepted.userId,
          email: accepted.email,
          name: "Rina Pratama",
          userType: "internal",
          systemRole: "user",
          status: "active",
          twoFactorEnabled: false,
        },
      }),
    });
    expect(beforeTotp.state).toBe("needs_mfa_setup");

    const beforeVerify = await actualMfaGate.getVerifiedSession(new Headers(), {
      getSession: async () => ({
        session: {
          id: "sess-rina",
          userId: accepted.userId,
          token: "tok-rina",
          createdAt: new Date(),
          expiresAt: new Date(Date.now() + 3_600_000),
          mfaVerifiedAt: null,
        },
        user: {
          id: accepted.userId,
          email: accepted.email,
          name: "Rina Pratama",
          userType: "internal",
          systemRole: "user",
          status: "active",
          twoFactorEnabled: true,
        },
      }),
    });
    expect(beforeVerify.state).toBe("needs_mfa_verify");

    const afterTotp = await actualMfaGate.getVerifiedSession(new Headers(), {
      getSession: async () => ({
        session: {
          id: "sess-rina",
          userId: accepted.userId,
          token: "tok-rina",
          createdAt: new Date(),
          expiresAt: new Date(Date.now() + 3_600_000),
          mfaVerifiedAt: new Date(),
        },
        user: {
          id: accepted.userId,
          email: accepted.email,
          name: "Rina Pratama",
          userType: "internal",
          systemRole: "user",
          status: "active",
          twoFactorEnabled: true,
        },
      }),
    });
    expect(afterTotp.state).toBe("authenticated");
    // Ensure imported getVerifiedSession mock export stays referenced cleanly
    expect(getVerifiedSession).toBe(mockGetVerifiedSession);

    // Multi-app independent OIDC roles
    const claimsA = await buildOidcUserClaims(accepted.userId, "client-app-a");
    expect(claimsA).toEqual({
      sso_user_type: "internal",
      app_role: "admin",
      groups: [],
    });

    const claimsB = await buildOidcUserClaims(accepted.userId, "client-app-b");
    expect(claimsB).toEqual({
      sso_user_type: "internal",
      app_role: "member",
      groups: [],
    });

    await expect(
      buildOidcUserClaims(accepted.userId, "client-app-c"),
    ).rejects.toMatchObject({
      name: OidcAccessDeniedError.name,
      reason: "not_assigned",
    });

    // Portal lists App A & B with independent roles, hides unassigned App C
    const portalAppsList = await listPortalAppsForUser(accepted.userId);
    expect(portalAppsList.map((a) => ({ slug: a.slug, role: a.role }))).toEqual([
      { slug: "app-a", role: "admin" },
      { slug: "app-b", role: "member" },
    ]);
  });

  it("Scenario 2: external client isolation, privacy-scoped groups, and stripped stackLabel", async () => {
    // External user cannot be invited to internal_only app or internal group
    await expect(
      createInvite(
        {
          email: "klien@acme.test",
          name: "Klien Acme",
          userType: "external",
          presetAppRoles: [{ appId: "app-b", role: "member" }],
        },
        { userId: "admin-1", systemRole: "super_admin" },
        undefined,
        { db: sharedDbRef.current as never, writeAuditLog },
      ),
    ).rejects.toBeInstanceOf(PolicyError);

    await expect(
      createInvite(
        {
          email: "klien@acme.test",
          name: "Klien Acme",
          userType: "external",
          presetGroupIds: ["grp-core-eng"],
        },
        { userId: "admin-1", systemRole: "super_admin" },
        undefined,
        { db: sharedDbRef.current as never, writeAuditLog },
      ),
    ).rejects.toBeInstanceOf(PolicyError);

    const invite = await createInvite(
      {
        email: "klien@acme.test",
        name: "Budi Acme",
        userType: "external",
        presetGroupIds: ["grp-client-acme"],
      },
      { userId: "admin-1", systemRole: "super_admin" },
      { ipAddress: "127.0.0.1", userAgent: "vitest" },
      {
        db: sharedDbRef.current as never,
        writeAuditLog,
        hashPassword: async (pw) => `hashed:${pw.length}`,
      },
    );

    const externalUser = await acceptInvite(
      invite.rawToken,
      { name: "Budi Acme", password: "Str0ng!Client#2026" },
      { ipAddress: "127.0.0.1", userAgent: "vitest" },
      {
        db: sharedDbRef.current as never,
        writeAuditLog,
        hashPassword: async (pw) => `hashed:${pw.length}`,
      },
    );

    // Inject a stray internal group row to verify defense-in-depth isolation
    activeStore.group_members.push({
      groupId: "grp-core-eng",
      userId: externalUser.userId,
      addedBy: "admin-1",
      createdAt: new Date(),
    });

    const claimsA = await buildOidcUserClaims(externalUser.userId, "client-app-a");
    expect(claimsA).toEqual({
      sso_user_type: "external",
      app_role: "viewer",
      groups: ["client-acme"],
    });

    await expect(
      buildOidcUserClaims(externalUser.userId, "client-app-b"),
    ).rejects.toMatchObject({
      name: OidcAccessDeniedError.name,
      reason: "audience_blocked",
    });

    const externalPortal = await listPortalAppsForUser(externalUser.userId);
    expect(externalPortal).toHaveLength(1);
    expect(externalPortal[0]).toMatchObject({
      slug: "app-a",
      role: "viewer",
      source: "group",
      stackLabel: null,
    });
  });

  it("Scenario 3: granular single-app revocation -> full suspend with post-TTL Back-Channel Logout fan-out -> queryable audit trail", async () => {
    const { publicKey, privateKey } = await generateKeyPair("EdDSA", {
      crv: "Ed25519",
      extractable: true,
    });
    const privateJwk = await exportJWK(privateKey);
    activeStore.jwks.push({
      id: "kid-e2e-1",
      alg: "EdDSA",
      publicKey: "{}",
      privateKey: JSON.stringify(privateJwk),
      createdAt: new Date("2026-12-01T00:00:00.000Z"),
      expiresAt: null,
    });

    const invite = await createInvite(
      {
        email: "rina@team.id",
        name: "Rina Pratama",
        userType: "internal",
        presetAppRoles: [
          { appId: "app-a", role: "admin" },
          { appId: "app-b", role: "member" },
          { appId: "app-d", role: "member" },
        ],
      },
      { userId: "admin-1", systemRole: "super_admin" },
      { ipAddress: "203.0.113.10", userAgent: "admin-browser" },
      {
        db: sharedDbRef.current as never,
        writeAuditLog,
        hashPassword: async (pw) => `hashed:${pw.length}`,
      },
    );

    const rina = await acceptInvite(
      invite.rawToken,
      { name: "Rina Pratama", password: "Str0ng!Password#2026" },
      { ipAddress: "203.0.113.20", userAgent: "rina-browser" },
      {
        db: sharedDbRef.current as never,
        writeAuditLog,
        hashPassword: async (pw) => `hashed:${pw.length}`,
      },
    );

    const now = new Date();
    activeStore.session.push({
      id: "sess-rina-1",
      userId: rina.userId,
      token: "tok-rina-1",
      createdAt: now,
      updatedAt: now,
      expiresAt: new Date(now.getTime() + 3_600_000),
      mfaVerifiedAt: now,
    });

    for (const [appId, clientId] of [
      ["app-a", "client-app-a"],
      ["app-b", "client-app-b"],
      ["app-d", "client-app-d"],
    ] as const) {
      await recordSessionAppGrant({
        sessionId: "sess-rina-1",
        userId: rina.userId,
        appId,
        oauthClientId: clientId,
      });
    }

    activeStore.oauth_access_token.push(
      { id: "at-a", userId: rina.userId, clientId: "client-app-a", sessionId: "sess-rina-1", scopes: ["openid"] },
      { id: "at-b", userId: rina.userId, clientId: "client-app-b", sessionId: "sess-rina-1", scopes: ["openid"] },
    );
    activeStore.oauth_refresh_token.push(
      { id: "rt-a", userId: rina.userId, clientId: "client-app-a", sessionId: "sess-rina-1", scopes: ["openid"] },
      { id: "rt-b", userId: rina.userId, clientId: "client-app-b", sessionId: "sess-rina-1", scopes: ["openid"] },
    );

    const singleLogoutCalls: Array<{ url: string; token: string }> = [];
    const singleFetch: typeof fetch = async (input, init) => {
      const params = new URLSearchParams(String(init?.body ?? ""));
      singleLogoutCalls.push({
        url: String(input),
        token: params.get("logout_token") ?? "",
      });
      return new Response(null, { status: 200 });
    };

    // Single-app revocation on App A preserves central SSO session and App B tokens
    const singleRevocation = await revokeUserAppAccess(
      {
        userId: rina.userId,
        appId: "app-a",
        actorUserId: "admin-1",
        reason: "app_a_role_removed",
        reqMeta: { ipAddress: "203.0.113.10", userAgent: "admin-browser" },
      },
      {
        db: sharedDbRef.current as never,
        writeAuditLog,
        fetchImpl: singleFetch,
        issuer: APP_URL,
      },
    );

    expect(singleRevocation.revokedTokens).toBe(2);
    expect(activeStore.session).toHaveLength(1);
    expect(activeStore.oauth_access_token.map((t) => t.clientId)).toEqual(["client-app-b"]);
    expect(activeStore.oauth_refresh_token.map((t) => t.clientId)).toEqual(["client-app-b"]);
    expect(singleLogoutCalls).toHaveLength(1);
    expect(singleLogoutCalls[0]!.url).toBe("https://app-a.oki.test/api/backchannel-logout");

    const verifiedSingleJwt = await jwtVerify(singleLogoutCalls[0]!.token, publicKey, {
      typ: "logout+jwt",
      issuer: APP_URL,
      audience: "client-app-a",
    });
    expect(verifiedSingleJwt.payload.sub).toBe(rina.userId);
    expect(verifiedSingleJwt.payload.sid).toBe("sess-rina-1");
    expect(verifiedSingleJwt.payload.events).toEqual({
      [BACKCHANNEL_LOGOUT_EVENT_URI]: {},
    });

    // Simulate post-TTL state: all remaining OAuth access/refresh tokens have already expired/been purged,
    // while session_app_grants for App B and App D remain.
    activeStore.oauth_access_token = [];
    activeStore.oauth_refresh_token = [];

    // Suspend user in DB, then revoke completely (App D endpoint unreachable!)
    const rinaRow = activeStore.user.find((u) => u.id === rina.userId)!;
    rinaRow.status = "suspended";

    const fanoutCalls: Array<{ url: string; sessionsRemainingAtSend: number }> = [];
    const fanoutFetch: typeof fetch = async (input) => {
      const url = String(input);
      fanoutCalls.push({ url, sessionsRemainingAtSend: activeStore.session.length });
      if (url.includes("app-d.oki.test")) {
        throw new TypeError("fetch failed: ECONNREFUSED");
      }
      return new Response(null, { status: 200 });
    };

    const fullRevocation = await revokeUserCompletely(
      {
        userId: rina.userId,
        actorUserId: "admin-1",
        reason: "admin_suspended",
        reqMeta: { ipAddress: "203.0.113.10", userAgent: "admin-browser" },
      },
      {
        db: sharedDbRef.current as never,
        writeAuditLog,
        fetchImpl: fanoutFetch,
        issuer: APP_URL,
      },
    );

    expect(fullRevocation.revokedSessions).toBe(1);
    expect(fullRevocation.revokedTokens).toBe(0);
    expect(activeStore.session).toHaveLength(0);
    expect(activeStore.session_app_grants).toHaveLength(0);

    // DB session deletion must have committed BEFORE any external HTTP call
    expect(fanoutCalls).toHaveLength(2);
    expect(fanoutCalls.every((c) => c.sessionsRemainingAtSend === 0)).toBe(true);

    const deliveryB = fullRevocation.logoutDeliveries.find((d) => d.appId === "app-b");
    const deliveryD = fullRevocation.logoutDeliveries.find((d) => d.appId === "app-d");
    expect(deliveryB?.delivered).toBe(true);
    expect(deliveryD?.delivered).toBe(false);

    // Suspended user can no longer mint OIDC claims
    await expect(
      buildOidcUserClaims(rina.userId, "client-app-b"),
    ).rejects.toMatchObject({
      name: OidcAccessDeniedError.name,
      reason: "user_inactive",
    });

    // Audit trail is fully queryable via GET /api/admin/audit-logs
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAdminSession({ systemRole: "super_admin" }),
    );
    const allLogsRes = await getAuditLogsRoute(
      new NextRequest(`${APP_URL}/api/admin/audit-logs?limit=50`),
    );
    expect(allLogsRes.status).toBe(200);
    const allLogsBody = await allLogsRes.json();
    const eventTypes = allLogsBody.items.map((row: { eventType: string }) => row.eventType);
    expect(eventTypes).toContain("invite.created");
    expect(eventTypes).toContain("invite.accepted");
    expect(eventTypes).toContain("user.app_access.revoked");
    expect(eventTypes).toContain("user.revoked_all");
    expect(eventTypes).toContain("oidc.backchannel_logout.sent");

    // Failed back-channel delivery to App D is filterable with outcome=failed and appId=app-d
    mockGetVerifiedSession.mockResolvedValueOnce(
      makeAdminSession({ systemRole: "admin" }),
    );
    const failedRes = await getAuditLogsRoute(
      new NextRequest(
        `${APP_URL}/api/admin/audit-logs?eventType=oidc.backchannel_logout.sent&outcome=failed&appId=app-d`,
      ),
    );
    const failedBody = await failedRes.json();
    expect(failedBody.items).toHaveLength(1);
    expect(failedBody.items[0]).toMatchObject({
      actorEmail: "admin@team.id",
      targetEmail: "rina@team.id",
      appName: "Arsip Dokumen",
      outcome: "failed",
    });
  });

  it("Scenario 4: real auth instance enforces raw oauth2 endpoint blocks, customIdTokenClaims, authorize grant gating, verify-2fa next preservation, and core auth/MFA/token audit logs", async () => {
    const previousAuth = globalThis.__ssoOkiAuth;
    globalThis.__ssoOkiAuth = undefined;
    mockGetEnv.mockReturnValue({
      APP_URL,
      SSO_BRAND_NAME: "Aegis",
      NODE_ENV: "production",
      BETTER_AUTH_SECRET: "test-secret-must-be-at-least-32-characters-long",
      ACCESS_TOKEN_TTL_SECONDS: 900,
      SESSION_IDLE_SECONDS: 86_400,
      SESSION_MAX_AGE_SECONDS: 604_800,
      MAIL_TRANSPORT: "smtp",
      MAIL_FROM: "Aegis <noreply@aegis.test>",
      SMTP_HOST: "smtp.hostinger.com",
      SMTP_PORT: 465,
      SMTP_SECURE: true,
      RP_ID: "sso.oki.test",
      RP_NAME: "Aegis",
    });

    try {
      const authInstance = getAuth();
      const beforeHook = authInstance.options.hooks!.before!;
      const afterHook = authInstance.options.hooks!.after!;
      const oauthPlugin = (authInstance.options.plugins ?? []).find(
        (plugin) => plugin.id === "oauth-provider",
      ) as unknown as {
        options?: {
          customIdTokenClaims?: (info: {
            user: Record<string, unknown>;
            scopes: string[];
          }) => Record<string, unknown>;
          clientPrivileges?: (ctx: {
            headers: Headers;
            action: string;
            user?: Record<string, unknown>;
            session?: Record<string, unknown>;
          }) => boolean;
          resourcePrivileges?: (ctx: {
            headers: Headers;
            action: string;
            user?: Record<string, unknown>;
            session?: Record<string, unknown>;
          }) => boolean;
          extensions?: Array<{
            claims?: {
              idToken?: (info: {
                user?: { id: string };
                client: { clientId: string };
                scopes: string[];
                sessionId?: string;
              }) => Promise<Record<string, unknown>>;
            };
          }>;
        };
      };

      expect(oauthPlugin?.options?.customIdTokenClaims).toBeTypeOf("function");
      expect(oauthPlugin?.options?.clientPrivileges).toBeTypeOf("function");
      expect(oauthPlugin?.options?.resourcePrivileges).toBeTypeOf("function");

      // 1. Custom ID token claims + extension claims work together
      const invite = await createInvite(
        {
          email: "dian@team.id",
          name: "Dian Kusuma",
          userType: "internal",
          presetAppRoles: [{ appId: "app-a", role: "admin" }],
        },
        { userId: "admin-1", systemRole: "super_admin" },
        { ipAddress: "203.0.113.10", userAgent: "admin-browser" },
        {
          db: sharedDbRef.current as never,
          writeAuditLog,
          hashPassword: async (pw) => `hashed:${pw.length}`,
        },
      );
      const dian = await acceptInvite(
        invite.rawToken,
        { name: "Dian Kusuma", password: "Str0ng!Password#2026" },
        { ipAddress: "203.0.113.30", userAgent: "dian-browser" },
        {
          db: sharedDbRef.current as never,
          writeAuditLog,
          hashPassword: async (pw) => `hashed:${pw.length}`,
        },
      );

      const idClaims = oauthPlugin.options!.customIdTokenClaims!({
        user: {
          id: dian.userId,
          email: "dian@team.id",
          emailVerified: true,
          name: "Dian Kusuma",
        },
        scopes: ["openid", "email", "profile"],
      });
      const extClaims = await oauthPlugin.options!.extensions![0]!.claims!.idToken!({
        user: { id: dian.userId },
        client: { clientId: "client-app-a" },
        scopes: ["openid", "email", "profile"],
      });
      expect({ ...idClaims, ...extClaims }).toEqual({
        email: "dian@team.id",
        email_verified: true,
        name: "Dian Kusuma",
        sso_user_type: "internal",
        app_role: "admin",
        groups: [],
      });

      // 2. clientPrivileges and resourcePrivileges enforce active internal super_admin + MFA
      const saHeaders = new Headers();
      expect(
        oauthPlugin.options!.clientPrivileges!({
          headers: saHeaders,
          action: "create",
          user: {
            status: "active",
            userType: "internal",
            systemRole: "super_admin",
            twoFactorEnabled: true,
          },
          session: { mfaVerifiedAt: new Date() },
        }),
      ).toBe(true);
      expect(
        oauthPlugin.options!.clientPrivileges!({
          headers: saHeaders,
          action: "create",
          user: {
            status: "active",
            userType: "external",
            systemRole: "super_admin",
            twoFactorEnabled: true,
          },
          session: { mfaVerifiedAt: new Date() },
        }),
      ).toBe(false);
      expect(
        oauthPlugin.options!.resourcePrivileges!({
          headers: saHeaders,
          action: "create",
          user: {
            status: "active",
            userType: "internal",
            systemRole: "super_admin",
            twoFactorEnabled: true,
          },
          session: { mfaVerifiedAt: null },
        }),
      ).toBe(false);

      // 3. Raw Better Auth /oauth2/* management endpoints are unconditionally blocked (403)
      const makeBaseContext = () => ({
        secret: "test-secret-must-be-at-least-32-characters-long",
        options: {},
        oauthConfig: { storeStateStrategy: "database" },
        responseHeaders: new Headers(),
        returned: undefined as unknown,
        newSession: null as null | {
          user: { id: string; twoFactorEnabled?: boolean };
          session: { token: string };
        },
        authCookies: {
          sessionToken: {
            name: "better-auth.session_token",
            attributes: { path: "/", httpOnly: true },
          },
          sessionData: {
            name: "better-auth.session_data",
            attributes: { path: "/", httpOnly: true },
          },
          accountData: {
            name: "better-auth.account_data",
            attributes: { path: "/", httpOnly: true },
          },
          dontRememberToken: {
            name: "better-auth.dont_remember",
            attributes: { path: "/", httpOnly: true },
          },
        },
        createAuthCookie: (name: string) => ({
          name: `better-auth.${name}`,
          attributes: { path: "/", httpOnly: true },
        }),
        setNewSession: (val: unknown) => {
          void val;
        },
        internalAdapter: {
          deleteSession: vi.fn().mockResolvedValue(undefined),
          createVerificationValue: vi.fn().mockResolvedValue({ id: "v1" }),
          deleteVerificationByIdentifier: vi.fn().mockResolvedValue(undefined),
        },
      });

      for (const blockedPath of [
        "/oauth2/create-client",
        "/oauth2/update-client",
        "/oauth2/delete-client",
        "/oauth2/client/rotate-secret",
        "/oauth2/public-client",
        "/oauth2/get-client",
      ]) {
        await expect(
          beforeHook({
            path: blockedPath,
            context: makeBaseContext(),
            headers: new Headers(),
          } as never),
        ).rejects.toMatchObject({ statusCode: 403 });
      }
      await expect(
        beforeHook({
          path: "/admin/oauth2/create-client",
          context: makeBaseContext(),
          headers: new Headers(),
        } as never),
      ).resolves.toBeUndefined();

      // 4. /oauth2/authorize only records session_app_grants & oidc.authorize.granted on code= redirect
      const dianUserRow = activeStore.user.find((u) => u.id === dian.userId)!;
      dianUserRow.twoFactorEnabled = true;
      const now = new Date();
      activeStore.session.push({
        id: "sess-dian-1",
        userId: dian.userId,
        token: "tok-dian-1",
        createdAt: now,
        updatedAt: now,
        expiresAt: new Date(now.getTime() + 3_600_000),
        mfaVerifiedAt: now,
      });

      const runAuthorizeCycle = async (outcomeUrl: string | null, statusCode?: number) => {
        const req = new Request(
          `${APP_URL}/api/auth/oauth2/authorize?client_id=client-app-a&scope=openid%20email`,
        );
        const context = makeBaseContext();
        const sessionObj = {
          session: {
            id: "sess-dian-1",
            userId: dian.userId,
            token: "tok-dian-1",
            createdAt: now,
            expiresAt: new Date(now.getTime() + 3_600_000),
            mfaVerifiedAt: now,
          },
          user: {
            id: dian.userId,
            status: "active",
            twoFactorEnabled: true,
          },
        };
        const hookCtx = {
          path: "/oauth2/authorize",
          request: req,
          headers: new Headers({ "x-forwarded-for": "203.0.113.40" }),
          query: { client_id: "client-app-a", scope: "openid email" },
          context: {
            ...context,
            session: sessionObj,
          },
        };
        await beforeHook(hookCtx as never);

        if (outcomeUrl) {
          hookCtx.context.responseHeaders.set("location", outcomeUrl);
        } else if (statusCode) {
          hookCtx.context.returned = new APIError("BAD_REQUEST", {
            error: "invalid_request",
          });
        }
        await afterHook(hookCtx as never);
      };

      // Failure cases MUST NOT write grant or granted audit log
      await runAuthorizeCycle(
        "https://app-a.oki.test/cb?error=invalid_request&error_description=bad_pkce",
      );
      await runAuthorizeCycle(null, 400);
      expect(activeStore.session_app_grants).toHaveLength(0);
      expect(
        activeStore.audit_logs.filter((l) => l.eventType === "oidc.authorize.granted"),
      ).toHaveLength(0);

      // Successful code= redirect WRITES grant and granted audit log
      await runAuthorizeCycle("https://app-a.oki.test/cb?code=auth-code-123&state=st1");
      expect(activeStore.session_app_grants).toHaveLength(1);
      expect(
        activeStore.audit_logs.filter((l) => l.eventType === "oidc.authorize.granted"),
      ).toHaveLength(1);

      // 5. Magic Link & Google hooks.after preserve safe ?next= on mandatory TOTP redirect
      const makeInterceptCtx = (
        path: string,
        overrides: {
          query?: Record<string, unknown>;
          location?: string;
        },
      ) => {
        const responseHeaders = new Headers();
        if (overrides.location) {
          responseHeaders.set("location", overrides.location);
        }
        const ctx = makeBaseContext();
        ctx.responseHeaders = responseHeaders;
        ctx.newSession = {
          user: { id: dian.userId, twoFactorEnabled: true },
          session: { token: "prov-tok" },
        };
        return {
          path,
          request: new Request(`${APP_URL}/api/auth${path}`, { method: "GET" }),
          query: overrides.query ?? {},
          headers: new Headers(),
          context: ctx,
          setCookie: vi.fn(),
          getCookie: vi.fn(() => undefined),
          setSignedCookie: vi.fn().mockResolvedValue(undefined),
          json: vi.fn((x: unknown) => x),
        };
      };

      const magicIntercept = makeInterceptCtx("/magic-link/verify", {
        query: {
          callbackURL: "/api/auth/oauth2/authorize?client_id=client-app-a&state=ml1",
        },
      });
      const magicResult = (await afterHook(magicIntercept as never)) as {
        statusCode?: number;
        headers?: Headers;
      };
      expect(magicResult.statusCode).toBe(302);
      expect(magicResult.headers?.get("location")).toBe(
        "/login/verify-2fa?next=%2Fapi%2Fauth%2Foauth2%2Fauthorize%3Fclient_id%3Dclient-app-a%26state%3Dml1",
      );

      const googleIntercept = makeInterceptCtx("/callback/google", {
        location: `${APP_URL}/api/auth/oauth2/authorize?client_id=client-app-a&state=g1`,
      });
      const googleResult = (await afterHook(googleIntercept as never)) as {
        statusCode?: number;
        headers?: Headers;
      };
      expect(googleResult.statusCode).toBe(302);
      expect(googleResult.headers?.get("location")).toBe(
        "/login/verify-2fa?next=%2Fapi%2Fauth%2Foauth2%2Fauthorize%3Fclient_id%3Dclient-app-a%26state%3Dg1",
      );

      // 6. Core auth, MFA, and token audit events emit without leaking secrets/tokens
      const secretPw = "SuperSecretPassword!99";
      const secretTotp = "918273";
      const rawIdToken = `eyJhbGciOiJFZERTQSJ9.${Buffer.from(
        JSON.stringify({ sub: dian.userId }),
      ).toString("base64url")}.sig_secret_id_tok`;
      const rawAccessToken = "opaque-access-token-must-never-leak";
      const rawClientSecret = "client-secret-must-never-leak";

      // auth.login.failed
      await afterHook({
        path: "/sign-in/email",
        request: new Request(`${APP_URL}/api/auth/sign-in/email`, { method: "POST" }),
        headers: new Headers({ "x-forwarded-for": "203.0.113.40" }),
        body: { email: "dian@team.id", password: secretPw },
        context: {
          ...makeBaseContext(),
          returned: new APIError("UNAUTHORIZED", { code: "INVALID_EMAIL_OR_PASSWORD" }),
        },
      } as never);

      // auth.mfa.failed
      await afterHook({
        path: "/two-factor/verify-totp",
        request: new Request(`${APP_URL}/api/auth/two-factor/verify-totp`, { method: "POST" }),
        headers: new Headers({ "x-forwarded-for": "203.0.113.40" }),
        body: { code: secretTotp },
        context: {
          ...makeBaseContext(),
          returned: new APIError("UNAUTHORIZED", { code: "INVALID_CODE" }),
        },
      } as never);

      // auth.mfa.enrolled + auth.mfa.verified (enrollment transition)
      const enrollReq = new Request(`${APP_URL}/api/auth/two-factor/verify-totp`, {
        method: "POST",
      });
      const enrollCtx = {
        path: "/two-factor/verify-totp",
        request: enrollReq,
        headers: new Headers({ "x-forwarded-for": "203.0.113.40" }),
        body: { code: secretTotp },
        context: {
          ...makeBaseContext(),
          session: {
            session: { id: "sess-dian-1", userId: dian.userId, token: "tok-dian-1" },
            user: { id: dian.userId, twoFactorEnabled: false },
          },
        },
      };
      await beforeHook(enrollCtx as never);
      enrollCtx.context.returned = { token: "tok-dian-1", user: { id: dian.userId } };
      await afterHook(enrollCtx as never);

      // auth.mfa.verified + auth.login.success (TOTP login verification)
      const totpLoginCtx = makeBaseContext();
      totpLoginCtx.returned = { token: "tok-dian-1", user: { id: dian.userId } };
      await afterHook({
        path: "/two-factor/verify-totp",
        request: new Request(`${APP_URL}/api/auth/two-factor/verify-totp`, { method: "POST" }),
        headers: new Headers({ "x-forwarded-for": "203.0.113.40" }),
        body: { code: secretTotp },
        context: totpLoginCtx,
      } as never);

      // oidc.token.issued
      const tokenCtx = makeBaseContext();
      tokenCtx.returned = {
        access_token: rawAccessToken,
        id_token: rawIdToken,
        scope: "openid email profile",
      };
      await afterHook({
        path: "/oauth2/token",
        request: new Request(`${APP_URL}/api/auth/oauth2/token`, {
          method: "POST",
          headers: {
            authorization: `Basic ${Buffer.from(`client-app-a:${rawClientSecret}`).toString("base64")}`,
          },
        }),
        headers: new Headers({
          authorization: `Basic ${Buffer.from(`client-app-a:${rawClientSecret}`).toString("base64")}`,
          "x-forwarded-for": "203.0.113.50",
        }),
        body: { grant_type: "authorization_code" },
        context: tokenCtx,
      } as never);

      const emitted = activeStore.audit_logs.map((row) => row.eventType);
      expect(emitted).toContain("auth.login.failed");
      expect(emitted).toContain("auth.mfa.failed");
      expect(emitted).toContain("auth.mfa.enrolled");
      expect(emitted).toContain("auth.mfa.verified");
      expect(emitted).toContain("auth.login.success");
      expect(emitted).toContain("oidc.token.issued");

      const tokenLog = activeStore.audit_logs.find(
        (row) => row.eventType === "oidc.token.issued",
      )!;
      expect(tokenLog.appId).toBe("app-a");
      expect(tokenLog.targetUserId).toBe(dian.userId);

      const serializedLogs = JSON.stringify(activeStore.audit_logs);
      expect(serializedLogs).not.toContain(secretPw);
      expect(serializedLogs).not.toContain(secretTotp);
      expect(serializedLogs).not.toContain(rawIdToken);
      expect(serializedLogs).not.toContain(rawAccessToken);
      expect(serializedLogs).not.toContain(rawClientSecret);

      // Regression: lazy auth Proxy must expose "handler" via `has` trap so
      // Better Auth's `toNextJsHandler(auth)` routes requests instead of throwing.
      const { auth } = await import("@/lib/auth");
      const { toNextJsHandler } = await import("better-auth/next-js");
      expect("handler" in auth).toBe(true);
      const nextHandlers = toNextJsHandler(auth);
      const blockedRes = await nextHandlers.POST(
        new Request(`${APP_URL}/api/auth/oauth2/create-client`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ client_name: "blocked" }),
        }),
      );
      expect(blockedRes.status).toBe(403);

      // Default auth_settings disable Passkey, Email OTP, and Google server-side
      for (const disabledPath of [
        "/passkey/generate-authenticate-options",
        "/passkey/verify-authentication",
        "/passkey/generate-register-options",
        "/sign-in/email-otp",
        "/email-otp/send-verification-otp",
        "/sign-in/social",
      ]) {
        await expect(
          beforeHook({
            path: disabledPath,
            request: new Request(`${APP_URL}/api/auth${disabledPath}`, {
              method: "POST",
            }),
            headers: new Headers(),
            context: makeBaseContext(),
          } as never),
        ).rejects.toMatchObject({ statusCode: 403 });
      }

      // Disabled Google callback GET redirects cleanly to /login?error=method_disabled
      await expect(
        beforeHook({
          path: "/callback/:id",
          params: { id: "google" },
          request: new Request(`${APP_URL}/api/auth/callback/google?code=abc`, {
            method: "GET",
          }),
          headers: new Headers(),
          context: makeBaseContext(),
          redirect: (url: string) =>
            new APIError("FOUND", undefined, new Headers({ location: url })),
        } as never),
      ).rejects.toMatchObject({ statusCode: 302 });
    } finally {
      globalThis.__ssoOkiAuth = previousAuth;
    }
  });
});

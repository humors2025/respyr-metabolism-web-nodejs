"use strict";

/**
 * Diet-plan run log — built from tables that already exist, nothing new stored.
 *
 * The meal-plan generator is an external program. Every Thursday it pulls the
 * client list from get_latest_72hr_tests and saves one plan per client through
 * store_weekly_food_json_suggestion_newtest. This service answers, for any run:
 *   - did the generator run at all, and when;
 *   - which clients it should have planned (rebuilt from table_test_data with
 *     the feed's own 72-hour rule, at the time the feed was read);
 *   - which of them got a plan for the plan week
 *     (weekly_food_json_suggestions_newtest);
 *   - why the others did not (app_auth_logs: our backend's rejections and errors,
 *     plus the reasons the generator itself reports through
 *     report_weekly_plan_failure).
 *
 * Matching log rows to clients: app_auth_logs stores the identifier HMAC-hashed
 * (SECURITY_PEPPER), never in clear text. The store/report controllers hash
 * known shapes — "profile", "profile|dietitian", "profile|dietitian|week_start" —
 * so the same hashes are computed here for each expected client and compared.
 *
 * Clocks: the feed compares table_test_data.date_time with the DB's NOW(), and
 * app_auth_logs.created_at is the DB's clock too, so the 72-hour window is
 * rebuilt in SQL on DB-clock strings exactly as the feed did. Times returned to
 * callers are converted to real UTC (ISO) using the DB's offset from UTC.
 *
 * Used by: the "diet-plan-check" scheduled job (email after each run) and the
 * Super Admin › Diet plan log page.
 */

const crypto = require("crypto");
const axios = require("axios");
const pool = require("../config/db");
const { macroOverridesTableExists } = require("./macroOverrides");

// ─── Constants ───────────────────────────────────────────────────────────────

const FEED_EXPORTED = "latest_72hr_tests_exported";
const FEED_ERROR = "latest_72hr_tests_error";
const FEED_DENIED = "latest_72hr_tests_denied";
const SERVICE_AUTH_DENIED = "service_auth_denied";
const PLAN_STORED = "weekly_plan_stored";
const PLAN_UPDATED = "weekly_plan_updated";
const PLAN_STORE_DENIED = "weekly_plan_store_denied";
const PLAN_STORE_REJECTED = "weekly_plan_store_rejected";
const PLAN_STORE_ERROR = "weekly_plan_store_error";
const GENERATOR_FAILED = "weekly_plan_generator_failed";

// A day counts as a run day when any of these appear (a run whose feed call
// failed leaves no "exported" row, but it still ran).
const RUN_EVENTS = [FEED_EXPORTED, FEED_ERROR, FEED_DENIED, SERVICE_AUTH_DENIED, GENERATOR_FAILED];
// Per-client save failures: not a run day on their own, but an error for the run.
const SAVE_FAIL_EVENTS = [PLAN_STORE_DENIED, PLAN_STORE_REJECTED, PLAN_STORE_ERROR];
const LIST_EVENTS = [...RUN_EVENTS, ...SAVE_FAIL_EVENTS];
const ALL_EVENTS = [
  ...RUN_EVENTS,
  PLAN_STORED,
  PLAN_UPDATED,
  PLAN_STORE_DENIED,
  PLAN_STORE_REJECTED,
  PLAN_STORE_ERROR,
];

// Plan saves are matched for this long after the first feed read.
const RUN_WINDOW_HOURS = 24;
// Before this many hours after the feed read, a client with no plan yet is
// "pending" rather than "failed" — the generator may still be working.
const PENDING_GRACE_HOURS = 3;

const IST_OFFSET_MS = 5.5 * 60 * 60 * 1000;
const FRIDAY = 5;
const THURSDAY = 4;

const DEFAULT_ALERT_EMAILS = "connect@humorstech.com";

// ─── Small helpers ───────────────────────────────────────────────────────────

function pepper() {
  return process.env.SECURITY_PEPPER || process.env.JWT_SECRET || "";
}

/** Same hash as the controllers' authLogHash (trim + lowercase, HMAC-SHA256). */
function logHash(value) {
  return crypto
    .createHmac("sha256", pepper())
    .update(String(value).trim().toLowerCase())
    .digest("hex");
}

function pad(n) {
  return String(n).padStart(2, "0");
}

function ymdUTC(d) {
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
}

function addDaysYmd(ymd, days) {
  const d = new Date(`${ymd}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + days);
  return ymdUTC(d);
}

function weekdayOfYmd(ymd) {
  return new Date(`${ymd}T00:00:00Z`).getUTCDay();
}

const YMD_RE = /^\d{4}-\d{2}-\d{2}$/;

function isYmd(value) {
  if (typeof value !== "string" || !YMD_RE.test(value)) return false;
  const d = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && ymdUTC(d) === value;
}

/** "YYYY-MM-DD HH:MM:SS" on the DB clock → ms since epoch, real UTC. */
function dbToUtcMs(dbStr, offsetSec) {
  if (!dbStr) return null;
  const ms = Date.parse(`${String(dbStr).replace(" ", "T")}Z`);
  return Number.isFinite(ms) ? ms - offsetSec * 1000 : null;
}

function dbToIso(dbStr, offsetSec) {
  const ms = dbToUtcMs(dbStr, offsetSec);
  return ms === null ? null : new Date(ms).toISOString();
}

/** DB-clock string shifted by `hours` (stays a DB-clock string). */
function shiftDb(dbStr, hours) {
  const ms = Date.parse(`${String(dbStr).replace(" ", "T")}Z`) + hours * 3600 * 1000;
  return new Date(ms).toISOString().slice(0, 19).replace("T", " ");
}

/**
 * Plan week for a feed read at `utcMs` — same rule as
 * store_weekly_food_json_suggestion_newtest.computeWeekWindow(): IST, start
 * from tomorrow, go back to Friday; the week runs Friday → Thursday.
 */
function planWeekFor(utcMs) {
  const ist = new Date(utcMs + IST_OFFSET_MS);
  const start = new Date(ist.getTime());
  start.setUTCDate(start.getUTCDate() + 1);
  start.setUTCDate(start.getUTCDate() - ((start.getUTCDay() - FRIDAY + 7) % 7));
  const end = new Date(start.getTime());
  end.setUTCDate(end.getUTCDate() + 6);
  return {
    week_start_date: ymdUTC(start),
    week_end_date: ymdUTC(end),
    ist_date: ymdUTC(ist),
  };
}

function code(value) {
  return String(value ?? "").trim().toUpperCase();
}

function decodeJson(raw) {
  if (raw === null || raw === undefined) return null;
  let v = raw;
  if (Buffer.isBuffer(v)) v = v.toString("utf8");
  if (typeof v === "object") return v;
  if (typeof v !== "string" || v === "" || v === "0") return null;
  try {
    return JSON.parse(v);
  } catch {
    return null;
  }
}

/** "Exported 13 of 13 rows" → { sent: 13, read: 13 } */
function parseExported(reason) {
  const m = /Exported\s+(\d+)\s+of\s+(\d+)/i.exec(String(reason || ""));
  return m ? { sent: Number(m[1]), read: Number(m[2]) } : { sent: 0, read: 0 };
}

async function dbClock(db) {
  const [[row]] = await db.query(
    `SELECT TIMESTAMPDIFF(SECOND, UTC_TIMESTAMP(), NOW()) AS off,
            DATE_FORMAT(NOW(), '%Y-%m-%d %H:%i:%s') AS now_db`
  );
  const raw = Number(row?.off) || 0;
  return { offsetSec: Math.round(raw / 60) * 60, nowDb: row.now_db };
}

const REASON_TEXT = {
  [FEED_ERROR]: "Backend could not read the client list (database error)",
  [FEED_DENIED]: "Backend refused the client-list request (service key has no dietitian scope)",
  [SERVICE_AUTH_DENIED]: "Backend rejected the generator's service key",
};

function describeEvent(ev) {
  const detail = ev.failure_reason ? String(ev.failure_reason) : "";
  switch (ev.event_type) {
    case PLAN_STORE_DENIED:
      return `Backend refused the save: ${detail || "denied"}`;
    case PLAN_STORE_REJECTED:
      return `Backend rejected the plan data: ${detail || "invalid plan"}`;
    case PLAN_STORE_ERROR:
      return `Backend error while saving: ${detail || "internal error"}`;
    case GENERATOR_FAILED:
      return `Generator reported: ${detail || "failed"}`;
    default:
      return REASON_TEXT[ev.event_type]
        ? `${REASON_TEXT[ev.event_type]}${detail ? ` (${detail})` : ""}`
        : detail || ev.event_type;
  }
}

// ─── Runs list ───────────────────────────────────────────────────────────────

/**
 * Every day in the last `days` days on which the generator touched the
 * backend, plus every Thursday on which it did not ("no_run"), newest first.
 * Each entry carries cheap counts: clients sent by the feed, and plans saved
 * for that run's plan week.
 */
async function listRuns({ days = 84, db = pool } = {}) {
  const span = Math.min(366, Math.max(7, Number(days) || 84));
  const { offsetSec, nowDb } = await dbClock(db);
  const todayDb = nowDb.slice(0, 10);
  const fromDb = addDaysYmd(todayDb, -span);

  const [rows] = await db.query(
    `SELECT DATE_FORMAT(created_at, '%Y-%m-%d') AS run_day,
            event_type,
            failure_reason,
            DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') AS at_db
       FROM app_auth_logs
      WHERE role = 'service'
        AND created_at >= ?
        AND event_type IN (${LIST_EVENTS.map(() => "?").join(", ")})
      ORDER BY created_at ASC`,
    [`${fromDb} 00:00:00`, ...LIST_EVENTS]
  );

  const byDay = new Map();
  // Refused / failed plan saves. They never start a run day of their own; they
  // only mark the run they belong to (see save_failures below).
  const saveFails = [];
  for (const r of rows) {
    if (SAVE_FAIL_EVENTS.includes(r.event_type)) {
      saveFails.push(r.at_db);
      continue;
    }
    let day = byDay.get(r.run_day);
    if (!day) {
      day = { run_date: r.run_day, first_db: r.at_db, feed_calls: 0, clients_sent: 0, problems: 0 };
      byDay.set(r.run_day, day);
    }
    if (r.event_type === FEED_EXPORTED) {
      day.feed_calls += 1;
      day.clients_sent += parseExported(r.failure_reason).sent;
      if (day.feed_calls === 1) day.first_db = r.at_db;
    } else {
      day.problems += 1;
    }
  }

  const runs = [...byDay.values()].map((d) => {
    const week = planWeekFor(dbToUtcMs(d.first_db, offsetSec));
    const windowEnd = shiftDb(d.first_db, RUN_WINDOW_HOURS);
    return {
      run_date: d.run_date,
      started_at: dbToIso(d.first_db, offsetSec),
      save_failures: saveFails.filter((at) => at >= d.first_db && at < windowEnd).length,
      week_start_date: week.week_start_date,
      week_end_date: week.week_end_date,
      feed_calls: d.feed_calls,
      clients_sent: d.clients_sent,
      problems: d.problems,
      plans_saved: 0,
      no_run: false,
    };
  });

  // Thursdays with nothing at all. Today's Thursday only counts once it is over
  // on the DB clock — the run may simply not have happened yet.
  const seen = new Set(runs.map((r) => r.run_date));
  for (let d = fromDb; d < todayDb; d = addDaysYmd(d, 1)) {
    if (weekdayOfYmd(d) === THURSDAY && !seen.has(d)) {
      const week = { week_start_date: addDaysYmd(d, 1), week_end_date: addDaysYmd(d, 7) };
      runs.push({
        run_date: d,
        started_at: null,
        ...week,
        feed_calls: 0,
        clients_sent: 0,
        problems: 0,
        plans_saved: 0,
        no_run: true,
      });
    }
  }

  if (runs.length) {
    const weekStarts = [...new Set(runs.map((r) => r.week_start_date))];
    const [counts] = await db.query(
      `SELECT DATE_FORMAT(week_start_date, '%Y-%m-%d') AS ws, COUNT(*) AS n
         FROM weekly_food_json_suggestions_newtest
        WHERE week_start_date IN (${weekStarts.map(() => "?").join(", ")})
        GROUP BY week_start_date`,
      weekStarts
    );
    const byWeek = new Map(counts.map((c) => [c.ws, Number(c.n) || 0]));
    for (const r of runs) r.plans_saved = byWeek.get(r.week_start_date) || 0;
  }

  // A run still inside its first PENDING_GRACE_HOURS with fewer plans than
  // clients and no reported problem is "running", not failed: the generator
  // saves plans one by one over a few hours (same rule as buildRunReport).
  const nowMs = dbToUtcMs(nowDb, offsetSec);
  const inGrace = (r) => {
    const startMs = r.started_at ? Date.parse(r.started_at) : NaN;
    return Number.isFinite(startMs) && nowMs - startMs < PENDING_GRACE_HOURS * 3600 * 1000;
  };

  for (const r of runs) {
    if (r.no_run) r.status = "no_run";
    else if (r.feed_calls > 0 && r.problems === 0 && !r.save_failures && r.plans_saved < r.clients_sent && inGrace(r)) r.status = "running";
    else if (r.clients_sent === 0 && r.feed_calls > 0 && r.problems === 0) r.status = "empty";
    else if (r.feed_calls === 0) r.status = "failed";
    else if (r.plans_saved === 0) r.status = "failed";
    else if (r.plans_saved < r.clients_sent || r.problems > 0 || r.save_failures > 0) r.status = "partial";
    else r.status = "ok";
  }

  runs.sort((a, b) => b.run_date.localeCompare(a.run_date));
  return { today: todayDb, runs };
}

// ─── One run in detail ───────────────────────────────────────────────────────

/** Latest test per client inside the feed's 72-hour window, at feed time. */
async function expectedClients({ db, firstDb, lastDb, istDate }) {
  const baseWindow = `
                SELECT dietitian_id, profile_id, test_id
                FROM table_test_data FORCE INDEX (idx_72hr_fetch_unique_user)
                WHERE date_time >= (? - INTERVAL 72 HOUR)
                  AND date_time <= ?`;
  const baseParams = [firstDb, lastDb];

  // The feed also re-plans clients whose macros were hand-edited recently.
  let unionSql = "";
  let unionParams = [];
  try {
    if (await macroOverridesTableExists(db)) {
      unionSql = `
                UNION ALL
                SELECT t2.dietitian_id, t2.profile_id, t2.test_id
                FROM table_test_data t2
                INNER JOIN (
                    SELECT DISTINCT profile_id, UPPER(TRIM(dietician_id)) AS dietician_id
                    FROM macro_overrides
                    WHERE removed_at IS NULL
                      AND valid_to >= ?
                      AND (
                        (updated_at >= (? - INTERVAL 72 HOUR) AND updated_at <= ?)
                        OR valid_from BETWEEN ? AND ?
                      )
                ) mo
                    ON mo.profile_id = t2.profile_id
                    AND mo.dietician_id = UPPER(TRIM(t2.dietitian_id))`;
      unionParams = [istDate, firstDb, lastDb, addDaysYmd(istDate, -3), istDate];
    }
  } catch {
    unionSql = "";
    unionParams = [];
  }

  const run = (sql, params) =>
    db.query(
      `SELECT t.dietitian_id,
              t.profile_id,
              t.test_id,
              DATE_FORMAT(t.date_time, '%Y-%m-%d %H:%i:%s') AS test_time,
              t.level_type,
              t.test_json,
              c.profile_name
         FROM table_test_data t
         INNER JOIN (
             SELECT dietitian_id, profile_id, MAX(test_id) AS latest_test_id
             FROM (${baseWindow}${sql}) w
             GROUP BY dietitian_id, profile_id
         ) latest
             ON latest.dietitian_id = t.dietitian_id
            AND latest.profile_id = t.profile_id
            AND latest.latest_test_id = t.test_id
         LEFT JOIN table_clients c ON c.profile_id = t.profile_id
        ORDER BY t.test_id ASC`,
      [...baseParams, ...params]
    );

  let rows;
  try {
    [rows] = await run(unionSql, unionParams);
  } catch (err) {
    if (!unionSql) throw err;
    console.error("DIET_PLAN_RUN_LOG_OVERRIDE_UNION_FAILED:", err?.code || err?.message);
    [rows] = await run("", []);
  }

  return rows.map((r) => {
    const level = r.level_type === null || r.level_type === undefined ? "" : String(r.level_type).trim();
    const json = decodeJson(r.test_json);
    const macro = json && typeof json === "object" ? json.final_macro_summary : null;
    let skip = null;
    if (level === "" || level === "1") {
      skip = level === "1"
        ? "Level 1 — the weekly run only plans clients above level 1"
        : "No level set on the test";
    } else if (!macro || typeof macro !== "object") {
      skip = "The test has no macro summary, so the generator is not sent this client";
    }
    return {
      profile_id: r.profile_id,
      dietitian_id: code(r.dietitian_id),
      name: r.profile_name || null,
      test_id: Number(r.test_id) || null,
      test_time: r.test_time,
      level_type: level || null,
      skip,
    };
  });
}

/**
 * Full report for the run on `runDate` (DB-clock day, YYYY-MM-DD).
 *   final  true → clients still waiting count as failed (used by the check job).
 */
async function buildRunReport({ runDate, final = false, db = pool } = {}) {
  if (!isYmd(runDate)) throw new Error("runDate must be YYYY-MM-DD");
  const { offsetSec, nowDb } = await dbClock(db);
  const nowMs = dbToUtcMs(nowDb, offsetSec);

  const [events] = await db.query(
    `SELECT event_type, success, partner_code, identifier_hash, failure_reason,
            DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') AS at_db
       FROM app_auth_logs
      WHERE role = 'service'
        AND created_at >= ?
        AND created_at < ?
        AND event_type IN (${ALL_EVENTS.map(() => "?").join(", ")})
      ORDER BY created_at ASC`,
    [`${runDate} 00:00:00`, `${addDaysYmd(runDate, 2)} 00:00:00`, ...ALL_EVENTS]
  );
  // Position in time order, used to pick the latest event per client.
  events.forEach((e, i) => { e.seq = i; });

  const onDay = events.filter((e) => e.at_db.slice(0, 10) === runDate);
  const feedReads = onDay.filter((e) => e.event_type === FEED_EXPORTED);
  const runEvents = onDay.filter((e) => RUN_EVENTS.includes(e.event_type));

  if (!runEvents.length) {
    const isThursday = weekdayOfYmd(runDate) === THURSDAY;
    return {
      run_date: runDate,
      no_run: true,
      status: "no_run",
      is_thursday: isThursday,
      week_start_date: isThursday ? addDaysYmd(runDate, 1) : null,
      week_end_date: isThursday ? addDaysYmd(runDate, 7) : null,
      summary: { clients_sent: 0, eligible: 0, generated: 0, failed: 0, pending: 0, skipped: 0, extra_generated: 0 },
      run_problems: [],
      clients: [],
    };
  }

  const firstDb = (feedReads[0] || runEvents[0]).at_db;
  const lastDb = (feedReads[feedReads.length - 1] || runEvents[0]).at_db;
  const firstMs = dbToUtcMs(firstDb, offsetSec);
  const week = planWeekFor(firstMs);
  const windowEndDb = shiftDb(firstDb, RUN_WINDOW_HOURS);
  const inWindow = events.filter((e) => e.at_db >= firstDb && e.at_db < windowEndDb);
  const clientsSent = feedReads.reduce((s, e) => s + parseExported(e.failure_reason).sent, 0);

  // Problems that are about the whole run, not one client.
  const runProblems = [];
  for (const e of inWindow) {
    if ([FEED_ERROR, FEED_DENIED, SERVICE_AUTH_DENIED].includes(e.event_type)
      || (e.event_type === GENERATOR_FAILED && e.identifier_hash === logHash("run"))) {
      runProblems.push({ at: dbToIso(e.at_db, offsetSec), reason: describeEvent(e) });
    }
  }

  const expected = await expectedClients({ db, firstDb, lastDb, istDate: week.ist_date });

  const [plans] = await db.query(
    `SELECT id, profile_id, UPPER(TRIM(dietician_id)) AS dietician_id,
            DATE_FORMAT(created_at, '%Y-%m-%d %H:%i:%s') AS created_db,
            DATE_FORMAT(updated_at, '%Y-%m-%d %H:%i:%s') AS updated_db
       FROM weekly_food_json_suggestions_newtest
      WHERE week_start_date = ? AND week_end_date = ?`,
    [week.week_start_date, week.week_end_date]
  );
  const planByKey = new Map(plans.map((p) => [`${p.profile_id}|${p.dietician_id}`, p]));

  const byHash = new Map();
  for (const e of inWindow) {
    if (!e.identifier_hash) continue;
    if (!byHash.has(e.identifier_hash)) byHash.set(e.identifier_hash, []);
    byHash.get(e.identifier_hash).push(e);
  }

  const grace = nowMs !== null && firstMs !== null && nowMs - firstMs < PENDING_GRACE_HOURS * 3600 * 1000;
  const runReason = runProblems.length ? runProblems[runProblems.length - 1].reason : null;

  const seenKeys = new Set();
  const clients = [];
  for (const c of expected) {
    const key = `${c.profile_id}|${c.dietitian_id}`;
    seenKeys.add(key);
    const base = {
      profile_id: c.profile_id,
      dietitian_id: c.dietitian_id,
      name: c.name,
      test_id: c.test_id,
      test_time: c.test_time,
      level_type: c.level_type,
      in_feed: !c.skip,
    };
    if (c.skip) {
      clients.push({ ...base, status: "skipped", reason: c.skip, generated_at: null });
      continue;
    }

    const plan = planByKey.get(key);
    const hashes = [
      logHash(c.profile_id),
      logHash(`${c.profile_id}|${c.dietitian_id}`),
      logHash(`${c.profile_id}|${c.dietitian_id}|${week.week_start_date}`),
    ];
    const mine = hashes.flatMap((h) => byHash.get(h) || []).sort((a, b) => a.seq - b.seq);
    const saved = mine.filter((e) => e.event_type === PLAN_STORED || e.event_type === PLAN_UPDATED);
    const failures = mine.filter((e) =>
      [PLAN_STORE_DENIED, PLAN_STORE_REJECTED, PLAN_STORE_ERROR, GENERATOR_FAILED].includes(e.event_type));

    if (plan || saved.length) {
      const atDb = saved.length ? saved[saved.length - 1].at_db : plan.updated_db || plan.created_db;
      clients.push({ ...base, status: "generated", reason: null, generated_at: dbToIso(atDb, offsetSec), plan_id: plan ? Number(plan.id) : null });
    } else if (failures.length) {
      const last = failures[failures.length - 1];
      clients.push({
        ...base,
        status: "failed",
        reason: describeEvent(last),
        failure_source: last.event_type === GENERATOR_FAILED ? "generator" : "backend",
        failed_at: dbToIso(last.at_db, offsetSec),
        generated_at: null,
      });
    } else if (runReason) {
      clients.push({ ...base, status: "failed", reason: runReason, failure_source: "run", generated_at: null });
    } else if (grace && !final) {
      clients.push({ ...base, status: "pending", reason: "Waiting for the generator", generated_at: null });
    } else {
      clients.push({
        ...base,
        status: "failed",
        reason: "Generator did not save a plan (no save attempt reached the backend)",
        failure_source: "check",
        generated_at: null,
      });
    }
  }

  // Plans for this week that the rebuilt list did not predict (single-client
  // re-runs, or a test that landed right on the edge of the window).
  const extraPlans = plans.filter((p) => !seenKeys.has(`${p.profile_id}|${p.dietician_id}`));
  if (extraPlans.length) {
    const ids = [...new Set(extraPlans.map((p) => p.profile_id))];
    const [names] = await db.query(
      `SELECT profile_id, profile_name FROM table_clients WHERE profile_id IN (${ids.map(() => "?").join(", ")})`,
      ids
    );
    const nameOf = new Map(names.map((n) => [n.profile_id, n.profile_name]));
    for (const p of extraPlans) {
      clients.push({
        profile_id: p.profile_id,
        dietitian_id: p.dietician_id,
        name: nameOf.get(p.profile_id) || null,
        test_id: null,
        test_time: null,
        level_type: null,
        in_feed: false,
        status: "generated",
        reason: "Saved outside the weekly list (single-client re-run or edge-of-window test)",
        generated_at: dbToIso(p.updated_db || p.created_db, offsetSec),
        plan_id: Number(p.id),
      });
    }
  }

  const inFeed = clients.filter((c) => c.in_feed);
  const count = (s) => inFeed.filter((c) => c.status === s).length;
  const summary = {
    clients_sent: clientsSent,
    eligible: inFeed.length,
    generated: count("generated"),
    failed: count("failed"),
    pending: count("pending"),
    skipped: clients.filter((c) => c.status === "skipped").length,
    // Plans for the week saved outside the weekly list (single-client re-runs).
    extra_generated: clients.filter((c) => !c.in_feed && c.status === "generated").length,
  };

  let status;
  if (summary.pending > 0 && summary.failed === 0) status = "running";
  else if (summary.failed === 0 && runProblems.length === 0) status = summary.eligible > 0 ? "ok" : "empty";
  else if (summary.generated === 0) status = "failed";
  else status = "partial";

  const order = { failed: 0, pending: 1, generated: 2, skipped: 3 };
  clients.sort((a, b) => order[a.status] - order[b.status] || String(a.profile_id).localeCompare(String(b.profile_id), undefined, { numeric: true }));

  return {
    run_date: runDate,
    no_run: false,
    status,
    started_at: dbToIso(firstDb, offsetSec),
    last_feed_read_at: dbToIso(lastDb, offsetSec),
    feed_calls: feedReads.length,
    week_start_date: week.week_start_date,
    week_end_date: week.week_end_date,
    summary,
    run_problems: runProblems,
    clients,
  };
}

// ─── Email + scheduled check ─────────────────────────────────────────────────

function alertRecipients() {
  return [
    ...new Set(
      String(process.env.DIET_PLAN_ALERT_EMAILS ?? DEFAULT_ALERT_EMAILS)
        .split(/[,;\s]+/)
        .map((e) => e.trim().toLowerCase())
        .filter((e) => e.includes("@"))
    ),
  ];
}

function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function fmtDay(ymd) {
  if (!ymd) return "—";
  return new Date(`${ymd}T00:00:00Z`).toLocaleDateString("en-US", { weekday: "short", day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
}

function fmtUtc(iso) {
  return iso ? `${iso.slice(0, 16).replace("T", " ")} UTC` : "—";
}

function statusWord(status) {
  return {
    ok: "OK",
    partial: "PARTLY FAILED",
    failed: "FAILED",
    running: "STILL RUNNING",
    empty: "NO CLIENTS",
    no_run: "DID NOT RUN",
  }[status] || String(status).toUpperCase();
}

function emailFor(report) {
  const envHint = [
    process.env.APP_ENV,
    process.env.AWS_LAMBDA_FUNCTION_NAME,
    process.env.PUBLIC_API_BASE_URL,
    process.env.FRONTEND_ACCEPT_INVITE_URL,
  ].filter(Boolean).join(" ");
  const tag = /uat|staging/i.test(envHint) ? " (UAT)" : "";
  const s = report.summary;
  if (report.no_run) {
    return {
      subject: `[Rysflo]${tag} Diet plans ${fmtDay(report.run_date)}: generator DID NOT RUN`,
      html: `
        <div style="font-family:Arial,sans-serif;max-width:640px;color:#252525">
          <h2 style="margin:0 0 8px;color:#C62828">Diet plan generator did not run</h2>
          <p>${esc(fmtDay(report.run_date))} is a plan day, but the generator never asked the backend for the client list.
             No plans were made for the week ${esc(report.week_start_date)} → ${esc(report.week_end_date)}.</p>
          <p><b>Likely reason:</b> its weekly schedule is off, or the server it runs on is down.</p>
        </div>`,
    };
  }

  const failed = report.clients.filter((c) => c.status === "failed");
  const generated = report.clients.filter((c) => c.status === "generated");
  const skipped = report.clients.filter((c) => c.status === "skipped");
  const rowsOf = (list, withReason) => list.map((c) => `
      <tr>
        <td style="padding:4px 8px;border-bottom:1px solid #eee">${esc(c.profile_id)}</td>
        <td style="padding:4px 8px;border-bottom:1px solid #eee">${esc(c.dietitian_id)}</td>
        <td style="padding:4px 8px;border-bottom:1px solid #eee">${esc(withReason ? c.reason : fmtUtc(c.generated_at))}</td>
      </tr>`).join("");
  const table = (title, list, withReason, head) => list.length ? `
      <h3 style="margin:18px 0 6px">${title} (${list.length})</h3>
      <table style="border-collapse:collapse;font-size:13px;width:100%">
        <tr style="text-align:left;background:#F5F7FA"><th style="padding:4px 8px">Profile</th><th style="padding:4px 8px">Trainer</th><th style="padding:4px 8px">${head}</th></tr>
        ${rowsOf(list, withReason)}
      </table>` : "";

  const color = report.status === "ok" ? "#2E7D32" : report.status === "partial" ? "#EF6C00" : "#C62828";
  return {
    subject: `[Rysflo]${tag} Diet plans ${fmtDay(report.run_date)}: ${s.generated} of ${s.eligible} generated — ${statusWord(report.status)}`,
    html: `
      <div style="font-family:Arial,sans-serif;max-width:720px;color:#252525">
        <h2 style="margin:0 0 8px;color:${color}">Diet plan run: ${esc(statusWord(report.status))}</h2>
        <p style="margin:0 0 12px">Run started ${esc(fmtUtc(report.started_at))} · plan week ${esc(report.week_start_date)} → ${esc(report.week_end_date)}</p>
        <table style="border-collapse:collapse;font-size:14px;margin-bottom:8px">
          <tr><td style="padding:3px 12px 3px 0">Clients sent to the generator</td><td><b>${s.clients_sent}</b></td></tr>
          <tr><td style="padding:3px 12px 3px 0">Plans generated</td><td><b style="color:#2E7D32">${s.generated}</b></td></tr>
          <tr><td style="padding:3px 12px 3px 0">Failed</td><td><b style="color:#C62828">${s.failed}</b></td></tr>
          <tr><td style="padding:3px 12px 3px 0">Tested but not sent (level 1 / no macros)</td><td><b>${s.skipped}</b></td></tr>
          ${s.extra_generated ? `<tr><td style="padding:3px 12px 3px 0">Extra plans saved outside the list (re-runs)</td><td><b>${s.extra_generated}</b></td></tr>` : ""}
        </table>
        ${report.run_problems.length ? `<h3 style="margin:18px 0 6px;color:#C62828">Run problems</h3><ul>${report.run_problems.map((p) => `<li>${esc(fmtUtc(p.at))}: ${esc(p.reason)}</li>`).join("")}</ul>` : ""}
        ${table("Failed", failed, true, "Reason")}
        ${table("Generated", generated, false, "Saved at")}
        ${table("Tested but not sent to the generator", skipped, true, "Why")}
        <p style="color:#A1A1A1;font-size:12px;margin-top:20px">Super Admin › Client › Diet plan log shows the same report with client names.</p>
      </div>`,
  };
}

async function sendEmail({ subject, html, refId }) {
  const to = alertRecipients();
  if (!to.length) return { ok: true, skipped: true, reason: "no recipients" };
  const skip = process.env.NODE_ENV !== "production"
    && String(process.env.SKIP_OUTBOUND_EMAIL || "").toLowerCase() === "true";
  if (skip) return { ok: true, skipped: true, dev: true };
  const key = process.env.RESEND_API_KEY || "";
  if (!key) return { ok: false, reason: "RESEND_API_KEY not configured" };
  const res = await axios.post(
    "https://api.resend.com/emails",
    {
      from: process.env.RESEND_FROM_EMAIL || "Rysflo <no-reply@respyr.ai>",
      to,
      subject,
      html,
      headers: { "X-Entity-Ref-ID": `diet-plan-run-${refId}` },
      tags: [{ name: "kind", value: "diet_plan_run" }],
    },
    {
      headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/json" },
      timeout: 15000,
      validateStatus: () => true,
    }
  );
  if (res.status >= 200 && res.status < 300) return { ok: true, id: res.data?.id ?? null };
  return { ok: false, reason: `resend ${res.status}${res.data?.message ? `: ${res.data.message}` : ""}` };
}

/** One email per run day; rides on webhook_events like the payment emails. */
async function claimOnce(runDate, db) {
  try {
    const [ins] = await db.execute(
      `INSERT IGNORE INTO webhook_events (event_id, type, status, processed_at) VALUES (?, ?, 'processed', UTC_TIMESTAMP())`,
      [`email:diet_plan_run:${runDate}`, "email.diet_plan_run"]
    );
    return ins.affectedRows > 0;
  } catch (err) {
    console.warn("DIET_PLAN_RUN_DEDUPE_UNAVAILABLE:", err?.code || err?.message);
    return true;
  }
}

/**
 * Scheduled check (job "diet-plan-check"). Meant to run every day a few hours
 * after the generator's usual time (e.g. 10:00 UTC):
 *   - a day with a run → report it (final: waiting clients count as failed)
 *     and email the team, once per day;
 *   - a Thursday with no run → "did not run" email;
 *   - any other quiet day → nothing.
 * Options: date (YYYY-MM-DD, default today on the DB clock), dryRun (no email,
 * nothing claimed), force (email again even if already sent).
 */
async function runDietPlanCheck({ date = null, dryRun = false, force = false, db = pool } = {}) {
  const { nowDb } = await dbClock(db);
  const runDate = date && isYmd(date) ? date : nowDb.slice(0, 10);
  const report = await buildRunReport({ runDate, final: true, db });

  if (report.no_run && !report.is_thursday) {
    return { run_date: runDate, status: "no_run", emailed: false, errors: 0 };
  }

  const mail = emailFor(report);
  const out = {
    run_date: runDate,
    status: report.status,
    summary: report.summary,
    run_problems: report.run_problems.length,
    subject: mail.subject,
    emailed: false,
    errors: 0,
  };
  if (dryRun) return out;

  if (!force && !(await claimOnce(runDate, db))) {
    return { ...out, skipped: "already emailed for this day" };
  }
  try {
    const res = await sendEmail({ ...mail, refId: runDate });
    out.emailed = !!res.ok && !res.skipped;
    if (!res.ok) {
      out.errors = 1;
      out.email_error = res.reason;
      console.warn("DIET_PLAN_RUN_EMAIL_NOT_SENT:", { run_date: runDate, reason: res.reason });
    }
  } catch (err) {
    out.errors = 1;
    out.email_error = err?.message;
    console.warn("DIET_PLAN_RUN_EMAIL_NOT_SENT:", { run_date: runDate, reason: err?.message });
  }
  return out;
}

module.exports = {
  listRuns,
  buildRunReport,
  runDietPlanCheck,
  emailFor,
  GENERATOR_FAILED,
  _helpers: { planWeekFor, parseExported, dbToIso, shiftDb, isYmd, logHash, describeEvent },
};

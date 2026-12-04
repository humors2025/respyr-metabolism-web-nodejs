"use strict";

/**
 * POST /dietitian/api/web/super-admin-diet-plan-log   (super_admin only)
 *
 * Super Admin › Client › Diet plan log. For each run of the external meal-plan
 * generator: did it run, who was sent, who got a plan for the week, who did not
 * and why. Read-only; worked out from app_auth_logs, table_test_data and
 * weekly_food_json_suggestions_newtest — nothing is stored (see
 * services/dietPlanRunLog.js).
 *
 * Body:
 *   run_date   optional YYYY-MM-DD (DB-clock day). Default: the newest run.
 *   days       optional, how far back the run list goes (7..366, default 84).
 *   status_only optional true → only the newest run's status, for the error
 *              label in the Super Admin header. Cheap (no per-client report),
 *              returns counts only, and is not written to app_auth_logs since
 *              the header asks on every page load.
 *
 * Response: { status, ok, today, runs: [...], report: {...} | null }
 *   status_only: { status, ok, today, latest: { run_date, status, has_error,
 *                  clients_sent, plans_saved, week_start_date } | null }
 */

// A run whose newest state needs attention in the header.
const ERROR_STATUSES = new Set(["failed", "partial", "no_run"]);

const { _helpers: H } = require("./admin-invite-trainer");
const { listRuns, buildRunReport, _helpers: L } = require("../../../../services/dietPlanRunLog");

const superAdminDietPlanLog = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Pragma", "no-cache");
  if (req.method !== "POST") return res.status(405).json({ status: false, ok: false, message: "Method not allowed" });

  const body = req.body && typeof req.body === "object" ? req.body : {};
  let resolved = null;

  try {
    resolved = await H.resolveActorFromToken(req, ["super_admin"]);
    if (resolved.error) return res.status(resolved.error.status).json({ status: false, ...resolved.error.body });

    const runDate = body.run_date == null || body.run_date === "" ? null : String(body.run_date);
    if (runDate && !L.isYmd(runDate)) {
      return res.status(422).json({ status: false, ok: false, message: "run_date must be YYYY-MM-DD" });
    }
    const days = body.days == null || body.days === "" ? 84 : parseInt(body.days, 10);
    if (!Number.isFinite(days) || days < 7 || days > 366) {
      return res.status(422).json({ status: false, ok: false, message: "days must be between 7 and 366" });
    }

    if (body.status_only === true || body.status_only === "true") {
      // Two weeks always holds the latest Thursday, run or not.
      const { today, runs: recent } = await listRuns({ days: 14 });
      const last = recent[0] || null;
      return res.status(200).json({
        status: true,
        ok: true,
        today,
        latest: last
          ? {
              run_date: last.run_date,
              status: last.status,
              has_error: ERROR_STATUSES.has(last.status),
              clients_sent: last.clients_sent,
              plans_saved: last.plans_saved,
              week_start_date: last.week_start_date,
            }
          : null,
      });
    }

    const { today, runs } = await listRuns({ days });
    const pick = runDate || (runs[0] && runs[0].run_date) || null;
    const report = pick ? await buildRunReport({ runDate: pick }) : null;

    await H.writeAuthLogSafe(req, {
      eventType: "super_admin_diet_plan_log_viewed",
      userId: resolved.actorEmail,
      role: resolved.actor.role,
      partnerCode: null,
      identifier: resolved.actorEmail,
      success: true,
      failureReason: `run_date=${pick || "none"}`,
    });

    return res.status(200).json({ status: true, ok: true, today, runs, report });
  } catch (err) {
    console.error("SUPER_ADMIN_DIET_PLAN_LOG_ERROR:", { code: err?.code, message: err?.message });
    if (resolved && !resolved.error) {
      await H.writeAuthLogSafe(req, {
        eventType: "super_admin_diet_plan_log_error",
        userId: resolved.actorEmail,
        role: resolved.actor.role,
        partnerCode: null,
        identifier: resolved.actorEmail,
        success: false,
        failureReason: String(err?.code || "internal_error"),
      });
    }
    return res.status(500).json({ status: false, ok: false, message: "Internal server error" });
  }
};

module.exports = { superAdminDietPlanLog };

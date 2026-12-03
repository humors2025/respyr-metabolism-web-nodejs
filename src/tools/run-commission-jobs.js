"use strict";

/**
 * Scheduler entry point for the commission programme.
 *
 *   node src/tools/run-commission-jobs.js breath-credits [--dry-run]
 *   node src/tools/run-commission-jobs.js payouts        [--dry-run] [--period-end=YYYY-MM-DD]
 *   node src/tools/run-commission-jobs.js promo-codes    [--dry-run]
 *   node src/tools/run-commission-jobs.js diet-plan-check [--dry-run] [--date=YYYY-MM-DD] [--force]
 *
 * Intended cadence:
 *   breath-credits  nightly   (credits subscriptions renewing in the next 36h)
 *   payouts         monthly   (1st of the month, pays entries from the month before)
 *   promo-codes     nightly   (runs after breath-credits too: switches off the
 *                              Stripe promotion code of any partner code whose
 *                              owner is not an active account)
 *   diet-plan-check daily     (~10:00 UTC, a few hours after the Thursday
 *                              meal-plan generator: emails who got a plan and
 *                              who did not, with reasons; Thursdays with no
 *                              run send a "did not run" email)
 *
 * On AWS this is the handler for an EventBridge-scheduled Lambda; locally or
 * in cron it runs as a plain script. Exit code 1 if any item errored.
 */

require("dotenv").config();

const pool = require("../config/db");
const { runBreathCredits } = require("../services/breathCredits");
const { runPayouts } = require("../services/payoutRuns");
const { sweepInactivePromotionCodes } = require("../services/promotionCodeSweep");
const { runDietPlanCheck } = require("../services/dietPlanRunLog");

// Never lets the sweep fail the job it rides along with.
async function promoSweepSafe(dryRun) {
  try {
    const s = await sweepInactivePromotionCodes({ dryRun });
    return { checked: s.checked, deactivated: s.deactivated, kept: s.kept, errors: s.errors };
  } catch (err) {
    console.error("PROMO_SWEEP_FAILED:", err?.message);
    return { errors: 1, message: err?.message };
  }
}

async function main(argv) {
  const job = argv[0];
  const dryRun = argv.includes("--dry-run");
  const periodEndArg = (argv.find((a) => a.startsWith("--period-end=")) || "").split("=")[1];
  const dateArg = (argv.find((a) => a.startsWith("--date=")) || "").split("=")[1];

  let summary;
  if (job === "breath-credits") {
    summary = await runBreathCredits({ dryRun });
    summary.promo_codes = await promoSweepSafe(dryRun);
  } else if (job === "promo-codes") {
    summary = await sweepInactivePromotionCodes({ dryRun });
  } else if (job === "diet-plan-check") {
    summary = await runDietPlanCheck({ dryRun, date: dateArg || null, force: argv.includes("--force") });
  } else if (job === "payouts") {
    summary = await runPayouts({
      dryRun,
      initiatedBy: "scheduler",
      periodEnd: periodEndArg ? `${periodEndArg}T00:00:00Z` : null,
    });
  } else {
    console.error("usage: run-commission-jobs.js <breath-credits|payouts|promo-codes|diet-plan-check> [--dry-run] [--period-end=YYYY-MM-DD] [--date=YYYY-MM-DD] [--force]");
    return 2;
  }

  console.log(JSON.stringify({ job, dry_run: dryRun, ...summary }, null, 2));
  return summary.errors > 0 ? 1 : 0;
}

// Lambda handler: event = { job: "breath-credits" | "payouts" | "promo-codes" | "diet-plan-check",
//                           dryRun?: bool, date?: "YYYY-MM-DD", force?: bool }
module.exports.handler = async (event = {}) => {
  const args = [event.job || "breath-credits"];
  if (event.dryRun) args.push("--dry-run");
  if (event.date && /^\d{4}-\d{2}-\d{2}$/.test(String(event.date))) args.push(`--date=${event.date}`);
  if (event.force) args.push("--force");
  const code = await main(args);
  return { ok: code === 0, exit_code: code };
};

if (require.main === module) {
  main(process.argv.slice(2))
    .then(async (code) => { await pool.end(); process.exit(code); })
    .catch(async (err) => { console.error(err); await pool.end(); process.exit(1); });
}

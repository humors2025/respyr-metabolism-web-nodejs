"use strict";

/**
 * POST /dietitian/api/web/report_weekly_plan_failure
 * Auth: HMAC-signed service key (serviceAuthMiddleware), same key the meal-plan
 *       generator already uses for get_latest_72hr_tests and
 *       store_weekly_food_json_suggestion_newtest.
 *
 * Lets the generator say WHY it could not make a plan, so the Diet plan log and
 * the after-run email can show the real reason (e.g. "AI credits exhausted")
 * instead of only "generator did not save a plan".
 *
 * Body (JSON):
 *   reason        required, the error text (kept to 255 characters)
 *   profile_id    optional — the client the failure is about
 *   dietitian_id  required with profile_id
 *   stage         optional short label, e.g. "ai", "recipes", "save"
 *
 *   Without profile_id the failure is about the whole run (e.g. the AI service
 *   is down before any client was tried).
 *
 * Stored as one app_auth_logs row (event weekly_plan_generator_failed), with the
 * identifier HMAC-hashed like every other row: "<profile_id>" for a client,
 * "run" for the whole run. No new table. The reason text should not contain
 * health data — send the error message, not the plan.
 *
 * Response: 201 { success: true }
 */

const crypto = require("crypto");
const pool = require("../../../../config/db");
const { serviceKeyCanUseDieticianCode } = require("../../../../middlewares/serviceAuthMiddleware");
const { GENERATOR_FAILED } = require("../../../../services/dietPlanRunLog");

const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const STAGE_RE = /^[A-Za-z0-9 _.-]{1,30}$/;
const MAX_REASON = 255;

function pepper() {
  return process.env.SECURITY_PEPPER || process.env.JWT_SECRET || "";
}

function hash(value) {
  if (value === null || value === undefined) return null;
  return crypto.createHmac("sha256", pepper()).update(String(value).trim().toLowerCase()).digest("hex");
}

function clientIp(req) {
  return String((typeof req.ip === "string" && req.ip) || req.socket?.remoteAddress || "0.0.0.0").slice(0, 64);
}

function userAgent(req) {
  return String((typeof req.get === "function" && req.get("user-agent")) || req.headers?.["user-agent"] || "").slice(0, 500);
}

/** Collapse whitespace / control characters; the text ends up in an email. */
function cleanText(value, max) {
  return String(value ?? "")
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, max);
}

const reportWeeklyPlanFailure = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Pragma", "no-cache");
  if (req.method !== "POST") {
    return res.status(405).json({ success: false, message: "Only POST method is allowed" });
  }

  const body = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : null;
  if (!body) return res.status(400).json({ success: false, message: "Invalid JSON payload" });

  const reason = cleanText(body.reason, 1000);
  if (!reason) return res.status(422).json({ success: false, message: "reason is required" });

  const stage = body.stage == null || body.stage === "" ? "" : String(body.stage).trim();
  if (stage && !STAGE_RE.test(stage)) {
    return res.status(422).json({ success: false, message: "stage must be a short label (letters, numbers, space, _ . -)" });
  }

  const profileId = body.profile_id == null || body.profile_id === "" ? "" : String(body.profile_id).trim();
  const dietitianId = body.dietitian_id == null || body.dietitian_id === "" ? "" : String(body.dietitian_id).trim().toUpperCase();
  if (profileId && !ID_RE.test(profileId)) {
    return res.status(422).json({ success: false, message: "profile_id is invalid" });
  }
  if (profileId && !dietitianId) {
    return res.status(422).json({ success: false, message: "dietitian_id is required with profile_id" });
  }
  if (dietitianId && !ID_RE.test(dietitianId)) {
    return res.status(422).json({ success: false, message: "dietitian_id is invalid" });
  }
  if (dietitianId && !serviceKeyCanUseDieticianCode(req.serviceClient, dietitianId)) {
    return res.status(403).json({ success: false, message: "This service key is not permitted for this dietitian" });
  }

  const text = cleanText(stage ? `${stage}: ${reason}` : reason, MAX_REASON);

  try {
    await pool.execute(
      `INSERT INTO app_auth_logs (
         event_type, user_id, role, partner_code, identifier_hash,
         ip_hash, user_agent_hash, session_id_hash, success, failure_reason
       )
       VALUES (?, ?, 'service', ?, ?, ?, ?, NULL, 0, ?)`,
      [
        GENERATOR_FAILED,
        req.serviceClient?.keyId ? String(req.serviceClient.keyId).slice(0, 191) : null,
        dietitianId || null,
        hash(profileId || "run"),
        hash(clientIp(req)),
        hash(userAgent(req)),
        text,
      ]
    );
    return res.status(201).json({ success: true, scope: profileId ? "client" : "run" });
  } catch (err) {
    console.error("REPORT_WEEKLY_PLAN_FAILURE_ERROR:", { code: err?.code, message: err?.message });
    return res.status(500).json({ success: false, message: "Could not record the failure" });
  }
};

module.exports = { reportWeeklyPlanFailure };

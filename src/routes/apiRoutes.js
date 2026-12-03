const express = require('express');
const router = express.Router();

// const processController = require('../controllers/processController');
// const latestTestsController = require(
//   '../controllers/dietitian/api/web/get_score_trend1'
// );
// const latestTestByDateController = require(
//   '../controllers/dietitian/api/web/get_latest_test_by_date'
// );

const {
  get_dietician_logo,
} = require('../controllers/dietitian/api/web/get_dietician_logo');


const loginController = require(
  '../controllers/dietitian/api/web/loginController'
);

const changePasswordController = require(
  '../controllers/dietitian/api/web/changePasswordController'
);

// const createUserController = require(
//   '../controllers/dietitian/api/web/createUserController'
// );


const refreshTokenController = require(
  '../controllers/dietitian/api/web/refreshTokenController'
);

const logoutController = require(
  '../controllers/dietitian/api/web/logoutController'
);

// const {
//   get_test_analytics,
// } = require("../controllers/dietitian/api/web/get_test_analytics");

// const {
//   test_statistic_by_dietitian,
// } = require("../controllers/dietitian/api/web/test_statistic_by_dietitian");

// const {
//   get_test_stat,
// } = require('../controllers/dietitian/api/web/get_test_stat');

// const {
//   get_clients_with_diet_plan,
// } = require('../controllers/dietitian/api/web/get_clients_with_diet_plan');

// const {
//   get_client_data,
// } = require('../controllers/dietitian/api/web/get_client_data');

const getClientImageController = require('../controllers/dietitian/api/web/get_client_image');

// const weeklyAnalysis = require('../controllers/dietitian/api/web/weekly_analysis_complete1');

// const checkWeeklyAnalysis = require('../controllers/dietitian/api/web/check_weekly_analysis');

const getProfileImageController = require('../controllers/dietitian/api/web/get_profile_image');

const {
  get_calander_fill_data,
} = require('../controllers/dietitian/api/web/get_calander_fill_data');

const {
  get_clients_data_total_missed_test,
} = require('../controllers/dietitian/api/web/get_clients_data_total_missed_test');

const {
  get_profile_details_dates_taken,
} = require('../controllers/dietitian/api/web/get_profile_details_dates_taken');

const {
  getProfileDetailsDatesTaken,
} = require('../controllers/dietitian/api/web/get-profile-details-dates-taken');


const {
  get_weekly_tab_list,
} = require("../controllers/dietitian/api/web/get_weekly_tab_list");


const {
  get_data_points_score_all_ranges_coach,
} = require("../controllers/dietitian/api/web/get_data_points_score_all_ranges_coach");


const {
  get_weekly_food_json_suggestions_weeks,
} = require("../controllers/dietitian/api/web/get_weekly_food_json_suggestions_weeks");


const {
  trainerUpdateWeeklyFoodJson,
} = require("../controllers/dietitian/api/web/trainer-update-weekly-food-json");


const {
  foodJsonSuggestionApprovePlan,
} = require("../controllers/dietitian/api/web/food_json_suggestion_approve_plan");


const {
  levelTypeUpdateChange,
} = require("../controllers/dietitian/api/web/level-type-update-change");


const {
  get_graph_all_seven_trends_graph,
} = require("../controllers/dietitian/api/web/get_graph_all_seven_trends_graph");


const {
  get_macro_summary_by_date,
} = require("../controllers/dietitian/api/web/get_macro_summary_by_date");

const {
  get_macro_overrides,
  save_macro_override,
  remove_macro_override,
} = require("../controllers/dietitian/api/web/macro-overrides");

const {
  habitsTrackingUsersChoice,
} = require("../controllers/dietitian/api/web/habits-tracking-users-choice1");

const {
  getClientSelectedHabitDetail,
} = require("../controllers/dietitian/api/web/get-client-selected-habit-detail");

const {
  get_client_profile_details,
} = require("../controllers/dietitian/api/web/get_client_profile_details");

const {
  get_client_profile_details_masked,
} = require("../controllers/dietitian/api/web/get_client_profile_details_masked");

const {
  listAdminTrainerUsersJwt,
} = require("../controllers/dietitian/api/web/list-admin-trainer-users-jwt");

const {
  superAdminInviteAdmin,
} = require("../controllers/dietitian/api/web/super-admin-invite-admin");

const {
  listTrainerClientInvites,
} = require("../controllers/dietitian/api/web/list-trainer-client-invites");

const {
  sendTrainerClientInvite,
} = require("../controllers/dietitian/api/web/send_trainer_client_invite");

const {
  resendClientSubscriptionInvite,
} = require("../controllers/dietitian/api/web/resend-client-subscription-invite");

const {
  revokeClientSubscriptionInvite,
} = require("../controllers/dietitian/api/web/revoke-client-subscription-invite");

const {
  extendClientFreeTrial14Days,
} = require("../controllers/dietitian/api/web/extend-client-free-trial-14days");


const {
  superAdminOverview,
} = require("../controllers/dietitian/api/web/super-admin-overview");

const {
  auditLogs,
  auditLogsLive,
} = require("../controllers/dietitian/api/web/audit-logs");


const {
  superAdminAllClientsOverview,
} = require("../controllers/dietitian/api/web/super-admin-all-clients-overview");


const {
  listAdminTrainerUsers,
} = require("../controllers/dietitian/api/web/list-admin-trainer-users");


const {
  listAllTrainersForSuperAdmin,
} = require("../controllers/dietitian/api/web/list-all-trainers-for-super-admin");


const {
  get_search_clients_details,
} = require("../controllers/dietitian/api/web/get-search-clients-details");


const {
  get_clients_with_diet_plan,
} = require("../controllers/dietitian/api/web/get_clients_with_diet_plan");


const {
  trainerAdminClientsListDir,
} = require("../controllers/dietitian/api/web/trainer-admin-clients-list-dir");


const {
  trainerAdminOverview,
} = require("../controllers/dietitian/api/web/trainer-admin-overview");


const {
  getGroupDetails,
} = require("../controllers/dietitian/api/web/get_group_details");


const {
  getGroupPeriodReaders,
} = require("../controllers/dietitian/api/web/get_group_period_readers");


const {
  getGroupOnboarding,
} = require("../controllers/dietitian/api/web/get_group_onboarding");


const {
  manageAdminGroups,
} = require("../controllers/dietitian/api/web/manage_admin_groups");


const {
  weightTracking,
} = require("../controllers/dietitian/api/web/weight-tracking");


const {
  trainerSalesAnalytics,
} = require("../controllers/dietitian/api/web/trainer-sales-analytics");


const {
  trainerAdminTrainersSummary,
} = require("../controllers/dietitian/api/web/trainer-admin-trainers-summary");


const {
  superAdminTrainersSummary,
} = require("../controllers/dietitian/api/web/super-admin-trainers-summary");


const {
  trainerClientsOverviewForSuperAdmin,
} = require("../controllers/dietitian/api/web/trainer-clients-overview-for-super-admin");


const {
  getClientsDataTotalMissedTestMasked,
} = require("../controllers/dietitian/api/web/get-clients-data-total-missed-test-masked");


const {
  getDataPointsScoreAllRangesCoachMasking,
} = require("../controllers/dietitian/api/web/get-data-points-score-all-ranges-coach-masking");


const {
  getDataPointsScoreAllRangesCoach,
} = require("../controllers/dietitian/api/web/get-data-points-score-all-ranges-coach");


const {
  getGraphAllSevenTrendsGraph,
} = require("../controllers/dietitian/api/web/get-graph-all-seven-trends-graph");


const {
  resendUserInvite,
} = require("../controllers/dietitian/api/web/resend-user-invite");


const {
  adminInviteTrainer,
} = require("../controllers/dietitian/api/web/admin-invite-trainer");

const {
  adminInviteFacilityAdmin,
} = require("../controllers/dietitian/api/web/admin-invite-facility-admin");

const {
  setTrainerCommissionSplit,
} = require("../controllers/dietitian/api/web/set-trainer-commission-split");

const {
  createCheckoutSession,
} = require("../controllers/dietitian/api/web/create-checkout-session");

const {
  stripeWebhook,
} = require("../controllers/stripe/stripe-webhook");

const {
  stripeConnectStatus,
  stripeConnectOnboardingLink,
  stripeConnectDashboardLink,
} = require("../controllers/dietitian/api/web/stripe-connect");

const {
  getCommissionRate,
  setCommissionRate,
} = require("../controllers/dietitian/api/web/commission-rate");
const settingsLock = require("../controllers/dietitian/api/web/settings-lock");
const { requireSettingsUnlock, requireTestCodesUnlock, requireViewAsUnlock } = require("../services/settingsLock");
const testCodesLock = require("../controllers/dietitian/api/web/test-codes-lock");
const viewAsLock = require("../controllers/dietitian/api/web/view-as-lock");

const { earningsSummary } = require("../controllers/dietitian/api/web/earnings-summary");
const referralOps = require("../controllers/dietitian/api/web/referral-ops");
const { listFacilities } = require("../controllers/dietitian/api/web/list-facilities");
const { updateFacility } = require("../controllers/dietitian/api/web/update-facility");
const { facilityEditLogs } = require("../controllers/dietitian/api/web/facility-edit-logs");
const { supportContact } = require("../controllers/dietitian/api/web/support-contact");
const renewal = require("../controllers/renewal/renewal");
const { supportContactRateLimiter, supportContactIpRateLimiter } = require("../middlewares/supportContactRateLimiter");

const {
  runBreathCreditsEndpoint,
  runPayoutsEndpoint,
  listPayouts,
  commissionOverview,
} = require("../controllers/dietitian/api/web/commission-ops");
const { superAdminSalesAnalytics } = require("../controllers/dietitian/api/web/super-admin-sales-analytics");
const { superAdminOrders } = require("../controllers/dietitian/api/web/super-admin-orders");
const { superAdminReadingTracker } = require("../controllers/dietitian/api/web/super-admin-reading-tracker");
const { superAdminDietPlanLog } = require("../controllers/dietitian/api/web/super-admin-diet-plan-log");
const { reportWeeklyPlanFailure } = require("../controllers/dietitian/api/web/report_weekly_plan_failure");
const { facilityAdminPayments } = require("../controllers/dietitian/api/web/facility-admin-payments");
const { superAdminTestCodes } = require("../controllers/dietitian/api/web/super-admin-test-codes");
const { cancelOrderSubscription } = require("../controllers/dietitian/api/web/cancel-order-subscription");
const { simulateRenewal } = require("../controllers/dietitian/api/web/simulate-renewal");
const { restoreSubscriptionDiscount } = require("../controllers/dietitian/api/web/restore-subscription-discount");
const { shipmentTracking } = require("../controllers/dietitian/api/web/shipment-tracking");
const { superAdminFacilityPeople } = require("../controllers/dietitian/api/web/super-admin-facility-people");
const { superAdminViewAsList, superAdminViewAsStart } = require("../controllers/dietitian/api/web/super-admin-view-as");


const {
  superAdminInviteTrainer,
} = require("../controllers/dietitian/api/web/super-admin-invite-trainer");


const {
  acceptInvite,
} = require("../controllers/dietitian/api/web/accept-invite");


const {
  agreementUploadUrl,
} = require("../controllers/dietitian/api/web/agreement-upload-url");


const {
  listAcceptedAgreements,
} = require("../controllers/dietitian/api/web/list-accepted-agreements");


const {
  clientLogs,
} = require("../controllers/dietitian/api/web/client-logs");


const {
  invitePreview,
} = require("../controllers/dietitian/api/web/invite-preview");


const {
  superAdminResendTrainers,
} = require("../controllers/dietitian/api/web/super-admin-resend-trainers");


const {
  superAdminRevokeTrainers,
} = require("../controllers/dietitian/api/web/super-admin-revoke-trainers");


const {
  revokeUserInvite,
} = require("../controllers/dietitian/api/web/revoke-user-invite");


const {
  removeUser,
} = require("../controllers/dietitian/api/web/remove-user");


const {
  referralClientList,
} = require("../controllers/dietitian/api/web/referral-client-list");


// 🤖 Service-to-service (HMAC-signed key, not a dietitian JWT)
const {
  storeWeeklyFoodJsonSuggestion,
} = require("../controllers/dietitian/api/web/store_weekly_food_json_suggestion");

const {
  storeWeeklyFoodJsonSuggestionNewtest,
} = require("../controllers/dietitian/api/web/store_weekly_food_json_suggestion_newtest");

// weekly_food_json_suggestions_newtest — clones of every endpoint that touches
// weekly_food_json_suggestions, pointed at the _newtest table instead. Same auth
// and behaviour as the originals; keep each pair of files in sync.
const {
  foodJsonSuggestionApprovePlanNewtest,
} = require("../controllers/dietitian/api/web/food_json_suggestion_approve_plan_newtest");

const {
  trainerUpdateWeeklyFoodJsonNewtest,
} = require("../controllers/dietitian/api/web/trainer-update-weekly-food-json-newtest");


const {
  resetWeeklyFoodJsonNewtest,
} = require("../controllers/dietitian/api/web/reset-weekly-food-json-newtest");



const {
  get_weekly_food_json_suggestions_weeks_newtest,
} = require("../controllers/dietitian/api/web/get_weekly_food_json_suggestions_weeks_newtest");


const {
  searchFoods,
} = require(
  "../controllers/dietitian/api/web/search-foods"
);

// Ingredient-level search (FitChef fc_ingredients / fc_recipes), proxied like search-foods.
const {
  searchIngredients,
  recipesByIngredient,
} = require("../controllers/dietitian/api/web/search-ingredients");



const {
  get_weekly_tab_list_newtest,
} = require("../controllers/dietitian/api/web/get_weekly_tab_list_newtest");

const {
  superAdminAllClientsOverviewNewtest,
} = require("../controllers/dietitian/api/web/super-admin-all-clients-overview-newtest");

const {
  get_clients_data_total_missed_test_newtest,
} = require("../controllers/dietitian/api/web/get_clients_data_total_missed_test_newtest");

const {
  getLatest72hrTests,
} = require("../controllers/dietitian/api/web/get_latest_72hr_tests");

const {
  fetchSingleClientWorkerJobTest,
} = require("../controllers/dietitian/api/web/fetch-single-client-worker-job-test");


// // 🥗 Habits — selected-habits (5-habit system)
// const {
//   getHabitMaster,
//   saveSelectedHabits,
//   getHabitsStatus,
//   trackHabit,
//   getWeeklyTracking,
// } = require("../controllers/dietitian/api/web/selected_habits.controller");

// 🥗 Habits — selected-habits / check / user-habits controllers were removed.
// Their routes below are commented out to match. Do not re-enable the routes
// without restoring the corresponding controller files first.

// 🥗 Habits — per-client dashboard (all-time completion %)
const {
  getHabitsDashboard,
} = require("../controllers/dietitian/api/web/habits_dashboard.controller");


// 🥗 Habits — consolidated manager (single action-dispatched endpoint).
// Ports selected_habits + habits_check + user_habits handlers into one route.
const {
  habitsManager,
} = require("../controllers/dietitian/api/web/habits-manager.controller");


// 🔑 Forgot-password (OTP) flow — public, rate-limited
const {
  sendDietitianOtp,
} = require("../controllers/dietitian/api/web/send_diatitian_otp");

const {
  verifyDietitianOtp,
} = require("../controllers/dietitian/api/web/verify_diatitian_otp");

const {
  updateDietitianPassword,
} = require("../controllers/dietitian/api/web/update_diatitian_password");


const { customMeal } = require("../controllers/dietitian/api/web/custom-meal");

// 🍽️ food_log — read-only list of a client's food log (day / date-range).
// Same JWT + requireProfileAccess gate as habits-manager.
const { foodLog } = require("../controllers/dietitian/api/web/food-log");



/* ===============================
   Middlewares
================================ */


const authMiddleware = require('../middlewares/authMiddleware');
const serviceAuthMiddleware = require('../middlewares/serviceAuthMiddleware');
const { serviceApiRateLimiter } = require('../middlewares/serviceRateLimiter');
// const loginRateLimiter = require('../middlewares/loginRateLimiter');
const {
  loginRateLimiter,
  loginIpRateLimiter,
} = require('../middlewares/loginRateLimiter');

const {
  otpSendRateLimiter,
  otpSendIpRateLimiter,
  otpVerifyRateLimiter,
  otpVerifyIpRateLimiter,
  passwordResetRateLimiter,
} = require('../middlewares/otpRateLimiter');

const upload = require('../middlewares/upload');

/* ===============================
   Routes
================================ */

// router.post('/process-data', authMiddleware, processController.processData);

// router.post(
//   '/dietitian/api/web/get_score_trend1',
//   authMiddleware,
//   latestTestsController.get_score_trend1
// );

// router.post(
//   '/dietitian/api/web/get_latest_test_by_date',
//   authMiddleware,
//   latestTestByDateController.get_latest_test_by_date
// );

// router.post('/dietitian/api/web/get_test_stat',
// authMiddleware,
// get_test_stat);

// 🔐 LOGIN (Rate Limited – Sliding Window Counter)
// router.post(
//   '/auth/login',
//   loginRateLimiter,
//   loginController.login
// );

router.post(
  '/auth/login',
  loginIpRateLimiter,
  loginRateLimiter,
  loginController.login
);

// 🔐 Protected
router.post(
  '/auth/change-password',
  authMiddleware,
  changePasswordController.changePassword
);

// 👤 CREATE USER (with logo upload)
// router.post(
//   '/auth/create-user',
//   upload.single('logo'),
//   createUserController.createUser
// );

// 🔄 Refresh Token
router.post('/auth/refresh-token', refreshTokenController.refreshToken);

// 🚪 Logout
router.post('/auth/logout', logoutController.logout);

// 🔑 Forgot-password OTP flow (public — secured by rate limiting + OTP/token)
router.post(
  '/auth/send_diatitian_otp',
  otpSendIpRateLimiter,
  otpSendRateLimiter,
  sendDietitianOtp
);

router.post(
  '/auth/verify_diatitian_otp',
  otpVerifyIpRateLimiter,
  otpVerifyRateLimiter,
  verifyDietitianOtp
);

router.post(
  '/auth/update_diatitian_password',
  passwordResetRateLimiter,
  updateDietitianPassword
);

// Public token-redemption endpoint. No authMiddleware — the single-use invite
// token IS the credential. IP rate-limited to blunt DB-abuse / token guessing.
router.post(
  '/dietitian/api/web/accept-invite',
  loginIpRateLimiter,
  acceptInvite
);


router.post(
  ["/dietitian/api/web/agreement-upload-url", "/agreement-upload-url"],
  loginIpRateLimiter,
  agreementUploadUrl
);

// Public token-preview endpoint. No authMiddleware — read-only lookup keyed by
// the single-use invite token, used to pre-fill the accept screen. IP
// rate-limited to blunt enumeration / DB-abuse.
//
// Mounted at BOTH paths on purpose: the API Gateway route is the flat
// `/invite-preview` (after stage-strip Express sees `/invite-preview`), while
// the rest of the app — and any caller using the full API path — uses
// `/dietitian/api/web/invite-preview`. Accepting both means the endpoint
// resolves no matter whether the gateway forwards the short path or rewrites it
// to the full one, so it can never 404 at the Express layer over a prefix
// mismatch.
router.post(
  ['/dietitian/api/web/invite-preview', '/invite-preview'],
  loginIpRateLimiter,
  invitePreview
);

// 📊 Analytics
// router.post('/dietitian/api/web/get_test_analytics', authMiddleware, get_test_analytics); 
// router.post('/dietitian/api/web/test_statistic_by_dietitian/', authMiddleware,test_statistic_by_dietitian);

// router.post(
//   '/dietitian/api/web/get_clients_with_diet_plan',
//   authMiddleware,
//   get_clients_with_diet_plan
// );

// router.post(
//   '/dietitian/api/web/get_client_data',
//   authMiddleware,
//   get_client_data
// );

router.get(
  '/dietitian/api/web/get_client_image',
    authMiddleware,
  getClientImageController.get_client_image
);

router.get(
  '/dietitian/api/web/get_dietician_logo',
  authMiddleware,
  get_dietician_logo
);

// router.post('/dietitian/api/web/weekly_analysis_complete1', authMiddleware,weeklyAnalysis.weekly_analysis_complete1);

// router.post(
//   '/dietitian/api/web/check_weekly_analysis',
//   authMiddleware,
//   checkWeeklyAnalysis.check_weekly_analysis
// );

router.post(
  '/dietitian/api/web/get_calander_fill_data',
  authMiddleware,
  get_calander_fill_data
);

router.get(
  '/dietitian/api/web/get_profile_image',
  getProfileImageController.get_profile_image
);

// router.post(
//   '/dietitian/api/web/get_clients_data_total_missed_test',
//   authMiddleware,
//   get_clients_data_total_missed_test
// );


router.post(
  "/dietitian/api/web/get-clients-data-total-missed-test",
  authMiddleware,
  get_clients_data_total_missed_test
);


router.post(
  "/dietitian/api/web/get-search-clients-details",
  (req, res, next) => {
    res.setHeader("X-Route-Version", "search-clients-details-v1");
    next();
  },
  authMiddleware,
  get_search_clients_details
);


router.post(
  "/dietitian/api/web/get_clients_with_diet_plan",
  authMiddleware,
  get_clients_with_diet_plan
);


router.post(
  '/dietitian/api/web/get_profile_details_dates_taken',
  authMiddleware,
  get_profile_details_dates_taken
);

router.post(
  '/dietitian/api/web/get-profile-details-dates-taken',
  authMiddleware,
  getProfileDetailsDatesTaken
);


router.post(
  "/dietitian/api/web/get-weekly-tab-list",
  authMiddleware,
  get_weekly_tab_list
);


router.post(
  "/dietitian/api/web/get_data_points_score_all_ranges_coach",
  authMiddleware,
  get_data_points_score_all_ranges_coach
);


router.post(
  "/dietitian/api/web/get_weekly_food_json_suggestions_weeks",
  authMiddleware,
  get_weekly_food_json_suggestions_weeks
);


router.post(
  "/dietitian/api/web/trainer-update-weekly-food-json",
  authMiddleware,
  trainerUpdateWeeklyFoodJson
);


router.post(
  "/dietitian/api/web/food_json_suggestion_approve_plan",
  authMiddleware,
  foodJsonSuggestionApprovePlan
);


router.post(
  "/dietitian/api/web/level-type-update-change",
  authMiddleware,
  levelTypeUpdateChange
);


router.get(
  "/dietitian/api/web/get_graph_all_seven_trends_graph",
  authMiddleware,
  get_graph_all_seven_trends_graph
);


router.post(
  "/dietitian/api/web/get_macro_summary_by_date",
  authMiddleware,
  get_macro_summary_by_date
);

// Hand-edited macros (Macros Analysis tab) — used by the diet-plan worker feed
// while their date range covers the plan week. See services/macroOverrides.js.
router.post(
  "/dietitian/api/web/get_macro_overrides",
  authMiddleware,
  get_macro_overrides
);

router.post(
  "/dietitian/api/web/save_macro_override",
  authMiddleware,
  save_macro_override
);

router.post(
  "/dietitian/api/web/remove_macro_override",
  authMiddleware,
  remove_macro_override
);


router.post(
  "/dietitian/api/web/habits-tracking-users-choice1",
  authMiddleware,
  habitsTrackingUsersChoice
);


router.post(
  "/dietitian/api/web/get-client-selected-habit-detail",
  authMiddleware,
  getClientSelectedHabitDetail
);


router.post(
  "/dietitian/api/web/get_client_profile_details",
  authMiddleware,
  get_client_profile_details
);


router.post(
  "/dietitian/api/web/get_client_profile_details_masked",
  authMiddleware,
  get_client_profile_details_masked
);


router.post(
  "/dietitian/api/web/list-admin-trainer-users-jwt",
  authMiddleware,
  listAdminTrainerUsersJwt
);


router.post(
  "/dietitian/api/web/list-accepted-agreements",
  authMiddleware,
  listAcceptedAgreements
);


router.post(
  ["/dietitian/api/web/client-logs", "/client-logs"],
  clientLogs
);


router.post(
  "/dietitian/api/web/super-admin-invite-admin",
  authMiddleware,
  superAdminInviteAdmin
);


router.post(
  "/dietitian/api/web/list-trainer-client-invites",
  authMiddleware,
  listTrainerClientInvites
);


router.post(
  "/dietitian/api/web/send_trainer_client_invite",
  authMiddleware,
  sendTrainerClientInvite
);


router.post(
  "/dietitian/api/web/resend-client-subscription-invite",
  authMiddleware,
  resendClientSubscriptionInvite
);


router.post(
  "/dietitian/api/web/revoke-client-subscription-invite",
  authMiddleware,
  revokeClientSubscriptionInvite
);


router.post(
  "/dietitian/api/web/extend-client-free-trial-14days",
  authMiddleware,
  extendClientFreeTrial14Days
);


router.post(
  "/dietitian/api/web/super-admin-overview",
  authMiddleware,
  superAdminOverview
);

// Audit-log dashboard. super_admin only; the controller re-checks role/status
// in the DB and enforces the AUDIT_LOG_ALLOWED_EMAILS allowlist.
router.get(
  "/dietitian/api/web/audit-logs",
  authMiddleware,
  auditLogs
);

router.get(
  "/dietitian/api/web/audit-logs/live",
  authMiddleware,
  auditLogsLive
);

router.post(
  "/dietitian/api/web/super-admin-all-clients-overview",
  authMiddleware,
  superAdminAllClientsOverview
);

// Super-admin "View as": list viewable users / mint a read-only token that
// carries another user's identity. Both super_admin only (controller enforces)
// and behind their own Google Authenticator gate (view-as-lock.js):
// locked -> 403 VIEW_AS_LOCKED.
router.post(
  "/dietitian/api/web/super-admin-view-as-list",
  authMiddleware,
  requireViewAsUnlock,
  superAdminViewAsList
);

router.post(
  "/dietitian/api/web/super-admin-view-as",
  authMiddleware,
  requireViewAsUnlock,
  superAdminViewAsStart
);

// View as Google Authenticator gate: its own authenticator, APIs and unlock (view-as-lock.js).
router.post("/dietitian/api/web/view-as-lock-status", authMiddleware, viewAsLock.viewAsLockStatus);
router.post("/dietitian/api/web/view-as-lock-request", authMiddleware, viewAsLock.viewAsLockRequest);
router.post("/dietitian/api/web/view-as-lock-verify", authMiddleware, settingsLock.settingsCodeRateLimiter, viewAsLock.viewAsLockVerify);
router.post("/dietitian/api/web/view-as-mfa-setup", authMiddleware, viewAsLock.viewAsMfaSetup);
router.post("/dietitian/api/web/view-as-mfa-confirm", authMiddleware, settingsLock.settingsCodeRateLimiter, viewAsLock.viewAsMfaConfirm);
router.post("/dietitian/api/web/view-as-mfa-verify", authMiddleware, settingsLock.settingsCodeRateLimiter, viewAsLock.viewAsMfaVerify);


router.post(
  "/dietitian/api/web/list-admin-trainer-users",
  authMiddleware,
  listAdminTrainerUsers
);


router.post(
  "/dietitian/api/web/list-all-trainers-for-super-admin",
  authMiddleware,
  listAllTrainersForSuperAdmin
);


router.post(
  "/dietitian/api/web/trainer-admin-clients-list-dir",
  authMiddleware,
  trainerAdminClientsListDir
);


router.post(
  "/dietitian/api/web/trainer-admin-overview",
  authMiddleware,
  trainerAdminOverview
);


router.post(
  "/dietitian/api/web/get_group_details",
  authMiddleware,
  getGroupDetails
);


router.post(
  "/dietitian/api/web/get_group_period_readers",
  authMiddleware,
  getGroupPeriodReaders
);


router.post(
  "/dietitian/api/web/get_group_onboarding",
  authMiddleware,
  getGroupOnboarding
);


router.post(
  "/dietitian/api/web/manage_admin_groups",
  authMiddleware,
  manageAdminGroups
);


router.post(
  "/dietitian/api/web/weight-tracking",
  authMiddleware,
  weightTracking
);


router.post(
  "/dietitian/api/web/trainer-sales-analytics",
  authMiddleware,
  trainerSalesAnalytics
);


router.post(
  "/dietitian/api/web/trainer-admin-trainers-summary",
  authMiddleware,
  trainerAdminTrainersSummary
);


router.post(
  "/dietitian/api/web/super-admin-trainers-summary",
  authMiddleware,
  superAdminTrainersSummary
);


router.post(
  "/dietitian/api/web/trainer-clients-overview-for-super-admin",
  authMiddleware,
  trainerClientsOverviewForSuperAdmin
);


router.post(
  "/dietitian/api/web/get-clients-data-total-missed-test-masked",
  authMiddleware,
  getClientsDataTotalMissedTestMasked
);


router.post(
  "/dietitian/api/web/get-data-points-score-all-ranges-coach-masking",
  authMiddleware,
  getDataPointsScoreAllRangesCoachMasking
);


router.post(
  "/dietitian/api/web/get-data-points-score-all-ranges-coach",
  authMiddleware,
  getDataPointsScoreAllRangesCoach
);


// GET-only — matches the PHP REQUEST_METHOD gate. Identity is still token-bound
// via authMiddleware + requireProfileAccess inside the controller.
router.get(
  "/dietitian/api/web/get-graph-all-seven-trends-graph",
  authMiddleware,
  getGraphAllSevenTrendsGraph
);


router.post(
  "/dietitian/api/web/resend-user-invite",
  authMiddleware,
  resendUserInvite
);


router.post(
  "/dietitian/api/web/admin-invite-trainer",
  authMiddleware,
  adminInviteTrainer
);


router.post(
  "/dietitian/api/web/admin-invite-facility-admin",
  authMiddleware,
  adminInviteFacilityAdmin
);


router.post(
  "/dietitian/api/web/set-trainer-commission-split",
  authMiddleware,
  setTrainerCommissionSplit
);


// Public: starts Stripe Checkout from an /order/<code> link. No JWT; the
// global rate limiter applies and nothing sensitive is returned.
router.post(
  "/dietitian/api/web/create-checkout-session",
  createCheckoutSession
);

// Stripe -> us. Authenticated by the Stripe signature over req.rawBody, not
// by JWT. Mounted at both paths so the Lambda /v1 rewrite and a bare host work.
router.post(
  ["/stripe/webhook", "/dietitian/api/web/stripe-webhook"],
  stripeWebhook
);


router.post("/dietitian/api/web/stripe-connect-status", authMiddleware, stripeConnectStatus);
router.post("/dietitian/api/web/stripe-connect-onboarding-link", authMiddleware, stripeConnectOnboardingLink);
router.post("/dietitian/api/web/stripe-connect-dashboard-link", authMiddleware, stripeConnectDashboardLink);

router.post("/dietitian/api/web/get-commission-rate", authMiddleware, getCommissionRate);
router.post("/dietitian/api/web/set-commission-rate", authMiddleware, requireSettingsUnlock, setCommissionRate);

router.post("/dietitian/api/web/run-breath-credits", authMiddleware, runBreathCreditsEndpoint);
router.post("/dietitian/api/web/run-payouts", authMiddleware, runPayoutsEndpoint);
router.post("/dietitian/api/web/list-payouts", authMiddleware, listPayouts);
router.post("/dietitian/api/web/commission-overview", authMiddleware, commissionOverview);
router.post("/dietitian/api/web/super-admin-sales-analytics", authMiddleware, superAdminSalesAnalytics);
router.post("/dietitian/api/web/super-admin-orders", authMiddleware, superAdminOrders);
router.post("/dietitian/api/web/super-admin-reading-tracker", authMiddleware, superAdminReadingTracker);
// Super Admin › Client › Diet plan log: who got a weekly plan, who did not and why.
router.post("/dietitian/api/web/super-admin-diet-plan-log", authMiddleware, superAdminDietPlanLog);
router.post("/dietitian/api/web/facility-admin-payments", authMiddleware, facilityAdminPayments);
// Test codes are free memberships: locked behind their own Google Authenticator unlock.
router.post("/dietitian/api/web/super-admin-test-codes", authMiddleware, requireTestCodesUnlock, superAdminTestCodes);
router.post("/dietitian/api/web/cancel-order-subscription", authMiddleware, cancelOrderSubscription);
router.post("/dietitian/api/web/simulate-renewal", authMiddleware, simulateRenewal);
router.post("/dietitian/api/web/restore-subscription-discount", authMiddleware, restoreSubscriptionDiscount);
router.post("/dietitian/api/web/shipment-tracking", authMiddleware, shipmentTracking);
router.post("/dietitian/api/web/super-admin-facility-people", authMiddleware, superAdminFacilityPeople);
router.post("/dietitian/api/web/earnings-summary", authMiddleware, earningsSummary);
router.post("/dietitian/api/web/list-facilities", authMiddleware, listFacilities);
router.post("/dietitian/api/web/update-facility", authMiddleware, updateFacility);
router.post("/dietitian/api/web/facility-edit-logs", authMiddleware, facilityEditLogs);

// Referral programme v0.3 — public order-page helpers (no JWT) …
router.post("/dietitian/api/web/order-page-context", referralOps.orderPageContext);
router.post("/dietitian/api/web/order-session-status", referralOps.orderSessionStatus);
// Public: rysflo.com/help "Still need help?" form → team inbox (no JWT).
router.post("/dietitian/api/web/support-contact", supportContactIpRateLimiter, supportContactRateLimiter, supportContact);
// App "Renew plan" button → rysflo.com/renewal. /v1 is stripped in index.js, so
// these answer at /v1/renewal/link and /v1/renewal/session. The link route checks
// the APP's login JWT itself (APP_JWT_* env), not the dashboard authMiddleware.
router.post("/renewal/link", renewal.createRenewalLink);
router.post("/renewal/session", renewal.getRenewalSession);
// … and authenticated operations.
router.post("/dietitian/api/web/referred-members", authMiddleware, referralOps.referredMembers);
router.post("/dietitian/api/web/resend-purchase-code", authMiddleware, referralOps.resendPurchaseCode);
router.post("/dietitian/api/web/qr-generate", authMiddleware, referralOps.qrGenerate);
router.post("/dietitian/api/web/qr-link", authMiddleware, referralOps.qrLink);
router.post("/dietitian/api/web/qr-list", authMiddleware, referralOps.qrList);
router.post("/dietitian/api/web/qr-assign", authMiddleware, referralOps.qrAssign);
router.post("/dietitian/api/web/qr-setup", authMiddleware, referralOps.qrSetup);
router.post("/dietitian/api/web/qr-revoke", authMiddleware, referralOps.qrRevoke);
router.post("/dietitian/api/web/invite-revoke", authMiddleware, referralOps.inviteRevoke);
router.post("/dietitian/api/web/list-trainer-admins", authMiddleware, referralOps.listTrainerAdmins);
router.post("/dietitian/api/web/get-pricing", authMiddleware, referralOps.getPricing);
router.post("/dietitian/api/web/set-pricing", authMiddleware, requireSettingsUnlock, referralOps.setPricingEndpoint);

// Super Admin › Settings Google Authenticator gate (services/settingsLock.js).
router.post("/dietitian/api/web/settings-lock-status", authMiddleware, settingsLock.settingsLockStatus);
router.post("/dietitian/api/web/settings-lock-request", authMiddleware, settingsLock.settingsLockRequest);
router.post("/dietitian/api/web/settings-lock-verify", authMiddleware, settingsLock.settingsCodeRateLimiter, settingsLock.settingsLockVerify);
router.post("/dietitian/api/web/settings-mfa-setup", authMiddleware, settingsLock.settingsMfaSetup);
router.post("/dietitian/api/web/settings-mfa-confirm", authMiddleware, settingsLock.settingsCodeRateLimiter, settingsLock.settingsMfaConfirm);
router.post("/dietitian/api/web/settings-mfa-verify", authMiddleware, settingsLock.settingsCodeRateLimiter, settingsLock.settingsMfaVerify);

// Orders › Test codes Google Authenticator gate: its own authenticator, APIs and unlock (test-codes-lock.js).
router.post("/dietitian/api/web/test-codes-lock-status", authMiddleware, testCodesLock.testCodesLockStatus);
router.post("/dietitian/api/web/test-codes-lock-request", authMiddleware, testCodesLock.testCodesLockRequest);
router.post("/dietitian/api/web/test-codes-lock-verify", authMiddleware, settingsLock.settingsCodeRateLimiter, testCodesLock.testCodesLockVerify);
router.post("/dietitian/api/web/test-codes-mfa-setup", authMiddleware, testCodesLock.testCodesMfaSetup);
router.post("/dietitian/api/web/test-codes-mfa-confirm", authMiddleware, settingsLock.settingsCodeRateLimiter, testCodesLock.testCodesMfaConfirm);
router.post("/dietitian/api/web/test-codes-mfa-verify", authMiddleware, settingsLock.settingsCodeRateLimiter, testCodesLock.testCodesMfaVerify);


router.post(
  "/dietitian/api/web/super-admin-invite-trainer",
  authMiddleware,
  superAdminInviteTrainer
);


router.post(
  "/dietitian/api/web/super-admin-resend-trainers",
  authMiddleware,
  superAdminResendTrainers
);


router.post(
  "/dietitian/api/web/super-admin-revoke-trainers",
  authMiddleware,
  superAdminRevokeTrainers
);


router.post(
  "/dietitian/api/web/revoke-user-invite",
  authMiddleware,
  revokeUserInvite
);


router.post(
  "/dietitian/api/web/remove-user",
  authMiddleware,
  removeUser
);


router.post(
  "/dietitian/api/web/referral-client-list",
  authMiddleware,
  referralClientList
);


/* ===============================
   🤖 Service-to-service (no JWT)
================================ */

// Upserts the current week's generated meal plan. The caller is a backend plan
// generator, not a signed-in dietitian, so there is no JWT to bind identity to.
// serviceAuthMiddleware is the substitute credential: an HMAC-SHA256 signature
// over a timestamped, single-use-nonced canonical request (HIPAA §164.312(d)).
// Authorization is then key scoping + the table_clients ownership gate inside
// the controller. IP rate-limited ahead of the signature check.
router.post(
  "/dietitian/api/web/store_weekly_food_json_suggestion",
  serviceApiRateLimiter,
  serviceAuthMiddleware,
  storeWeeklyFoodJsonSuggestion
);

// Same contract as the route above, writing to weekly_food_json_suggestions_newtest
// instead of weekly_food_json_suggestions. Same service-key auth, rate limit,
// key scoping and table_clients ownership gate.
router.post(
  "/dietitian/api/web/store_weekly_food_json_suggestion_newtest",
  serviceApiRateLimiter,
  serviceAuthMiddleware,
  storeWeeklyFoodJsonSuggestionNewtest
);

// ── weekly_food_json_suggestions_newtest — dietitian-facing clones ──────────
// Same JWT auth and middleware chain as the originals registered above; only
// the business table differs (weekly_food_json_suggestions_newtest).

router.post(
  "/dietitian/api/web/get-weekly-tab-list-newtest",
  authMiddleware,
  get_weekly_tab_list_newtest
);

router.post(
  "/dietitian/api/web/get_weekly_food_json_suggestions_weeks_newtest",
  authMiddleware,
  get_weekly_food_json_suggestions_weeks_newtest
);

router.post(
  "/dietitian/api/web/trainer-update-weekly-food-json-newtest",
  authMiddleware,
  trainerUpdateWeeklyFoodJsonNewtest
);


router.post(
  "/dietitian/api/web/reset-weekly-food-json-newtest",
  authMiddleware,
  resetWeeklyFoodJsonNewtest
);


// router.get(
//   "/dietitian/api/web/search-foods",
//   authMiddleware,
//   searchFoods
// );


router.get(
  [
    "/dietitian/api/web/search-foods",
    "/search-foods",
  ],
  authMiddleware,
  searchFoods
);

router.get(
  "/dietitian/api/web/search-ingredients",
  authMiddleware,
  searchIngredients
);

router.get(
  "/dietitian/api/web/recipes-by-ingredient",
  authMiddleware,
  recipesByIngredient
);



router.post(
  "/dietitian/api/web/food_json_suggestion_approve_plan_newtest",
  authMiddleware,
  foodJsonSuggestionApprovePlanNewtest
);

router.post(
  "/dietitian/api/web/super-admin-all-clients-overview-newtest",
  authMiddleware,
  superAdminAllClientsOverviewNewtest
);

router.post(
  "/dietitian/api/web/get-clients-data-total-missed-test-newtest",
  authMiddleware,
  get_clients_data_total_missed_test_newtest
);

// The read side of the same pipeline: the generator pulls the last 72h of tests
// here, then writes plans back to the route above under the same key. GET-only,
// matching the PHP's $_GET. This is a BULK PHI export — the whole client base is
// reachable through it — so the key's `dietician_codes` scope is what bounds the
// blast radius. The query string is part of the signature.
router.get(
  "/dietitian/api/web/get_latest_72hr_tests",
  serviceApiRateLimiter,
  serviceAuthMiddleware,
  getLatest72hrTests
);

// The worker's test harness: the same feed as the route above, plus a
// single-profile mode (dietitian_id + profile_id) for re-running the generator
// against one named client. Still live production PHI from the same tables, so
// it carries the same credential — "test endpoint" is not a security posture.
// In single-profile mode the requested dietitian_id must be inside the key's
// `dietician_codes` scope, or the whole client base is addressable one profile
// at a time. The query string is part of the signature.
router.get(
  "/dietitian/api/web/fetch-single-client-worker-job-test",
  serviceApiRateLimiter,
  serviceAuthMiddleware,
  fetchSingleClientWorkerJobTest
);

// The meal-plan generator reports why it could not make a plan (one client, or
// the whole run). Written to app_auth_logs; read by the Diet plan log and the
// after-run "diet-plan-check" email. Same service-key auth as the routes above.
router.post(
  "/dietitian/api/web/report_weekly_plan_failure",
  serviceApiRateLimiter,
  serviceAuthMiddleware,
  reportWeeklyPlanFailure
);


/* ===============================
   🥗 Habits
================================ */

// // selected-habits (5-habit system)
// router.post(
//   "/dietitian/api/web/selected-habits/master",
//   authMiddleware,
//   getHabitMaster
// );

// router.post(
//   "/dietitian/api/web/selected-habits/save",
//   authMiddleware,
//   saveSelectedHabits
// );

// router.post(
//   "/dietitian/api/web/selected-habits/status",
//   authMiddleware,
//   getHabitsStatus
// );

// router.post(
//   "/dietitian/api/web/selected-habits/track",
//   authMiddleware,
//   trackHabit
// );

// router.post(
//   "/dietitian/api/web/selected-habits/weekly",
//   authMiddleware,
//   getWeeklyTracking
// );

// check if a client has active habits
// router.post(
//   "/dietitian/api/web/habits/check",
//   authMiddleware,
//   checkClientHabitsAdded
// );

// user preferences + tracking (user_habits)
// router.post(
//   "/dietitian/api/web/habits/fetch",
//   authMiddleware,
//   fetchUserHabits
// );

// router.post(
//   "/dietitian/api/web/habits/add",
//   authMiddleware,
//   addUserHabits
// );

// router.post(
//   "/dietitian/api/web/habits/tracking-data",
//   authMiddleware,
//   getTrackingData
// );

// router.post(
//   "/dietitian/api/web/habits/track-batch",
//   authMiddleware,
//   trackBatch
// );

// router.post(
//   "/dietitian/api/web/habits/update-glp1",
//   authMiddleware,
//   updateGlp1
// );

// per-client dashboard (all-time completion %)
router.post(
  "/dietitian/api/web/habits-dashboard",
  authMiddleware,
  getHabitsDashboard
);



// consolidated habits manager — single endpoint, action-dispatched.
// Body: { action, dietitian_id?, profile_id, ...actionFields }
// Actions: habit_master | save_selected_habits | selected_status | track_habit
//        | weekly_tracking | check_habits | fetch_preferences
//        | save_preferences | update_glp1 | tracking_data | track_batch
router.post(
  "/dietitian/api/web/habits-manager",
  authMiddleware,
  habitsManager
);
 

  router.post("/dietitian/api/web/custom-meal", authMiddleware, customMeal);

// 🍽️ food_log list (read-only).
// Body: { profile_id, dietitian_id?, date? | start_date? + end_date?, slot?, source? }
// Only live rows (deleted = 0) are returned.
router.post("/dietitian/api/web/food-log", authMiddleware, foodLog);

module.exports = router;


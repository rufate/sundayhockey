/*
========================================================
Phan Hockey Registration System
Copyright © 2026 Phan Anthony Ly
All Rights Reserved.

Unauthorized copying, modification, distribution,
reverse engineering, or commercial reuse prohibited
without written permission.

Created and maintained by Phan Anthony Ly.
========================================================
*/

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const cron = require('node-cron');
const { Pool } = require('pg');
const { HockeyAuthSecurity } = require('./hockey-auth-security');
const { HockeyAdminMfa } = require('./hockey-admin-mfa');
const { HockeyAdminPassword, validNewPassword } = require('./hockey-admin-password');
const app = express();
// SECURITY-HARDENING-2026-10-31: persistent per-IP lockouts and role credential rotation.
const authSecurity = new HockeyAuthSecurity();
const PORT = process.env.PORT || 3000;

app.disable('x-powered-by');
app.set('trust proxy', 1);

// Database setup: Render/Neon remains supported, and local Pi containers
// authenticate using a root-readable Docker secret rather than an exposed URL.
function readSecretOrEnv(envName, fileName) {
    const filePath = String(process.env[fileName] || '').trim();
    if (filePath) {
        const value = fs.readFileSync(filePath, 'utf8').trim();
        if (!value) throw new Error(`Empty secret file for ${envName}`);
        return value;
    }
    return String(process.env[envName] || '').trim();
}

const LOCAL_PG_HOST = String(process.env.DB_HOST || '').trim();
const HAS_DB = Boolean(LOCAL_PG_HOST || process.env.DATABASE_URL);
if (LOCAL_PG_HOST && (!process.env.DB_USER || !process.env.DB_NAME || !process.env.DB_PASSWORD_FILE)) {
    throw new Error('Local PostgreSQL configuration incomplete: DB_HOST, DB_USER, DB_NAME and DB_PASSWORD_FILE are required');
}
const pgConnection = LOCAL_PG_HOST ? {
    host: LOCAL_PG_HOST,
    port: Number(process.env.DB_PORT || 5432),
    database: process.env.DB_NAME,
    user: process.env.DB_USER,
    password: readSecretOrEnv('DB_PASSWORD', 'DB_PASSWORD_FILE'),
    ssl: false // Docker private network: no TLS termination inside the host
} : {
    connectionString: process.env.DATABASE_URL,
    ssl: { rejectUnauthorized: false }
};
const pool = HAS_DB ? new Pool({
    ...pgConnection,
    max: Number(process.env.PGPOOL_MAX || 5),
    min: 0,
    idleTimeoutMillis: Number(process.env.PG_IDLE_TIMEOUT_MS || 10000),
    connectionTimeoutMillis: Number(process.env.PG_CONNECT_TIMEOUT_MS || 5000),
    maxUses: Number(process.env.PG_MAX_USES || 5000),
    keepAlive: true,
    keepAliveInitialDelayMillis: Number(process.env.PG_KEEPALIVE_INITIAL_DELAY_MS || 10000),
    allowExitOnIdle: true,
    query_timeout: Number(process.env.PG_QUERY_TIMEOUT_MS || 8000),
    statement_timeout: Number(process.env.PG_STATEMENT_TIMEOUT_MS || 8000)
}) : null;

const STRICT_DATABASE_MODE = HAS_DB && String(process.env.STRICT_DATABASE_MODE || 'true').toLowerCase() !== 'false';
const DB_GUARD_RETRIES = Math.max(1, Number(process.env.DB_GUARD_RETRIES || 3));
const DB_GUARD_RETRY_DELAY_MS = Math.max(250, Number(process.env.DB_GUARD_RETRY_DELAY_MS || 1500));
const DB_GUARD_PATH_EXCLUSIONS = new Set([
    '/api/verify-code',
    '/api/register-init',
    '/api/admin/check-session',
    '/api/admin/login',
    '/api/admin/logout',
    '/api/admin/logout-all',
    '/api/admin/players',
    '/api/admin/players-full',
    '/api/admin/settings',
    '/api/admin/app-settings',
    '/api/admin/download-backup'
]);

function shouldEnforceDurableMutation(req) {
    if (!STRICT_DATABASE_MODE || !HAS_DB) return false;
    const method = String(req.method || '').toUpperCase();
    if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) return false;
    const pathValue = String(req.path || req.originalUrl || '').split('?')[0];
    if (!pathValue.startsWith('/api/')) return false;
    if (DB_GUARD_PATH_EXCLUSIONS.has(pathValue)) return false;
    return true;
}

function waitMs(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

async function pingDatabaseWithRetry(retries = DB_GUARD_RETRIES, delayMs = DB_GUARD_RETRY_DELAY_MS) {
    let last = null;
    for (let attempt = 1; attempt <= retries; attempt += 1) {
        const result = await pingDatabase();
        last = result;
        if (result.ok || result.mode === 'file') {
            return { ...result, attempt };
        }
        if (attempt < retries) await waitMs(delayMs);
    }
    return { ...(last || { ok: false, mode: 'postgres', error: 'Database unavailable' }), attempt: retries };
}


if (pool) {
    // Handle pool errors
    pool.on('error', (err) => {
        console.error('Unexpected PostgreSQL pool error:', err.message);
    });

    // Log connection events in development
    if (process.env.NODE_ENV !== 'production') {
        pool.on('connect', () => {
            console.log('New PostgreSQL connection created. Total:', pool.totalCount);
        });
        pool.on('remove', () => {
            console.log('PostgreSQL connection removed. Total:', pool.totalCount);
        });
    }
}

async function pingDatabase() {
    if (!pool) {
        return { ok: false, mode: 'file', latencyMs: null };
    }

    const startedAt = Date.now();
    try {
        await pool.query('SELECT 1');
        consecutiveDbFailures = 0;
        return { ok: true, mode: 'postgres', latencyMs: Date.now() - startedAt };
    } catch (err) {
        consecutiveDbFailures += 1;
        console.error('Database ping failed:', err.message);
        return { ok: false, mode: 'postgres', latencyMs: Date.now() - startedAt, error: err.message };
    }
}

// Middleware
const apiLimiterConfig = {
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: (req) => req.ip || req.headers['x-forwarded-for'] || req.socket?.remoteAddress || 'unknown',
    handler: (req, res) => {
        res.status(429).json({ error: 'Too many requests. Please wait a moment and try again.' });
    }
};

const verifyCodeLimiter = rateLimit({
    ...apiLimiterConfig,
    windowMs: 15 * 60 * 1000,
    max: Number(process.env.RL_VERIFY_CODE_MAX || 12)
});

const adminLoginLimiter = rateLimit({
    ...apiLimiterConfig,
    windowMs: 15 * 60 * 1000,
    max: Number(process.env.RL_ADMIN_LOGIN_MAX || 8)
});

const cancelRegistrationLimiter = rateLimit({
    ...apiLimiterConfig,
    windowMs: 15 * 60 * 1000,
    max: Number(process.env.RL_CANCEL_MAX || 8)
});

const registrationLimiter = rateLimit({
    ...apiLimiterConfig,
    windowMs: 10 * 60 * 1000,
    max: Number(process.env.RL_REGISTRATION_MAX || 16)
});

app.use(helmet({
    contentSecurityPolicy: false,
    crossOriginResourcePolicy: false
}));
// Same-origin browser requests by default. Set CORS_ALLOWED_ORIGINS only if needed.
const allowedCorsOrigins = new Set(String(process.env.CORS_ALLOWED_ORIGINS || '').split(',').map(v => v.trim()).filter(Boolean));
app.use(cors({ origin(origin, callback) {
    if (!origin || allowedCorsOrigins.has(origin)) return callback(null, true);
    return callback(null, false);
}}));
// Never cache sensitive API responses or administrative pages.
app.use((req, res, next) => {
    if (req.path.startsWith('/api/admin/') || req.path.startsWith('/api/goalies/') ||
        req.path.startsWith('/api/collector/') || req.path === '/admin' || req.path.endsWith('/admin.html') ||
        req.path === '/goalies' || req.path === '/payment') {
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('Pragma', 'no-cache');
    }
    next();
});
// CSRF protection for cookie-authenticated administrator requests.
app.use('/api/admin', (req, res, next) => {
    const method = String(req.method || '').toUpperCase();
    if (['GET', 'HEAD', 'OPTIONS'].includes(method)) return next();

    const fetchSite = String(req.headers['sec-fetch-site'] || '').toLowerCase();
    if (fetchSite === 'cross-site' || fetchSite === 'same-site') {
        return res.status(403).json({ error: 'Cross-origin administrator request denied.' });
    }

    const origin = req.headers.origin;
    if (origin) {
        try {
            const expectedHost = String(req.headers.host || '').toLowerCase();
            const supplied = new URL(origin);
            const originHost = supplied.host.toLowerCase();

            if (supplied.protocol !== 'https:' || originHost !== expectedHost) {
                return res.status(403).json({ error: 'Administrator request origin denied.' });
            }
        } catch (_) {
            return res.status(403).json({ error: 'Invalid administrator request origin.' });
        }
    } else if (fetchSite !== 'same-origin') {
        return res.status(403).json({ error: 'Administrator request origin required.' });
    }

    next();
});

app.use(express.json({ limit: '12mb' }));
app.use(express.urlencoded({ extended: true, limit: '12mb' }));
app.use(express.static('public', { dotfiles: 'deny', index: false }));

function shouldTriggerSchedulerOnRequest(req) {
    const method = String(req.method || '').toUpperCase();
    if (!['GET', 'HEAD', 'POST'].includes(method)) return false;

    const url = String(req.path || req.originalUrl || '').toLowerCase();
    if (!url || url === '/favicon.ico') return false;

    // Skip obvious static assets. HTML routes and API routes should still trigger catch-up logic.
    if (/\.(css|js|map|png|jpg|jpeg|gif|svg|ico|webp|woff|woff2|ttf|eot)$/i.test(url)) return false;

    return true;
}

function isLightweightHealthRoute(req) {
    const url = String(req?.path || req?.originalUrl || '').split('?')[0].toLowerCase();
    return url === '/health' || url === '/api/health' || url === '/api/cron/heartbeat';
}


async function durableMutationGuardMiddleware(req, res, next) {
    if (!shouldEnforceDurableMutation(req)) {
        next();
        return;
    }

    try {
        const db = await pingDatabaseWithRetry();
        if (db.ok || db.mode === 'file') {
            next();
            return;
        }

        res.status(503).json({
            error: 'Database is temporarily unavailable. No changes were saved. Please try again in a moment.',
            code: 'DATABASE_UNAVAILABLE',
            database: db,
            strictDatabaseMode: STRICT_DATABASE_MODE
        });
    } catch (err) {
        res.status(503).json({
            error: 'Database check failed. No changes were saved. Please try again in a moment.',
            code: 'DATABASE_CHECK_FAILED',
            detail: err && err.message ? err.message : 'Unknown database check error',
            strictDatabaseMode: STRICT_DATABASE_MODE
        });
    }
}

async function schedulerCatchupMiddleware(req, res, next) {
    if (!shouldTriggerSchedulerOnRequest(req)) {
        next();
        return;
    }

    try {
        await withPortalStateLock(async () => {
            if (portalShuttingDown) return;

            await runSchedulerTickLocked();
            await saveQueue;

            if (!isLightweightHealthRoute(req)) {
                await maybeRunRequestSelfHeal(req);
                await saveQueue;
                maybeSnapshotOnRequest(req);
            }
        });
    } catch (err) {
        console.error('Request scheduler catch-up error:', err);
    }

    next();
}

app.use(durableMutationGuardMiddleware);
app.use(schedulerCatchupMiddleware);

// BEGIN SHARED PORTAL STATE QUEUE

let portalStateQueue = Promise.resolve();
let portalShuttingDown = false;

async function withPortalStateLock(work) {
    const previous = portalStateQueue;
    let release;

    portalStateQueue = new Promise(resolve => {
        release = resolve;
    });

    await previous;

    try {
        // Allow pending persistence from earlier operations
        // to finish before another state mutation begins.
        await saveQueue;

        return await work();

    } finally {
        try {
            await saveQueue;
        } finally {
            release();
        }
    }
}

function registerPortalRoute(method, path, ...handlers) {
    const handler = handlers.pop();

    if (typeof handler !== 'function') {
        throw new Error('Invalid portal route handler');
    }

    app[method](path, ...handlers, async (req, res, next) => {
        try {
            await withPortalStateLock(async () => {
                // Do not execute an abandoned queued request.
                if (res.destroyed || res.writableEnded) return;

                if (portalShuttingDown) {
                    return res.status(503).json({
                        error: 'Portal is shutting down. Please retry shortly.'
                    });
                }

                // Hold the lock until the handler finishes,
                // even if the client disconnects meanwhile.
                return await handler(req, res, next);
            });
        } catch (err) {
            next(err);
        }
    });
}

// END SHARED PORTAL STATE QUEUE


// --- DATA STORE ---
// Single-source portal defaults. Same codebase can run Friday, Sunday, or any other game
// by changing saved settings or environment variables instead of editing source code.
// One-time bootstrap defaults for first install/migration only.
// Normal runtime reads from saved settings, not hidden fallback literals.
const PORTAL_BOOTSTRAP_DEFAULTS = {
    timezone: 'America/Toronto',
    signupCode: '9855',
    gameLocation: 'Capri Recreation Complex',
    gameTime: 'Friday 9:30 PM'
};

const PORTAL_DEFAULTS = {
    timezone: String(process.env.PORTAL_TIMEZONE || PORTAL_BOOTSTRAP_DEFAULTS.timezone).trim(),
    skaterCapacity: Number(process.env.DEFAULT_SKATER_CAPACITY || 20),
    maxSkaterCapacityInput: Number(process.env.MAX_SKATER_CAPACITY_INPUT || 50),
    maxGoalies: Number(process.env.DEFAULT_MAX_GOALIES || 2),
    signupCode: String(process.env.DEFAULT_SIGNUP_CODE || PORTAL_BOOTSTRAP_DEFAULTS.signupCode).trim(),
    gameLocation: String(process.env.DEFAULT_GAME_LOCATION || PORTAL_BOOTSTRAP_DEFAULTS.gameLocation).trim(),
    gameTime: String(process.env.DEFAULT_GAME_TIME || PORTAL_BOOTSTRAP_DEFAULTS.gameTime).trim(),
    announcementImageBytes: Number(process.env.MAX_ANNOUNCEMENT_IMAGE_BYTES || (900 * 1024)),
    announcementImages: Number(process.env.MAX_ANNOUNCEMENT_IMAGES || 1),
    cancellationCutoffHours: Number(process.env.DEFAULT_CANCELLATION_CUTOFF_HOURS || 3)
};

const REQUIRED_PORTAL_SETTING_KEYS = ['timezone', 'signupCode', 'gameLocation', 'gameTime'];
let portalSettingsWarnings = [];

function getBootstrapPortalSettings(existing = {}) {
    return {
        timezone: String(existing.timezone || existing.portalTimezone || PORTAL_DEFAULTS.timezone).trim(),
        signupCode: String(existing.signupCode || existing.playerSignupCode || existing.editableDefaultSignupCode || PORTAL_DEFAULTS.signupCode).trim(),
        gameLocation: String(existing.gameLocation || existing.selectedArena || PORTAL_DEFAULTS.gameLocation).trim(),
        gameTime: String(existing.gameTime || existing.selectedDayTime || PORTAL_DEFAULTS.gameTime).trim()
    };
}

function validateRequiredPortalSettings(settings = {}) {
    const warnings = [];
    if (!String(settings.timezone || '').trim()) warnings.push('Portal timezone is missing.');
    if (!/^\d{4}$/.test(String(settings.signupCode || '').trim())) warnings.push('Default signup code is missing or invalid.');
    if (!String(settings.gameLocation || '').trim()) warnings.push('Game arena/location is missing.');
    if (!parseGameTimeStringLoose(settings.gameTime)) warnings.push('Game day/time is missing or invalid.');
    portalSettingsWarnings = warnings;
    return warnings;
}

function applyRequiredPortalSettings(settings = {}) {
    const migrated = getBootstrapPortalSettings(settings);
    validateRequiredPortalSettings(migrated);
    return migrated;
}


const MAX_SKATERS = Number.isFinite(PORTAL_DEFAULTS.skaterCapacity) ? PORTAL_DEFAULTS.skaterCapacity : 20;
function normalizeSkaterCapacity(value, fallback = MAX_SKATERS) {
    if (value === undefined || value === null || value === '') return fallback;
    const parsed = Number(value);
    if (!Number.isFinite(parsed)) return fallback;
    return Math.max(0, Math.min(PORTAL_DEFAULTS.maxSkaterCapacityInput || 50, Math.floor(parsed)));
}
let skaterCapacity = MAX_SKATERS;
function getMaxRosterSpots() { return skaterCapacity + maxGoalies; }
let remainingSkaterSpots = skaterCapacity;
let players = []; 
let waitlist = [];
let cancelledRegistrations = [];
const ADMIN_PASSWORD = readSecretOrEnv('ADMIN_PASSWORD', 'ADMIN_PASSWORD_FILE');
const configuredAdminTokenSecret = readSecretOrEnv('ADMIN_TOKEN_SECRET', 'ADMIN_TOKEN_SECRET_FILE');
const ADMIN_TOKEN_SECRET = configuredAdminTokenSecret || crypto.randomBytes(48).toString('hex');
if (!configuredAdminTokenSecret) {
    console.warn('ADMIN_TOKEN_SECRET is not configured. Using an ephemeral secret for this server process.');
}
const ADMIN_REMEMBER_TOKEN_TTL_DAYS = 1; // hardening: max 24h for remember-me sessions
const ADMIN_SESSION_TOKEN_TTL_HOURS = Number(process.env.ADMIN_SESSION_HOURS || 12);
const ADMIN_SESSION_FILE = process.env.ADMIN_SESSION_FILE || './admin-sessions.json';
const adminMfa = new HockeyAdminMfa();
const adminPassword = new HockeyAdminPassword(ADMIN_PASSWORD);

// Game details - FRIDAY HOCKEY
let gameLocation = PORTAL_DEFAULTS.gameLocation;
let gameTime = PORTAL_DEFAULTS.gameTime;
let gameDate = "";

// Upcoming Game Presets
let upcomingGamePresetState = {
    regular: null,
    active: null,
    presets: []
};

function cloneUpcomingGamePresetState(value) {
    if (!value || typeof value !== 'object' ||
        !Array.isArray(value.presets)) {
        return { regular: null, active: null, presets: [] };
    }
    return JSON.parse(JSON.stringify(value));
}


// ---- Game-day helpers (dynamic Friday/Sunday etc.) ----

const MAX_ANNOUNCEMENT_IMAGE_BYTES = PORTAL_DEFAULTS.announcementImageBytes || (900 * 1024);
const MAX_ANNOUNCEMENT_IMAGES = PORTAL_DEFAULTS.announcementImages || 1;
const ALLOWED_ANNOUNCEMENT_IMAGE_PREFIXES = [
    'data:image/jpeg;base64,',
    'data:image/jpg;base64,',
    'data:image/png;base64,',
    'data:image/webp;base64,'
];

function normalizeAnnouncementImages(input) {
    if (!Array.isArray(input)) return [];
    const normalized = [];

    for (const raw of input.slice(0, MAX_ANNOUNCEMENT_IMAGES)) {
        const value = String(raw || '').trim();
        if (!value) continue;

        const lower = value.toLowerCase();
        const isAllowed = ALLOWED_ANNOUNCEMENT_IMAGE_PREFIXES.some(prefix => lower.startsWith(prefix));
        if (!isAllowed) continue;

        const commaIndex = value.indexOf(',');
        if (commaIndex === -1) continue;

        const base64Part = value.slice(commaIndex + 1).replace(/\s+/g, '');
        const byteLength = Buffer.byteLength(base64Part, 'base64');
        if (!byteLength || byteLength > MAX_ANNOUNCEMENT_IMAGE_BYTES) {
            throw new Error('Announcement image is too large. Please use a smaller image.');
        }

        normalized.push(value);
    }

    return normalized;
}

async function saveAppSetting(key, value) {
    if (pool) {
        await pool.query(
            'INSERT INTO app_settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = $2',
            [key, value]
        );
        return;
    }

    const payload = fs.existsSync(DATA_FILE)
        ? JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'))
        : {};

    payload[key] = value;
    fs.writeFileSync(DATA_FILE, JSON.stringify(payload, null, 2));
    writeSettingsBackup(`app-setting:${key}`);
}

const DAY_NAME_TO_INDEX = {
    sunday: 0, monday: 1, tuesday: 2, wednesday: 3,
    thursday: 4, friday: 5, saturday: 6
};
const INDEX_TO_DAY_NAME = ["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"];

function parseGameTimeStringLoose(gameTimeStr) {
    const m = String(gameTimeStr || "").trim().match(/^([A-Za-z]+)\s+(\d{1,2})(?::(\d{2}))?\s*(AM|PM)$/i);
    if (!m) return null;
    const dayNameRaw = m[1].toLowerCase();
    if (!(dayNameRaw in DAY_NAME_TO_INDEX)) return null;
    const hour12 = parseInt(m[2], 10);
    const minute = m[3] ? parseInt(m[3], 10) : 0;
    if (hour12 < 1 || hour12 > 12 || minute < 0 || minute > 59) return null;
    const dayIndex = DAY_NAME_TO_INDEX[dayNameRaw];
    let hour24 = hour12 % 12;
    if (m[4].toUpperCase() === "PM") hour24 += 12;
    return { dayName: INDEX_TO_DAY_NAME[dayIndex], dayIndex, hour24, minute };
}

function parseGameTimeString(gameTimeStr) {
    // Expected formats: "Friday 9:30 PM", "Sunday 10:00 AM"
    const parsed = parseGameTimeStringLoose(gameTimeStr);
    if (parsed) return parsed;
    portalSettingsWarnings = [...new Set([...(portalSettingsWarnings || []), 'Game day/time is missing or invalid.'])];
    return parseGameTimeStringLoose(PORTAL_DEFAULTS.gameTime);
}


function getLeagueDayName() {
    const regular = getRegularPresetSettings();

    return parseGameTimeStringLoose(regular.gameTime)?.dayName ||
        getGameDayName();
}

function getCurrentLeagueSlotDate() {
    return upcomingGamePresetState.active?.slotDate || gameDate;
}

function presetLocalMinuteKey(value) {
    if (
        typeof value !== 'string' ||
        !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value)
    ) return NaN;

    return Number(value.replace(/\D/g, ''));
}

function getCurrentPresetCycleUnlockAt(etNow) {
    if (!signupLockSchedule?.enabled) return null;

    if (upcomingGamePresetState.exactCycle) {
        return signupLockEndAt || null;
    }

    const key = getPresetResetUnlockKey(
        getCurrentRosterGameDate(),
        getCurrentRosterGameTime(),
        signupLockSchedule,
        etNow
    );

    if (!Number.isFinite(key)) return null;

    const value = String(key);

    return value.slice(0,4) + '-' +
        value.slice(4,6) + '-' +
        value.slice(6,8) + 'T' +
        value.slice(8,10) + ':' +
        value.slice(10,12);
}


function getGameDayName() {
    return parseGameTimeString(gameTime).dayName;
}


const DEFAULT_SIGNUP_CODE = /^\d{4}$/.test(PORTAL_DEFAULTS.signupCode) ? PORTAL_DEFAULTS.signupCode : '';

// One permanent default code, plus optional temporary override.
let editableDefaultSignupCode = DEFAULT_SIGNUP_CODE;
let customSignupCode = '';

// Default signup code by day of week. Admin editable.
let weeklyDefaultSignupCodes = {
    sunday: DEFAULT_SIGNUP_CODE,
    monday: DEFAULT_SIGNUP_CODE,
    tuesday: DEFAULT_SIGNUP_CODE,
    wednesday: DEFAULT_SIGNUP_CODE,
    thursday: DEFAULT_SIGNUP_CODE,
    friday: DEFAULT_SIGNUP_CODE,
    saturday: DEFAULT_SIGNUP_CODE
};

function getDynamicSignupCode(dayName = getLeagueDayName()) {
    const custom = String(customSignupCode || '').trim();

    // Temporary override takes priority.
    if (/^\d{4}$/.test(custom)) {
        return custom;
    }

    const dayKey = String(dayName || '').trim().toLowerCase();
    const dayCode = weeklyDefaultSignupCodes && weeklyDefaultSignupCodes[dayKey]
        ? String(weeklyDefaultSignupCodes[dayKey]).trim()
        : '';

    // Otherwise use the saved default code for the current game day.
    if (/^\d{4}$/.test(dayCode)) {
        return dayCode;
    }

    // Fallback only.
    if (/^\d{4}$/.test(editableDefaultSignupCode)) {
        return editableDefaultSignupCode;
    }

    portalSettingsWarnings = [...new Set([...(portalSettingsWarnings || []), 'Default signup code is missing or invalid.'])];
    return '';
}


function normalizeWeeklyDefaultSignupCodes(input = {}) {
    const days = ['sunday', 'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday'];
    const normalized = {};
    for (const day of days) {
        const value = String(input?.[day] || '').trim();
        normalized[day] = /^\d{4}$/.test(value) ? value : DEFAULT_SIGNUP_CODE;
    }
    return normalized;
}

function refreshDynamicSignupCode() {
    playerSignupCode = getDynamicSignupCode();
    return playerSignupCode;
}

function calculateNextGameDate() {
    // Calculate next occurrence of the configured game day/time in America/New_York
    const now = new Date();
    const etNow = new Date(now.toLocaleString("en-US", { timeZone: PORTAL_DEFAULTS.timezone }));
    const { dayIndex, hour24, minute } = parseGameTimeString(gameTime);

    const currentDow = etNow.getDay();
    let daysAhead = (dayIndex - currentDow + 7) % 7;

    // If it's the same day but already past game time, move to next week
    const pastGameTimeToday =
        daysAhead === 0 &&
        (etNow.getHours() > hour24 || (etNow.getHours() === hour24 && etNow.getMinutes() >= minute));

    if (pastGameTimeToday) daysAhead = 7;

    const next = new Date(etNow);
    next.setDate(etNow.getDate() + daysAhead);
    return next.toISOString().split("T")[0];
}

// Player signup password protection with editable default + temporary override
let playerSignupCode = DEFAULT_SIGNUP_CODE;
let requirePlayerCode = true;
let manualOverride = false;
let manualOverrideState = null;

// Exact schedule timestamps saved from admin (ET wall-clock strings)
let signupLockStartAt = '';
let signupLockEndAt = '';
let rosterReleaseAt = '';
let resetWeekAt = '';
let lastExactResetRunAt = '';
let lastExactRosterReleaseRunAt = '';
let lastExactResetMinuteKey = '';
let lastExactRosterReleaseMinuteKey = '';

const AUTO_BUILD_WEEKLY_SCHEDULES_FROM_GAMETIME = true;
const AUTO_SCHEDULE_LOCK_HOUR = 17;
const AUTO_SCHEDULE_LOCK_MINUTE = 0;
const AUTO_SCHEDULE_RESET_HOUR = 0;
const AUTO_SCHEDULE_RESET_MINUTE = 0;

// Weekly reset catch-up window.
// Scheduled jobs only execute while the server process is awake. If the exact minute is missed,
// allow the latest scheduled reset occurrence to run once when the server next wakes.
const WEEKLY_RESET_CATCHUP_MINUTES_DEFAULT = 36 * 60;

// Weekly reset may be scheduled any time after the configured game time,
// provided the roster has been released and reset arm is ON.
// The occurrence run marker prevents replay, while the catch-up window handles missed minutes.

// Admin-configurable schedules (interpreted in America/New_York, repeats weekly)
let signupLockSchedule = {
    enabled: false,
    start: null,
    end: null
};

let rosterReleaseSchedule = {
    enabled: false,
    at: null
};

let resetWeekSchedule = {
    enabled: false,
    at: null
};

// Controls whether schedules may be auto rebuilt from game date/time.
// 'manual' means admin-saved schedules are preserved across weekly resets and game-date changes.
// 'auto' means schedules can be rebuilt from the selected game day/time.
let scheduleMode = 'auto';

function hasConfiguredAdminPassword() {
    return adminPassword.isConfigured();
}

function isValidAdminPassword(password) {
    return adminPassword.verify(password);
}

let adminSessionState = {
    revokedJtis: {},
    logoutAllAfter: 0,
    persistentDevices: {},
    persistentEnrollment: null,
    audit: []
};

function loadAdminSessionState() {
    try {
        if (!fs.existsSync(ADMIN_SESSION_FILE)) return;
        const raw = JSON.parse(fs.readFileSync(ADMIN_SESSION_FILE, 'utf8'));
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
            throw new Error('Invalid administrator session-state format');
        }
        if (raw && typeof raw === 'object') {
            adminSessionState = {
                revokedJtis: raw.revokedJtis || {},
                logoutAllAfter: Number(raw.logoutAllAfter || 0),
                persistentDevices: raw.persistentDevices && typeof raw.persistentDevices === 'object' && !Array.isArray(raw.persistentDevices) ? raw.persistentDevices : {},
                persistentEnrollment: raw.persistentEnrollment || null,
                audit: Array.isArray(raw.audit) ? raw.audit.slice(-200) : []
            };
        }
    } catch (err) {
        console.error('Error loading admin session state:', err.message);
        throw err;
    }
}

function saveAdminSessionState() {
    const temporaryFile = ADMIN_SESSION_FILE + '.tmp';
    let fd;

    try {
        fd = fs.openSync(temporaryFile, 'w', 0o600);
        fs.writeFileSync(fd, JSON.stringify(adminSessionState, null, 2));
        fs.fsyncSync(fd);
        fs.closeSync(fd);
        fd = undefined;

        fs.renameSync(temporaryFile, ADMIN_SESSION_FILE);
        return true;
    } catch (err) {
        console.error('Error saving admin session state:', err.message);

        if (fd !== undefined) {
            try { fs.closeSync(fd); } catch (_) {}
        }

        try { fs.unlinkSync(temporaryFile); } catch (_) {}
        return false;
    }
}

function pruneAdminSessionState() {
    const nowSec = Math.floor(Date.now() / 1000);
    for (const [jti, exp] of Object.entries(adminSessionState.revokedJtis || {})) {
        if (!exp || Number(exp) < nowSec) delete adminSessionState.revokedJtis[jti];
    }
    adminSessionState.audit = (adminSessionState.audit || []).slice(-200);
}

function appendAdminCookie(res, cookie) {
    const existing = res.getHeader('Set-Cookie');
    const cookies = existing
        ? (Array.isArray(existing) ? existing : [existing])
        : [];
    res.setHeader('Set-Cookie', [...cookies, cookie]);
}

const PERSISTENT_ADMIN_COOKIE = '__Host-hockey_admin_persistent';

function getPersistentAdminCookie(req) {
    const raw = String(req.headers.cookie || '');
    const prefix = PERSISTENT_ADMIN_COOKIE + '=';
    const part = raw.split(';').map(v => v.trim())
        .find(v => v.startsWith(prefix));
    return part ? part.slice(prefix.length) : '';
}

function isValidPersistentAdminSession(req) {
    const token = getPersistentAdminCookie(req);
    if (!/^[0-9a-f]{64}$/.test(token)) return false;

    const digest = crypto.createHash('sha256')
        .update(token).digest('hex');

    const record = adminSessionState.persistentDevices?.[digest];
    if (!record || typeof record !== 'object') return false;

    if (Number(record.passwordVersion) !== adminPassword.version)
        return false;

    if (record.revoked === true) return false;

    const persistentLifetimeMs = 400 * 24 * 60 * 60 * 1000;
    const createdAt = Number(record.createdAt);
    const renewedAt = Number(record.renewedAt ?? record.createdAt);
    const now = Date.now();

    if (!Number.isFinite(createdAt) ||
        createdAt <= 0 ||
        createdAt > now ||
        !Number.isFinite(renewedAt) ||
        renewedAt < createdAt ||
        renewedAt > now ||
        now - renewedAt >= persistentLifetimeMs) {
        return false;
    }

    const expectedUa = crypto.createHash('sha256')
        .update(String(req.headers['user-agent'] || ''))
        .digest('hex');

    if (record.uaHash !== expectedUa) return false;

    return true;
}

function issuePersistentAdminSession(req, res) {
    const token = crypto.randomBytes(32).toString('hex');
    const digest = crypto.createHash('sha256').update(token).digest('hex');
    const uaHash = crypto.createHash('sha256')
        .update(String(req.headers['user-agent'] || '')).digest('hex');

    adminSessionState.persistentDevices ||= {};
    adminSessionState.persistentDevices[digest] = {
        passwordVersion: adminPassword.version,
        uaHash,
        createdAt: Date.now(),
        renewedAt: Date.now(),
        revoked: false
    };

    if (!saveAdminSessionState()) {
        delete adminSessionState.persistentDevices[digest];
        return false;
    }

    appendAdminCookie(res,
        `${PERSISTENT_ADMIN_COOKIE}=${token}; Path=/; Max-Age=34560000; HttpOnly; Secure; SameSite=Strict`
    );
    return true;
}

function revokePersistentAdminSession(req, res) {
    const token = getPersistentAdminCookie(req);

    if (/^[0-9a-f]{64}$/.test(token)) {
        const digest = crypto.createHash('sha256')
            .update(token).digest('hex');

        if (adminSessionState.persistentDevices?.[digest]) {
            const record = adminSessionState.persistentDevices[digest];
            delete adminSessionState.persistentDevices[digest];

            if (!saveAdminSessionState()) {
                adminSessionState.persistentDevices[digest] = record;
                return false;
            }
        }
    }

    appendAdminCookie(res,
        `${PERSISTENT_ADMIN_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict`
    );
    return true;
}

function validatePersistentEnrollment(code) {
    const enrollment = adminSessionState.persistentEnrollment;
    if (!enrollment || typeof enrollment !== 'object') return false;

    if (!Number.isFinite(Number(enrollment.expiresAt)) ||
        Date.now() >= Number(enrollment.expiresAt)) return false;

    if (Number(enrollment.passwordVersion) !== adminPassword.version)
        return false;

    const supplied = String(code || '').trim();
    if (!/^[0-9a-f]{32}$/.test(supplied)) return false;

    const digest = crypto.createHash('sha256')
        .update(supplied).digest('hex');

    const expected = String(enrollment.codeHash || '');
    if (!/^[0-9a-f]{64}$/.test(expected)) return false;

    return crypto.timingSafeEqual(
        Buffer.from(digest, 'hex'),
        Buffer.from(expected, 'hex')
    );
}

function createPersistentEnrollment() {
    const code = crypto.randomBytes(16).toString('hex');

    adminSessionState.persistentEnrollment = {
        codeHash: crypto.createHash('sha256')
            .update(code).digest('hex'),
        expiresAt: Date.now() + 10 * 60 * 1000,
        passwordVersion: adminPassword.version
    };

    saveAdminSessionState();

    return {
        code,
        expiresAt: new Date(
            adminSessionState.persistentEnrollment.expiresAt
        ).toISOString()
    };
}

function consumePersistentEnrollment() {
    adminSessionState.persistentEnrollment = null;
    saveAdminSessionState();
}

function getClientIp(req) {
    return req.ip || req.socket?.remoteAddress || 'unknown';
}

function addAdminAuditEntry(action, req, details = {}) {
    try {
        const entry = {
            at: new Date().toISOString(),
            action,
            ip: req ? getClientIp(req) : 'server',
            ua: req?.headers?.['user-agent'] || '',
            details
        };
        adminSessionState.audit = Array.isArray(adminSessionState.audit) ? adminSessionState.audit : [];
        adminSessionState.audit.push(entry);
        pruneAdminSessionState();
        saveAdminSessionState();
    } catch (err) {
        console.error('Error writing admin audit entry:', err.message);
    }
}

function decodeAdminSession(token) {
    const value = String(token || '').trim();
    if (!value) return null;
    try {
        const decoded = jwt.verify(value, ADMIN_TOKEN_SECRET);
        return decoded && decoded.role === 'admin' ? decoded : null;
    } catch (err) {
        return null;
    }
}

function createAdminSessionToken(rememberMe = true) {
    const jti = crypto.randomUUID();
    const remember = !!rememberMe;
    const expiresIn = remember ? `${ADMIN_REMEMBER_TOKEN_TTL_DAYS}d` : `${ADMIN_SESSION_TOKEN_TTL_HOURS}h`;
    // New logins must remain valid even if issued during the same
    // second as a global logout or MFA security change.
    const issuedAt = Math.max(
        Math.floor(Date.now() / 1000),
        Number(adminSessionState.logoutAllAfter || 0) + 1
    );

    return jwt.sign(
        { role: 'admin', jti, remember, pwv: adminPassword.version, iat: issuedAt },
        ADMIN_TOKEN_SECRET,
        { expiresIn }
    );
}

function getAdminAuthToken(req) {
    const authHeader = req.headers['authorization'] || '';
    const bearerToken = typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
        ? authHeader.slice(7).trim()
        : '';

    return (
        req.headers['x-admin-auth'] ||
        req.headers['x-admin-token'] ||
        bearerToken ||
        (req.body && req.body.sessionToken) ||
        ''
    );
}

function isValidAdminSession(token) {
    const decoded = decodeAdminSession(token);
    if (!decoded || Number(decoded.pwv || 0) !== adminPassword.version) return false;
    if (!decoded || !decoded.iat || (Date.now() / 1000 - decoded.iat) > 24 * 3600) return false;
    if (decoded.jti && adminSessionState.revokedJtis && adminSessionState.revokedJtis[decoded.jti]) return false;
    if (adminSessionState.logoutAllAfter && decoded.iat && decoded.iat <= Number(adminSessionState.logoutAllAfter)) return false;
    return true;
}

function isAuthorizedAdminRequest(req) {
    return isValidAdminSession(getAdminAuthToken(req)) ||
        isValidPersistentAdminSession(req);
}

function renewPersistentAdminCookie(req, res) {
    if (!isValidPersistentAdminSession(req)) return false;

    const token = getPersistentAdminCookie(req);
    const digest = crypto.createHash('sha256').update(token).digest('hex');
    const record = adminSessionState.persistentDevices?.[digest];

    if (!record) return false;

    const previousRenewedAt = record.renewedAt;
    record.renewedAt = Date.now();

    if (!saveAdminSessionState()) {
        if (previousRenewedAt === undefined) {
            delete record.renewedAt;
        } else {
            record.renewedAt = previousRenewedAt;
        }
        return false;
    }

    appendAdminCookie(res,
        `${PERSISTENT_ADMIN_COOKIE}=${token}; Path=/; Max-Age=34560000; HttpOnly; Secure; SameSite=Strict`
    );
    return true;
}

// Store admin sessions
let adminSessions = {};
loadAdminSessionState();
pruneAdminSessionState();
if (!saveAdminSessionState()) {
    throw new Error('Could not persist administrator session state during startup');
}

// Weekly reset tracking
let lastResetWeek = null;
let rosterReleased = false;
let resetArmed = false;
let currentWeekData = {
    weekNumber: null,
    year: null,
    releaseDate: null,
    rosterReleaseTime: null,
    whiteTeam: [],
    darkTeam: []
};

// Once a roster is released, keep that week's game details fixed even if the admin
// changes Game Setup for the following week.
function getCurrentRosterGameLocation() {
    if (getEffectiveRosterReleasedState() && currentWeekData && String(currentWeekData.gameLocation || '').trim()) {
        return String(currentWeekData.gameLocation).trim();
    }
    return gameLocation;
}

function getCurrentRosterGameTime() {
    if (getEffectiveRosterReleasedState() && currentWeekData && String(currentWeekData.gameTime || '').trim()) {
        return String(currentWeekData.gameTime).trim();
    }
    return gameTime;
}

function getCurrentRosterGameDate() {
    if (getEffectiveRosterReleasedState() && currentWeekData && String(currentWeekData.gameDate || '').trim()) {
        return String(currentWeekData.gameDate).trim();
    }
    return gameDate;
}

function normalizeCancellationCutoffHours(value, fallback = 3) {
    return 5;
}
let cancellationCutoffHours = normalizeCancellationCutoffHours(PORTAL_DEFAULTS.cancellationCutoffHours, 3);
function formatCancellationCutoffHours(value = cancellationCutoffHours) {
    const hours = normalizeCancellationCutoffHours(value, 3);
    return Number.isInteger(hours) ? String(hours) : String(hours).replace(/\.0+$/, '');
}
function buildDefaultNoShowPolicyText() {
    return 'Players may cancel before the posted cancellation deadline. When automatic roster release is enabled, the deadline is the scheduled roster release. After the deadline, the spot is your responsibility. Online cancellation will no longer be available. No-show owes.';
}

function isLegacyDefaultCancellationPolicy(value) {
    return /^Cancel anytime\. Last-minute cancellations must be made at least \d+(?:\.\d+)? hours? before game time to give waitlisted players a chance to play\. After the \d+(?:\.\d+)?-hours? deadline, the spot is your responsibility\. No-show owes\.$/i.test(
        String(value || '').trim()
    );
}
let maxGoalies = Number.isFinite(PORTAL_DEFAULTS.maxGoalies) ? Math.max(0, Math.floor(PORTAL_DEFAULTS.maxGoalies)) : 2;
let DEFAULT_NO_SHOW_POLICY_TEXT = buildDefaultNoShowPolicyText();
let NO_SHOW_POLICY_TEXT = DEFAULT_NO_SHOW_POLICY_TEXT;

const DEFAULT_GAME_RULES = [
    "No contact. Board tie-ups only.",
    "No slashing.",
    "Don't hog the puck. Pass it often—it's a team sport.",
    "Your slapshot = injury = no more slapshots for you.",
    "Quick, short shifts. Be considerate of your teammates.",
    "No negativity. Keep it positive.",
    "No excessive aggression. You'll feel like 💩 if someone ends up getting injured.",
    "Respect the game and your fellow players.",
    "Don't forget the handshake/fist bump after the game. Goalies meet at centre ice, followed by the players."
];
let GAME_RULES = [...DEFAULT_GAME_RULES];

function normalizeGameRules(value) {
    const source = Array.isArray(value) ? value : DEFAULT_GAME_RULES;
    const cleaned = source
        .map(rule => String(rule || '').trim())
        .filter(Boolean);
    return cleaned.length ? cleaned : [...DEFAULT_GAME_RULES];
}

function extractNoShowPolicyFromRules(rules) {
    const list = normalizeGameRules(rules);
    return list.find(rule => /no[- ]?show owes/i.test(rule) || /last[- ]?minute cancellations/i.test(rule)) || '';
}

function syncNoShowPolicyWithRules() {
    DEFAULT_NO_SHOW_POLICY_TEXT = buildDefaultNoShowPolicyText();
    NO_SHOW_POLICY_TEXT = String(NO_SHOW_POLICY_TEXT || DEFAULT_NO_SHOW_POLICY_TEXT).trim() || DEFAULT_NO_SHOW_POLICY_TEXT;
    GAME_RULES = normalizeGameRules(GAME_RULES);
    if (isLegacyDefaultCancellationPolicy(
        NO_SHOW_POLICY_TEXT
    )) {
        NO_SHOW_POLICY_TEXT = DEFAULT_NO_SHOW_POLICY_TEXT;
    }

    GAME_RULES = GAME_RULES.map(rule =>
        isLegacyDefaultCancellationPolicy(rule)
            ? DEFAULT_NO_SHOW_POLICY_TEXT
            : rule
    );

    const idx = GAME_RULES.findIndex(rule => /no[- ]?show owes/i.test(rule) || /last[- ]?minute cancellations/i.test(rule));
    if (idx >= 0) {
        GAME_RULES[idx] = NO_SHOW_POLICY_TEXT;
    } else {
        GAME_RULES.splice(Math.min(10, GAME_RULES.length), 0, NO_SHOW_POLICY_TEXT);
    }
}

// ============================================
// NEW CONFIGURATION SECTION - ADD THESE HERE
// ============================================

// --- AUTO-ADD PLAYERS CONFIG ---
// Defaults are only used to seed persisted admin-managed settings.
// Protected players and regular goalies are now saved settings, not hard-coded weekly state.
const DEFAULT_PROTECTED_PLAYERS_BY_DAY = {
    // Protected players are intentionally omitted. Use Regular players for weekly auto-add.
    everyday: [],
    friday: [],
    sunday: []
};

let protectedPlayersByDay = JSON.parse(JSON.stringify(DEFAULT_PROTECTED_PLAYERS_BY_DAY));

const DEFAULT_REGULAR_GOALIES_BY_DAY = {
    // Intentionally empty. Regular goalies are now admin-managed data, not hard-coded names.
    everyday: [],
    friday: [],
    sunday: []
};

let regularGoaliesByDay = JSON.parse(JSON.stringify(DEFAULT_REGULAR_GOALIES_BY_DAY));

// --- REGULAR SKATERS FOR WEEKLY RESET AUTO-ADD ---
// Supported keys: everyday, friday, sunday, wednesday, saturday, etc.
// protected: false is recommended for most regulars so they can still cancel from the signup page.
const DEFAULT_REGULAR_SKATERS_BY_DAY = {
    everyday: [
        {
            firstName: "Phan",
            lastName: "Ly",
            phone: "(519) 566-9288",
            rating: 6,
            isGoalie: false,
            isFree: true,
            paymentMethod: "FREE",
            protected: false,
            adminOnlyRemove: false
        }
    ],
    friday: [],
    sunday: []
};

let regularSkatersByDay = JSON.parse(JSON.stringify(DEFAULT_REGULAR_SKATERS_BY_DAY));

// Admin-set player ratings that must survive weekly reset / auto re-add.
// Keyed primarily by normalized 10-digit phone number, with a name fallback.
let persistentAdminRatings = {};

// Admin-set player nicknames that must survive weekly reset / auto re-add.
// Keyed primarily by normalized 10-digit phone number, with a name fallback.
let persistentPlayerNicknames = {};

// Admin-corrected player phone numbers that must override future signup input.
// Keyed by normalized player name so a mistyped/re-entered phone can still resolve to the admin correction.
let persistentPhoneOverrides = {};

// Persistent paid-in-advance records that survive weekly reset until their expiry date.
// Keyed the same way as ratings/nicknames, preferring phone number.
let persistentPiaPayments = {};


function getNormalizedPlayerFullName(player = {}) {
    return `${String(player.firstName || '').trim()} ${String(player.lastName || '').trim()}`.trim().toLowerCase().replace(/\s+/g, ' ');
}

function isLegacyPhanLyPlayer(player = {}) {
    return getNormalizedPlayerFullName(player) === 'phan ly';
}

function isProtectedOrAdminOnlyPlayer(player = {}) {
    return !!(player && (player.protected || player.adminOnlyRemove));
}

function isPublicCancelLockedPlayer(player = {}) {
    // Phan is managed with the normal Regular toggle in Admin, but never gets a public Cancel button.
    return isLegacyPhanLyPlayer(player);
}

function getFirstNameSortKey(player = {}) {
    return `${String(player.firstName || '').trim()} ${String(player.lastName || '').trim()}`.trim().toLowerCase();
}

function comparePlayersByFirstName(a = {}, b = {}) {
    return getFirstNameSortKey(a).localeCompare(getFirstNameSortKey(b));
}

function compareWeeklyRegisteredOrder(a = {}, b = {}) {
    const aGoalie = !!a.isGoalie;
    const bGoalie = !!b.isGoalie;
    if (aGoalie && !bGoalie) return -1;
    if (!aGoalie && bGoalie) return 1;
    if (aGoalie && bGoalie) return comparePlayersByFirstName(a, b);

    const aPhan = isLegacyPhanLyPlayer(a);
    const bPhan = isLegacyPhanLyPlayer(b);
    if (aPhan && !bPhan) return -1;
    if (!aPhan && bPhan) return 1;

    return comparePlayersByFirstName(a, b);
}

function compareRosterTeamDisplayOrder(a = {}, b = {}) {
    const aGoalie = !!a.isGoalie;
    const bGoalie = !!b.isGoalie;
    if (aGoalie && !bGoalie) return -1;
    if (!aGoalie && bGoalie) return 1;
    return comparePlayersByFirstName(a, b);
}

// Released public roster: alphabetize by the name the player actually sees.
// If an admin nickname exists it replaces the signup name, so use that nickname
// as the alphabetical sort key. Goalies remain grouped first as before.
function compareReleasedRosterTeamDisplayOrder(a = {}, b = {}) {
    const aGoalie = !!a.isGoalie;
    const bGoalie = !!b.isGoalie;
    if (aGoalie && !bGoalie) return -1;
    if (!aGoalie && bGoalie) return 1;

    const releasedNameKey = (player = {}) => {
        const first = getReleasedRosterFirstName(player);
        const last = normalizeNickname(player.nickname) ? '' : String(player.lastName || '').trim();
        return `${first} ${last}`.trim().toLowerCase();
    };

    return releasedNameKey(a).localeCompare(releasedNameKey(b));
}

function applyProtectedPlayerFlags(player = {}) {
    if (!player || typeof player !== 'object') return player;
    if (isLegacyPhanLyPlayer(player)) {
        player.protected = false;
        player.adminOnlyRemove = false;
        player.isFree = player.isFree ?? true;
        player.paymentMethod = player.paymentMethod || 'FREE';
        if (player.paidAmount === undefined || player.paidAmount === null) player.paidAmount = 0;
        if (player.paymentStatus === undefined || player.paymentStatus === null) player.paymentStatus = 'paid';
        if (player.paid === undefined || player.paid === null) player.paid = true;
    }
    return player;
}

function normalizeAutoAddEntry(input = {}, defaults = {}) {
    const firstName = String(input.firstName || defaults.firstName || '').trim();
    const lastName = String(input.lastName || defaults.lastName || '').trim();
    const phone = String(input.phone || defaults.phone || '').trim();
    const ratingNumber = Number(input.rating ?? defaults.rating);
    const rating = Number.isFinite(ratingNumber) ? Math.max(1, Math.min(10, Number(ratingNumber.toFixed(1)))) : 5;
    const paymentMethodRaw = String(input.paymentMethod || defaults.paymentMethod || 'N/A').trim();

    return applyProtectedPlayerFlags({
        firstName,
        lastName,
        phone,
        rating,
        isGoalie: !!(input.isGoalie ?? defaults.isGoalie),
        isFree: !!(input.isFree ?? defaults.isFree),
        paymentMethod: paymentMethodRaw || 'N/A',
        protected: !!(input.protected ?? defaults.protected),
        adminOnlyRemove: !!(input.adminOnlyRemove ?? defaults.adminOnlyRemove),
        regularGoalie: !!(input.regularGoalie ?? defaults.regularGoalie)
    });
}

function normalizeAutoAddByDayMap(input = undefined, defaultMap = {}, entryDefaults = {}) {
    const allowedKeys = new Set([
        'everyday','sunday','monday','tuesday','wednesday','thursday','friday','saturday'
    ]);

    // Defaults are a first-run seed only. Once a saved/admin-provided map exists,
    // do not merge defaults back in; otherwise Admin removal would not stick.
    const hasSavedMap = input && typeof input === 'object';
    const sourceMap = hasSavedMap ? input : (defaultMap || {});
    const merged = {};

    for (const key of allowedKeys) merged[key] = [];

    for (const [rawKey, rawList] of Object.entries(sourceMap)) {
        const key = String(rawKey || '').trim().toLowerCase();
        if (!allowedKeys.has(key)) continue;
        const list = Array.isArray(rawList) ? rawList : [];
        merged[key] = list
            .map(player => normalizeAutoAddEntry(player, entryDefaults))
            .filter(player => player.firstName && player.lastName && normalizePhoneDigits(player.phone).length === 10);
    }

    return merged;
}



function autoAddMapHasEntries(map) {
    return !!(map && typeof map === 'object' && Object.values(map).some(list => Array.isArray(list) && list.length > 0));
}

function normalizeProtectedPlayersByDayMap(input = undefined) {
    const normalized = normalizeAutoAddByDayMap(input, DEFAULT_PROTECTED_PLAYERS_BY_DAY, {
        isGoalie: false,
        isFree: true,
        paymentMethod: 'FREE',
        protected: false,
        adminOnlyRemove: false
    });
    // Drop legacy Phan protected entries. Phan now belongs in Regular Skaters, not Protected.
    Object.keys(normalized).forEach(bucket => {
        normalized[bucket] = (normalized[bucket] || []).filter(player => !isLegacyPhanLyPlayer(player));
    });
    return normalized;
}

function normalizeRegularGoaliesByDayMap(input = undefined) {
    return normalizeAutoAddByDayMap(input, DEFAULT_REGULAR_GOALIES_BY_DAY, {
        isGoalie: true,
        isFree: false,
        paymentMethod: 'N/A',
        protected: false,
        adminOnlyRemove: false,
        regularGoalie: true
    });
}

function getProtectedPlayersForDay(dayName = getLeagueDayName()) {
    const dayKey = String(dayName || '').trim().toLowerCase();
    const everydayPlayers = Array.isArray(protectedPlayersByDay.everyday) ? protectedPlayersByDay.everyday : [];
    const dayPlayers = Array.isArray(protectedPlayersByDay[dayKey]) ? protectedPlayersByDay[dayKey] : [];
    return [...everydayPlayers, ...dayPlayers].filter(player => !isLegacyPhanLyPlayer(player));
}

function getRegularGoaliesForDay(dayName = getLeagueDayName()) {
    const dayKey = String(dayName || '').trim().toLowerCase();
    const everydayGoalies = Array.isArray(regularGoaliesByDay.everyday) ? regularGoaliesByDay.everyday : [];
    const dayGoalies = Array.isArray(regularGoaliesByDay[dayKey]) ? regularGoaliesByDay[dayKey] : [];
    return [...everydayGoalies, ...dayGoalies];
}

function removeAutoAddPlayerByPhone(map, phone) {
    const normalized = normalizePhoneDigits(phone);
    if (!normalized || !map || typeof map !== 'object') return false;
    let removed = false;
    for (const key of Object.keys(map)) {
        const list = Array.isArray(map[key]) ? map[key] : [];
        const next = list.filter(player => {
            const keep = normalizePhoneDigits(player.phone) !== normalized;
            if (!keep) removed = true;
            return keep;
        });
        map[key] = next;
    }
    return removed;
}

function normalizeRegularSkaterEntry(input = {}) {
    const firstName = String(input.firstName || '').trim();
    const lastName = String(input.lastName || '').trim();
    const phone = String(input.phone || '').trim();
    const ratingNumber = Number(input.rating);
    const rating = Number.isFinite(ratingNumber) ? Math.max(1, Math.min(10, Number(ratingNumber.toFixed(1)))) : 5;
    const paymentMethodRaw = String(input.paymentMethod || 'N/A').trim();

    return applyProtectedPlayerFlags({
        firstName,
        lastName,
        phone,
        rating,
        isGoalie: false,
        isFree: !!input.isFree,
        paymentMethod: paymentMethodRaw || 'N/A',
        protected: !!input.protected
    });
}

function normalizeRegularSkatersByDayMap(input = {}) {
    const allowedKeys = new Set([
        'everyday','sunday','monday','tuesday','wednesday','thursday','friday','saturday'
    ]);

    const merged = JSON.parse(JSON.stringify(DEFAULT_REGULAR_SKATERS_BY_DAY));
    if (input && typeof input === 'object') {
        for (const [rawKey, rawList] of Object.entries(input)) {
            const key = String(rawKey || '').trim().toLowerCase();
            if (!allowedKeys.has(key)) continue;
            const list = Array.isArray(rawList) ? rawList : [];
            merged[key] = list
                .map(normalizeRegularSkaterEntry)
                .filter(player => player.firstName && player.lastName && normalizePhoneDigits(player.phone).length === 10);
        }
    }

    const hasPhan = Object.values(merged).some(list => Array.isArray(list) && list.some(isLegacyPhanLyPlayer));
    if (!hasPhan) {
        merged.everyday = Array.isArray(merged.everyday) ? merged.everyday : [];
        merged.everyday.push(normalizeRegularSkaterEntry(DEFAULT_REGULAR_SKATERS_BY_DAY.everyday[0]));
    }

    return merged;
}

function getRegularSkatersForDay(dayName = getLeagueDayName()) {
    const dayKey = String(dayName || '').trim().toLowerCase();
    const everydayPlayers = Array.isArray(regularSkatersByDay.everyday)
        ? regularSkatersByDay.everyday
        : [];
    const dayPlayers = Array.isArray(regularSkatersByDay[dayKey])
        ? regularSkatersByDay[dayKey]
        : [];
    return [...everydayPlayers, ...dayPlayers];
}

function getWeeklyAutoAddPlayers(dayName = getLeagueDayName()) {
    const dayKey = String(dayName || '').trim().toLowerCase();
    const protectedList = getProtectedPlayersForDay(dayKey);
    const goalieList = getRegularGoaliesForDay(dayKey);
    const skaterList = getRegularSkatersForDay(dayKey);
    return [...protectedList, ...goalieList, ...skaterList]
        .map(player => ({ ...player }))
        .sort(compareWeeklyRegisteredOrder);
}

function normalizeWeeklyCarryoverPlayer(player = {}) {
    const normalized = normalizeAutoAddEntry({
        firstName: player.firstName,
        lastName: player.lastName,
        phone: player.phone,
        rating: Number(player.finalRating ?? player.adminRating ?? player.rating ?? 5),
        isGoalie: !!player.isGoalie,
        isFree: !!(player.paidAmount === 0 && String(player.paymentMethod || '').toUpperCase() === 'FREE'),
        paymentMethod: player.paymentMethod || (player.paidAmount === 0 ? 'FREE' : 'N/A'),
        protected: !!player.protected,
        adminOnlyRemove: !!player.adminOnlyRemove,
        regularGoalie: !!player.regularGoalie
    }, {});
    normalized.nickname = normalizeNickname(player.nickname) || '';
    return normalized;
}



function autoAddEntryKey(player = {}) {
    const phoneKey = normalizePhoneDigits(player.phone);
    if (phoneKey) return `phone:${phoneKey}`;
    return `name:${String(player.firstName || '').trim().toLowerCase()}|${String(player.lastName || '').trim().toLowerCase()}`;
}

function mergeAutoAddPlayers(...groups) {
    const seen = new Set();
    const merged = [];
    for (const group of groups) {
        if (!Array.isArray(group)) continue;
        for (const player of group) {
            if (!player) continue;
            const key = autoAddEntryKey(player);
            if (!key || seen.has(key)) continue;
            seen.add(key);
            merged.push({ ...player });
        }
    }
    return merged.sort(compareWeeklyRegisteredOrder);
}

function getWeeklyCarryoverPlayersFromRoster() {
    const seen = new Set();
    const carryovers = [];
    for (const player of Array.isArray(players) ? players : []) {
        const shouldCarry = !!(player && (player.protected || player.adminOnlyRemove || (player.isGoalie && player.regularGoalie)));
        if (!shouldCarry) continue;
        const phoneKey = normalizePhoneDigits(player.phone);
        const nameKey = `${String(player.firstName || '').trim().toLowerCase()}|${String(player.lastName || '').trim().toLowerCase()}`;
        const key = phoneKey || nameKey;
        if (seen.has(key)) continue;
        seen.add(key);
        carryovers.push(normalizeWeeklyCarryoverPlayer(player));
    }
    return carryovers;
}

function buildRosterReleasePaymentAnnouncement() {
    const email = String(paymentEmail || '').trim() || 'payments@example.com';
    return `Etransfer: ${email}\n{spots}\n{joinMessage}`;
}

function isLegacyAutoRosterAnnouncement(text = '') {
    const value = String(text || '').trim();
    if (!value) return true;
    return (
        /Please\s+E-?transfer/i.test(value) ||
        /\d+(?:\.\d+)?-hour\s+cancel\s+window/i.test(value) ||
        /Contact\s+Phan\s+to\s+join\s+if\s+spots\s+are\s+available/i.test(value) ||
        /You\s+can\s+['’‘"]?Join Game['’‘"]?\s+if\s+spots\s+are\s+available/i.test(value)
    );
}

function getRosterReleaseAnnouncementText() {
    const rosterMessage = String(rosterReleaseAnnouncementText || '').trim();
    if (rosterMessage) return rosterMessage;
    return buildRosterReleasePaymentAnnouncement();
}

function clearAnnouncementState() {
    // Announcements are admin-controlled and persistent. Weekly/manual resets must
    // not turn them off or erase the saved text/image. They remain visible until
    // the admin explicitly turns Announcement off or clears it in Admin.
}

// --- BACKUP GOALIES FOR SUBSTITUTION ---
// Backup/substitute goalies are admin-managed through extraGoalieContacts.
// Keep this empty so deleted backup goalies do not reappear from code.
const BACKUP_GOALIES = [];

// --- ARENA OPTIONS ---
// Admin-managed only. Keep no hard-coded arena catalogue in source.
// A new portal starts with its configured current location as the sole option.
let arenaOptions = normalizeArenaOptionSeed([PORTAL_DEFAULTS.gameLocation]);

function normalizeArenaOptionSeed(value) {
    const seen = new Set();
    return (Array.isArray(value) ? value : []).map(v => String(v || '').trim()).filter(Boolean).filter(v => {
        const key = v.toLowerCase();
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
    });
}

function normalizeArenaOptions(value) {
    const source = Array.isArray(value) ? value : arenaOptions;
    const seen = new Set();
    const cleaned = [];
    for (const item of source) {
        const name = String(item || '').trim();
        if (!name) continue;
        const key = name.toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        cleaned.push(name);
    }
    return cleaned.length ? cleaned : normalizeArenaOptionSeed([gameLocation || PORTAL_DEFAULTS.gameLocation]);
}

// --- DAY/TIME OPTIONS FOR TITLE ---
const DAY_TIME_OPTIONS = normalizeArenaOptionSeed([
    PORTAL_DEFAULTS.gameTime,
    "Sunday 8:30 PM",
    "Sunday 9:30 PM",
    "Sunday 10:00 PM",
    "Friday 8:30 PM",
    "Friday 9:30 PM",
    "Friday 10:00 PM",
    "Wednesday 8:30 PM",
    "Wednesday 9:30 PM",
    "Wednesday 10:00 PM",
    "Saturday 8:30 PM",
    "Saturday 9:30 PM",
    "Saturday 10:00 PM"
]);

// --- APP SETTINGS ---
let maintenanceMode = false;
let customTitle = `Phan's ${getGameDayName()} Hockey`;
let announcementEnabled = false;
let announcementText = '';
let announcementImages = [];
let paymentEmail = String(process.env.PAYMENT_EMAIL || 'payments@example.com').trim();
let rosterReleaseAnnouncementText = buildRosterReleasePaymentAnnouncement();
let collectorPageEnabled = false; // Payment page ON/OFF toggle from main admin; defaults OFF until enabled

// ============================================
// END NEW CONFIGURATION SECTION
// ============================================

// --- TIME FUNCTIONS ---

function getCurrentETTime() {
    const now = new Date();
    const etString = now.toLocaleString('en-US', {
        timeZone: PORTAL_DEFAULTS.timezone,
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false
    });
    
    const [datePart, timePart] = etString.split(', ');
    const [month, day, year] = datePart.split('/').map(Number);
    const [hour, minute, second] = timePart.split(':').map(Number);
    
    const etDate = new Date(year, month - 1, day, hour, minute, second);
    return etDate;
}


function getLeagueWeekInfo(
    slotDate = getCurrentLeagueSlotDate()
) {
    const date = parsePresetCalendarDate(slotDate);

    if (!date) {
        throw new Error('Invalid league week date');
    }

    return getWeekNumber(new Date(
        date.getUTCFullYear(),
        date.getUTCMonth(),
        date.getUTCDate(),
        12, 0, 0
    ));
}

function getHistoryWeekInfo() {
    if (getEffectiveRosterReleasedState()) {
        const week = Number(currentWeekData?.weekNumber);
        const year = Number(currentWeekData?.year);

        if (
            Number.isInteger(week) &&
            week >= 1 && week <= 53 &&
            Number.isInteger(year) &&
            year >= 2000
        ) {
            return {week,year};
        }
    }

    return getLeagueWeekInfo();
}


function getWeekNumber(date) {
    const d = new Date(Date.UTC(date.getFullYear(), date.getMonth(), date.getDate()));
    const dayNum = d.getUTCDay() || 7;
    d.setUTCDate(d.getUTCDate() + 4 - dayNum);
    const yearStart = new Date(Date.UTC(d.getUTCFullYear(), 0, 1));
    return {
        week: Math.ceil((((d - yearStart) / 86400000) + 1) / 7),
        year: d.getUTCFullYear()
    };
}

// FRIDAY HOCKEY SCHEDULE: Locked Friday 5pm - Monday 6pm

function clampInt(n, fallback) {
    const x = parseInt(n, 10);
    return Number.isFinite(x) ? x : fallback;
}


function parseDatetimeLocalToDowTime(dtLocalStr) {
    // Treat admin-entered datetime-local as ET wall-clock exactly as entered.
    if (!dtLocalStr || typeof dtLocalStr !== 'string' || !dtLocalStr.includes('T')) return null;
    const [dPart, tPart] = dtLocalStr.split('T');
    const [y, m, d] = dPart.split('-').map(v => clampInt(v, NaN));
    const [hh, mm] = tPart.split(':').map(v => clampInt(v, NaN));
    if (![y, m, d, hh, mm].every(Number.isFinite)) return null;
    const dow = new Date(Date.UTC(y, m - 1, d)).getUTCDay();
    return { dow, hour: hh, minute: mm };
}

function parseDatetimeLocalToETDate(dtLocalStr) {
    // Returns ET wall-clock parts exactly as entered by admin.
    if (!dtLocalStr || typeof dtLocalStr !== 'string' || !dtLocalStr.includes('T')) return null;
    const [dPart, tPart] = dtLocalStr.split('T');
    const [y, m, d] = dPart.split('-').map(v => clampInt(v, NaN));
    const [hh, mm] = tPart.split(':').map(v => clampInt(v, NaN));
    if (![y, m, d, hh, mm].every(Number.isFinite)) return null;
    return { year: y, month: m, day: d, hour: hh, minute: mm };
}

function etPartsToMinuteKey(parts) {
    if (!parts) return null;
    return (
        parts.year * 100000000 +
        parts.month * 1000000 +
        parts.day * 10000 +
        parts.hour * 100 +
        parts.minute
    );
}

function nowETMinuteKey(etDate) {
    return (
        etDate.getFullYear() * 100000000 +
        (etDate.getMonth() + 1) * 1000000 +
        etDate.getDate() * 10000 +
        etDate.getHours() * 100 +
        etDate.getMinutes()
    );
}

function getEtDowHourMinute(etDate = getCurrentETTime()) {
    return {
        dow: etDate.getDay(),
        hour: etDate.getHours(),
        minute: etDate.getMinutes()
    };
}

function minuteOfWeekFromParts(dow, hour, minute) {
    return (Number(dow) * 24 * 60) + (Number(hour) * 60) + Number(minute);
}

function minuteOfWeekNow(etDate = getCurrentETTime()) {
    return minuteOfWeekFromParts(etDate.getDay(), etDate.getHours(), etDate.getMinutes());
}

function sameDowHourMinute(a, b) {
    return !!a && !!b &&
        Number(a.dow) === Number(b.dow) &&
        Number(a.hour) === Number(b.hour) &&
        Number(a.minute) === Number(b.minute);
}

function isNowAtSchedule(scheduleAt, etDate = getCurrentETTime()) {
    if (!scheduleAt) return false;
    const now = getEtDowHourMinute(etDate);
    return sameDowHourMinute(scheduleAt, now);
}

function isNowInWindow(start, end, etDate = getCurrentETTime()) {
    if (!start || !end) return false;

    const now = minuteOfWeekNow(etDate);
    const startMin = minuteOfWeekFromParts(start.dow, start.hour, start.minute);
    const endMin = minuteOfWeekFromParts(end.dow, end.hour, end.minute);

    if (startMin === endMin) return false;

    if (startMin < endMin) {
        return now >= startMin && now < endMin;
    }

    return now >= startMin || now < endMin;
}

function getScheduleOccurrenceKey(scheduleAt, etDate = getCurrentETTime()) {
    if (!scheduleAt) return '';
    const weekInfo = getWeekNumber(etDate);
    return `${weekInfo.year}-W${weekInfo.week}-${scheduleAt.dow}-${scheduleAt.hour}-${scheduleAt.minute}`;
}

function hasScheduleAlreadyPassedThisWeek(scheduleAt, etDate = getCurrentETTime()) {
    if (!scheduleAt) return false;
    const scheduleMinute = minuteOfWeekFromParts(scheduleAt.dow, scheduleAt.hour, scheduleAt.minute);
    const nowMinute = minuteOfWeekNow(etDate);
    return scheduleMinute <= nowMinute;
}

function armScheduleGuardForCurrentWeek(scheduleAt, etDate = getCurrentETTime()) {
    if (!scheduleAt) return { occurrenceKey: '', minuteKey: '' };
    if (!hasScheduleAlreadyPassedThisWeek(scheduleAt, etDate)) {
        return { occurrenceKey: '', minuteKey: '' };
    }
    return {
        occurrenceKey: getScheduleOccurrenceKey(scheduleAt, etDate),
        minuteKey: String(nowETMinuteKey(etDate))
    };
}

function syncScheduledActionRunMarker(scheduleAt, runType = 'release', etDate = getCurrentETTime()) {
    if (!scheduleAt) return { occurrenceKey: '', minuteKey: '' };

    const occurrenceParts = getLatestOccurrenceEtParts(scheduleAt, etDate);
    const lagMinutes = minutesSinceEtParts(occurrenceParts, etDate);
    if (!Number.isFinite(lagMinutes) || lagMinutes < 0) {
        return { occurrenceKey: '', minuteKey: '' };
    }

    const guard = {
        occurrenceKey: getOccurrenceKeyFromEtParts(scheduleAt, occurrenceParts),
        minuteKey: String(nowETMinuteKey(etDate))
    };

    if (runType === 'reset') {
        lastExactResetRunAt = guard.occurrenceKey;
        lastExactResetMinuteKey = guard.minuteKey;
    } else {
        lastExactRosterReleaseRunAt = guard.occurrenceKey;
        lastExactRosterReleaseMinuteKey = guard.minuteKey;
    }

    return guard;
}

function minutesSinceLatestWeeklyOccurrence(scheduleAt, etDate = getCurrentETTime()) {
    if (!scheduleAt) return null;
    const nowMinute = minuteOfWeekNow(etDate);
    const scheduleMinute = minuteOfWeekFromParts(scheduleAt.dow, scheduleAt.hour, scheduleAt.minute);
    return (nowMinute - scheduleMinute + (7 * 24 * 60)) % (7 * 24 * 60);
}

function getGameSchedulePointFromGameTime(selectedGameTime = gameTime) {
    const parsed = parseGameTimeString(selectedGameTime);
    return {
        dow: parsed.dayIndex,
        hour: parsed.hour24,
        minute: parsed.minute,
        label: `${parsed.dayName} ${String(((parsed.hour24 + 11) % 12) + 1)}:${String(parsed.minute).padStart(2, '0')} ${parsed.hour24 >= 12 ? 'PM' : 'AM'} ET`
    };
}

function getForwardMinutesBetweenWeeklyPoints(fromPoint, toPoint) {
    if (!fromPoint || !toPoint) return null;
    const fromMin = minuteOfWeekFromParts(fromPoint.dow, fromPoint.hour, fromPoint.minute);
    const toMin = minuteOfWeekFromParts(toPoint.dow, toPoint.hour, toPoint.minute);
    return (toMin - fromMin + (7 * 24 * 60)) % (7 * 24 * 60);
}

function validateResetScheduleAgainstGame(resetAt, selectedGameTime = gameTime) {
    if (!resetAt) {
        return { ok: false, reason: 'Weekly reset is missing a reset time.' };
    }

    const gamePoint = getGameSchedulePointFromGameTime(selectedGameTime);
    const minutesAfterGame = getForwardMinutesBetweenWeeklyPoints(gamePoint, resetAt);

    if (!Number.isFinite(minutesAfterGame) || minutesAfterGame <= 0) {
        return {
            ok: false,
            reason: `Blocked weekly reset because the reset time is not after the configured game time (${gamePoint.label}).`
        };
    }

    // Reset may be scheduled any time after that game's configured game time.
    // The separate roster-release and reset-arm checks below still prevent premature or stale resets.
    return { ok: true, reason: `Reset schedule is ${Math.round(minutesAfterGame / 60)} hours after the configured game time.` };
}

function validateResetScheduleAgainstRosterRelease(resetAt) {
    if (!resetAt || !rosterReleaseSchedule || !rosterReleaseSchedule.enabled || !rosterReleaseSchedule.at) {
        return { ok: true, reason: 'No roster-release schedule comparison needed.' };
    }

    const minutesAfterRelease = getForwardMinutesBetweenWeeklyPoints(rosterReleaseSchedule.at, resetAt);
    if (!Number.isFinite(minutesAfterRelease) || minutesAfterRelease <= 0) {
        return {
            ok: false,
            reason: 'Blocked weekly reset because the reset time is not after the configured roster release time.'
        };
    }

    return { ok: true, reason: `Reset schedule is ${Math.round(minutesAfterRelease / 60)} hours after roster release.` };
}

function getEtDateOnlyKey(etDate = getCurrentETTime()) {
    return (
        etDate.getFullYear() * 10000 +
        (etDate.getMonth() + 1) * 100 +
        etDate.getDate()
    );
}

function isEtTimeOnOrAfterParts(etDate, parts) {
    if (!parts) return false;
    const nowKey = nowETMinuteKey(etDate);
    const targetKey = etPartsToMinuteKey(parts);
    return Number.isFinite(nowKey) && Number.isFinite(targetKey) && nowKey >= targetKey;
}


function getWeeklyResetCatchupMinutes() {
    const configured = Number(process.env.WEEKLY_RESET_CATCHUP_MINUTES);
    if (Number.isFinite(configured) && configured >= 0) return configured;
    return WEEKLY_RESET_CATCHUP_MINUTES_DEFAULT;
}


// BEGIN EXACT GAME RESET SAFETY

function parsePresetCalendarDate(value) {
    if (typeof value !== 'string' ||
        !/^\d{4}-\d{2}-\d{2}$/.test(value)) return null;

    const date = new Date(value + 'T00:00:00Z');

    if (!Number.isFinite(date.getTime()) ||
        date.toISOString().slice(0, 10) !== value) return null;

    return date;
}

function isAfterActualGame(etTime, dateValue, parsedTime) {
    const date = parsePresetCalendarDate(dateValue);

    if (!date || !parsedTime ||
        date.getUTCDay() !== parsedTime.dayIndex) return false;

    const gameMinute = Date.UTC(
        date.getUTCFullYear(),
        date.getUTCMonth(),
        date.getUTCDate(),
        parsedTime.hour24,
        parsedTime.minute
    );

    const currentMinute = Date.UTC(
        etTime.getFullYear(),
        etTime.getMonth(),
        etTime.getDate(),
        etTime.getHours(),
        etTime.getMinutes()
    );

    return currentMinute > gameMinute;
}

function getNextGameDateAfterReset(completedDate, regularDow) {
    const date = parsePresetCalendarDate(completedDate);

    if (!date || !Number.isInteger(regularDow) ||
        regularDow < 0 || regularDow > 6) return null;

    const daysAhead =
        (regularDow - date.getUTCDay() + 7) % 7 || 7;

    date.setUTCDate(date.getUTCDate() + daysAhead);

    return date.toISOString().slice(0, 10);
}

// END EXACT GAME RESET SAFETY

function canSafelyRunWeeklyReset(etTime = getCurrentETTime(), resetAt = resetWeekSchedule && resetWeekSchedule.at, resetCheck = null) {
    const registeredPlayerCount = Array.isArray(players) ? players.length : 0;
    const waitlistCount = Array.isArray(waitlist) ? waitlist.length : 0;

    if (!resetAt) {
        return { ok: false, reason: 'Blocked weekly reset because no reset schedule is configured.' };
    }

    const resetLagMinutes = resetCheck && Number.isFinite(resetCheck.lagMinutes)
        ? Number(resetCheck.lagMinutes)
        : minutesSinceLatestWeeklyOccurrence(resetAt, etTime);
    const maxResetCatchupMinutes = getWeeklyResetCatchupMinutes();

    if (!Number.isFinite(resetLagMinutes) || resetLagMinutes < 0 || resetLagMinutes > maxResetCatchupMinutes) {
        return {
            ok: false,
            reason: `Blocked weekly reset because current ET time is outside the reset catch-up window (${formatScheduleDowTime(resetAt)}).`
        };
    }

    if (resetCheck && !['exact_minute', 'catchup'].includes(resetCheck.reason)) {
        return {
            ok: false,
            reason: `Blocked weekly reset because scheduler reason was ${resetCheck.reason || 'unknown'}.`
        };
    }

    const configuredResetParts = isManualScheduleMode()
        ? getEffectiveManualResetTargetParts(etTime)
        : parseDatetimeLocalToETDate(resetWeekAt);
    if (configuredResetParts && !isEtTimeOnOrAfterParts(etTime, configuredResetParts)) {
        return {
            ok: false,
            reason: 'Blocked weekly reset because the configured first reset date/time has not arrived yet.'
        };
    }

    const completedGameDate = getCurrentRosterGameDate();
    const completedGameTime = getCurrentRosterGameTime();

    if (!isAfterActualGame(
        etTime,
        completedGameDate,
        parseGameTimeStringLoose(completedGameTime)
    )) {
        return {
            ok: false,
            reason: 'Blocked weekly reset: actual game date/time has not passed or is invalid.'
        };
    }

    const gameScheduleSafety = validateResetScheduleAgainstGame(
        resetAt, completedGameTime
    );
    if (!gameScheduleSafety.ok) {
        return gameScheduleSafety;
    }

    const rosterScheduleSafety = validateResetScheduleAgainstRosterRelease(resetAt);
    if (!rosterScheduleSafety.ok) {
        return rosterScheduleSafety;
    }

    const gamePoint = getGameSchedulePointFromGameTime(completedGameTime);
    const minutesAfterLatestGame = minutesSinceLatestWeeklyOccurrence(gamePoint, etTime);
    if (!Number.isFinite(minutesAfterLatestGame) || minutesAfterLatestGame <= 0) {
        return {
            ok: false,
            reason: `Blocked weekly reset because it is before the actual configured game time (${gamePoint.label}).`
        };
    }

    // The weekly reset schedule is authoritative once its configured date/time has
    // arrived and it is safely after the game.  Do NOT make the reset depend on
    // rosterReleased/resetArmed/release timestamp: those are release-workflow state
    // and can be stale after a restart or persistence hiccup.  Requiring them here
    // caused Sunday to miss an otherwise valid scheduled reset.
    const releaseTimeMs = Number(currentWeekData && currentWeekData.rosterReleaseTime) || Date.parse(currentWeekData && currentWeekData.releaseDate);
    const releaseStateNotes = [];
    if (!resetArmed) releaseStateNotes.push('reset arm OFF');
    if (!rosterReleased) releaseStateNotes.push('roster not marked released');
    if (!Number.isFinite(releaseTimeMs) || releaseTimeMs <= 0) releaseStateNotes.push('release timestamp missing');

    return {
        ok: true,
        reason: `Reset allowed by scheduled ET reset window after game time; ${registeredPlayerCount} player(s) and ${waitlistCount} waitlist record(s) ready to clear${releaseStateNotes.length ? ` (release-state warning: ${releaseStateNotes.join(', ')})` : ''}.`
    };
}

function getNextOccurrenceEtParts(scheduleAt, etDate = getCurrentETTime()) {
    if (!scheduleAt) return null;

    const nowDow = etDate.getDay();
    const nowMinutes = (etDate.getHours() * 60) + etDate.getMinutes();
    const targetMinutes = (Number(scheduleAt.hour) * 60) + Number(scheduleAt.minute);

    let daysAhead = (Number(scheduleAt.dow) - nowDow + 7) % 7;
    if (daysAhead === 0 && targetMinutes <= nowMinutes) {
        daysAhead = 7;
    }

    const next = new Date(etDate);
    next.setDate(etDate.getDate() + daysAhead);
    next.setHours(Number(scheduleAt.hour), Number(scheduleAt.minute), 0, 0);

    return {
        year: next.getFullYear(),
        month: next.getMonth() + 1,
        day: next.getDate(),
        hour: next.getHours(),
        minute: next.getMinutes()
    };
}

function getCurrentOrNextOccurrenceEtParts(scheduleAt, etDate = getCurrentETTime()) {
    if (!scheduleAt) return null;
    if (isNowAtSchedule(scheduleAt, etDate)) {
        return {
            year: etDate.getFullYear(),
            month: etDate.getMonth() + 1,
            day: etDate.getDate(),
            hour: etDate.getHours(),
            minute: etDate.getMinutes()
        };
    }
    return getNextOccurrenceEtParts(scheduleAt, etDate);
}

function etPartsToDatetimeLocal(parts) {
    if (!parts) return '';
    return `${String(parts.year).padStart(4, '0')}-${String(parts.month).padStart(2, '0')}-${String(parts.day).padStart(2, '0')}T${String(parts.hour).padStart(2, '0')}:${String(parts.minute).padStart(2, '0')}`;
}

function addMinutesToEtParts(parts, minutesToAdd = 0) {
    if (!parts || !Number.isFinite(Number(minutesToAdd))) return null;
    const d = new Date(
        Number(parts.year),
        Number(parts.month) - 1,
        Number(parts.day),
        Number(parts.hour),
        Number(parts.minute),
        0,
        0
    );
    d.setMinutes(d.getMinutes() + Number(minutesToAdd));
    return {
        year: d.getFullYear(),
        month: d.getMonth() + 1,
        day: d.getDate(),
        hour: d.getHours(),
        minute: d.getMinutes()
    };
}

function getEffectiveManualResetTargetParts(etDate = getCurrentETTime()) {
    const storedParts = parseDatetimeLocalToETDate(resetWeekAt);
    if (!isManualScheduleMode() || !resetWeekSchedule || !resetWeekSchedule.enabled || !resetWeekSchedule.at) {
        return storedParts;
    }

    const nowKey = nowETMinuteKey(etDate);
    const storedKey = etPartsToMinuteKey(storedParts);
    if (storedParts && Number.isFinite(storedKey) && storedKey >= nowKey) {
        return storedParts;
    }

    // IMPORTANT: keep a just-missed manual reset target authoritative during the
    // scheduler catch-up window. Render/free-tier instances can sleep through the
    // exact reset minute. Previously this function immediately advanced a past
    // Sunday target to the following week; canSafelyRunWeeklyReset() then saw that
    // future date and blocked the otherwise-valid catch-up reset.
    //
    // Only preserve the old target when it is the SAME weekly reset slot and is
    // still inside the configured catch-up window. Truly stale dates continue to
    // use the cycle-repair logic below, preserving the existing Friday behaviour.
    if (storedParts && Number.isFinite(storedKey) && storedKey < nowKey) {
        const storedDow = new Date(Date.UTC(storedParts.year, storedParts.month - 1, storedParts.day)).getUTCDay();
        const matchesWeeklySlot =
            Number(storedDow) === Number(resetWeekSchedule.at.dow) &&
            Number(storedParts.hour) === Number(resetWeekSchedule.at.hour) &&
            Number(storedParts.minute) === Number(resetWeekSchedule.at.minute);
        const storedLagMinutes = minutesSinceEtParts(storedParts, etDate);

        if (
            matchesWeeklySlot &&
            Number.isFinite(storedLagMinutes) &&
            storedLagMinutes >= 0 &&
            storedLagMinutes <= getWeeklyResetCatchupMinutes()
        ) {
            return storedParts;
        }
    }

    // A missed occurrence must not be silently advanced by display calculations.
    // Keep the saved target until a successful reset (or an explicit admin edit).
    // This is independent of weekday and prevents the Sunday date from jumping.
    return storedParts || getCurrentOrNextOccurrenceEtParts(resetWeekSchedule.at, etDate);
}

function getDynamicScheduleDatetimeLocalValues(etDate = getCurrentETTime()) {
    const values = {
        signupLockStartAt,
        signupLockEndAt,
        rosterReleaseAt,
        resetWeekAt
    };

    if (!getEffectiveRosterReleasedState()) {
        values.rosterReleaseAt =
            effectiveGameReleaseTarget()?.at || '';
    }

    if (upcomingGamePresetState.exactCycle) {
        return values;
    }

    if (signupLockSchedule && signupLockSchedule.enabled && signupLockSchedule.start && signupLockSchedule.end) {
        const activeWindow = isNowInWindow(signupLockSchedule.start, signupLockSchedule.end, etDate);
        const startParts = activeWindow
            ? getLatestOccurrenceEtParts(signupLockSchedule.start, etDate)
            : getCurrentOrNextOccurrenceEtParts(signupLockSchedule.start, etDate);
        const lockMinutes = getForwardMinutesBetweenWeeklyPoints(signupLockSchedule.start, signupLockSchedule.end);
        const endParts = startParts && Number.isFinite(lockMinutes)
            ? addMinutesToEtParts(startParts, lockMinutes)
            : getCurrentOrNextOccurrenceEtParts(signupLockSchedule.end, etDate);

        values.signupLockStartAt = etPartsToDatetimeLocal(startParts);
        values.signupLockEndAt = etPartsToDatetimeLocal(endParts);
    }

    if (getEffectiveRosterReleasedState() &&
        rosterReleaseSchedule &&
        rosterReleaseSchedule.enabled &&
        rosterReleaseSchedule.at) {
        // Manual schedules keep the exact saved release target visible until
        // that release actually succeeds. Do not silently jump the display to
        // next Sunday when the current Sunday's release was missed.
        const storedReleaseParts = parseDatetimeLocalToETDate(rosterReleaseAt);
        values.rosterReleaseAt = (isManualScheduleMode() && storedReleaseParts)
            ? etPartsToDatetimeLocal(storedReleaseParts)
            : etPartsToDatetimeLocal(getCurrentOrNextOccurrenceEtParts(rosterReleaseSchedule.at, etDate));
    }

    if (resetWeekSchedule && resetWeekSchedule.enabled && resetWeekSchedule.at) {
        // Repair stale manual reset targets by tying them to the roster-release
        // cycle. This keeps Friday from remaining on an old date (for example
        // 08/15) and prevents that stale date from triggering against a newer roster.
        const effectiveResetParts = getEffectiveManualResetTargetParts(etDate);
        values.resetWeekAt = etPartsToDatetimeLocal(effectiveResetParts) || resetWeekAt;
    }

    return values;
}

function getLatestOccurrenceEtParts(scheduleAt, etDate = getCurrentETTime()) {
    if (!scheduleAt) return null;

    const latest = new Date(etDate);
    latest.setHours(Number(scheduleAt.hour), Number(scheduleAt.minute), 0, 0);

    const currentDow = latest.getDay();
    let daysBack = (currentDow - Number(scheduleAt.dow) + 7) % 7;

    const nowMinutes = (etDate.getHours() * 60) + etDate.getMinutes();
    const targetMinutes = (Number(scheduleAt.hour) * 60) + Number(scheduleAt.minute);
    if (daysBack === 0 && nowMinutes < targetMinutes) {
        daysBack = 7;
    }

    latest.setDate(latest.getDate() - daysBack);
    latest.setHours(Number(scheduleAt.hour), Number(scheduleAt.minute), 0, 0);

    return {
        year: latest.getFullYear(),
        month: latest.getMonth() + 1,
        day: latest.getDate(),
        hour: latest.getHours(),
        minute: latest.getMinutes()
    };
}

function getOccurrenceKeyFromEtParts(scheduleAt, occurrenceParts) {
    if (!scheduleAt || !occurrenceParts) return '';
    const anchor = new Date(
        occurrenceParts.year,
        occurrenceParts.month - 1,
        occurrenceParts.day,
        occurrenceParts.hour,
        occurrenceParts.minute,
        0,
        0
    );
    const weekInfo = getWeekNumber(anchor);
    return `${weekInfo.year}-W${weekInfo.week}-${scheduleAt.dow}-${scheduleAt.hour}-${scheduleAt.minute}`;
}

function minutesSinceEtParts(occurrenceParts, etDate = getCurrentETTime()) {
    if (!occurrenceParts) return null;
    const occurrence = new Date(
        occurrenceParts.year,
        occurrenceParts.month - 1,
        occurrenceParts.day,
        occurrenceParts.hour,
        occurrenceParts.minute,
        0,
        0
    );
    return Math.floor((etDate.getTime() - occurrence.getTime()) / 60000);
}

function shouldRunManualResetTarget(etDate = getCurrentETTime()) {
    if (!isManualScheduleMode()) return null;

    const targetParts = parseDatetimeLocalToETDate(resetWeekAt);
    if (!targetParts || !resetWeekSchedule || !resetWeekSchedule.at) return null;

    const lagMinutes = minutesSinceEtParts(targetParts, etDate);
    const occurrenceKey = getOccurrenceKeyFromEtParts(resetWeekSchedule.at, targetParts);
    const minuteKey = String(nowETMinuteKey(etDate));

    if (!Number.isFinite(lagMinutes) || lagMinutes < 0) {
        return { shouldRun: false, reason: 'before_saved_reset_target', occurrenceKey, minuteKey, lagMinutes };
    }
    if (lagMinutes > getWeeklyResetCatchupMinutes()) {
        return { shouldRun: false, reason: 'outside_catchup_window', occurrenceKey, minuteKey, lagMinutes };
    }
    if (lastExactResetRunAt === occurrenceKey) {
        return { shouldRun: false, reason: 'already_ran_occurrence', occurrenceKey, minuteKey, lagMinutes };
    }

    return {
        shouldRun: true,
        reason: lagMinutes === 0 ? 'exact_minute' : 'catchup',
        occurrenceKey,
        minuteKey,
        lagMinutes
    };
}

function shouldRunScheduledAction(scheduleAt, lastRunOccurrenceKey, etDate = getCurrentETTime(), maxCatchUpMinutes = 360, options = {}) {
    if (!scheduleAt) {
        return { shouldRun: false, reason: 'missing_schedule', occurrenceKey: '', minuteKey: '', lagMinutes: null };
    }

    const exactMinuteOnly = !!options.exactMinuteOnly;
    const occurrenceParts = getLatestOccurrenceEtParts(scheduleAt, etDate);
    const occurrenceKey = getOccurrenceKeyFromEtParts(scheduleAt, occurrenceParts);
    const minuteKey = String(nowETMinuteKey(etDate));
    const lagMinutes = minutesSinceEtParts(occurrenceParts, etDate);

    if (!Number.isFinite(lagMinutes) || lagMinutes < 0) {
        return { shouldRun: false, reason: 'before_schedule', occurrenceKey, minuteKey, lagMinutes };
    }

    if (exactMinuteOnly && lagMinutes !== 0) {
        return { shouldRun: false, reason: 'not_exact_minute', occurrenceKey, minuteKey, lagMinutes };
    }

    if (lagMinutes > maxCatchUpMinutes) {
        return { shouldRun: false, reason: 'outside_catchup_window', occurrenceKey, minuteKey, lagMinutes };
    }

    if (lastRunOccurrenceKey === occurrenceKey) {
        return { shouldRun: false, reason: 'already_ran_occurrence', occurrenceKey, minuteKey, lagMinutes };
    }

    return {
        shouldRun: true,
        reason: lagMinutes === 0 ? 'exact_minute' : 'catchup',
        occurrenceKey,
        minuteKey,
        lagMinutes
    };
}

function formatScheduleDowTime(scheduleAt) {
    if (!scheduleAt) return '';
    const dayName = INDEX_TO_DAY_NAME[Number(scheduleAt.dow)] || 'Unknown';
    const hour24 = Number(scheduleAt.hour) || 0;
    const minute = Number(scheduleAt.minute) || 0;
    const hour12 = ((hour24 + 11) % 12) + 1;
    const ampm = hour24 >= 12 ? 'PM' : 'AM';
    return `${dayName} ${hour12}:${String(minute).padStart(2, '0')} ${ampm} ET`;
}

function shouldAutoBuildMissingSchedules(scheduleSettings = {}) {
    if (!AUTO_BUILD_WEEKLY_SCHEDULES_FROM_GAMETIME) return false;
    const hasStoredSignupLockSchedule = !!scheduleSettings.signupLockSchedule;
    const hasStoredRosterReleaseSchedule = !!scheduleSettings.rosterReleaseSchedule;
    const hasStoredResetWeekSchedule = !!scheduleSettings.resetWeekSchedule;
    return !hasStoredSignupLockSchedule && !hasStoredRosterReleaseSchedule && !hasStoredResetWeekSchedule;
}

function isManualScheduleMode() {
    if (upcomingGamePresetState.exactCycle) {
        return true;
    }

    return String(scheduleMode || 'auto').toLowerCase() === 'manual';
}

function canAutoRebuildSchedules() {
    return AUTO_BUILD_WEEKLY_SCHEDULES_FROM_GAMETIME && !isManualScheduleMode();
}


// Sunday: roster release and cancellation are fixed
// at five hours before the scheduled game.
function fiveHourReleaseTarget(date, time) {
    const d = parsePresetCalendarDate(date);
    const t = parseGameTimeStringLoose(time);

    if (!d || !t ||
        d.getUTCDay() !== t.dayIndex) {
        return null;
    }

    const release = new Date(
        d.getTime() +
        (t.hour24 * 60 + t.minute - 300) * 60000
    );

    return {
        at: release.toISOString().slice(0,16),
        point: {
            dow: release.getUTCDay(),
            hour: release.getUTCHours(),
            minute: release.getUTCMinutes()
        }
    };
}


function currentGameReleaseOverride() {
    const override = rosterReleaseSchedule?.currentGameOverride;

    if (!override ||
        override.gameDate !== gameDate ||
        override.gameTime !== gameTime ||
        typeof override.at !== 'string') {
        return null;
    }

    const deadline =
        parseCancellationDeadlineLocal(override.at);

    const gameStart = getGameStartEtDate();

    if (!deadline || !gameStart ||
        deadline >= gameStart) return null;

    return override;
}

function effectiveGameReleaseTarget() {
    const override = currentGameReleaseOverride();

    if (!override) {
        return fiveHourReleaseTarget(gameDate,gameTime);
    }

    return {
        at:override.at,
        point:parseDatetimeLocalToDowTime(override.at)
    };
}

function synchronizeFiveHourRosterRelease() {
    if (getEffectiveRosterReleasedState()) return false;

    const override = currentGameReleaseOverride();
    const target = effectiveGameReleaseTarget();

    const nextAt = target?.at || '';
    const nextPoint = target?.point || null;

    const nextSchedule = {
        ...rosterReleaseSchedule,
        at:nextPoint
    };

    if (!override) {
        delete nextSchedule.currentGameOverride;
    }

    const changed =
        rosterReleaseAt !== nextAt ||
        JSON.stringify(rosterReleaseSchedule) !==
        JSON.stringify(nextSchedule);

    rosterReleaseAt = nextAt;
    rosterReleaseSchedule = nextSchedule;

    return changed;
}

function buildAutoSchedulesFromGameTime(selectedGameTime = gameTime, anchorDate = gameDate) {
    const parsed = parseGameTimeString(selectedGameTime);
    const gameDow = parsed.dayIndex;
    const resetDow = (gameDow + 1) % 7;

    const previousSignupLockEnabled = !!(signupLockSchedule && signupLockSchedule.enabled);
    const previousRosterReleaseEnabled = !!(rosterReleaseSchedule && rosterReleaseSchedule.enabled);
    const previousResetWeekEnabled = !!(resetWeekSchedule && resetWeekSchedule.enabled);

    signupLockSchedule = {
        enabled: previousSignupLockEnabled,
        start: { dow: gameDow, hour: AUTO_SCHEDULE_LOCK_HOUR, minute: AUTO_SCHEDULE_LOCK_MINUTE },
        end: { dow: resetDow, hour: AUTO_SCHEDULE_RESET_HOUR, minute: AUTO_SCHEDULE_RESET_MINUTE }
    };

    rosterReleaseSchedule = {
        enabled: previousRosterReleaseEnabled,
        at: { dow: gameDow, hour: AUTO_SCHEDULE_LOCK_HOUR, minute: AUTO_SCHEDULE_LOCK_MINUTE }
    };

    resetWeekSchedule = {
        enabled: previousResetWeekEnabled,
        at: { dow: resetDow, hour: AUTO_SCHEDULE_RESET_HOUR, minute: AUTO_SCHEDULE_RESET_MINUTE }
    };

    const safeDate = anchorDate || calculateNextGameDate();
    const [year, month, day] = String(safeDate).split('-').map(v => parseInt(v, 10));
    const hasAnchor = [year, month, day].every(Number.isFinite);

    const buildFromAnchor = (dow, hour, minute) => {
        if (!hasAnchor) {
            return getNextOccurrenceEtParts({ dow, hour, minute });
        }
        const anchor = new Date(year, month - 1, day, hour, minute, 0, 0);
        let daysOffset = (dow - anchor.getDay() + 7) % 7;
        if (daysOffset !== 0) {
            anchor.setDate(anchor.getDate() + daysOffset);
        }
        return {
            year: anchor.getFullYear(),
            month: anchor.getMonth() + 1,
            day: anchor.getDate(),
            hour: anchor.getHours(),
            minute: anchor.getMinutes()
        };
    };

    const lockStartParts = buildFromAnchor(gameDow, AUTO_SCHEDULE_LOCK_HOUR, AUTO_SCHEDULE_LOCK_MINUTE);
    const lockEndParts = buildFromAnchor(resetDow, AUTO_SCHEDULE_RESET_HOUR, AUTO_SCHEDULE_RESET_MINUTE);
    const rosterReleaseParts = buildFromAnchor(gameDow, AUTO_SCHEDULE_LOCK_HOUR, AUTO_SCHEDULE_LOCK_MINUTE);
    const resetParts = buildFromAnchor(resetDow, AUTO_SCHEDULE_RESET_HOUR, AUTO_SCHEDULE_RESET_MINUTE);

    const toLocalString = (parts) => parts
        ? `${String(parts.year).padStart(4, '0')}-${String(parts.month).padStart(2, '0')}-${String(parts.day).padStart(2, '0')}T${String(parts.hour).padStart(2, '0')}:${String(parts.minute).padStart(2, '0')}`
        : '';

    signupLockStartAt = toLocalString(lockStartParts);
    signupLockEndAt = toLocalString(lockEndParts);
    const dynamicRelease = fiveHourReleaseTarget(
        safeDate,selectedGameTime
    );

    rosterReleaseAt = dynamicRelease?.at || '';
    rosterReleaseSchedule.at =
        dynamicRelease?.point || null;
    resetWeekAt = toLocalString(resetParts);
}

function shouldBeLocked() {
    if (upcomingGamePresetState.exactCycle) {
        if (!signupLockSchedule?.enabled) return false;

        const start = presetLocalMinuteKey(signupLockStartAt);
        const end = presetLocalMinuteKey(signupLockEndAt);
        const now = nowETMinuteKey(getCurrentETTime());

        if (!Number.isFinite(start) ||
            !Number.isFinite(end) ||
            end <= start) {
            return true;
        }

        return now >= start && now < end;
    }

    if (!signupLockSchedule || !signupLockSchedule.enabled) return false;
    if (!signupLockSchedule.start || !signupLockSchedule.end) return false;
    return isNowInWindow(signupLockSchedule.start, signupLockSchedule.end);
}

function getResetLockStartedMinuteKey() {
    const state = String(manualOverrideState || '').trim();
    const match = state.match(/^reset-lock:(\d{12})$/);
    return match ? Number(match[1]) : null;
}

function getResetLockUnlockMinuteKey(etDate = getCurrentETTime()) {
    const exactUnlock =
        upcomingGamePresetState.resetUnlockAt;

    if (exactUnlock) {
        const key = presetLocalMinuteKey(exactUnlock);

        return Number.isFinite(key) ? key : null;
    }

    if (!signupLockSchedule || !signupLockSchedule.end) return null;

    const resetLockStartedMinuteKey = getResetLockStartedMinuteKey();
    if (!Number.isFinite(resetLockStartedMinuteKey)) return null;

    const latestUnlockParts = getLatestOccurrenceEtParts(signupLockSchedule.end, etDate);
    const nextUnlockParts = getNextOccurrenceEtParts(signupLockSchedule.end, etDate);
    const latestUnlockMinuteKey = latestUnlockParts ? etPartsToMinuteKey(latestUnlockParts) : null;
    const nextUnlockMinuteKey = nextUnlockParts ? etPartsToMinuteKey(nextUnlockParts) : null;

    if (Number.isFinite(latestUnlockMinuteKey) && latestUnlockMinuteKey >= resetLockStartedMinuteKey) {
        return latestUnlockMinuteKey;
    }
    if (Number.isFinite(nextUnlockMinuteKey)) {
        return nextUnlockMinuteKey;
    }
    return null;
}

function checkAutoLock() {
    refreshDynamicSignupCode();
    const etTime = getCurrentETTime();
    const currentMinuteKey = nowETMinuteKey(etTime);
    const shouldLock = shouldBeLocked();

    if (manualOverride && manualOverrideState) {
        if (manualOverrideState === 'locked') {
            if (!requirePlayerCode) {
                requirePlayerCode = true;
                saveData();
            }
            return {
                requirePlayerCode: true,
                manualOverride: true,
                manualOverrideState: 'locked',
                isLockedWindow: shouldLock,
                rosterReleased
            };
        } else if (manualOverrideState === 'open') {
            if (requirePlayerCode) {
                requirePlayerCode = false;
                saveData();
            }
            return {
                requirePlayerCode: false,
                manualOverride: true,
                manualOverrideState: 'open',
                isLockedWindow: shouldLock,
                rosterReleased
            };
        } else if (String(manualOverrideState).startsWith('reset-lock:')) {
            const unlockMinuteKey = getResetLockUnlockMinuteKey(etTime);
            const shouldStayLocked = !Number.isFinite(unlockMinuteKey) || currentMinuteKey < unlockMinuteKey;

            if (shouldStayLocked) {
                if (!requirePlayerCode) {
                    requirePlayerCode = true;
                    saveData();
                }
                return {
                    requirePlayerCode: true,
                    manualOverride: true,
                    manualOverrideState,
                    isLockedWindow: shouldLock,
                    rosterReleased
                };
            }

            manualOverride = false;
            manualOverrideState = null;
        }
    }

    if (shouldLock) {
        if (!requirePlayerCode) {
            requirePlayerCode = true;
            saveData();
        }
    } else if (requirePlayerCode) {
        requirePlayerCode = false;
        saveData();
    }

    return {
        requirePlayerCode,
        manualOverride: false,
        manualOverrideState: null,
        isLockedWindow: shouldLock,
        rosterReleased
    };
}


// Auto-release roster using recurring weekly ET schedule
async function autoReleaseRoster() {
    const etTime = getCurrentETTime();
    synchronizeFiveHourRosterRelease();

    if (!rosterReleaseSchedule || !rosterReleaseSchedule.enabled) return false;
    if (!rosterReleaseSchedule.at) return false;
    if (getEffectiveRosterReleasedState() || players.length === 0) return false;

    // Do not let the recurring catch-up window release a newly reset week before
    // the first roster-release date/time associated with its next game. This is
    // especially important for Sunday games reset shortly after the prior
    // Sunday's release, when that old occurrence is still inside catch-up.

    const configuredReleaseParts =
        parseDatetimeLocalToETDate(rosterReleaseAt);

    if (!configuredReleaseParts) return false;

    const releaseCatchupMinutes = Number(
        process.env.ROSTER_RELEASE_CATCHUP_MINUTES ||
        (31 * 60)
    );

    const targetParts = configuredReleaseParts;

    const lagMinutes =
        minutesSinceEtParts(targetParts,etTime);

    if (!Number.isFinite(lagMinutes) ||
        lagMinutes < 0 ||
        lagMinutes > releaseCatchupMinutes) {
        return false;
    }

    const occurrenceKey =
        getOccurrenceKeyFromEtParts(
            rosterReleaseSchedule.at,targetParts
        );

    if (lastExactRosterReleaseRunAt === occurrenceKey) {
        return false;
    }

    const releaseCheck = {
        shouldRun: true,
        reason: lagMinutes === 0
            ? 'five-hour-target'
            : 'five-hour-catchup',
        occurrenceKey,
        minuteKey: String(nowETMinuteKey(etTime)),
        lagMinutes,
        targetParts
    };

    if (!pool) {
        console.error('Automatic roster release blocked: database unavailable');
        return false;
    }

    const beforeRelease = {
        players: structuredClone(players),
        currentWeekData: structuredClone(currentWeekData),
        rosterReleased,
        collectorPageEnabled,
        resetArmed,
        rosterReleaseAt,
        lastExactRosterReleaseRunAt,
        lastExactRosterReleaseMinuteKey
    };

    try {
        const { week, year } = getLeagueWeekInfo();
        const cancellationTiming = getCancellationTimingStatus(etTime);
        const teams = generateFairTeams();

        rosterReleased = true;
        collectorPageEnabled = true;
        resetArmed = true;

        // Preserve the admin-controlled announcement state/text. The automatic
        // roster-release information is rendered separately on the player page.

        currentWeekData = {
            weekNumber: week,
            year: year,
            releaseDate: new Date().toISOString(),
            rosterReleaseTime: Date.now(),
            cancellationDeadlineAt:
                formatCancellationDeadlineLocal(
                    cancellationTiming.deadline
                ),
            cancellationDeadlineSource:
                cancellationTiming.deadlineSource,

            gameLocation: gameLocation,
            gameTime: gameTime,
            gameDate: gameDate,
            whiteTeam: teams.whiteTeam,
            darkTeam: teams.darkTeam
        };

        // Advance the manual target only after a successful release. This makes
        // the admin date reflect what actually happened rather than merely what
        // the recurring weekday calculation predicts.
        if (
            isManualScheduleMode() &&
            configuredReleaseParts &&
            !upcomingGamePresetState.exactCycle
        ) {
            const releasedTargetParts = (releaseCheck && releaseCheck.targetParts) || configuredReleaseParts;
            rosterReleaseAt = etPartsToDatetimeLocal(addMinutesToEtParts(releasedTargetParts, 7 * 24 * 60));
        }

        lastExactRosterReleaseRunAt = releaseCheck.occurrenceKey;
        lastExactRosterReleaseMinuteKey = releaseCheck.minuteKey;

        const releaseSave = await saveData(
            'automatic-roster-release',
            { forcePersist: true }
        );

        if (!releaseSave?.ok ||
            !releaseSave.database?.ok ||
            releaseSave.database.mode !== 'postgres') {

            throw new Error(
                releaseSave?.error ||
                'Roster release persistence failed'
            );
        }

        console.log(`[ET SCHEDULER] Automatic roster released for ${releaseCheck.occurrenceKey}`);
        return true;
    } catch (error) {
        console.error('Auto-release error:', error);
        players = beforeRelease.players;
        currentWeekData = beforeRelease.currentWeekData;
        rosterReleased = beforeRelease.rosterReleased;
        collectorPageEnabled = beforeRelease.collectorPageEnabled;
        resetArmed = beforeRelease.resetArmed;
        rosterReleaseAt = beforeRelease.rosterReleaseAt;

        lastExactRosterReleaseRunAt =
            beforeRelease.lastExactRosterReleaseRunAt;

        lastExactRosterReleaseMinuteKey =
            beforeRelease.lastExactRosterReleaseMinuteKey;

        console.warn(
            '[ET SCHEDULER] Roster release rolled back; retry eligible'
        );

        return false;
    }
}

// --- AUTO-ADD PLAYERS FUNCTION ---
async function addAutoPlayers(
    autoPlayers = getWeeklyAutoAddPlayers(),
    options = {}
) {
    const memoryOnly = options.memoryOnly === true;
    console.log(`Adding auto-players for new week (${getGameDayName()}): ${autoPlayers.map(p => `${p.firstName} ${p.lastName}`).join(', ')}`);
    let addedCount = 0;

    for (const autoPlayer of autoPlayers) {
        const normalizedName = (autoPlayer.firstName + ' ' + autoPlayer.lastName).toLowerCase().trim();
        const normalizedPhone = normalizePhoneDigits(autoPlayer.phone);

        const exists = players.find(p =>
            (p.firstName + ' ' + p.lastName).toLowerCase().trim() === normalizedName ||
            normalizePhoneDigits(p.phone) === normalizedPhone
        );

        if (exists) {
            console.log(`${autoPlayer.firstName} ${autoPlayer.lastName} already exists, skipping.`);
            continue;
        }

        const newPlayer = {
            id: Date.now() + Math.floor(Math.random() * 1000),
            firstName: autoPlayer.firstName,
            lastName: autoPlayer.lastName,
            phone: autoPlayer.phone,
            paymentMethod: autoPlayer.paymentMethod,
            paid: autoPlayer.isFree ? true : false,
            paidAmount: autoPlayer.isFree ? 0 : null,
            paymentStatus: autoPlayer.isFree ? 'paid' : 'owes',
            rating: autoPlayer.rating,
            isGoalie: autoPlayer.isGoalie,
            team: null,
            registeredAt: new Date().toISOString(),
            rulesAgreed: true,
            protected: !!autoPlayer.protected,
            adminOnlyRemove: !!autoPlayer.adminOnlyRemove,
            regularGoalie: !!autoPlayer.regularGoalie
        };

        if (memoryOnly) {
            while (players.some(p => p.id === newPlayer.id)) {
                newPlayer.id++;
            }
        }

        applyPersistentPlayerNickname(newPlayer);
        applyPersistentAdminRating(newPlayer);
        applyPersistentPiaPayment(newPlayer);

        // Initialize the same rating profile used when
        // loading players from PostgreSQL after restart.
        Object.assign(
            newPlayer,
            hydratePlayerRatingProfile(newPlayer)
        );


        try {
            if (pool && !memoryOnly) {
                await pool.query(
                    `INSERT INTO players (id, first_name, last_name, nickname, phone, payment_method, paid, paid_amount, payment_status, pia_date, rating, admin_rating, admin_adjustment, final_rating, is_goalie, team, registered_at, rules_agreed, protected, admin_only_remove, regular_goalie)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)`,
                    [newPlayer.id, newPlayer.firstName, newPlayer.lastName, normalizeNickname(newPlayer.nickname) || null, newPlayer.phone,
                     newPlayer.paymentMethod, newPlayer.paid, newPlayer.paidAmount, normalizePaymentStatus(newPlayer.paymentStatus, newPlayer), normalizePiaDate(newPlayer.piaDate) || null, newPlayer.rating,
                     toNumericOrNull(newPlayer.adminRating), toNumericOrNull(newPlayer.adminAdjustment), toNumericOrNull(newPlayer.finalRating),
                     autoPlayer.isGoalie, null, newPlayer.registeredAt, true, !!newPlayer.protected, !!newPlayer.adminOnlyRemove, !!newPlayer.regularGoalie]
                );
            }

            players.push(newPlayer);

            if (!autoPlayer.isGoalie) {
                remainingSkaterSpots = Math.max(0, remainingSkaterSpots - 1);
            }

            addedCount++;
            console.log(`Added ${autoPlayer.firstName} ${autoPlayer.lastName}`);
        } catch (err) {
            if (memoryOnly) throw err;

            console.error(`Error adding ${autoPlayer.firstName} ${autoPlayer.lastName}:`, err);
        }
    }

    if (addedCount > 0 && !memoryOnly) {
        await saveData();
    }
    console.log(`Auto-added ${addedCount} players`);
    return addedCount;
}



function checkMaintenanceModeSchedule() {
    // Auto maintenance schedule removed.
    // Manual admin maintenance toggle remains active through /api/admin/update-app-settings.
    return false;
}



// BEGIN GAME PRESET ACTIVATION
function applyUpcomingGamePreset(nextDate) {
    const regular = getRegularPresetSettings();
    const previous = upcomingGamePresetState.active;
    const timestamp = new Date().toISOString();

    let presets = upcomingGamePresetState.presets.map(p =>
        previous && p.slotDate === previous.slotDate &&
        p.status === 'applied'
            ? { ...p, status: 'completed', completedAt: timestamp }
            : p
    );

    const next = presets.find(p =>
        p.slotDate === nextDate &&
        p.status === 'scheduled' &&
        ['venue', 'game'].includes(p.kind) &&
        !p.cancelled
    );

    gameLocation = regular.gameLocation;
    gameTime = regular.gameTime;
    gameDate = nextDate;

    if (next) {
        if (next.kind === 'game') {
            gameTime = next.gameTime;
        }
        const applied = {
            ...next,
            gameDate: next.gameDate || nextDate,
            gameTime,
            status: 'applied',
            appliedAt: timestamp
        };

        gameLocation = applied.gameLocation;
        gameDate = applied.gameDate;

        upcomingGamePresetState = {
            regular,
            active: applied,
            presets: presets.map(p =>
                p.slotDate === applied.slotDate ? applied : p
            )
        };

        console.log('[GAME PRESETS] Applied venue preset:', nextDate);
    } else {
        upcomingGamePresetState = {
            regular: null,
            active: null,
            presets
        };

        if (previous) {
            console.log('[GAME PRESETS] Regular venue restored');
        }
    }
}
// END GAME PRESET ACTIVATION

// Weekly reset using recurring weekly ET schedule
async function checkWeeklyReset() {
    const etTime = getCurrentETTime();
    const { week: currentWeek, year: currentYear } = getWeekNumber(etTime);

    if (!resetWeekSchedule || !resetWeekSchedule.enabled) return false;
    if (!resetWeekSchedule.at) return false;

    // Manual schedules are anchored to the exact saved reset datetime.  Do not
    // derive Sunday's pending reset from the recurring weekday first, because
    // that can roll the target to the following Sunday before this reset runs.
    // resetWeekAt advances only after a successful reset below.
    const resetCheck = isManualScheduleMode()
        ? shouldRunManualResetTarget(etTime)
        : shouldRunScheduledAction(
            resetWeekSchedule.at,
            lastExactResetRunAt,
            etTime,
            getWeeklyResetCatchupMinutes()
        );
    if (!resetCheck) return false;
    if (!resetCheck.shouldRun) return false;

    const resetSafety = canSafelyRunWeeklyReset(etTime, resetWeekSchedule.at, resetCheck);
    if (!resetSafety.ok) {
        console.warn(`[ET SCHEDULER] Weekly reset skipped at ${resetCheck.minuteKey}: ${resetSafety.reason}`);
        return false;
    }
    console.log(`[ET SCHEDULER] Weekly reset approved at ${resetCheck.minuteKey}: ${resetSafety.reason}`);

    const completedGameDate = getCurrentRosterGameDate();

    const completedLeagueSlot = getCurrentLeagueSlotDate();

    const completedUnlockAt =
        getCurrentPresetCycleUnlockAt(etTime);
    const regularGameTime = parseGameTimeStringLoose(
        getRegularPresetSettings().gameTime
    );

    const nextPresetGameDate = getNextGameDateAfterReset(
        completedLeagueSlot,
        regularGameTime?.dayIndex
    );

    if (!nextPresetGameDate) {
        console.error('[GAME PRESETS] Reset blocked: invalid next game date');
        return false;
    }

    const pendingTimePreset = upcomingGamePresetState.presets.find(
        p => p.slotDate === nextPresetGameDate &&
             p.status === 'scheduled' &&
             p.kind === 'game'
    );

    const restoringRegularTime =
        upcomingGamePresetState.active?.kind === 'game';


    let nextPresetSchedulePlan = null;
    let regularPresetSchedules = null;

    if (pendingTimePreset || restoringRegularTime ||
        upcomingGamePresetState.regularSchedules ||
        upcomingGamePresetState.exactCycle) {

        const nextTime = pendingTimePreset
            ? pendingTimePreset.gameTime
            : getRegularPresetSettings().gameTime;

        regularPresetSchedules =
            upcomingGamePresetState.regularSchedules ||
            captureRegularPresetSchedules();

        if (signupLockSchedule?.enabled && !completedUnlockAt) {
            console.error(
                '[GAME PRESETS] Missing preceding unlock target'
            );

            return false;
        }

        nextPresetSchedulePlan = planRescheduledGame(
            nextPresetGameDate,
            pendingTimePreset?.gameDate || nextPresetGameDate,
            parseGameTimeStringLoose(nextTime),
            regularPresetSchedules,
            cancellationCutoffHours,
            presetEtLocalString(etTime),
            completedUnlockAt
        );

        if (!nextPresetSchedulePlan.ok) {
            console.error(
                '[GAME PRESETS] Reset blocked:',
                nextPresetSchedulePlan.error
            );
            return false;
        }

    }

    // Do not mark this occurrence as completed until the weekly reset has
    // actually finished. Marking it here used to permanently suppress retries
    // if a later snapshot/history/reset step failed.
    try {
        await savePaymentReportSnapshot('scheduled_reset');
    } catch (err) {
        console.error('[ET SCHEDULER] Payment snapshot failed before weekly reset; continuing reset:', err);
    }

    // SAFETY: A weekly reset clears the active roster. Require a durable, restorable
    // PostgreSQL snapshot BEFORE changing any in-memory or database state.
    // Never silently reset while the database is disconnected or snapshots fail.
    if (!pool) {
        console.error('[ET SCHEDULER] Weekly reset BLOCKED: database unavailable for pre-reset snapshot.');
        return false;
    }
    const beforeWeeklyReset = structuredClone(buildFullDataSnapshot());
    try {
        const preResetBackup = await insertDatabaseSnapshot(beforeWeeklyReset, 'pre-weekly-reset', pool);
        if (!preResetBackup || !preResetBackup.ok || !preResetBackup.id) {
            console.error('[ET SCHEDULER] Weekly reset BLOCKED: no durable pre-reset snapshot was created.', preResetBackup);
            return false;
        }
        console.log(`[ET SCHEDULER] Pre-reset database snapshot saved: ${preResetBackup.id}`);
    } catch (err) {
        console.error('[ET SCHEDULER] Weekly reset BLOCKED: pre-reset snapshot failed:', err);
        return false;
    }

    try {
    // Preserve persistent player profile fields before clearing the weekly roster.
    rememberCurrentAdminRatings();
    rememberCurrentPlayerNicknames();
    rememberCurrentPiaPaymentsAndExpire(etTime);
    const weeklyAutoAdds = mergeAutoAddPlayers(getWeeklyAutoAddPlayers(), getWeeklyCarryoverPlayersFromRoster());

    let completedHistory = null;

    if (
        rosterReleased &&
        currentWeekData &&
        currentWeekData.weekNumber &&
        ((Array.isArray(currentWeekData.whiteTeam) && currentWeekData.whiteTeam.length > 0) ||
         (Array.isArray(currentWeekData.darkTeam) && currentWeekData.darkTeam.length > 0)) &&
        pool
    ) {
        completedHistory = structuredClone({
            ...currentWeekData,
            gameDate: getCurrentRosterGameDate(),
            gameTime: getCurrentRosterGameTime(),
            gameLocation: getCurrentRosterGameLocation()
        });
    }

    remainingSkaterSpots = skaterCapacity;
    players = [];
    waitlist = [];
    // Recent Cancellations are weekly data; start each new week with a clean list.
    cancelledRegistrations = [];
    rosterReleased = false;
    collectorPageEnabled = false;
    resetArmed = false;
    lastResetWeek = currentWeek;
    applyUpcomingGamePreset(nextPresetGameDate);

    if (nextPresetSchedulePlan) {
        applyPlannedPresetSchedules(
            nextPresetSchedulePlan,
            regularPresetSchedules,
            !!pendingTimePreset
        );

        upcomingGamePresetState.exactCycle =
            !!pendingTimePreset ||
            restoringRegularTime ||
            nextPresetSchedulePlan.adjusted.length > 0;
        upcomingGamePresetState.resetUnlockAt =
            completedUnlockAt;

        console.log(
            '[GAME PRESETS] Schedule adjustments:',
            nextPresetSchedulePlan.adjusted.join(', ') || 'none'
        );
    } else if (canAutoRebuildSchedules()) {
        buildAutoSchedulesFromGameTime(gameTime, gameDate);
    }

    const nextLeagueWeek = getLeagueWeekInfo();

    currentWeekData = {
        weekNumber: nextLeagueWeek.week,
        year: nextLeagueWeek.year,
        releaseDate: null,
        whiteTeam: [],
        darkTeam: []
    };

    manualOverride = true;
    manualOverrideState = `reset-lock:${nowETMinuteKey(etTime)}`;

    requirePlayerCode = true;
    maintenanceMode = false;
    collectorPageEnabled = false;
    clearAnnouncementState();
    refreshDynamicSignupCode();

    // Keep weekly schedule run markers intact so the same scheduled release cannot fire twice.

    // Do not delete tables separately here. saveData() replaces both rosters
    // within a single PostgreSQL transaction; a failed write rolls back both.
    await addAutoPlayers(weeklyAutoAdds, {
        memoryOnly: true
    });

    // A successful reset is the only event allowed to advance the persisted
    // reset target. Manual Friday/Sunday schedules therefore keep the same
    // exact date on screen until the reset really happens.
    if (isManualScheduleMode() && !nextPresetSchedulePlan) {
        const completedResetParts = parseDatetimeLocalToETDate(resetWeekAt);
        if (completedResetParts) {
            // Advance from the occurrence actually completed, not from a
            // recalculated future display target.
            resetWeekAt = etPartsToDatetimeLocal(addMinutesToEtParts(completedResetParts, 7 * 24 * 60));
        } else {
            const nextResetParts = getNextOccurrenceEtParts(resetWeekSchedule.at, etTime);
            resetWeekAt = etPartsToDatetimeLocal(nextResetParts);
        }
    }

    lastExactResetRunAt = resetCheck.occurrenceKey;
    lastExactResetMinuteKey = resetCheck.minuteKey;
    const resetSave = await saveData('weekly-reset', {
        forcePersist: true,
        completedHistory
    });
    if (!resetSave || !resetSave.ok || (pool && (!resetSave.database || !resetSave.database.ok))) {
        // The pre-reset DB snapshot is still available for recovery. Restore the
        // live process state so an unsuccessful reset does not appear successful.
        applySnapshotToMemory(beforeWeeklyReset);
        console.error('[ET SCHEDULER] Weekly reset NOT completed: database persistence failed.', resetSave);
        return false;
    }
    console.log(`[ET SCHEDULER] Weekly reset completed successfully; next stored reset target: ${resetWeekAt || 'auto schedule'}`);
    return true;

    } catch (err) {
        applySnapshotToMemory(beforeWeeklyReset);

        console.error(
            '[ET SCHEDULER] Weekly reset failed; previous state restored:',
            err
        );

        return false;
    }
}

const BACKGROUND_SCHEDULER_ENABLED = String(process.env.BACKGROUND_SCHEDULER_ENABLED || 'true').toLowerCase() === 'true';
const ENABLE_INTERNAL_SCHEDULER_CRON = String(process.env.ENABLE_INTERNAL_SCHEDULER_CRON || 'true').toLowerCase() === 'true';
const WARM_TICK_ENABLED = String(process.env.WARM_TICK_ENABLED || 'false').toLowerCase() === 'true';
const WARM_TICK_MS = Number(process.env.WARM_TICK_MS || 60000);
let schedulerRunning = false;
let lastSchedulerMinuteKey = null;
let lastSchedulerRunAt = null;
let lastSchedulerDurationMs = null;
let lastSchedulerError = '';
let lastCronHeartbeatAt = null;
let lastHealthPingAt = null;
let lastCronUserAgent = '';
let consecutiveDbFailures = 0;

function buildPersistedStateFingerprint(snapshot = null) {
    const payload = snapshot || buildFullDataSnapshot();
    return JSON.stringify({
        remainingSkaterSpots: payload.remainingSkaterSpots,
        skaterCapacity: payload.skaterCapacity,
        players: payload.players,
        waitlist: payload.waitlist,
        cancelledRegistrations: payload.cancelledRegistrations,
        regularSkatersByDay: payload.regularSkatersByDay,
        extraGoalieContacts: payload.extraGoalieContacts,
        persistentAdminRatings: payload.persistentAdminRatings,
        arenaOptions: payload.appSettings?.arenaOptions
            ?? payload.arenaOptions
            ?? [],
        persistentPhoneOverrides: payload.persistentPhoneOverrides,
        customSignupCode: payload.customSignupCode,
        scheduleMode: payload.scheduleMode,
        gameLocation: payload.gameLocation,
        gameTime: payload.gameTime,
        gameDate: payload.gameDate,
        upcomingGamePresetState: payload.upcomingGamePresetState,
        playerSignupCode: payload.playerSignupCode,
        requirePlayerCode: payload.requirePlayerCode,
        manualOverride: payload.manualOverride,
        manualOverrideState: payload.manualOverrideState,
        lastResetWeek: payload.lastResetWeek,
        rosterReleased: payload.rosterReleased,
        resetArmed: payload.resetArmed,
        currentWeekData: payload.currentWeekData,
        signupLockStartAt: payload.signupLockStartAt,
        signupLockEndAt: payload.signupLockEndAt,
        rosterReleaseAt: payload.rosterReleaseAt,
        resetWeekAt: payload.resetWeekAt,
        lastExactResetRunAt: payload.lastExactResetRunAt,
        lastExactRosterReleaseRunAt: payload.lastExactRosterReleaseRunAt,
        lastExactResetMinuteKey: payload.lastExactResetMinuteKey,
        lastExactRosterReleaseMinuteKey: payload.lastExactRosterReleaseMinuteKey,
        signupLockSchedule: payload.signupLockSchedule,
        rosterReleaseSchedule: payload.rosterReleaseSchedule,
        resetWeekSchedule: payload.resetWeekSchedule,
        maintenanceMode: payload.maintenanceMode,
        customTitle: payload.customTitle,
        announcementEnabled: payload.announcementEnabled,
        announcementText: payload.announcementText,
        announcementImages: payload.announcementImages,
        paymentEmail: payload.paymentEmail,
        rosterReleaseAnnouncementText: payload.rosterReleaseAnnouncementText,
        collectorPageEnabled: payload.collectorPageEnabled
    });
}

let lastPersistedStateFingerprint = '';

async function runSchedulerTick() {
    if (portalShuttingDown) return;
    return withPortalStateLock(runSchedulerTickLocked);
}

async function runSchedulerTickLocked() {
    if (portalShuttingDown) return;
    // A staging deployment must not release rosters or reset weeks on startup,
    // incoming health checks, or page requests before Neon data is imported.
    if (String(process.env.PORTAL_SCHEDULER_ACTIVE || 'true').toLowerCase() === 'false') return;
    if (schedulerRunning) return;

    const startedAt = Date.now();
    const etTime = getCurrentETTime();
    const minuteKey = nowETMinuteKey(etTime);
    if (lastSchedulerMinuteKey === minuteKey) return;

    schedulerRunning = true;
    lastSchedulerMinuteKey = minuteKey;

    try {
        const beforeFingerprint = buildPersistedStateFingerprint();
        synchronizeFiveHourRosterRelease();
        checkMaintenanceModeSchedule();
        checkAutoLock();
        await autoReleaseRoster();
        await createDailyPreMidnightSnapshot(etTime);
        await checkWeeklyReset();
        const afterSnapshot = buildFullDataSnapshot();
        const afterFingerprint = buildPersistedStateFingerprint(afterSnapshot);

        if (afterFingerprint !== beforeFingerprint) {
            await saveData('scheduler-tick', { snapshot: afterSnapshot, fingerprint: afterFingerprint });
        }

        lastSchedulerRunAt = new Date().toISOString();
        lastSchedulerDurationMs = Date.now() - startedAt;
        lastSchedulerError = '';
    } catch (err) {
        console.error('Scheduler tick error:', err);
        lastSchedulerRunAt = new Date().toISOString();
        lastSchedulerDurationMs = Date.now() - startedAt;
        lastSchedulerError = err && err.message ? err.message : String(err || 'Unknown scheduler error');
    } finally {
        schedulerRunning = false;
    }
}

// --- DATABASE FUNCTIONS ---

async function initDatabase() {
    if (!pool) {
        loadDataFromFile();
        refreshPersistedStateFingerprint();
        return;
    }
    try {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS settings (
                key VARCHAR(50) PRIMARY KEY,
                value JSONB NOT NULL
            )
        `);
        
        await pool.query(`
            CREATE TABLE IF NOT EXISTS players (
                id BIGINT PRIMARY KEY,
                first_name VARCHAR(100) NOT NULL,
                last_name VARCHAR(100) NOT NULL,
                nickname VARCHAR(100),
                phone VARCHAR(20) NOT NULL,
                payment_method VARCHAR(20),
                paid BOOLEAN DEFAULT false,
                paid_amount NUMERIC(10,2),
                payment_status VARCHAR(20) DEFAULT 'owes',
                pia_date VARCHAR(20),
                rating NUMERIC(4,1) NOT NULL,
                skating_rating NUMERIC(4,1),
                puck_skills_rating NUMERIC(4,1),
                hockey_sense_rating NUMERIC(4,1),
                conditioning_rating NUMERIC(4,1),
                effort_rating NUMERIC(4,1),
                passing_rating NUMERIC(4,1),
                shooting_rating NUMERIC(4,1),
                defensive_rating NUMERIC(4,1),
                speed_burst_rating NUMERIC(4,1),
                position_played VARCHAR(30),
                level_played VARCHAR(30),
                peer_comparison VARCHAR(20),
                confidence_level VARCHAR(20),
                self_rating_raw NUMERIC(4,1),
                derived_rating NUMERIC(4,1),
                admin_rating NUMERIC(4,1),
                admin_adjustment NUMERIC(4,1),
                final_rating NUMERIC(4,1),
                is_goalie BOOLEAN DEFAULT false,
                team VARCHAR(10),
                registered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                rules_agreed BOOLEAN DEFAULT false,
                protected BOOLEAN DEFAULT false,
                admin_only_remove BOOLEAN DEFAULT false,
                regular_goalie BOOLEAN DEFAULT false
            )
        `);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS nickname VARCHAR(100)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS skating_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS puck_skills_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS hockey_sense_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS conditioning_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS effort_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS passing_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS shooting_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS defensive_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS speed_burst_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS position_played VARCHAR(30)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS level_played VARCHAR(30)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS peer_comparison VARCHAR(20)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS confidence_level VARCHAR(20)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS self_rating_raw NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS derived_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS admin_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS admin_adjustment NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS final_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS payment_status VARCHAR(20) DEFAULT 'owes'`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS pia_date VARCHAR(20)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS promoted_from_waitlist BOOLEAN DEFAULT false`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS late_added_after_release BOOLEAN DEFAULT false`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS subbed_in_for_player_id BIGINT`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS subbed_in_for_name VARCHAR(220)`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS subbed_in_at TIMESTAMP`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS protected BOOLEAN DEFAULT false`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS admin_only_remove BOOLEAN DEFAULT false`);
        await pool.query(`ALTER TABLE players ADD COLUMN IF NOT EXISTS regular_goalie BOOLEAN DEFAULT false`);
        
        await pool.query(`
            CREATE TABLE IF NOT EXISTS waitlist (
                id BIGINT PRIMARY KEY,
                first_name VARCHAR(100) NOT NULL,
                last_name VARCHAR(100) NOT NULL,
                nickname VARCHAR(100),
                phone VARCHAR(20) NOT NULL,
                payment_method VARCHAR(20),
                rating NUMERIC(4,1) NOT NULL,
                skating_rating NUMERIC(4,1),
                puck_skills_rating NUMERIC(4,1),
                hockey_sense_rating NUMERIC(4,1),
                conditioning_rating NUMERIC(4,1),
                effort_rating NUMERIC(4,1),
                passing_rating NUMERIC(4,1),
                shooting_rating NUMERIC(4,1),
                defensive_rating NUMERIC(4,1),
                speed_burst_rating NUMERIC(4,1),
                position_played VARCHAR(30),
                level_played VARCHAR(30),
                peer_comparison VARCHAR(20),
                confidence_level VARCHAR(20),
                self_rating_raw NUMERIC(4,1),
                derived_rating NUMERIC(4,1),
                final_rating NUMERIC(4,1),
                is_goalie BOOLEAN DEFAULT false,
                joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        `);
        await pool.query(`ALTER TABLE waitlist ADD COLUMN IF NOT EXISTS nickname VARCHAR(100)`);
        await pool.query(`ALTER TABLE waitlist ADD COLUMN IF NOT EXISTS skating_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE waitlist ADD COLUMN IF NOT EXISTS puck_skills_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE waitlist ADD COLUMN IF NOT EXISTS hockey_sense_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE waitlist ADD COLUMN IF NOT EXISTS conditioning_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE waitlist ADD COLUMN IF NOT EXISTS effort_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE waitlist ADD COLUMN IF NOT EXISTS passing_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE waitlist ADD COLUMN IF NOT EXISTS shooting_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE waitlist ADD COLUMN IF NOT EXISTS defensive_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE waitlist ADD COLUMN IF NOT EXISTS speed_burst_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE waitlist ADD COLUMN IF NOT EXISTS position_played VARCHAR(30)`);
        await pool.query(`ALTER TABLE waitlist ADD COLUMN IF NOT EXISTS level_played VARCHAR(30)`);
        await pool.query(`ALTER TABLE waitlist ADD COLUMN IF NOT EXISTS peer_comparison VARCHAR(20)`);
        await pool.query(`ALTER TABLE waitlist ADD COLUMN IF NOT EXISTS confidence_level VARCHAR(20)`);
        await pool.query(`ALTER TABLE waitlist ADD COLUMN IF NOT EXISTS self_rating_raw NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE waitlist ADD COLUMN IF NOT EXISTS derived_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE waitlist ADD COLUMN IF NOT EXISTS final_rating NUMERIC(4,1)`);
        await pool.query(`ALTER TABLE waitlist ADD COLUMN IF NOT EXISTS bypass_auto_promote BOOLEAN DEFAULT false`);
        await pool.query(`CREATE INDEX IF NOT EXISTS idx_players_phone ON players (phone)`);
        await pool.query(`CREATE INDEX IF NOT EXISTS idx_players_registered_at ON players (registered_at DESC)`);
        await pool.query(`CREATE INDEX IF NOT EXISTS idx_players_team ON players (team)`);
        await pool.query(`CREATE INDEX IF NOT EXISTS idx_waitlist_joined_at ON waitlist (joined_at)`);
        await pool.query(`CREATE INDEX IF NOT EXISTS idx_waitlist_bypass_auto_promote ON waitlist (bypass_auto_promote, joined_at)`);
        
        await pool.query(`
            CREATE TABLE IF NOT EXISTS history (
                id SERIAL PRIMARY KEY,
                week_number INTEGER NOT NULL,
                year INTEGER NOT NULL,
                release_date TIMESTAMP NOT NULL,
                game_location VARCHAR(200),
                game_time VARCHAR(50),
                game_date DATE,
                white_team JSONB,
                dark_team JSONB,
                white_avg NUMERIC(3,1),
                dark_avg NUMERIC(3,1)
            )
        `);

        // Keep only one history row per week/year. If older duplicates already exist,
        // keep the newest row and remove the rest before enforcing the unique index.
        await pool.query(`
            DELETE FROM history h
            USING history newer
            WHERE h.year = newer.year
              AND h.week_number = newer.week_number
              AND (h.release_date < newer.release_date OR (h.release_date = newer.release_date AND h.id < newer.id))
        `);
        await pool.query(`
            CREATE UNIQUE INDEX IF NOT EXISTS idx_history_year_week_unique
            ON history (year, week_number)
        `);
        
        // ============================================
        // ADD THIS NEW TABLE FOR APP SETTINGS
        // ============================================
        await pool.query(`
            CREATE TABLE IF NOT EXISTS app_settings (
                key VARCHAR(50) PRIMARY KEY,
                value TEXT NOT NULL
            )
        `);

        await pool.query(`
            CREATE TABLE IF NOT EXISTS payment_reports (
                id SERIAL PRIMARY KEY,
                report_name VARCHAR(255) NOT NULL,
                report_csv TEXT NOT NULL,
                trigger_source VARCHAR(50) NOT NULL,
                game_location VARCHAR(200),
                game_time VARCHAR(50),
                game_date DATE,
                roster_released BOOLEAN DEFAULT false,
                week_number INTEGER,
                year INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        `);

        await pool.query(`
            CREATE TABLE IF NOT EXISTS data_audit (
                id SERIAL PRIMARY KEY,
                event_type VARCHAR(100) NOT NULL,
                status VARCHAR(30) NOT NULL,
                details JSONB,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        `);

        await pool.query(`
            CREATE TABLE IF NOT EXISTS data_snapshots (
                id SERIAL PRIMARY KEY,
                snapshot_name VARCHAR(255),
                snapshot_json JSONB NOT NULL,
                snapshot_reason VARCHAR(100),
                snapshot_version INTEGER DEFAULT 1,
                players_count INTEGER DEFAULT 0,
                waitlist_count INTEGER DEFAULT 0,
                snapshot_saved_at TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        `);
        await pool.query(`ALTER TABLE data_snapshots ADD COLUMN IF NOT EXISTS snapshot_reason VARCHAR(100)`);
        await pool.query(`ALTER TABLE data_snapshots ADD COLUMN IF NOT EXISTS snapshot_version INTEGER DEFAULT 1`);
        await pool.query(`ALTER TABLE data_snapshots ADD COLUMN IF NOT EXISTS players_count INTEGER DEFAULT 0`);
        await pool.query(`ALTER TABLE data_snapshots ADD COLUMN IF NOT EXISTS waitlist_count INTEGER DEFAULT 0`);
        await pool.query(`ALTER TABLE data_snapshots ADD COLUMN IF NOT EXISTS snapshot_saved_at TIMESTAMP`);
        
        await loadDataFromDB();
        await loadRecentDataAudit();
        await pruneDataAuditIfNeeded(true);
    } catch (err) {
        console.error('Database initialization error:', err);
        // On Pi, never quietly continue with a separate file-based dataset.
        // That would make signup/roster changes look saved while PostgreSQL is down.
        throw err;
    }
}

function parsePersistedSettingValue(value) {
    if (typeof value !== 'string') return value;
    const trimmed = value.trim();
    if (!trimmed) return value;
    try {
        return JSON.parse(trimmed);
    } catch {
        return value;
    }
}

function normalizePersistedGoalieContacts(value, fallback = []) {
    const parsed = parsePersistedSettingValue(value);
    if (!Array.isArray(parsed)) return Array.isArray(fallback) ? fallback : [];
    return parsed.map(normalizeGoalieContact).filter(g => g.firstName && g.lastName);
}

async function loadDataFromDB() {
    if (!pool) return;
    try {
        const settingsRes = await pool.query('SELECT * FROM settings');
        const settings = {};
        settingsRes.rows.forEach(row => {
            settings[row.key] = parsePersistedSettingValue(row.value);
        });
        
        const requiredPortalSettings = applyRequiredPortalSettings({
            timezone: settings.timezone,
            signupCode: settings.playerSignupCode || settings.editableDefaultSignupCode,
            gameLocation: settings.gameLocation,
            gameTime: settings.gameTime
        });
        if (settings.skaterCapacity !== undefined || settings.configuredMaxSkaters !== undefined) skaterCapacity = normalizeSkaterCapacity(settings.skaterCapacity ?? settings.configuredMaxSkaters, MAX_SKATERS);
        if (settings.cancellationCutoffHours !== undefined) {
            cancellationCutoffHours = normalizeCancellationCutoffHours(settings.cancellationCutoffHours, cancellationCutoffHours);
            DEFAULT_NO_SHOW_POLICY_TEXT = buildDefaultNoShowPolicyText();
        }
        if (settings.maxGoalies !== undefined) { const mg = Number(settings.maxGoalies); if (Number.isFinite(mg)) maxGoalies = Math.max(0, Math.floor(mg)); }
        if (settings.remainingSkaterSpots !== undefined || settings.playerSpots !== undefined) remainingSkaterSpots = normalizeSkaterCapacity(settings.remainingSkaterSpots ?? settings.playerSpots, 0);
        gameLocation = String(settings.gameLocation || requiredPortalSettings.gameLocation).trim();
        gameTime = String(settings.gameTime || requiredPortalSettings.gameTime).trim();
        if (settings.gameDate) gameDate = settings.gameDate;
        else gameDate = calculateNextGameDate();
        upcomingGamePresetState = cloneUpcomingGamePresetState(
            settings.upcomingGamePresetState
        );
        playerSignupCode = /^\d{4}$/.test(String(settings.playerSignupCode || '').trim()) ? String(settings.playerSignupCode).trim() : requiredPortalSettings.signupCode;
        if (settings.requirePlayerCode !== undefined) requirePlayerCode = settings.requirePlayerCode;
        if (settings.manualOverride !== undefined) manualOverride = settings.manualOverride;
        if (settings.manualOverrideState !== undefined) manualOverrideState = settings.manualOverrideState;
        if (settings.lastResetWeek) lastResetWeek = settings.lastResetWeek;
        if (settings.rosterReleased !== undefined) rosterReleased = settings.rosterReleased;
        if (settings.resetArmed !== undefined) resetArmed = !!settings.resetArmed;
        if (settings.currentWeekData) currentWeekData = settings.currentWeekData;
        if (settings.cancelledRegistrations) cancelledRegistrations = Array.isArray(settings.cancelledRegistrations) ? settings.cancelledRegistrations : [];
        if (settings.protectedPlayersByDay !== undefined) protectedPlayersByDay = normalizeProtectedPlayersByDayMap(settings.protectedPlayersByDay);
        if (settings.regularGoaliesByDay !== undefined) regularGoaliesByDay = normalizeRegularGoaliesByDayMap(settings.regularGoaliesByDay);
        if (settings.regularSkatersByDay !== undefined) regularSkatersByDay = normalizeRegularSkatersByDayMap(settings.regularSkatersByDay);
        // Safety repair for protected players only. Regular goalies are admin-managed data and may validly be empty.
        if (!autoAddMapHasEntries(protectedPlayersByDay)) protectedPlayersByDay = normalizeProtectedPlayersByDayMap(undefined);
        if (settings.persistentAdminRatings) persistentAdminRatings = normalizePersistentAdminRatings(settings.persistentAdminRatings);
        if (settings.persistentPlayerNicknames) persistentPlayerNicknames = normalizePersistentPlayerNicknames(settings.persistentPlayerNicknames);
        if (settings.persistentPhoneOverrides) persistentPhoneOverrides = normalizePersistentPhoneOverrides(settings.persistentPhoneOverrides);
        if (settings.persistentPiaPayments) persistentPiaPayments = normalizePersistentPiaPayments(settings.persistentPiaPayments);
        if (settings.extraGoalieContacts !== undefined) {
            extraGoalieContacts = normalizePersistedGoalieContacts(settings.extraGoalieContacts, extraGoalieContacts);
        }
        if (settings.customSignupCode !== undefined) customSignupCode = String(settings.customSignupCode || '').trim();
        if (settings.editableDefaultSignupCode !== undefined) editableDefaultSignupCode = /^\d{4}$/.test(String(settings.editableDefaultSignupCode || '').trim()) ? String(settings.editableDefaultSignupCode).trim() : requiredPortalSettings.signupCode;
        if (settings.weeklyDefaultSignupCodes !== undefined) weeklyDefaultSignupCodes = normalizeWeeklyDefaultSignupCodes(settings.weeklyDefaultSignupCodes);
        if (settings.scheduleMode !== undefined) scheduleMode = String(settings.scheduleMode || 'auto').toLowerCase() === 'manual' ? 'manual' : 'auto';
        if (settings.signupLockStartAt !== undefined) signupLockStartAt = settings.signupLockStartAt || '';
        if (settings.signupLockEndAt !== undefined) signupLockEndAt = settings.signupLockEndAt || '';
        if (settings.rosterReleaseAt !== undefined) rosterReleaseAt = settings.rosterReleaseAt || '';
        if (settings.resetWeekAt !== undefined) resetWeekAt = settings.resetWeekAt || '';
        if (settings.lastExactResetRunAt !== undefined) lastExactResetRunAt = settings.lastExactResetRunAt || '';
        if (settings.lastExactRosterReleaseRunAt !== undefined) lastExactRosterReleaseRunAt = settings.lastExactRosterReleaseRunAt || '';
        if (settings.lastExactResetMinuteKey !== undefined) lastExactResetMinuteKey = settings.lastExactResetMinuteKey || '';
        if (settings.lastExactRosterReleaseMinuteKey !== undefined) lastExactRosterReleaseMinuteKey = settings.lastExactRosterReleaseMinuteKey || '';
        if (settings.signupLockSchedule) signupLockSchedule = settings.signupLockSchedule;
        if (settings.rosterReleaseSchedule) rosterReleaseSchedule = settings.rosterReleaseSchedule;
        if (settings.resetWeekSchedule) resetWeekSchedule = settings.resetWeekSchedule;
        if (settings.gameRules !== undefined) GAME_RULES = normalizeGameRules(settings.gameRules);
        if (settings.noShowPolicyText !== undefined) {
            NO_SHOW_POLICY_TEXT = String(settings.noShowPolicyText || DEFAULT_NO_SHOW_POLICY_TEXT).trim() || DEFAULT_NO_SHOW_POLICY_TEXT;
        } else if (settings.gameRules !== undefined) {
            NO_SHOW_POLICY_TEXT = extractNoShowPolicyFromRules(GAME_RULES) || NO_SHOW_POLICY_TEXT;
        }
        syncNoShowPolicyWithRules();
        if (!isManualScheduleMode() && shouldAutoBuildMissingSchedules(settings)) {
            buildAutoSchedulesFromGameTime(gameTime, gameDate);
        }
        refreshDynamicSignupCode();
        
        const playersRes = await pool.query('SELECT * FROM players ORDER BY registered_at');
        players = playersRes.rows.map(p => hydratePlayerRatingProfile({
            id: Number(p.id),
            firstName: p.first_name,
            lastName: p.last_name,
            nickname: p.nickname || '',
            phone: p.phone,
            paymentMethod: p.payment_method,
            paid: !!p.paid,
            paidAmount: p.paid_amount == null ? null : Number(p.paid_amount),
            paymentStatus: normalizePaymentStatus(p.payment_status, { paid: !!p.paid, paidAmount: p.paid_amount == null ? null : Number(p.paid_amount) }),
            piaDate: p.pia_date || '',
            rating: p.rating == null ? null : Number(p.rating),
            skatingRating: p.skating_rating == null ? null : Number(p.skating_rating),
            puckSkillsRating: p.puck_skills_rating == null ? null : Number(p.puck_skills_rating),
            hockeySenseRating: p.hockey_sense_rating == null ? null : Number(p.hockey_sense_rating),
            conditioningRating: p.conditioning_rating == null ? null : Number(p.conditioning_rating),
            effortRating: p.effort_rating == null ? null : Number(p.effort_rating),
            passingRating: p.passing_rating == null ? null : Number(p.passing_rating),
            shootingRating: p.shooting_rating == null ? null : Number(p.shooting_rating),
            defensiveRating: p.defensive_rating == null ? null : Number(p.defensive_rating),
            speedBurstRating: p.speed_burst_rating == null ? null : Number(p.speed_burst_rating),
            levelPlayed: p.level_played,
            positionPlayed: p.position_played,
            peerComparison: p.peer_comparison,
            confidenceLevel: p.confidence_level,
            selfRatingRaw: p.self_rating_raw == null ? null : Number(p.self_rating_raw),
            derivedRating: p.derived_rating == null ? null : Number(p.derived_rating),
            adminRating: p.admin_rating == null ? null : Number(p.admin_rating),
            adminAdjustment: p.admin_adjustment == null ? null : Number(p.admin_adjustment),
            finalRating: p.final_rating == null ? null : Number(p.final_rating),
            isGoalie: !!p.is_goalie,
            team: p.team,
            registeredAt: p.registered_at,
            rulesAgreed: !!p.rules_agreed,
            promotedFromWaitlist: !!p.promoted_from_waitlist,
            lateAddedAfterRelease: !!p.late_added_after_release,
            subbedInForPlayerId: p.subbed_in_for_player_id == null ? null : Number(p.subbed_in_for_player_id),
            subbedInForName: p.subbed_in_for_name || null,
            subbedInAt: p.subbed_in_at || null,
            protected: !!p.protected,
            adminOnlyRemove: !!p.admin_only_remove,
            regularGoalie: !!p.regular_goalie
        })).map(applyProtectedPlayerFlags);
        
        // FIX: Recalculate remainingSkaterSpots based on actual player count
        const nonGoalieCount = players.filter(p => !p.isGoalie).length;
        remainingSkaterSpots = Math.max(0, skaterCapacity - nonGoalieCount);
                
        const waitlistRes = await pool.query('SELECT * FROM waitlist ORDER BY joined_at');
        waitlist = waitlistRes.rows.map(p => hydratePlayerRatingProfile({
            id: Number(p.id),
            firstName: p.first_name,
            lastName: p.last_name,
            nickname: p.nickname || '',
            phone: p.phone,
            paymentMethod: p.payment_method,
            rating: p.rating == null ? null : Number(p.rating),
            skatingRating: p.skating_rating == null ? null : Number(p.skating_rating),
            puckSkillsRating: p.puck_skills_rating == null ? null : Number(p.puck_skills_rating),
            hockeySenseRating: p.hockey_sense_rating == null ? null : Number(p.hockey_sense_rating),
            conditioningRating: p.conditioning_rating == null ? null : Number(p.conditioning_rating),
            effortRating: p.effort_rating == null ? null : Number(p.effort_rating),
            passingRating: p.passing_rating == null ? null : Number(p.passing_rating),
            shootingRating: p.shooting_rating == null ? null : Number(p.shooting_rating),
            defensiveRating: p.defensive_rating == null ? null : Number(p.defensive_rating),
            speedBurstRating: p.speed_burst_rating == null ? null : Number(p.speed_burst_rating),
            levelPlayed: p.level_played,
            positionPlayed: p.position_played,
            peerComparison: p.peer_comparison,
            confidenceLevel: p.confidence_level,
            selfRatingRaw: p.self_rating_raw == null ? null : Number(p.self_rating_raw),
            derivedRating: p.derived_rating == null ? null : Number(p.derived_rating),
            finalRating: p.final_rating == null ? null : Number(p.final_rating),
            isGoalie: !!p.is_goalie,
            bypassAutoPromote: !!p.bypass_auto_promote,
            joinedAt: p.joined_at
        }));
        
        // ============================================
        // ADD THIS: Load app settings
        // ============================================
        const appSettingsRes = await pool.query('SELECT * FROM app_settings');
        const appSettings = {};
        appSettingsRes.rows.forEach(row => {
            appSettings[row.key] = row.value;
        });
        
        if (appSettings.maxGoalies !== undefined) { const mg = Number(appSettings.maxGoalies); if (Number.isFinite(mg)) maxGoalies = Math.max(0, Math.floor(mg)); }
        if (appSettings.editableDefaultSignupCode !== undefined) editableDefaultSignupCode = /^\d{4}$/.test(String(appSettings.editableDefaultSignupCode || '').trim()) ? String(appSettings.editableDefaultSignupCode).trim() : editableDefaultSignupCode;
        if (appSettings.maintenanceMode) maintenanceMode = appSettings.maintenanceMode === 'true';
        if (appSettings.customTitle) customTitle = appSettings.customTitle;
        if (appSettings.selectedDayTime) gameTime = appSettings.selectedDayTime;
        if (appSettings.cancellationCutoffHours !== undefined) {
            cancellationCutoffHours = normalizeCancellationCutoffHours(appSettings.cancellationCutoffHours, cancellationCutoffHours);
            DEFAULT_NO_SHOW_POLICY_TEXT = buildDefaultNoShowPolicyText();
        }
        if (appSettings.selectedArena) gameLocation = appSettings.selectedArena;
        if (appSettings.announcementEnabled !== undefined) announcementEnabled = appSettings.announcementEnabled === 'true';
        if (appSettings.announcementText !== undefined) announcementText = appSettings.announcementText || '';
        if (appSettings.paymentEmail !== undefined) paymentEmail = String(appSettings.paymentEmail || '').trim() || paymentEmail;
        if (appSettings.gameRules !== undefined) GAME_RULES = normalizeGameRules(parsePersistedSettingValue(appSettings.gameRules));
        if (appSettings.noShowPolicyText !== undefined) {
            NO_SHOW_POLICY_TEXT = String(appSettings.noShowPolicyText || DEFAULT_NO_SHOW_POLICY_TEXT).trim() || DEFAULT_NO_SHOW_POLICY_TEXT;
        } else if (appSettings.gameRules !== undefined) {
            NO_SHOW_POLICY_TEXT = extractNoShowPolicyFromRules(GAME_RULES) || NO_SHOW_POLICY_TEXT;
        }
        syncNoShowPolicyWithRules();
        if (appSettings.rosterReleaseAnnouncementText !== undefined) rosterReleaseAnnouncementText = String(appSettings.rosterReleaseAnnouncementText || '').trim() || buildRosterReleasePaymentAnnouncement();
        if (appSettings.collectorPageEnabled !== undefined) collectorPageEnabled = appSettings.collectorPageEnabled !== 'false';
        if (appSettings.announcementImages !== undefined) {
            try {
                announcementImages = JSON.parse(appSettings.announcementImages || '[]');
                if (!Array.isArray(announcementImages)) announcementImages = [];
            } catch {
                announcementImages = [];
            }
        }
        if (settings.regularSkatersByDay !== undefined) {
            regularSkatersByDay = normalizeRegularSkatersByDayMap(settings.regularSkatersByDay);
        } else if (appSettings.regularSkatersByDay !== undefined) {
            try {
                regularSkatersByDay = normalizeRegularSkatersByDayMap(JSON.parse(appSettings.regularSkatersByDay || '{}'));
            } catch {
                regularSkatersByDay = normalizeRegularSkatersByDayMap({});
            }
        }
        if (!rosterReleased) collectorPageEnabled = false; // weekly reset/default guard
        if (appSettings.persistentAdminRatings !== undefined) {
            try {
                persistentAdminRatings = normalizePersistentAdminRatings(JSON.parse(appSettings.persistentAdminRatings || '{}'));
            } catch {
                persistentAdminRatings = normalizePersistentAdminRatings(persistentAdminRatings);
            }
        }
        if (appSettings.persistentPlayerNicknames !== undefined) {
            try {
                persistentPlayerNicknames = normalizePersistentPlayerNicknames(JSON.parse(appSettings.persistentPlayerNicknames || '{}'));
            } catch {
                persistentPlayerNicknames = normalizePersistentPlayerNicknames(persistentPlayerNicknames);
            }
        }
        if (appSettings.persistentPhoneOverrides !== undefined) {
            try {
                persistentPhoneOverrides = normalizePersistentPhoneOverrides(JSON.parse(appSettings.persistentPhoneOverrides || '{}'));
            } catch (_) {
                persistentPhoneOverrides = normalizePersistentPhoneOverrides(persistentPhoneOverrides);
            }
        }
        if (appSettings.persistentPiaPayments !== undefined) {
            try {
                persistentPiaPayments = normalizePersistentPiaPayments(JSON.parse(appSettings.persistentPiaPayments || '{}'));
            } catch {
                persistentPiaPayments = normalizePersistentPiaPayments(persistentPiaPayments);
            }
        }
        if (appSettings.arenaOptions !== undefined) {
            try {
                arenaOptions = normalizeArenaOptions(JSON.parse(appSettings.arenaOptions || '[]'));
            } catch (err) {
                arenaOptions = normalizeArenaOptions(appSettings.arenaOptions);
            }
        }

        if (appSettings.extraGoalieContacts !== undefined) {
            const appExtraGoalies = normalizePersistedGoalieContacts(appSettings.extraGoalieContacts, null);
            // Prefer a non-empty app_settings list, but do not let a stale blank app_settings row wipe
            // the older settings.extraGoalieContacts list during deploy/startup.
            if (appExtraGoalies.length || !Array.isArray(extraGoalieContacts) || !extraGoalieContacts.length) {
                extraGoalieContacts = appExtraGoalies;
            }
        }

        if (!STRICT_DATABASE_MODE) {
            await reconcileFromFileBackup();
        }
        
    } catch (err) {
        console.error('Error loading from DB:', err);
        throw err;
    }
}

async function saveSetting(key, value) {
    if (!pool) return;
    try {
        await pool.query(
            'INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = $2',
            [key, JSON.stringify(value)]
        );
    } catch (err) {
        console.error('Error saving setting:', err);
    }
}

const DATA_FILE = process.env.PORTAL_DATA_FILE || './data.json';
const SETTINGS_BACKUP_FILE = process.env.PORTAL_SETTINGS_BACKUP_FILE || './app-settings.backup.json';
const SNAPSHOT_DIR = process.env.PORTAL_SNAPSHOT_DIR || './data-backups';
const SNAPSHOT_RETENTION = Number(process.env.LOCAL_SNAPSHOT_RETENTION || 100);
const DB_SNAPSHOT_RETENTION = Number(process.env.DB_SNAPSHOT_RETENTION || 365);
const DB_SNAPSHOT_FORCE_ON_EVERY_SAVE = String(process.env.DB_SNAPSHOT_FORCE_ON_EVERY_SAVE || 'false').toLowerCase() === 'true';
const REQUEST_SNAPSHOT_ENABLED = String(process.env.REQUEST_SNAPSHOT_ENABLED || 'false').toLowerCase() === 'true';
const REQUEST_SNAPSHOT_MIN_INTERVAL_MS = Number(process.env.REQUEST_SNAPSHOT_MIN_INTERVAL_MS || 60000);
const REQUEST_SELF_HEAL_ENABLED = String(process.env.REQUEST_SELF_HEAL_ENABLED || 'false').toLowerCase() === 'true';
const REQUEST_SELF_HEAL_MIN_INTERVAL_MS = Number(process.env.REQUEST_SELF_HEAL_MIN_INTERVAL_MS || 300000);
const DATA_AUDIT_RECENT_LIMIT = Number(process.env.DATA_AUDIT_RECENT_LIMIT || 25);
const DATA_AUDIT_RETENTION_DAYS = Number(process.env.DATA_AUDIT_RETENTION_DAYS || 14);
const DATA_AUDIT_MAX_ROWS = Number(process.env.DATA_AUDIT_MAX_ROWS || 5000);
const DATA_AUDIT_PRUNE_INTERVAL_MS = Number(process.env.DATA_AUDIT_PRUNE_INTERVAL_MS || 21600000);
let lastRequestSnapshotAt = 0;
let lastRequestSelfHealAt = 0;
let lastAuditPruneAt = 0;
let latestLocalSnapshotMeta = { exists: false, savedAt: null, file: null, players: 0, waitlist: 0, source: 'memory' };
let saveQueue = Promise.resolve();
let recentDataAudit = [];

// All meaningful, changed portal saves receive a durable Neon snapshot.
// Routine startup/shutdown maintenance is excluded to avoid backup churn.
const DURABLE_SNAPSHOT_REASONS = new Set([
    'player-signup', 'player-cancel', 'manual-create-snapshot',
    'daily-pre-midnight', 'pre-restore-safety'
]);
const NON_MUTATION_SNAPSHOT_PREFIXES = [
    'startup-', 'shutdown-', 'self-heal-', 'reconcile-best-local-snapshot'
];
function shouldCreateDurableSnapshot(reason = '') {
    const normalized = String(reason || 'saveData').trim().toLowerCase();
    if (DB_SNAPSHOT_FORCE_ON_EVERY_SAVE) return true;
    if (NON_MUTATION_SNAPSHOT_PREFIXES.some(prefix => normalized.startsWith(prefix))) return false;
    // Daily and manual restore points are always durable; all other actual
    // state mutations are captured after the fingerprint check in saveData.
    return true;
}
function mustPersistWithoutStateChange(reason = '') {
    const normalized = String(reason || '').trim().toLowerCase();
    return normalized === 'manual-create-snapshot' ||
        normalized.startsWith('daily-pre-midnight') ||
        normalized.startsWith('pre-') ||
        normalized.includes('pre-mutation');
}


function ensureDirSync(dirPath) {
    try {
        fs.mkdirSync(dirPath, { recursive: true });
    } catch (err) {
        console.error('Error ensuring directory exists:', dirPath, err.message);
    }
}

function atomicWriteTextFile(filePath, text) {
    const dir = path.dirname(filePath);
    ensureDirSync(dir);
    const tempPath = `${filePath}.tmp-${process.pid}-${Date.now()}`;
    fs.writeFileSync(tempPath, text);
    fs.renameSync(tempPath, filePath);
}

function safeIsoStamp(date = new Date()) {
    return new Date(date).toISOString().replace(/[:.]/g, '-');
}


function sanitizeFileSegment(value, fallback = 'backup') {
    const cleaned = String(value == null ? '' : value)
        .trim()
        .replace(/[^a-z0-9_-]+/gi, '-')
        .replace(/-+/g, '-')
        .replace(/^-|-$/g, '');
    return cleaned || fallback;
}

function getEtDateParts(date = new Date()) {
    const source = date instanceof Date ? date : new Date(date);
    const etString = source.toLocaleString('en-US', {
        timeZone: PORTAL_DEFAULTS.timezone,
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false
    });

    const [datePart, timePart] = etString.split(', ');
    const [monthRaw, dayRaw, yearRaw] = datePart.split('/');
    const [hourRaw, minuteRaw, secondRaw] = timePart.split(':');

    const year = Number(yearRaw);
    const month = String(monthRaw).padStart(2, '0');
    const day = String(dayRaw).padStart(2, '0');
    let hour24 = Number(hourRaw);
    const minute = String(minuteRaw).padStart(2, '0');
    const second = String(secondRaw).padStart(2, '0');
    const ampm = hour24 >= 12 ? 'PM' : 'AM';
    let hour12 = hour24 % 12;
    if (hour12 === 0) hour12 = 12;

    const dayNames = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
    const etDate = new Date(year, Number(month) - 1, Number(day), hour24, Number(minute), Number(second));
    const dayName = dayNames[etDate.getDay()];

    return {
        year,
        yy: String(year).slice(-2),
        month,
        day,
        mmddyy: `${month}${day}${String(year).slice(-2)}`,
        hour24,
        hour12: String(hour12),
        minute,
        second,
        ampm,
        dayName
    };
}

function getFormattedBackupBaseName(date = new Date(), options = {}) {
    const includeSeconds = !!options.includeSeconds;
    const parts = getEtDateParts(date);
    const configuredDay = getGameDayName();
    const timeCore = `${parts.hour12}${parts.minute}${parts.ampm}`;
    const timeValue = includeSeconds ? `${timeCore}${parts.second}` : timeCore;
    return `${configuredDay}-${parts.mmddyy}-${timeValue}`;
}

function buildBackupFileName(options = {}) {
    const {
        date = new Date(),
        reason = '',
        ext = 'json',
        includeSeconds = false
    } = options || {};
    const base = getFormattedBackupBaseName(date, { includeSeconds });
    const suffix = reason ? `-${sanitizeFileSegment(reason, 'backup')}` : '';
    const safeExt = String(ext || 'json').replace(/^\./, '') || 'json';
    return `${base}${suffix}.${safeExt}`;
}


function getGameDayBackupDownloadName(ext = 'json') {
    const safeExt = String(ext || 'json').replace(/^\./, '') || 'json';
    return `${getFormattedBackupBaseName(new Date())}.${safeExt}`;
}

function isSnapshotBackupFilename(name = '') {
    const value = String(name || '');
    return /^snapshot-.*\.json$/i.test(value) || /^(Sunday|Monday|Tuesday|Wednesday|Thursday|Friday|Saturday)-\d{6}-\d{3,8}(AM|PM)(-[a-z0-9_-]+)?\.json$/i.test(value);
}


function updateLatestSnapshotMeta(snapshot, filePath, source = 'memory') {
    latestLocalSnapshotMeta = {
        exists: true,
        savedAt: snapshot?.savedAt || new Date().toISOString(),
        file: filePath,
        players: Array.isArray(snapshot?.players) ? snapshot.players.length : 0,
        waitlist: Array.isArray(snapshot?.waitlist) ? snapshot.waitlist.length : 0,
        source,
        sourceType: source === 'database' ? 'database' : 'local'
    };
}

function getSnapshotCounts(snapshot) {
    return {
        players: Array.isArray(snapshot?.players) ? snapshot.players.length : 0,
        waitlist: Array.isArray(snapshot?.waitlist) ? snapshot.waitlist.length : 0
    };
}

function buildSnapshotMetadata(snapshot, reason = 'saveData') {
    const counts = getSnapshotCounts(snapshot);
    return {
        version: 2,
        reason: String(reason || 'saveData'),
        playersCount: counts.players,
        waitlistCount: counts.waitlist,
        rosterReleased: !!snapshot?.rosterReleased,
        gameDate: snapshot?.gameDate || null,
        gameTime: snapshot?.gameTime || null,
        gameLocation: snapshot?.gameLocation || null,
        savedAt: snapshot?.savedAt || new Date().toISOString()
    };
}

async function pruneDatabaseSnapshotsIfNeeded(clientOrPool = pool) {
    if (!clientOrPool || DB_SNAPSHOT_RETENTION <= 0) return;
    await clientOrPool.query(
        `DELETE FROM data_snapshots
         WHERE id IN (
             SELECT id FROM data_snapshots
             ORDER BY id DESC
             OFFSET $1
         )`,
        [DB_SNAPSHOT_RETENTION]
    );
}

async function insertDatabaseSnapshot(snapshot, reason = 'saveData', clientOrPool = pool) {
    if (!clientOrPool || !shouldCreateDurableSnapshot(reason)) {
        return { ok: !pool, skipped: true, reason: 'db-snapshot-disabled' };
    }

    const metadata = buildSnapshotMetadata(snapshot, reason);
    // Avoid filling Neon with identical restore points. A pre-mutation snapshot
    // is still retained whenever the last durable snapshot represents different data.
    // Explicit manual, daily and reset/restore safety checkpoints are exempt.
    const reasonKey = String(reason || '').toLowerCase();
    const mandatoryCheckpoint = reasonKey === 'manual-create-snapshot' ||
        reasonKey.startsWith('daily-pre-midnight') ||
        reasonKey.includes('weekly-reset') ||
        reasonKey.includes('restore');
    if (!mandatoryCheckpoint) {
        const latest = await clientOrPool.query(
            'SELECT snapshot_json FROM data_snapshots ORDER BY id DESC LIMIT 1'
        );
        if (latest.rows.length) {
            const previous = latest.rows[0].snapshot_json;
            if (buildPersistedStateFingerprint(previous) === buildPersistedStateFingerprint(snapshot)) {
                return { ok: true, skipped: true, reason: 'identical-to-latest-snapshot' };
            }
        }
    }
    const result = await clientOrPool.query(
        `INSERT INTO data_snapshots (
            snapshot_name,
            snapshot_json,
            snapshot_reason,
            snapshot_version,
            players_count,
            waitlist_count,
            snapshot_saved_at
        ) VALUES ($1, $2::jsonb, $3, $4, $5, $6, $7)
        RETURNING id, created_at`,
        [
            buildBackupFileName({ date: new Date(metadata.savedAt || new Date()), reason: metadata.reason || 'snapshot', ext: 'json', includeSeconds: true }).replace(/\.json$/i, ''),
            JSON.stringify(snapshot),
            metadata.reason,
            metadata.version,
            metadata.playersCount,
            metadata.waitlistCount,
            metadata.savedAt
        ]
    );
    await pruneDatabaseSnapshotsIfNeeded(clientOrPool);
    const row = result.rows && result.rows[0] ? result.rows[0] : {};
    return { ok: true, id: row.id || null, createdAt: row.created_at || null, metadata };
}

// Daily durable Quick Restore checkpoint, Eastern time, once per calendar day.
// The scheduler retries on subsequent ticks between 11:55 PM and midnight if Neon fails.
async function createDailyPreMidnightSnapshot(etTime = getCurrentETTime()) {
    if (!pool) return; // Never treat Render's ephemeral filesystem as a durable daily backup.
    const hour = etTime.getHours();
    const minute = etTime.getMinutes();
    if (hour !== 23 || minute < 55) return;

    const day = getETDateString(etTime);
    const reason = `daily-pre-midnight:${day}`;
    // Database uniqueness across restarts, and advisory lock across multiple instances.
    const client = await pool.connect();
    let locked = false;
    try {
        const lock = await client.query('SELECT pg_try_advisory_lock($1, $2) AS locked', [20261023, 2355]);
        locked = !!lock.rows[0]?.locked;
        if (!locked) return;
        const existing = await client.query('SELECT id FROM data_snapshots WHERE snapshot_reason = $1 LIMIT 1', [reason]);
        if (existing.rowCount) return;
        const snapshot = buildFullDataSnapshot();
        const result = await insertDatabaseSnapshot(snapshot, reason, client);
        if (!result.ok) throw new Error('Daily database snapshot was not saved');
        console.log(`[DAILY SNAPSHOT] ${day} saved to Neon snapshot ID ${result.id}`);
    } finally {
        if (locked) await client.query('SELECT pg_advisory_unlock($1, $2)', [20261023, 2355]).catch(err => console.error('Snapshot unlock failed:', err));
        client.release();
    }
}

async function getLatestDatabaseSnapshot() {
    if (!pool) return null;
    try {
        const result = await pool.query(
            `SELECT id, snapshot_name, snapshot_json, snapshot_reason, snapshot_saved_at, created_at, players_count, waitlist_count
             FROM data_snapshots
             ORDER BY COALESCE(snapshot_saved_at, created_at) DESC, id DESC
             LIMIT 1`
        );
        const row = result.rows && result.rows[0];
        if (!row) return null;
        const data = row.snapshot_json && typeof row.snapshot_json === 'object' ? row.snapshot_json : null;
        if (!data) return null;
        updateLatestSnapshotMeta(data, `db:data_snapshots:${row.id}`, 'database');
        return {
            file: `db:data_snapshots:${row.id}`,
            data,
            savedAtMs: Date.parse(row.snapshot_saved_at || row.created_at || data.savedAt || '') || Date.now(),
            score: ((Number(row.players_count) || 0) * 1000000) + ((Number(row.waitlist_count) || 0) * 1000) + (Date.parse(row.snapshot_saved_at || row.created_at || data.savedAt || '') || 0),
            source: 'database',
            snapshotId: row.id,
            snapshotSavedAt: data.savedAt || row.snapshot_saved_at || row.created_at || null,
            snapshotReason: row.snapshot_reason || null
        };
    } catch (err) {
        console.error('Error loading latest database snapshot:', err.message);
        return null;
    }
}

async function getBestAvailableSnapshot() {
    const dbSnapshot = await getLatestDatabaseSnapshot();
    if (dbSnapshot && dbSnapshot.data) return dbSnapshot;
    const localSnapshot = getBestLocalSnapshot();
    if (localSnapshot && localSnapshot.data) {
        return { ...localSnapshot, source: 'local', snapshotSavedAt: localSnapshot.data?.savedAt || null, snapshotReason: 'local-file' };
    }
    return null;
}

function buildSnapshotFingerprint(snapshotRecord = {}) {
    try {
        const raw = [
            snapshotRecord.source || '',
            snapshotRecord.file || '',
            snapshotRecord.snapshotId || '',
            snapshotRecord.snapshotSavedAt || '',
            snapshotRecord.snapshotReason || '',
            Array.isArray(snapshotRecord.data?.players) ? snapshotRecord.data.players.length : 0,
            Array.isArray(snapshotRecord.data?.waitlist) ? snapshotRecord.data.waitlist.length : 0
        ].join('|');
        return crypto.createHash('sha256').update(raw).digest('hex').slice(0, 16);
    } catch (err) {
        return '';
    }
}

function buildSnapshotListItem(record = {}) {
    const data = record.data && typeof record.data === 'object' ? record.data : {};
    const summary = data.summary && typeof data.summary === 'object' ? data.summary : {};
    const appSettings = data.appSettings && typeof data.appSettings === 'object' ? data.appSettings : {};
    const playersCount = Array.isArray(data.players) ? data.players.filter(item => item && typeof item === 'object').length : Number(record.playersCount || 0);
    const waitlistCount = Array.isArray(data.waitlist) ? data.waitlist.filter(item => item && typeof item === 'object').length : Number(record.waitlistCount || 0);
    return {
        snapshotKey: record.snapshotId != null ? `db:${record.snapshotId}` : `file:${record.file || ''}`,
        snapshotId: record.snapshotId != null ? String(record.snapshotId) : null,
        source: record.source || 'local',
        file: record.file || null,
        fingerprint: buildSnapshotFingerprint(record),
        savedAt: record.snapshotSavedAt || data.savedAt || null,
        reason: record.snapshotReason || data.snapshotReason || null,
        players: playersCount,
        waitlist: waitlistCount,
        rosterReleased: typeof summary.rosterReleased === 'boolean' ? summary.rosterReleased : null,
        gameLocation: typeof summary.gameLocation === 'string' ? summary.gameLocation : (typeof appSettings.selectedArena === 'string' ? appSettings.selectedArena : null),
        gameTime: typeof summary.gameTime === 'string' ? summary.gameTime : (typeof appSettings.selectedDayTime === 'string' ? appSettings.selectedDayTime : null),
        gameDate: typeof summary.gameDate === 'string' ? summary.gameDate : null,
        version: Number(data.snapshotVersion || 2),
        data
    };
}

async function listAvailableSnapshots(limit = 100) {
    const snapshots = [];
    if (pool) {
        try {
            const result = await pool.query(
                `SELECT id, snapshot_name, snapshot_json, snapshot_reason, snapshot_saved_at, created_at, players_count, waitlist_count
                 FROM data_snapshots
                 ORDER BY COALESCE(snapshot_saved_at, created_at) DESC, id DESC
                 LIMIT $1`,
                [Math.max(1, Math.min(Number(limit) || 100, 300))]
            );
            for (const row of result.rows || []) {
                const data = row.snapshot_json && typeof row.snapshot_json === 'object' ? row.snapshot_json : null;
                if (!data) continue;
                snapshots.push(buildSnapshotListItem({
                    source: 'database',
                    snapshotId: row.id,
                    file: `db:data_snapshots:${row.id}`,
                    snapshotSavedAt: data.savedAt || row.snapshot_saved_at || row.created_at || null,
                    snapshotReason: row.snapshot_reason || null,
                    playersCount: row.players_count,
                    waitlistCount: row.waitlist_count,
                    data
                }));
            }
        } catch (err) {
            console.error('Error listing database snapshots:', err.message);
        }
    }

    try {
        const localFiles = [];
        if (fs.existsSync(SNAPSHOT_DIR)) {
            for (const name of fs.readdirSync(SNAPSHOT_DIR)) {
                if (!isSnapshotBackupFilename(name)) continue;
                localFiles.push(path.join(SNAPSHOT_DIR, name));
            }
        }
        for (const full of localFiles) {
            const data = readJsonFileSafe(full);
            if (!data || typeof data !== 'object') continue;
            const stat = fs.existsSync(full) ? fs.statSync(full) : null;
            snapshots.push(buildSnapshotListItem({
                source: 'local',
                file: full,
                snapshotSavedAt: data.savedAt || (stat ? stat.mtime.toISOString() : null),
                snapshotReason: data.snapshotReason || 'local-file',
                data
            }));
        }
    } catch (err) {
        console.error('Error listing local snapshots:', err.message);
    }

    const seen = new Set();
    const deduped = [];
    for (const item of snapshots) {
        const key = `${item.source}|${item.snapshotId || ''}|${item.file || ''}|${item.savedAt || ''}|${item.fingerprint || ''}`;
        if (seen.has(key)) continue;
        seen.add(key);
        deduped.push(item);
    }

    deduped.sort((a, b) => {
        const aTime = Date.parse(a.savedAt || '') || 0;
        const bTime = Date.parse(b.savedAt || '') || 0;
        if (bTime !== aTime) return bTime - aTime;
        return String(b.snapshotKey || '').localeCompare(String(a.snapshotKey || ''));
    });

    return deduped.slice(0, Math.max(1, Math.min(Number(limit) || 100, 300)));
}

async function getSnapshotByLookup(snapshotKey, fingerprint = '') {
    const list = await listAvailableSnapshots(300);
    const match = list.find(item => String(item.snapshotKey) === String(snapshotKey));
    if (!match) return null;
    if (fingerprint && String(match.fingerprint) !== String(fingerprint)) {
        return { stale: true, latest: match };
    }
    return match;
}

function buildSnapshotPreviewPayload(item) {
    if (!item || !item.data) return null;
    const previewPlayers = Array.isArray(item.data.players) ? item.data.players.filter(obj => obj && typeof obj === 'object') : [];
    const previewWaitlist = Array.isArray(item.data.waitlist) ? item.data.waitlist.filter(obj => obj && typeof obj === 'object') : [];
    return {
        success: true,
        snapshotKey: item.snapshotKey,
        snapshotId: item.snapshotId,
        fingerprint: item.fingerprint,
        snapshotFile: item.file,
        snapshotSource: item.source || 'local',
        snapshotSavedAt: item.savedAt || null,
        snapshotReason: item.reason || null,
        snapshotPlayers: previewPlayers.length,
        snapshotWaitlist: previewWaitlist.length,
        livePlayers: Array.isArray(players) ? players.length : 0,
        liveWaitlist: Array.isArray(waitlist) ? waitlist.length : 0,
        rosterReleasedInSnapshot: item.rosterReleased,
        gameLocation: item.gameLocation || null,
        gameTime: item.gameTime || null,
        gameDate: item.gameDate || null,
        version: item.version || 2
    };
}


async function createManualSnapshot(reason = 'manual-create-snapshot', req = null, extras = {}) {
    const snapshot = buildFullDataSnapshot();
    const normalizedReason = String(reason || 'manual-create-snapshot').trim() || 'manual-create-snapshot';
    let database = { ok: !pool, skipped: !pool, reason: 'no-database' };
    if (pool && shouldCreateDurableSnapshot(normalizedReason)) {
        database = await insertDatabaseSnapshot(snapshot, normalizedReason, pool);
    }
    const localSnapshot = persistDataToFile(normalizedReason, snapshot);
    try {
        if (req && typeof addAdminAuditEntry === 'function') {
            addAdminAuditEntry(normalizedReason, req, {
                snapshotSavedAt: snapshot.savedAt,
                databaseSnapshot: database,
                localSnapshot,
                ...extras
            });
        }
        if (typeof appendDataAudit === 'function') {
            await appendDataAudit(normalizedReason, 'success', {
                snapshotSavedAt: snapshot.savedAt,
                databaseSnapshot: database,
                localSnapshot,
                ...extras
            });
        }
    } catch (auditErr) {
        console.error('Error auditing manual snapshot creation:', auditErr.message);
    }
    return {
        success: true,
        snapshotSavedAt: snapshot.savedAt,
        databaseSnapshot: database,
        localSnapshot
    };
}

function applySnapshotToMemory(snapshot) {
    if (!snapshot || typeof snapshot !== 'object') return;
    upcomingGamePresetState = cloneUpcomingGamePresetState(snapshot.upcomingGamePresetState);

    const snapshotCapacity = snapshot.skaterCapacity ?? snapshot.configuredMaxSkaters ?? snapshot.maxSkaters;
    skaterCapacity = normalizeSkaterCapacity(snapshotCapacity, MAX_SKATERS);
    if (snapshot.maxGoalies !== undefined || snapshot.appSettings?.maxGoalies !== undefined || snapshot.summary?.maxGoalies !== undefined) { const mg = Number(snapshot.maxGoalies ?? snapshot.appSettings?.maxGoalies ?? snapshot.summary?.maxGoalies); if (Number.isFinite(mg)) maxGoalies = Math.max(0, Math.floor(mg)); }
    // Migration fix: restore persistent maps before applying player flags.
    protectedPlayersByDay = normalizeProtectedPlayersByDayMap(snapshot.protectedPlayersByDay || {});
    regularGoaliesByDay = normalizeRegularGoaliesByDayMap(snapshot.regularGoaliesByDay || snapshot.appSettings?.regularGoaliesByDay || {});
    persistentAdminRatings = normalizePersistentAdminRatings(snapshot.persistentAdminRatings || {});
    persistentPlayerNicknames = normalizePersistentPlayerNicknames(snapshot.persistentPlayerNicknames || {});
    persistentPhoneOverrides = normalizePersistentPhoneOverrides(snapshot.persistentPhoneOverrides || {});
    persistentPiaPayments = normalizePersistentPiaPayments(snapshot.persistentPiaPayments || {});
    players = Array.isArray(snapshot.players) ? snapshot.players.map(hydratePlayerRatingProfile).map(applyProtectedPlayerFlags) : [];
    waitlist = Array.isArray(snapshot.waitlist) ? snapshot.waitlist.map(hydratePlayerRatingProfile) : [];
    const snapshotRemainingSpots = snapshot.remainingSkaterSpots ?? snapshot.playerSpots;
    remainingSkaterSpots = snapshotRemainingSpots !== undefined && snapshotRemainingSpots !== null
        ? normalizeSkaterCapacity(snapshotRemainingSpots, 0)
        : Math.max(0, skaterCapacity - players.filter(p => !(p && p.isGoalie)).length);
    gameLocation = snapshot.gameLocation ?? snapshot.appSettings?.selectedArena ?? gameLocation;
    const restoredArenaOptions =
        snapshot.appSettings?.arenaOptions
        ?? snapshot.arenaOptions;

    if (Array.isArray(restoredArenaOptions)) {
        arenaOptions = normalizeArenaOptions(
            restoredArenaOptions
        );
    }
    gameTime = snapshot.gameTime ?? snapshot.appSettings?.selectedDayTime ?? gameTime;
    gameDate = snapshot.gameDate ?? calculateNextGameDate();
    playerSignupCode = snapshot.playerSignupCode ?? playerSignupCode;
    requirePlayerCode = snapshot.requirePlayerCode ?? requirePlayerCode;
    manualOverride = snapshot.manualOverride ?? manualOverride;
    if (Object.prototype.hasOwnProperty.call(
        snapshot, 'manualOverrideState'
    )) {
        manualOverrideState = snapshot.manualOverrideState;
    }
    lastResetWeek = snapshot.lastResetWeek ?? lastResetWeek;
    rosterReleased = snapshot.rosterReleased ?? rosterReleased;
    resetArmed = snapshot.resetArmed ?? resetArmed;
    if (!rosterReleased) collectorPageEnabled = false; // payment page must stay OFF when roster is not released
    signupLockStartAt = snapshot.signupLockStartAt ?? signupLockStartAt;
    signupLockEndAt = snapshot.signupLockEndAt ?? signupLockEndAt;
    rosterReleaseAt = snapshot.rosterReleaseAt ?? rosterReleaseAt;
    resetWeekAt = snapshot.resetWeekAt ?? resetWeekAt;
    lastExactResetRunAt = snapshot.lastExactResetRunAt ?? lastExactResetRunAt;
    lastExactRosterReleaseRunAt = snapshot.lastExactRosterReleaseRunAt ?? lastExactRosterReleaseRunAt;
    lastExactResetMinuteKey = snapshot.lastExactResetMinuteKey ?? lastExactResetMinuteKey;
    lastExactRosterReleaseMinuteKey = snapshot.lastExactRosterReleaseMinuteKey ?? lastExactRosterReleaseMinuteKey;
    signupLockSchedule = snapshot.signupLockSchedule ?? signupLockSchedule;
    rosterReleaseSchedule = snapshot.rosterReleaseSchedule ?? rosterReleaseSchedule;
    resetWeekSchedule = snapshot.resetWeekSchedule ?? resetWeekSchedule;
    cancelledRegistrations = Array.isArray(snapshot.cancelledRegistrations) ? snapshot.cancelledRegistrations : [];
    regularSkatersByDay = normalizeRegularSkatersByDayMap(snapshot.regularSkatersByDay || {});
    if (Array.isArray(snapshot.extraGoalieContacts)) extraGoalieContacts = snapshot.extraGoalieContacts.map(normalizeGoalieContact).filter(g => g.firstName && g.lastName);
    if (typeof snapshot.rosterReleaseAnnouncementText === 'string') rosterReleaseAnnouncementText = snapshot.rosterReleaseAnnouncementText;
    if (typeof snapshot.collectorPageEnabled === 'boolean') collectorPageEnabled = snapshot.collectorPageEnabled;
    customSignupCode = String(snapshot.customSignupCode || '').trim();
    editableDefaultSignupCode = /^\d{4}$/.test(String(snapshot.editableDefaultSignupCode || '').trim()) ? String(snapshot.editableDefaultSignupCode).trim() : DEFAULT_SIGNUP_CODE;
    if (snapshot.weeklyDefaultSignupCodes !== undefined) weeklyDefaultSignupCodes = normalizeWeeklyDefaultSignupCodes(snapshot.weeklyDefaultSignupCodes);
    scheduleMode = String(snapshot.scheduleMode || scheduleMode || 'auto').toLowerCase() === 'manual' ? 'manual' : 'auto';
    currentWeekData = snapshot.currentWeekData ?? {
        weekNumber: null,
        year: null,
        releaseDate: null,
        whiteTeam: [],
        darkTeam: []
    };
    maintenanceMode = snapshot.maintenanceMode ?? maintenanceMode;
    customTitle = snapshot.customTitle ?? customTitle;
    announcementEnabled = snapshot.announcementEnabled ?? announcementEnabled;
    announcementText = snapshot.announcementText ?? announcementText;
    announcementImages = Array.isArray(snapshot.announcementImages) ? snapshot.announcementImages : [];
    paymentEmail = typeof snapshot.paymentEmail === 'string' ? snapshot.paymentEmail : paymentEmail;
    if (snapshot.cancellationCutoffHours !== undefined) { cancellationCutoffHours = normalizeCancellationCutoffHours(snapshot.cancellationCutoffHours, cancellationCutoffHours); DEFAULT_NO_SHOW_POLICY_TEXT = buildDefaultNoShowPolicyText(); }
    if (typeof snapshot.noShowPolicyText === 'string') NO_SHOW_POLICY_TEXT = snapshot.noShowPolicyText.trim() || DEFAULT_NO_SHOW_POLICY_TEXT;
    if (Array.isArray(snapshot.gameRules)) GAME_RULES = normalizeGameRules(snapshot.gameRules);
    syncNoShowPolicyWithRules();
    refreshDynamicSignupCode();
}

async function runProtectedMutation(reason, req, mutateFn, extras = {}) {
    const normalizedReason = String(reason || 'mutation').trim() || 'mutation';
    const beforeSnapshot = buildFullDataSnapshot();
    const preMutationSnapshot = await createManualSnapshot(`pre-${normalizedReason}`, req, extras);

    try {
        await mutateFn();
        const saveResult = await saveData(normalizedReason);
        if (!saveResult || !saveResult.ok) {
            throw new Error(saveResult?.error || 'Durable save failed');
        }
        return { ok: true, preMutationSnapshot, saveResult };
    } catch (err) {
        try {
            applySnapshotToMemory(beforeSnapshot);
            persistDataToFile(`rollback-${normalizedReason}`, beforeSnapshot);
        } catch (rollbackErr) {
            console.error('Rollback memory restore failed:', rollbackErr.message);
        }
        try {
            await appendDataAudit(normalizedReason, 'rollback', {
                error: err.message,
                preMutationSnapshot,
                ...extras
            });
        } catch (auditErr) {
            console.error('Error auditing rollback:', auditErr.message);
        }
        throw err;
    }
}

async function restoreSnapshotItem(item, req, auditAction = 'restore-snapshot-replace') {
    const backupData = item.data;
    const restoredPlayers = Array.isArray(backupData.players) ? backupData.players.filter(obj => obj && typeof obj === 'object') : null;
    const restoredWaitlist = Array.isArray(backupData.waitlist) ? backupData.waitlist.filter(obj => obj && typeof obj === 'object') : null;
    if (!restoredPlayers || !restoredWaitlist) {
        return { ok: false, status: 400, body: { error: 'Selected snapshot is missing players or waitlist.' } };
    }

    const beforeCounts = {
        players: Array.isArray(players) ? players.length : 0,
        waitlist: Array.isArray(waitlist) ? waitlist.length : 0
    };

    const safetySnapshot = await createManualSnapshot('pre-restore-safety', req, {
        restoringSnapshotKey: item.snapshotKey,
        restoringFingerprint: item.fingerprint
    });

    players = JSON.parse(JSON.stringify(restoredPlayers));
    waitlist = JSON.parse(JSON.stringify(restoredWaitlist));

    if (backupData.currentWeekData && typeof backupData.currentWeekData === 'object') {
        currentWeekData = JSON.parse(JSON.stringify(backupData.currentWeekData));
    }

    if (backupData.summary && typeof backupData.summary === 'object') {
        if (typeof backupData.summary.gameLocation === 'string') gameLocation = backupData.summary.gameLocation;
        if (typeof backupData.summary.gameTime === 'string') gameTime = backupData.summary.gameTime;
        if (typeof backupData.summary.gameDate === 'string') gameDate = backupData.summary.gameDate;
        if (typeof backupData.summary.rosterReleased === 'boolean') rosterReleased = backupData.summary.rosterReleased;
        if (typeof backupData.summary.requirePlayerCode === 'boolean') requirePlayerCode = backupData.summary.requirePlayerCode;
        if (typeof backupData.summary.playerSignupCode === 'string' && backupData.summary.playerSignupCode.trim()) {
            playerSignupCode = backupData.summary.playerSignupCode.trim();
        }
    }

    if (backupData.appSettings && typeof backupData.appSettings === 'object') {
        const s = backupData.appSettings;
        if (typeof s.maintenanceMode === 'boolean') maintenanceMode = s.maintenanceMode;
        if (typeof s.customTitle === 'string') customTitle = s.customTitle;
        if (typeof s.announcementEnabled === 'boolean') announcementEnabled = s.announcementEnabled;
        if (typeof s.announcementText === 'string') announcementText = s.announcementText;
        if (Array.isArray(s.announcementImages)) announcementImages = s.announcementImages;
        if (typeof s.paymentEmail === 'string') paymentEmail = s.paymentEmail.trim() || paymentEmail;
                if (typeof s.collectorPageEnabled === 'boolean') collectorPageEnabled = s.collectorPageEnabled;
        if (typeof s.requirePlayerCode === 'boolean') requirePlayerCode = s.requirePlayerCode;
        if (typeof s.playerSignupCode === 'string' && s.playerSignupCode.trim()) playerSignupCode = s.playerSignupCode.trim();
        if (Array.isArray(s.arenaOptions)) arenaOptions = normalizeArenaOptions(s.arenaOptions);
        if (s.cancellationCutoffHours !== undefined) { cancellationCutoffHours = normalizeCancellationCutoffHours(s.cancellationCutoffHours, cancellationCutoffHours); DEFAULT_NO_SHOW_POLICY_TEXT = buildDefaultNoShowPolicyText(); }
        if (typeof s.noShowPolicyText === 'string') NO_SHOW_POLICY_TEXT = s.noShowPolicyText.trim() || DEFAULT_NO_SHOW_POLICY_TEXT;
        if (Array.isArray(s.gameRules)) GAME_RULES = normalizeGameRules(s.gameRules);
        syncNoShowPolicyWithRules();
    }

    remainingSkaterSpots = Math.max(0, skaterCapacity - players.filter(p => !(p && p.isGoalie)).length);
    await saveData('restore-selected-snapshot');

    try {
        if (typeof addAdminAuditEntry === 'function') {
            addAdminAuditEntry(auditAction, req, {
                beforePlayers: beforeCounts.players,
                beforeWaitlist: beforeCounts.waitlist,
                afterPlayers: players.length,
                afterWaitlist: waitlist.length,
                snapshotFile: item.file,
                snapshotSource: item.source || 'local',
                snapshotSavedAt: item.savedAt || null,
                snapshotKey: item.snapshotKey,
                fingerprint: item.fingerprint
            });
        }
        if (typeof appendDataAudit === 'function') {
            await appendDataAudit(auditAction, 'success', {
                beforePlayers: beforeCounts.players,
                beforeWaitlist: beforeCounts.waitlist,
                afterPlayers: players.length,
                afterWaitlist: waitlist.length,
                snapshotFile: item.file,
                snapshotSource: item.source || 'local',
                snapshotSavedAt: item.savedAt || null,
                snapshotKey: item.snapshotKey,
                fingerprint: item.fingerprint
            });
        }
    } catch (auditErr) {
        console.error('Error auditing selected snapshot restore:', auditErr.message);
    }

    return {
        ok: true,
        body: {
            success: true,
            mode: 'replace',
            restoredPlayers: players.length,
            restoredWaitlist: waitlist.length,
            snapshotKey: item.snapshotKey,
            snapshotFile: item.file,
            snapshotSource: item.source || 'local',
            snapshotSavedAt: item.savedAt || null,
            snapshotReason: item.reason || null,
            fingerprint: item.fingerprint,
            message: 'Snapshot restored successfully.',
            safetySnapshot
        }
    };
}

function trimSnapshotBackups() {
    try {
        ensureDirSync(SNAPSHOT_DIR);
        const files = fs.readdirSync(SNAPSHOT_DIR)
            .filter(name => isSnapshotBackupFilename(name))
            .map(name => ({ name, full: path.join(SNAPSHOT_DIR, name), mtime: fs.statSync(path.join(SNAPSHOT_DIR, name)).mtimeMs }))
            .sort((a, b) => b.mtime - a.mtime);
        files.slice(SNAPSHOT_RETENTION).forEach(file => {
            try { fs.unlinkSync(file.full); } catch (err) {}
        });
    } catch (err) {
        console.error('Error trimming snapshots:', err.message);
    }
}

function persistDataToFile(reason = 'saveData', snapshot = null) {
    try {
        const payload = snapshot || buildFullDataSnapshot();
        const text = JSON.stringify(payload, null, 2);
        atomicWriteTextFile(DATA_FILE, text);

        let snapshotFile = null;
        if (shouldCreateDurableSnapshot(reason)) {
            ensureDirSync(SNAPSHOT_DIR);
            snapshotFile = path.join(SNAPSHOT_DIR, buildBackupFileName({ date: new Date(payload.savedAt || new Date()), reason: String(reason || 'save').slice(0, 40), ext: 'json', includeSeconds: true }));
            atomicWriteTextFile(snapshotFile, text);
            trimSnapshotBackups();
            updateLatestSnapshotMeta(payload, snapshotFile, reason);
        }
        writeSettingsBackup(reason);
        return { ok: true, file: snapshotFile, savedAt: payload.savedAt, durableSnapshotCreated: !!snapshotFile };
    } catch (err) {
        console.error('Error writing local data snapshot:', err.message);
        return { ok: false, error: err.message };
    }
}

function readJsonFileSafe(filePath) {
    try {
        if (!filePath || !fs.existsSync(filePath)) return null;
        return JSON.parse(fs.readFileSync(filePath, 'utf8'));
    } catch (err) {
        return null;
    }
}


function getBestLocalSnapshot() {
    const candidates = [];
    if (fs.existsSync(SNAPSHOT_DIR)) {
        for (const name of fs.readdirSync(SNAPSHOT_DIR)) {
            if (!isSnapshotBackupFilename(name)) continue;
            const full = path.join(SNAPSHOT_DIR, name);
            try {
                candidates.push({ file: full, stat: fs.statSync(full) });
            } catch (err) {}
        }
    }

    let best = null;
    for (const candidate of candidates) {
        const data = readJsonFileSafe(candidate.file);
        if (!data) continue;
        const savedAtMs = Date.parse(data.savedAt || '') || candidate.stat.mtimeMs || 0;
        const score = ((Array.isArray(data.players) ? data.players.length : 0) * 1000000) +
            ((Array.isArray(data.waitlist) ? data.waitlist.length : 0) * 1000) +
            savedAtMs;
        if (!best || score > best.score) {
            best = { file: candidate.file, data, savedAtMs, score };
        }
    }

    if (best) updateLatestSnapshotMeta(best.data, best.file, 'best-local-snapshot');
    return best;
}

async function appendDataAudit(eventType, status = 'info', details = {}) {
    const entry = {
        at: new Date().toISOString(),
        eventType,
        status,
        details
    };
    recentDataAudit.push(entry);
    if (recentDataAudit.length > DATA_AUDIT_RECENT_LIMIT) recentDataAudit = recentDataAudit.slice(-DATA_AUDIT_RECENT_LIMIT);

    if (!pool) return;
    try {
        await pool.query(
            'INSERT INTO data_audit (event_type, status, details) VALUES ($1, $2, $3)',
            [eventType, status, JSON.stringify(details)]
        );
        pruneDataAuditIfNeeded().catch(err => console.error('Data audit prune error:', err.message));
    } catch (err) {
        console.error('Error writing data audit:', err.message);
    }
}

async function loadRecentDataAudit() {
    if (!pool) return;
    try {
        const result = await pool.query('SELECT event_type, status, details, created_at FROM data_audit ORDER BY id DESC LIMIT $1', [DATA_AUDIT_RECENT_LIMIT]);
        recentDataAudit = result.rows.reverse().map(row => ({
            at: row.created_at,
            eventType: row.event_type,
            status: row.status,
            details: row.details || {}
        }));
    } catch (err) {
        console.error('Error loading data audit:', err.message);
    }
}
async function pruneDataAuditIfNeeded(force = false) {
    if (!pool) return;
    const now = Date.now();
    if (!force && now - lastAuditPruneAt < DATA_AUDIT_PRUNE_INTERVAL_MS) return;
    lastAuditPruneAt = now;
    try {
        if (DATA_AUDIT_RETENTION_DAYS > 0) {
            await pool.query(
                "DELETE FROM data_audit WHERE created_at < NOW() - ($1::text || ' days')::interval",
                [String(DATA_AUDIT_RETENTION_DAYS)]
            );
        }
        if (DATA_AUDIT_MAX_ROWS > 0) {
            await pool.query(
                `DELETE FROM data_audit
                 WHERE id IN (
                     SELECT id FROM data_audit
                     ORDER BY id DESC
                     OFFSET $1
                 )`,
                [DATA_AUDIT_MAX_ROWS]
            );
        }
    } catch (err) {
        console.error('Error pruning data audit:', err.message);
    }
}


function toNumericOrNull(value) {
    const num = value == null || value === '' ? null : Number(value);
    return Number.isFinite(num) ? num : null;
}

function normalizePaymentStatus(status, player = {}) {
    const raw = String(status || player.paymentStatus || '').trim().toLowerCase();
    if (raw === 'pia' || raw === 'paid_in_advance') return 'pia';
    if (raw === 'paid') return 'paid';
    if (raw === 'owes' || raw === 'unpaid') return 'owes';

    const amount = Number(player.paidAmount);
    if (Number.isFinite(amount) && amount > 0) return 'paid';
    if (player.paid === true) return 'paid';
    return 'owes';
}

function normalizeCollectionPaymentMethod(method, fallback = 'E-Transfer') {
    const raw = String(method || fallback || '').trim().toLowerCase();
    if (raw === 'cash' || raw.includes('cash')) return 'Cash';
    if (raw === 'etransfer' || raw === 'e-transfer' || raw.includes('transfer')) return 'E-Transfer';
    return String(fallback || 'E-Transfer').toLowerCase().includes('cash') ? 'Cash' : 'E-Transfer';
}

function normalizePiaDate(value) {
    const raw = String(value || '').trim();
    if (!raw) return '';
    const m = raw.match(/^(\d{4})-(\d{2})-(\d{2})$/);
    if (m) return raw;
    const parsed = new Date(raw);
    if (Number.isNaN(parsed.getTime())) return '';
    return parsed.toISOString().slice(0, 10);
}

function applyPaymentStatusToPlayer(player, status, options = {}) {
    if (!player) return player;
    const normalized = normalizePaymentStatus(status, player);
    player.paymentStatus = normalized;

    if (normalized === 'pia') {
        player.paid = true;
        // PIA can carry the amount being paid in advance, while keeping its expiry/date marker.
        // If no amount is supplied, preserve the current amount; otherwise default to $0.
        if (Object.prototype.hasOwnProperty.call(options, 'paidAmount')) {
            const piaAmount = toNumericOrNull(options.paidAmount);
            player.paidAmount = piaAmount == null ? 0 : Math.max(0, piaAmount);
        } else if (player.paidAmount == null || player.paidAmount === '') {
            player.paidAmount = 0;
        }
        if (Object.prototype.hasOwnProperty.call(options, 'paymentMethod')) {
            player.paymentMethod = normalizeCollectionPaymentMethod(options.paymentMethod, player.paymentMethod || 'E-Transfer');
        } else if (!player.paymentMethod || String(player.paymentMethod).toUpperCase() === 'N/A') {
            player.paymentMethod = 'E-Transfer';
        }
        if (Object.prototype.hasOwnProperty.call(options, 'piaDate')) {
            player.piaDate = normalizePiaDate(options.piaDate);
        } else if (!player.piaDate) {
            player.piaDate = new Date().toISOString().slice(0, 10);
        }
    } else if (normalized === 'paid') {
        player.paid = true;
        const amount = Number(player.paidAmount);
        if (options.ensureAmount && (!Number.isFinite(amount) || amount <= 0)) {
            player.paidAmount = Number(options.defaultAmount || 15);
        }
        player.piaDate = '';
    } else {
        player.paid = false;
        if (options.clearAmount !== false) player.paidAmount = null;
        player.piaDate = '';
    }

    return player;
}


async function acquireRosterReleaseTransactionLock(client) {
    await client.query(
        'SELECT pg_advisory_xact_lock(7042026, 175)'
    );
}

async function verifyCommittedRosterRelease(
    expectedMarker,
    markerKey = 'lastExactRosterReleaseRunAt'
) {
    const probe = await pool.connect();
    let discard = false;

    try {
        await probe.query('BEGIN');

        // Wait until the original transaction has resolved.
        await acquireRosterReleaseTransactionLock(probe);

        const result = await probe.query(
            `SELECT value::jsonb #>> '{}' AS marker
             FROM settings
             WHERE key = $1`,
            [markerKey]
        );

        return result.rows[0]?.marker === expectedMarker;

    } finally {
        try {
            await probe.query('ROLLBACK');
        } catch (_) {
            discard = true;
        }

        probe.release(discard);
    }
}

async function commitRosterReleaseTransaction(
    client, payload, discardClient,
    markerKey = 'lastExactRosterReleaseRunAt'
) {
    const expectedMarker =
        payload[markerKey];

    if (typeof expectedMarker !== 'string' ||
        !expectedMarker) {
        throw new Error('Missing critical transaction marker');
    }

    try {
        await client.query('COMMIT');
        return;

    } catch (commitError) {
        console.warn(
            'Critical transaction commit uncertain; verifying database'
        );

        // Never reuse a connection with uncertain transaction state.
        discardClient();

        // Keep the shared state queue occupied until PostgreSQL
        // confirms the outcome. Do not overwrite uncertain state.
        while (true) {
            let committed;

            try {
                committed = await verifyCommittedRosterRelease(
                    expectedMarker,
                    markerKey
                );
            } catch (verificationError) {
                console.error(
                    'Commit verification unavailable:',
                    verificationError.message
                );

                await new Promise(
                    resolve => setTimeout(resolve, 2000)
                );

                continue;
            }

            if (committed) {
                console.log(
                    'PASS: Previously committed transaction confirmed'
                );
                return;
            }

            console.warn(
                'Transaction not committed; rollback safe'
            );

            throw commitError;
        }
    }
}

async function replaceDatabaseStateFromMemory(reason = 'saveData', snapshot = null, options = {}) {
    if (!pool) return { ok: true, mode: 'file' };
    const payload = snapshot || buildFullDataSnapshot();

    const client = await pool.connect();
    let clientReleased = false;

    function discardTransactionClient() {
        if (!clientReleased) {
            clientReleased = true;
            client.release(true);
        }
    }
    try {
        await client.query('BEGIN');

        if (
            reason === 'automatic-roster-release' ||
            reason === 'weekly-reset'
        ) {
            await acquireRosterReleaseTransactionLock(client);
        }

        const settingsEntries = [
            ['remainingSkaterSpots', remainingSkaterSpots],
            ['skaterCapacity', skaterCapacity],
            ['playerSpots', remainingSkaterSpots],
            ['configuredMaxSkaters', skaterCapacity],
            ['gameLocation', gameLocation],
            ['gameTime', gameTime],
            ['gameDate', gameDate],
            ['upcomingGamePresetState', upcomingGamePresetState],
            ['playerSignupCode', playerSignupCode],
            ['requirePlayerCode', requirePlayerCode],
            ['manualOverride', manualOverride],
            ['manualOverrideState', manualOverrideState],
            ['lastResetWeek', lastResetWeek],
            ['rosterReleased', rosterReleased],
            ['resetArmed', resetArmed],
            ['currentWeekData', currentWeekData],
            ['cancelledRegistrations', cancelledRegistrations],
            ['protectedPlayersByDay', protectedPlayersByDay],
            ['regularGoaliesByDay', regularGoaliesByDay],
            ['regularSkatersByDay', regularSkatersByDay],
            ['extraGoalieContacts', extraGoalieContacts],
            ['persistentAdminRatings', persistentAdminRatings],
            ['persistentPlayerNicknames', persistentPlayerNicknames],
            ['persistentPhoneOverrides', persistentPhoneOverrides],
            ['persistentPiaPayments', persistentPiaPayments],
            ['customSignupCode', customSignupCode],
            ['editableDefaultSignupCode', editableDefaultSignupCode],
            ['weeklyDefaultSignupCodes', weeklyDefaultSignupCodes],
            ['scheduleMode', scheduleMode],
            ['signupLockStartAt', signupLockStartAt],
            ['signupLockEndAt', signupLockEndAt],
            ['rosterReleaseAt', rosterReleaseAt],
            ['resetWeekAt', resetWeekAt],
            ['lastExactResetRunAt', lastExactResetRunAt],
            ['lastExactRosterReleaseRunAt', lastExactRosterReleaseRunAt],
            ['lastExactResetMinuteKey', lastExactResetMinuteKey],
            ['lastExactRosterReleaseMinuteKey', lastExactRosterReleaseMinuteKey],
            ['signupLockSchedule', signupLockSchedule],
            ['rosterReleaseSchedule', rosterReleaseSchedule],
            ['resetWeekSchedule', resetWeekSchedule],
            ['cancellationCutoffHours', cancellationCutoffHours],
            ['timezone', PORTAL_DEFAULTS.timezone],
            ['noShowPolicyText', NO_SHOW_POLICY_TEXT],
            ['gameRules', GAME_RULES]
        ];
        for (const [key, value] of settingsEntries) {
            await client.query(
                'INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = $2',
                [key, JSON.stringify(value)]
            );
        }

        const appSettingsEntries = [
            ['maintenanceMode', String(maintenanceMode)],
            ['customTitle', customTitle],
            ['announcementEnabled', announcementEnabled.toString()],
            ['announcementText', announcementText],
            ['announcementImages', JSON.stringify(announcementImages)],
            ['paymentEmail', paymentEmail],
            ['rosterReleaseAnnouncementText', rosterReleaseAnnouncementText],
            ['collectorPageEnabled', String(collectorPageEnabled)],
            ['extraGoalieContacts', JSON.stringify(extraGoalieContacts)],
            ['persistentAdminRatings', JSON.stringify(persistentAdminRatings)],
            ['persistentPlayerNicknames', JSON.stringify(persistentPlayerNicknames)],
            ['persistentPhoneOverrides', JSON.stringify(persistentPhoneOverrides)],
            ['persistentPiaPayments', JSON.stringify(persistentPiaPayments)],
            ['regularSkatersByDay', JSON.stringify(regularSkatersByDay)],
            ['selectedDayTime', gameTime],
            ['selectedArena', gameLocation],
            ['arenaOptions', JSON.stringify(arenaOptions)],
            ['gameDate', gameDate],
            ['cancellationCutoffHours', cancellationCutoffHours],
            ['timezone', PORTAL_DEFAULTS.timezone],
            ['noShowPolicyText', NO_SHOW_POLICY_TEXT],
            ['gameRules', JSON.stringify(GAME_RULES)],
            ['cancellationCutoffHours', cancellationCutoffHours],
            ['portalDefaults', JSON.stringify(PORTAL_DEFAULTS)],
            ['portalSettingsWarnings', JSON.stringify(portalSettingsWarnings)],
            ['maxGoalies', String(maxGoalies)],
            ['editableDefaultSignupCode', editableDefaultSignupCode]
        ];
        for (const [key, value] of appSettingsEntries) {
            await client.query(
                'INSERT INTO app_settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = $2',
                [key, value == null ? '' : String(value)]
            );
        }

        await client.query('DELETE FROM players');
        for (const player of players) {
            await client.query(
                `INSERT INTO players (
                    id, first_name, last_name, nickname, phone, payment_method, paid, paid_amount, payment_status, pia_date, rating,
                    skating_rating, puck_skills_rating, hockey_sense_rating, conditioning_rating, effort_rating,
                    passing_rating, shooting_rating, defensive_rating, speed_burst_rating, position_played,
                    level_played, peer_comparison, confidence_level, self_rating_raw, derived_rating,
                    admin_rating, admin_adjustment, final_rating, is_goalie, team, registered_at, rules_agreed,
                    promoted_from_waitlist, late_added_after_release, subbed_in_for_player_id, subbed_in_for_name, subbed_in_at,
                    protected, admin_only_remove, regular_goalie
                ) VALUES (
                    $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$36,$37,$38,$39,$40,$41
                )`,
                [
                    player.id, player.firstName, player.lastName, normalizeNickname(player.nickname) || null, player.phone, player.paymentMethod || null, !!player.paid,
                    toNumericOrNull(player.paidAmount), normalizePaymentStatus(player.paymentStatus, player), normalizePiaDate(player.piaDate) || null, toNumericOrNull(player.rating),
                    toNumericOrNull(player.skatingRating), toNumericOrNull(player.puckSkillsRating), toNumericOrNull(player.hockeySenseRating), toNumericOrNull(player.conditioningRating), toNumericOrNull(player.effortRating),
                    toNumericOrNull(player.passingRating), toNumericOrNull(player.shootingRating), toNumericOrNull(player.defensiveRating), toNumericOrNull(player.speedBurstRating), player.positionPlayed || null,
                    player.levelPlayed || null, player.peerComparison || null, player.confidenceLevel || null, toNumericOrNull(player.selfRatingRaw), toNumericOrNull(player.derivedRating),
                    toNumericOrNull(player.adminRating), toNumericOrNull(player.adminAdjustment), toNumericOrNull(player.finalRating), !!player.isGoalie, player.team || null, player.registeredAt || new Date().toISOString(), !!player.rulesAgreed,
                    !!player.promotedFromWaitlist, !!player.lateAddedAfterRelease, player.subbedInForPlayerId || null, player.subbedInForName || null, player.subbedInAt || null,
                    !!player.protected, !!player.adminOnlyRemove, !!player.regularGoalie
                ]
            );
        }

        await client.query('DELETE FROM waitlist');
        for (const player of waitlist) {
            await client.query(
                `INSERT INTO waitlist (
                    id, first_name, last_name, nickname, phone, payment_method, rating,
                    skating_rating, puck_skills_rating, hockey_sense_rating, conditioning_rating, effort_rating,
                    passing_rating, shooting_rating, defensive_rating, speed_burst_rating, position_played,
                    level_played, peer_comparison, confidence_level, self_rating_raw, derived_rating, final_rating, is_goalie, bypass_auto_promote, joined_at
                ) VALUES (
                    $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26
                )`,
                [
                    player.id, player.firstName, player.lastName, normalizeNickname(player.nickname) || null, player.phone, player.paymentMethod || null, toNumericOrNull(player.rating),
                    toNumericOrNull(player.skatingRating), toNumericOrNull(player.puckSkillsRating), toNumericOrNull(player.hockeySenseRating), toNumericOrNull(player.conditioningRating), toNumericOrNull(player.effortRating),
                    toNumericOrNull(player.passingRating), toNumericOrNull(player.shootingRating), toNumericOrNull(player.defensiveRating), toNumericOrNull(player.speedBurstRating), player.positionPlayed || null,
                    player.levelPlayed || null, player.peerComparison || null, player.confidenceLevel || null, toNumericOrNull(player.selfRatingRaw), toNumericOrNull(player.derivedRating), toNumericOrNull(player.finalRating), !!player.isGoalie, !!player.bypassAutoPromote, player.joinedAt || new Date().toISOString()
                ]
            );
        }

        if (reason === 'automatic-roster-release') {
            const released = payload.currentWeekData;

            if (!released ||
                !payload.rosterReleased ||
                !released.year ||
                !released.weekNumber ||
                !Array.isArray(released.whiteTeam) ||
                !Array.isArray(released.darkTeam)) {
                throw new Error('Invalid automatic roster release payload');
            }

            await saveWeekHistory(
                released.year,
                released.weekNumber,
                released.whiteTeam,
                released.darkTeam,
                client,
                released
            );
        }

        if (
            reason === 'weekly-reset' &&
            options.completedHistory
        ) {
            const completed = options.completedHistory;

            await saveWeekHistory(
                completed.year,
                completed.weekNumber,
                completed.whiteTeam,
                completed.darkTeam,
                client,
                completed
            );
        }

        const dbSnapshotResult = await insertDatabaseSnapshot(
            payload, reason, client
        );
        if (reason === 'automatic-roster-release') {
            await commitRosterReleaseTransaction(
                client,
                payload,
                discardTransactionClient
            );
        } else if (reason === 'weekly-reset') {
            await commitRosterReleaseTransaction(
                client,
                payload,
                discardTransactionClient,
                'lastExactResetRunAt'
            );
        } else {
            await client.query('COMMIT');
        }
        return { ok: true, mode: 'postgres', players: players.length, waitlist: waitlist.length, reason, dbSnapshot: dbSnapshotResult };
    } catch (err) {
        if (!clientReleased) {
            await client.query('ROLLBACK').catch(() => {});
        }
        throw err;
    } finally {
        if (!clientReleased) client.release();
    }
}

async function saveData(reason = 'saveData', options = {}) {
    if (!options.snapshot) {
        synchronizeFiveHourRosterRelease();
    }
    const snapshot = options.snapshot || buildFullDataSnapshot();
    const fingerprint = options.fingerprint || buildPersistedStateFingerprint(snapshot);
    const criticalTransaction =
        reason === 'automatic-roster-release' ||
        reason === 'weekly-reset';

    const forcePersist =
        criticalTransaction ||
        !!options.forcePersist ||
        mustPersistWithoutStateChange(reason);

    saveQueue = saveQueue.then(async () => {
        if (!forcePersist && fingerprint && fingerprint === lastPersistedStateFingerprint) {
            return {
                ok: true,
                skipped: true,
                reason,
                message: 'State unchanged; skipped database/file persistence.'
            };
        }

        let dbResult = null;
        try {
            dbResult = await replaceDatabaseStateFromMemory(reason, snapshot, options);
            writeSettingsBackup(reason);
            const localResult = persistDataToFile(reason, snapshot);
            lastPersistedStateFingerprint = fingerprint;
            await appendDataAudit('save', 'success', { reason, database: dbResult, localSnapshot: localResult, skipped: false });
            return { ok: true, database: dbResult, localSnapshot: localResult, skipped: false };
        } catch (err) {
            if (criticalTransaction &&
                dbResult?.ok && dbResult.mode === 'postgres') {

                lastPersistedStateFingerprint = null;

                console.error(
                    'Database transaction committed; local persistence warning:',
                    err.message
                );

                return {
                    ok: true,
                    database: dbResult,
                    localWarning: err.message
                };
            }

            const localResult =
                criticalTransaction
                    ? null
                    : persistDataToFile(`db-failed-${reason}`, snapshot);
            // Failed database writes must remain eligible for retry.
            lastPersistedStateFingerprint = null;
            await appendDataAudit('save', 'error', {
                reason,
                error: err.message,
                localSnapshot: localResult,
                strictDatabaseMode: STRICT_DATABASE_MODE,
                databaseRequired: HAS_DB,
                skipped: false
            });
            console.error('Error saving data:', err);
            return {
                ok: false,
                error: err.message,
                localSnapshot: localResult,
                strictDatabaseMode: STRICT_DATABASE_MODE,
                databaseRequired: HAS_DB,
                skipped: false
            };
        }
    }).catch(err => {
        console.error('Queued saveData error:', err.message);
        return { ok: false, error: err.message };
    });
    return saveQueue;
}

function refreshPersistedStateFingerprint() {
    lastPersistedStateFingerprint = buildPersistedStateFingerprint();
    return lastPersistedStateFingerprint;
}

async function runDatabaseSelfHeal(reason = 'self-heal') {
    if (!pool) return { ok: false, skipped: true, reason: 'file-mode' };
    const best = await getBestAvailableSnapshot();
    if (!best || !best.data) return { ok: false, skipped: true, reason: 'no-available-snapshot' };

    try {
        const dbPlayers = await pool.query('SELECT id, phone FROM players');
        const dbWaitlist = await pool.query('SELECT id, phone FROM waitlist');
        const playerKeys = new Set(dbPlayers.rows.map(r => `${r.id}|${normalizePhoneDigits(r.phone)}`));
        const waitlistKeys = new Set(dbWaitlist.rows.map(r => `${r.id}|${normalizePhoneDigits(r.phone)}`));

        const missingPlayers = (Array.isArray(best.data.players) ? best.data.players : []).filter(player => !playerKeys.has(`${player.id}|${normalizePhoneDigits(player.phone)}`));
        const missingWaitlist = (Array.isArray(best.data.waitlist) ? best.data.waitlist : []).filter(player => !waitlistKeys.has(`${player.id}|${normalizePhoneDigits(player.phone)}`));

        if (!missingPlayers.length && !missingWaitlist.length) {
            return { ok: true, healed: false, missingPlayers: 0, missingWaitlist: 0, sourceFile: best.file };
        }

        const memoryPlayerKeys = new Set(players.map(player => `${player.id}|${normalizePhoneDigits(player.phone)}`));
        const memoryWaitlistKeys = new Set(waitlist.map(player => `${player.id}|${normalizePhoneDigits(player.phone)}`));

        for (const player of missingPlayers) {
            if (!memoryPlayerKeys.has(`${player.id}|${normalizePhoneDigits(player.phone)}`)) players.push(hydratePlayerRatingProfile(player));
        }
        for (const player of missingWaitlist) {
            if (!memoryWaitlistKeys.has(`${player.id}|${normalizePhoneDigits(player.phone)}`)) waitlist.push(hydratePlayerRatingProfile(player));
        }
        remainingSkaterSpots = Math.max(0, skaterCapacity - players.filter(p => !p.isGoalie).length);
        const saveResult = await saveData(`self-heal-${reason}`);
        await appendDataAudit('self_heal', saveResult.ok ? 'success' : 'error', {
            reason, sourceFile: best.file, missingPlayers: missingPlayers.length, missingWaitlist: missingWaitlist.length, saveResult
        });
        return { ok: saveResult.ok, healed: true, missingPlayers: missingPlayers.length, missingWaitlist: missingWaitlist.length, sourceFile: best.file };
    } catch (err) {
        await appendDataAudit('self_heal', 'error', { reason, error: err.message });
        console.error('Database self-heal error:', err.message);
        return { ok: false, healed: false, error: err.message };
    }
}

function maybeSnapshotOnRequest(req) {
    if (!REQUEST_SNAPSHOT_ENABLED) return;
    const method = String(req?.method || '').toUpperCase();
    if (!['GET', 'HEAD'].includes(method)) return;
    const now = Date.now();
    if (now - lastRequestSnapshotAt < REQUEST_SNAPSHOT_MIN_INTERVAL_MS) return;
    lastRequestSnapshotAt = now;
    const snapshot = buildFullDataSnapshot();
    const result = persistDataToFile('request-visit', snapshot);
    appendDataAudit('request_snapshot', result.ok ? 'success' : 'error', {
        path: req.path || req.originalUrl || '',
        method: req.method,
        localSnapshot: result
    }).catch(() => {});
}

async function maybeRunRequestSelfHeal(req) {
    if (!REQUEST_SELF_HEAL_ENABLED || !pool) return;
    const method = String(req?.method || '').toUpperCase();
    if (!['GET', 'HEAD'].includes(method)) return;
    const now = Date.now();
    if (now - lastRequestSelfHealAt < REQUEST_SELF_HEAL_MIN_INTERVAL_MS) return;
    lastRequestSelfHealAt = now;
    await runDatabaseSelfHeal('request').catch(err => console.error('Request self-heal error:', err));
}


function buildFullDataSnapshot() {
    const savedAt = new Date().toISOString();
    return {
        upcomingGamePresetState: cloneUpcomingGamePresetState(upcomingGamePresetState),
        snapshotVersion: 2,
        remainingSkaterSpots,
        skaterCapacity,
        playerSpots: remainingSkaterSpots,
        configuredMaxSkaters: skaterCapacity,
        players,
        waitlist,
        cancelledRegistrations,
        protectedPlayersByDay,
        regularGoaliesByDay,
        regularSkatersByDay,
        extraGoalieContacts,
        persistentAdminRatings,
        persistentPlayerNicknames,
        persistentPhoneOverrides,
        persistentPiaPayments,
        customSignupCode,
        editableDefaultSignupCode,
        weeklyDefaultSignupCodes,
        scheduleMode,
        gameLocation,
        gameTime,
        gameDate,
        playerSignupCode,
        requirePlayerCode,
        manualOverride,
        manualOverrideState,
        lastResetWeek,
        rosterReleased,
        resetArmed,
        currentWeekData,
        signupLockStartAt,
        signupLockEndAt,
        rosterReleaseAt,
        resetWeekAt,
        lastExactResetRunAt,
        lastExactRosterReleaseRunAt,
        lastExactResetMinuteKey,
        lastExactRosterReleaseMinuteKey,
        signupLockSchedule,
        rosterReleaseSchedule,
        resetWeekSchedule,
        maintenanceMode,
        customTitle,
        announcementEnabled,
        announcementText,
        announcementImages,
        paymentEmail,
        rosterReleaseAnnouncementText,
        collectorPageEnabled,
        cancellationCutoffHours,
        noShowPolicyText: NO_SHOW_POLICY_TEXT,
        gameRules: GAME_RULES,
        summary: {
            gameLocation,
            gameTime,
            gameDate,
            rosterReleased,
            requirePlayerCode,
            playerSignupCode,
            editableDefaultSignupCode,
            maxGoalies,
            cancellationCutoffHours
        },
        portalDefaults: PORTAL_DEFAULTS,
        portalSettingsWarnings,
        appSettings: {
            maintenanceMode,
            customTitle,
            announcementEnabled,
            announcementText,
            announcementImages,
            paymentEmail,
            cancellationCutoffHours,
            noShowPolicyText: NO_SHOW_POLICY_TEXT,
            gameRules: GAME_RULES,
            protectedPlayersByDay,
            regularGoaliesByDay,
            rosterReleaseAnnouncementText,
            collectorPageEnabled,
            selectedDayTime: gameTime,
            selectedArena: gameLocation,
            arenaOptions,
            requirePlayerCode,
            playerSignupCode
        },
        savedAt
    };
}

async function reconcileFromFileBackup() {
    if (!pool) return;

    try {
        const best = await getBestAvailableSnapshot();
        if (!best || !best.data) return;
        const backup = best.data;
        const backupPlayers = Array.isArray(backup.players) ? backup.players : [];
        const backupWaitlist = Array.isArray(backup.waitlist) ? backup.waitlist : [];

        let mergedPlayers = 0;
        for (const player of backupPlayers) {
            const exists = players.some(p =>
                String(p.id) === String(player.id) ||
                normalizePhoneDigits(p.phone) === normalizePhoneDigits(player.phone)
            );
            if (exists) continue;
            players.push(hydratePlayerRatingProfile(player));
            mergedPlayers += 1;
        }

        let mergedWaitlist = 0;
        for (const player of backupWaitlist) {
            const exists = waitlist.some(p =>
                String(p.id) === String(player.id) ||
                normalizePhoneDigits(p.phone) === normalizePhoneDigits(player.phone)
            );
            if (exists) continue;
            waitlist.push(hydratePlayerRatingProfile(player));
            mergedWaitlist += 1;
        }

        if (mergedPlayers || mergedWaitlist) {
            remainingSkaterSpots = Math.max(0, skaterCapacity - players.filter(p => !p.isGoalie).length);
            console.log(`Reconciled best local snapshot into DB: ${mergedPlayers} players, ${mergedWaitlist} waitlist.`);
            await saveData('reconcile-best-local-snapshot');
        }
    } catch (err) {
        console.error('Error reconciling local backup:', err.message);
    }
}

function getSettingsSnapshot() {
    return {
        savedAt: new Date().toISOString(),
        maintenanceMode,
        customTitle,
        announcementEnabled,
        announcementText,
        announcementImages,
        paymentEmail,
        rosterReleaseAnnouncementText,
        collectorPageEnabled,
        cancellationCutoffHours,
        noShowPolicyText: NO_SHOW_POLICY_TEXT,
        gameRules: GAME_RULES,
        gameTime,
        gameLocation,
        gameDate,
        signupLockStartAt,
        signupLockEndAt,
        rosterReleaseAt,
        resetWeekAt,
        signupLockSchedule,
        rosterReleaseSchedule,
        resetWeekSchedule,
        requirePlayerCode,
        manualOverride,
        manualOverrideState,
        rosterReleased,
        resetArmed,
        currentWeekData,
        cancelledRegistrations,
        protectedPlayersByDay,
        regularGoaliesByDay,
        regularSkatersByDay,
        extraGoalieContacts,
        persistentAdminRatings,
        persistentPlayerNicknames,
        persistentPhoneOverrides,
        persistentPiaPayments,
        customSignupCode,
        editableDefaultSignupCode,
        weeklyDefaultSignupCodes,
        scheduleMode,
        portalSettingsWarnings,
        lastExactResetMinuteKey,
        lastExactRosterReleaseMinuteKey
    };
}

function writeSettingsBackup(reason = 'update') {
    try {
        const snapshot = {
            reason,
            ...getSettingsSnapshot()
        };
        fs.writeFileSync(SETTINGS_BACKUP_FILE, JSON.stringify(snapshot, null, 2));
    } catch (err) {
        console.error('Error writing settings backup:', err.message);
    }
}

function validateScheduleInputs({ signupLockEnabled, signupLockStart, signupLockEnd, rosterReleaseEnabled, rosterReleaseAt, resetWeekEnabled, resetWeekAt }) {
    const lockStartParts = signupLockStart ? parseDatetimeLocalToETDate(signupLockStart) : null;
    const lockEndParts = signupLockEnd ? parseDatetimeLocalToETDate(signupLockEnd) : null;
    const releaseParts = rosterReleaseAt ? parseDatetimeLocalToETDate(rosterReleaseAt) : null;
    const resetParts = resetWeekAt ? parseDatetimeLocalToETDate(resetWeekAt) : null;

    if (signupLockEnabled) {
        if (!signupLockStart || !signupLockEnd) {
            return 'Signup lock requires both a start and end date/time.';
        }
        if (!lockStartParts || !lockEndParts) {
            return 'Signup lock dates are invalid.';
        }
        if (etPartsToMinuteKey(lockEndParts) <= etPartsToMinuteKey(lockStartParts)) {
            return 'Signup lock end must be after lock start.';
        }
    }

    if (rosterReleaseEnabled) {
        if (!rosterReleaseAt) return 'Roster release requires a valid date/time.';
        if (!releaseParts) return 'Roster release date/time is invalid.';
    }

    if (resetWeekEnabled) {
        if (!resetWeekAt) return 'Weekly reset requires a valid date/time.';
        if (!resetParts) return 'Weekly reset date/time is invalid.';

        const resetDowTime = parseDatetimeLocalToDowTime(resetWeekAt);
        const gameSafety = validateResetScheduleAgainstGame(resetDowTime, gameTime);
        if (!gameSafety.ok) return gameSafety.reason;

        if (rosterReleaseEnabled && rosterReleaseAt) {
            const releaseDowTime = parseDatetimeLocalToDowTime(rosterReleaseAt);
            const minutesAfterRelease = getForwardMinutesBetweenWeeklyPoints(releaseDowTime, resetDowTime);
            if (!Number.isFinite(minutesAfterRelease) || minutesAfterRelease <= 0) {
                return 'Weekly reset must be after the roster release time.';
            }
        }
    }

    return null;
}


function generateRandomCode() {
    return Math.floor(1000 + Math.random() * 9000).toString();
}

function loadDataFromFile() {
    try {
        const bestSnapshot = getBestLocalSnapshot();
        if (bestSnapshot && bestSnapshot.data) {
            const data = bestSnapshot.data;
            const requiredPortalSettings = applyRequiredPortalSettings({
                timezone: data.timezone || data.appSettings?.timezone,
                signupCode: data.playerSignupCode || data.editableDefaultSignupCode || data.appSettings?.playerSignupCode || data.appSettings?.editableDefaultSignupCode,
                gameLocation: data.gameLocation || data.appSettings?.selectedArena,
                gameTime: data.gameTime || data.appSettings?.selectedDayTime
            });
            skaterCapacity = normalizeSkaterCapacity(data.skaterCapacity ?? data.configuredMaxSkaters ?? data.maxSkaters, MAX_SKATERS);
            if (data.maxGoalies !== undefined || data.appSettings?.maxGoalies !== undefined || data.summary?.maxGoalies !== undefined) { const mg = Number(data.maxGoalies ?? data.appSettings?.maxGoalies ?? data.summary?.maxGoalies); if (Number.isFinite(mg)) maxGoalies = Math.max(0, Math.floor(mg)); }
            players = Array.isArray(data.players) ? data.players.map(player => hydratePlayerRatingProfile({
                ...player,
                registeredAt: player.registeredAt || player.registered_at || player.createdAt || null
            })).map(applyProtectedPlayerFlags) : [];
            waitlist = Array.isArray(data.waitlist) ? data.waitlist.map(hydratePlayerRatingProfile) : [];
            const savedRemainingSpots = data.remainingSkaterSpots ?? data.playerSpots;
            remainingSkaterSpots = savedRemainingSpots !== undefined && savedRemainingSpots !== null
                ? normalizeSkaterCapacity(savedRemainingSpots, 0)
                : Math.max(0, skaterCapacity - players.filter(p => !(p && p.isGoalie)).length);
            if (data.cancellationCutoffHours !== undefined || data.appSettings?.cancellationCutoffHours !== undefined) { cancellationCutoffHours = normalizeCancellationCutoffHours(data.cancellationCutoffHours ?? data.appSettings?.cancellationCutoffHours, cancellationCutoffHours); DEFAULT_NO_SHOW_POLICY_TEXT = buildDefaultNoShowPolicyText(); }
            gameLocation = String(data.gameLocation ?? data.appSettings?.selectedArena ?? requiredPortalSettings.gameLocation).trim();
            gameTime = String(data.gameTime ?? data.appSettings?.selectedDayTime ?? requiredPortalSettings.gameTime).trim();
            gameDate = data.gameDate ?? calculateNextGameDate();
            playerSignupCode = /^\d{4}$/.test(String(data.playerSignupCode ?? data.appSettings?.playerSignupCode ?? '').trim()) ? String(data.playerSignupCode ?? data.appSettings?.playerSignupCode).trim() : requiredPortalSettings.signupCode;
            requirePlayerCode = data.requirePlayerCode ?? true;
            manualOverride = data.manualOverride ?? false;
            manualOverrideState = data.manualOverrideState ?? null;
            lastResetWeek = data.lastResetWeek ?? null;
            rosterReleased = data.rosterReleased ?? false;
            resetArmed = !!data.resetArmed;
            signupLockStartAt = data.signupLockStartAt ?? '';
            signupLockEndAt = data.signupLockEndAt ?? '';
            rosterReleaseAt = data.rosterReleaseAt ?? '';
            resetWeekAt = data.resetWeekAt ?? '';
            lastExactResetRunAt = data.lastExactResetRunAt ?? '';
            lastExactRosterReleaseRunAt = data.lastExactRosterReleaseRunAt ?? '';
            lastExactResetMinuteKey = data.lastExactResetMinuteKey ?? '';
            lastExactRosterReleaseMinuteKey = data.lastExactRosterReleaseMinuteKey ?? '';
            signupLockSchedule = data.signupLockSchedule ?? signupLockSchedule;
            rosterReleaseSchedule = data.rosterReleaseSchedule ?? rosterReleaseSchedule;
            resetWeekSchedule = data.resetWeekSchedule ?? resetWeekSchedule;
            cancelledRegistrations = Array.isArray(data.cancelledRegistrations) ? data.cancelledRegistrations : [];
            if (data.protectedPlayersByDay !== undefined || data.appSettings?.protectedPlayersByDay !== undefined) {
                protectedPlayersByDay = normalizeProtectedPlayersByDayMap(data.protectedPlayersByDay ?? data.appSettings?.protectedPlayersByDay);
            }
            if (data.regularGoaliesByDay !== undefined || data.appSettings?.regularGoaliesByDay !== undefined) {
                regularGoaliesByDay = normalizeRegularGoaliesByDayMap(data.regularGoaliesByDay ?? data.appSettings?.regularGoaliesByDay);
            }
            regularSkatersByDay = normalizeRegularSkatersByDayMap(data.regularSkatersByDay || {});
            persistentAdminRatings = normalizePersistentAdminRatings(data.persistentAdminRatings || data.appSettings?.persistentAdminRatings || {});
            persistentPlayerNicknames = normalizePersistentPlayerNicknames(data.persistentPlayerNicknames || data.appSettings?.persistentPlayerNicknames || {});
            persistentPhoneOverrides = normalizePersistentPhoneOverrides(data.persistentPhoneOverrides || data.appSettings?.persistentPhoneOverrides || {});
            persistentPiaPayments = normalizePersistentPiaPayments(data.persistentPiaPayments || data.appSettings?.persistentPiaPayments || {});
            customSignupCode = String(data.customSignupCode || '').trim();
            editableDefaultSignupCode = /^\d{4}$/.test(String(data.editableDefaultSignupCode || data.appSettings?.editableDefaultSignupCode || '').trim()) ? String(data.editableDefaultSignupCode || data.appSettings?.editableDefaultSignupCode).trim() : requiredPortalSettings.signupCode;
            if (data.weeklyDefaultSignupCodes !== undefined) weeklyDefaultSignupCodes = normalizeWeeklyDefaultSignupCodes(data.weeklyDefaultSignupCodes);
            scheduleMode = String(data.scheduleMode || scheduleMode || 'auto').toLowerCase() === 'manual' ? 'manual' : 'auto';
            currentWeekData = data.currentWeekData ?? {
                weekNumber: null,
                year: null,
                releaseDate: null,
                whiteTeam: [],
                darkTeam: []
            };
            // Load new settings
            maintenanceMode = data.maintenanceMode ?? false;
            customTitle = data.customTitle ?? `Phan's ${getGameDayName()} Hockey`;
            announcementEnabled = data.announcementEnabled ?? false;
            announcementText = data.announcementText ?? '';
            rosterReleaseAnnouncementText = String(data.rosterReleaseAnnouncementText || '').trim() || buildRosterReleasePaymentAnnouncement();
            announcementImages = Array.isArray(data.announcementImages) ? data.announcementImages : [];
            collectorPageEnabled = data.collectorPageEnabled ?? data.appSettings?.collectorPageEnabled ?? false;
            if (!isManualScheduleMode() && shouldAutoBuildMissingSchedules(data)) {
                buildAutoSchedulesFromGameTime(gameTime, gameDate);
            }
            if (!rosterReleased) collectorPageEnabled = false; // file-mode weekly reset/default guard
            refreshDynamicSignupCode();
        } else {
            gameDate = calculateNextGameDate();
        }
    } catch (err) {
        console.error('Error loading data:', err);
        gameDate = calculateNextGameDate();
        refreshDynamicSignupCode();
    }
}

// FIX: Use ET timezone for calculateNextFriday
function calculateNextFriday() {
    return calculateNextGameDate();
}

function formatGameDate(dateString) {
    if (!dateString) return "TBD";
    const date = new Date(dateString + 'T00:00:00');
    const options = { weekday: 'long', month: 'long', day: 'numeric', year: 'numeric' };
    return date.toLocaleDateString('en-US', options);
}

function capitalizeNamePart(part) {
    return String(part || '')
        .toLowerCase()
        .replace(/(^|[\s'-])([a-z])/g, (m, sep, chr) => sep + chr.toUpperCase());
}

function capitalizeFullName(name) {
    return String(name || '')
        .trim()
        .split(/\s+/)
        .map(capitalizeNamePart)
        .join(' ');
}

function normalizeNickname(nickname) {
    return String(nickname || '').trim().slice(0, 100);
}

function getRosterFirstName(player = {}) {
    return String(player.firstName || '').trim();
}

function getReleasedRosterFirstName(player = {}) {
    const first = String(player.firstName || '').trim();
    const nickname = normalizeNickname(player.nickname);
    // On the public released roster, an admin nickname supersedes the signup name.
    // The player's real first/last name remains unchanged everywhere else.
    return nickname || first;
}

function getRosterFullName(player = {}) {
    return `${getRosterFirstName(player)} ${String(player.lastName || '').trim()}`.trim();
}

function normalizePhoneDigits(phone) {
    let cleaned = String(phone || '').replace(/\D/g, '');
    if (cleaned.length === 11 && cleaned.startsWith('1')) {
        cleaned = cleaned.slice(1);
    }
    return cleaned;
}

function getGameStartEtDate() {
    const safeDate = String(getCurrentRosterGameDate() || '').trim();
    if (!/^\d{4}-\d{2}-\d{2}$/.test(safeDate)) return null;

    const [year, month, day] = safeDate.split('-').map(value => parseInt(value, 10));
    if (![year, month, day].every(Number.isFinite)) return null;

    const parsedTime = parseGameTimeString(getCurrentRosterGameTime());
    return new Date(year, month - 1, day, parsedTime.hour24, parsedTime.minute, 0, 0);
}

function parseCancellationDeadlineLocal(value) {
    const text = String(value || '');

    if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(text)) {
        return null;
    }

    const [y,m,d,h,min] = text.split(/[-T:]/).map(Number);
    const result = new Date(y,m-1,d,h,min,0,0);

    return formatCancellationDeadlineLocal(result) === text
        ? result : null;
}

function formatCancellationDeadlineLocal(date) {
    if (!date || !Number.isFinite(date.getTime())) {
        return null;
    }

    const pad = value => String(value).padStart(2,'0');

    return `${date.getFullYear()}-${pad(date.getMonth()+1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function getScheduledCancellationDeadline(gameStart) {
    if (!gameStart || !Number.isFinite(gameStart.getTime())) {
        return null;
    }

    const released = getEffectiveRosterReleasedState();

    // A released roster retains its original deadline
    // even if the next release schedule is changed.
    if (released && currentWeekData?.cancellationDeadlineAt) {
        const saved = parseCancellationDeadlineLocal(
            currentWeekData.cancellationDeadlineAt
        );

        if (saved && saved <= gameStart) {
            return {
                deadline:saved,
                source:currentWeekData.cancellationDeadlineSource
            };
        }

        return null;
    }


    return {
        deadline:
            parseCancellationDeadlineLocal(
                currentGameReleaseOverride()?.at
            ) || new Date(
                gameStart.getTime() - 5 * 3600000
            ),
        source: rosterReleaseSchedule?.enabled
            ? 'scheduled-release'
            : 'legacy-cutoff'
    };
}


function getCancellationTimingStatus(
    etNow = getCurrentETTime()
) {
    const gameStart = getGameStartEtDate();

    const schedule = getScheduledCancellationDeadline(
        gameStart
    );

    const deadline = schedule?.deadline || null;

    const rosterRelease =
        schedule?.source === 'scheduled-release'
        ? deadline : null;

    return {
        gameStart,
        deadline,
        deadlineSource:schedule?.source || null,
        rosterRelease,
        hoursUntilGame:gameStart
            ? (gameStart-etNow)/3600000 : null,
        hoursUntilRosterRelease:rosterRelease
            ? (rosterRelease-etNow)/3600000 : null,

        // Close exactly at the deadline. Missing or
        // invalid schedules fail closed.
        isLateCancelWindow:
            !deadline || etNow >= deadline
    };
}


// BEGIN CANCELLATION DEADLINE NOTICE

function buildCancellationDeadlineNotice(timing) {
    if (!timing || !timing.gameStart ||
        !Number.isFinite(timing.gameStart.getTime())) {
        return null;
    }

    const deadline = timing.deadline;
    if (!deadline) return null;

    if (!Number.isFinite(deadline.getTime())) return null;

    const label = new Intl.DateTimeFormat('en-US', {
        weekday: 'long',
        month: 'long',
        day: 'numeric',
        hour: 'numeric',
        minute: '2-digit',
        hour12: true
    }).format(deadline).replace(' at ', ' • ') + ' ET';

    return {
        label,
        passed: !!timing.isLateCancelWindow,
        source: timing.deadlineSource,
        local: formatCancellationDeadlineLocal(deadline)
    };
}

// END CANCELLATION DEADLINE NOTICE

function appendCancellationLog(entry) {
    const normalized = {
        id: entry && entry.id !== undefined ? entry.id : Date.now(),
        firstName: String(entry?.firstName || '').trim(),
        lastName: String(entry?.lastName || '').trim(),
        phone: String(entry?.phone || '').trim(),
        rating: entry?.rating ?? null,
        isGoalie: !!entry?.isGoalie,
        paymentMethod: entry?.paymentMethod ?? '',
        source: entry?.source || 'player',
        action: entry?.action || 'cancelled',
        cancelledAt: entry?.cancelledAt || new Date().toISOString(),
        cancelledBy: entry?.cancelledBy || 'player',
        notes: entry?.notes || ''
    };
    cancelledRegistrations = Array.isArray(cancelledRegistrations) ? cancelledRegistrations : [];
    cancelledRegistrations.unshift(normalized);
    if (cancelledRegistrations.length > 250) {
        cancelledRegistrations = cancelledRegistrations.slice(0, 250);
    }
    return normalized;
}

function validatePhoneNumber(phone) {
    const cleaned = normalizePhoneDigits(phone);
    return cleaned.length === 10;
}


function getPersistentRatingKeyForPlayer(player = {}) {
    const phoneKey = normalizePhoneDigits(player.phone || '');
    if (phoneKey && phoneKey.length === 10) return `phone:${phoneKey}`;

    const first = String(player.firstName || '').trim().toLowerCase();
    const last = String(player.lastName || '').trim().toLowerCase();
    if (first || last) return `name:${first}|${last}`;
    return '';
}

function normalizePersistentAdminRatings(input = {}) {
    const output = {};
    if (!input || typeof input !== 'object') return output;
    for (const [rawKey, rawValue] of Object.entries(input)) {
        const value = Number(rawValue);
        if (!Number.isFinite(value)) continue;
        const rating = Math.max(1, Math.min(10, Math.round(value * 10) / 10));
        const key = String(rawKey || '').trim();
        if (key) output[key] = rating;
    }
    return output;
}

function rememberPersistentAdminRating(player = {}, ratingValue) {
    if (ratingValue == null || ratingValue === '') return false;

    const key = getPersistentRatingKeyForPlayer(player);
    const value = Number(ratingValue);
    if (!key || !Number.isFinite(value)) return false;
    persistentAdminRatings = normalizePersistentAdminRatings(persistentAdminRatings);
    persistentAdminRatings[key] = Math.max(1, Math.min(10, Math.round(value * 10) / 10));
    return true;
}


function normalizePersistentPlayerNicknames(input = {}) {
    const output = {};
    if (!input || typeof input !== 'object') return output;
    for (const [rawKey, rawValue] of Object.entries(input)) {
        const key = String(rawKey || '').trim();
        const nickname = normalizeNickname(rawValue);
        if (key && nickname) output[key] = nickname;
    }
    return output;
}

function rememberPersistentPlayerNickname(player = {}, nicknameValue = player?.nickname) {
    const key = getPersistentRatingKeyForPlayer(player);
    const nickname = normalizeNickname(nicknameValue);
    if (!key) return false;
    persistentPlayerNicknames = normalizePersistentPlayerNicknames(persistentPlayerNicknames);
    if (nickname) {
        persistentPlayerNicknames[key] = nickname;
    } else {
        delete persistentPlayerNicknames[key];
    }
    return true;
}


function getPersistentPhoneOverrideKey(player = {}) {
    const first = String(player.firstName || '').trim().toLowerCase().replace(/\s+/g, ' ');
    const last = String(player.lastName || '').trim().toLowerCase().replace(/\s+/g, ' ');
    if (!first && !last) return '';
    return `name:${first}|${last}`;
}

function normalizePersistentPhoneOverrides(input = {}) {
    const output = {};
    if (!input || typeof input !== 'object') return output;
    for (const [rawKey, rawValue] of Object.entries(input)) {
        const key = String(rawKey || '').trim();
        const phone = formatPhoneNumber(rawValue);
        if (!key.startsWith('name:') || !validatePhoneNumber(phone)) continue;
        output[key] = phone;
    }
    return output;
}

function rememberPersistentPhoneOverride(player = {}, phoneValue = player?.phone) {
    const key = getPersistentPhoneOverrideKey(player);
    const phone = formatPhoneNumber(phoneValue);
    if (!key || !validatePhoneNumber(phone)) return false;
    persistentPhoneOverrides = normalizePersistentPhoneOverrides(persistentPhoneOverrides);
    persistentPhoneOverrides[key] = phone;
    return true;
}

function getPersistentPhoneOverride(player = {}) {
    persistentPhoneOverrides = normalizePersistentPhoneOverrides(persistentPhoneOverrides);
    const key = getPersistentPhoneOverrideKey(player);
    if (!key) return '';
    const savedPhone = persistentPhoneOverrides[key];
    return savedPhone && validatePhoneNumber(savedPhone) ? formatPhoneNumber(savedPhone) : '';
}

function applyPersistentPhoneOverride(player = {}) {
    if (!player || typeof player !== 'object') return player;
    const savedPhone = getPersistentPhoneOverride(player);
    if (savedPhone) player.phone = savedPhone;
    return player;
}


function getETDateString(date = getCurrentETTime()) {
    const d = date instanceof Date ? date : getCurrentETTime();
    const y = d.getFullYear();
    const m = String(d.getMonth() + 1).padStart(2, '0');
    const day = String(d.getDate()).padStart(2, '0');
    return `${y}-${m}-${day}`;
}

function isPiaDateExpired(piaDate, referenceDate = getCurrentETTime()) {
    const cleanDate = normalizePiaDate(piaDate);
    if (!cleanDate) return true;
    // PIA remains active through the expiry date. It expires the next ET day.
    return cleanDate < getETDateString(referenceDate);
}

function normalizePersistentPiaPayments(input = {}) {
    const output = {};
    if (!input || typeof input !== 'object') return output;
    for (const [rawKey, rawValue] of Object.entries(input)) {
        const key = String(rawKey || '').trim();
        const value = rawValue && typeof rawValue === 'object' ? rawValue : {};
        const piaDate = normalizePiaDate(value.piaDate);
        if (!key || !piaDate || isPiaDateExpired(piaDate)) continue;
        output[key] = {
            paymentStatus: 'pia',
            paid: true,
            // The amount entered when PIA is first marked belongs to that game/week only.
            // Persist the PIA entitlement/date, but never carry that collected amount into a later roster.
            paidAmount: 0,
            paymentMethod: normalizeCollectionPaymentMethod(value.paymentMethod, 'E-Transfer'),
            piaDate
        };
    }
    return output;
}

function forgetPersistentPiaPayment(player = {}) {
    const key = getPersistentRatingKeyForPlayer(player);
    if (!key) return false;
    persistentPiaPayments = normalizePersistentPiaPayments(persistentPiaPayments);
    if (Object.prototype.hasOwnProperty.call(persistentPiaPayments, key)) {
        delete persistentPiaPayments[key];
        return true;
    }
    return false;
}

function rememberPersistentPiaPayment(player = {}, referenceDate = getCurrentETTime()) {
    const key = getPersistentRatingKeyForPlayer(player);
    if (!key) return false;
    persistentPiaPayments = normalizePersistentPiaPayments(persistentPiaPayments);
    const status = normalizePaymentStatus(player.paymentStatus, player);
    const piaDate = normalizePiaDate(player.piaDate);

    if (status !== 'pia' || !piaDate || isPiaDateExpired(piaDate, referenceDate)) {
        delete persistentPiaPayments[key];
        return false;
    }

    persistentPiaPayments[key] = {
        paymentStatus: 'pia',
        paid: true,
        // Keep PIA active through its expiry date, but do not carry the original payment
        // amount forward when this player is restored/added to a later roster.
        paidAmount: 0,
        paymentMethod: normalizeCollectionPaymentMethod(player.paymentMethod, 'E-Transfer'),
        piaDate
    };
    return true;
}

function getPersistentPiaPayment(player = {}, referenceDate = getCurrentETTime()) {
    persistentPiaPayments = normalizePersistentPiaPayments(persistentPiaPayments);
    const primaryKey = getPersistentRatingKeyForPlayer(player);
    if (primaryKey && persistentPiaPayments[primaryKey]) {
        const saved = persistentPiaPayments[primaryKey];
        if (!isPiaDateExpired(saved.piaDate, referenceDate)) return saved;
        delete persistentPiaPayments[primaryKey];
    }

    const phoneKey = normalizePhoneDigits(player.phone || '');
    const phoneMapKey = phoneKey ? `phone:${phoneKey}` : '';
    if (phoneMapKey && persistentPiaPayments[phoneMapKey]) {
        const saved = persistentPiaPayments[phoneMapKey];
        if (!isPiaDateExpired(saved.piaDate, referenceDate)) return saved;
        delete persistentPiaPayments[phoneMapKey];
    }

    const first = String(player.firstName || '').trim().toLowerCase();
    const last = String(player.lastName || '').trim().toLowerCase();
    const nameKey = `name:${first}|${last}`;
    if ((first || last) && persistentPiaPayments[nameKey]) {
        const saved = persistentPiaPayments[nameKey];
        if (!isPiaDateExpired(saved.piaDate, referenceDate)) return saved;
        delete persistentPiaPayments[nameKey];
    }

    return null;
}

function applyPersistentPiaPayment(player = {}, referenceDate = getCurrentETTime()) {
    if (!player || typeof player !== 'object') return player;
    const saved = getPersistentPiaPayment(player, referenceDate);
    if (!saved) return player;
    return applyPaymentStatusToPlayer(player, 'pia', {
        piaDate: saved.piaDate,
        paidAmount: saved.paidAmount,
        paymentMethod: saved.paymentMethod
    });
}

function rememberCurrentPiaPaymentsAndExpire(referenceDate = getCurrentETTime()) {
    let activeCount = 0;
    const activeEntries = [
        ...(Array.isArray(players) ? players : []),
        ...(Array.isArray(waitlist) ? waitlist : [])
    ];

    for (const player of activeEntries) {
        if (!player) continue;
        if (normalizePaymentStatus(player.paymentStatus, player) !== 'pia') {
            forgetPersistentPiaPayment(player);
            continue;
        }
        if (rememberPersistentPiaPayment(player, referenceDate)) {
            activeCount += 1;
        } else {
            applyPaymentStatusToPlayer(player, 'owes');
        }
    }

    persistentPiaPayments = normalizePersistentPiaPayments(persistentPiaPayments);
    return activeCount;
}

function rememberCurrentPlayerNicknames() {
    let rememberedCount = 0;
    const activeEntries = [
        ...(Array.isArray(players) ? players : []),
        ...(Array.isArray(waitlist) ? waitlist : [])
    ];

    for (const player of activeEntries) {
        const nickname = normalizeNickname(player?.nickname);
        if (!nickname) continue;
        if (rememberPersistentPlayerNickname(player, nickname)) rememberedCount += 1;
    }

    return rememberedCount;
}

function getPersistentPlayerNickname(player = {}) {
    persistentPlayerNicknames = normalizePersistentPlayerNicknames(persistentPlayerNicknames);
    const primaryKey = getPersistentRatingKeyForPlayer(player);
    if (primaryKey && persistentPlayerNicknames[primaryKey]) return persistentPlayerNicknames[primaryKey];

    const phoneKey = normalizePhoneDigits(player.phone || '');
    if (phoneKey && persistentPlayerNicknames[`phone:${phoneKey}`]) return persistentPlayerNicknames[`phone:${phoneKey}`];

    const first = String(player.firstName || '').trim().toLowerCase();
    const last = String(player.lastName || '').trim().toLowerCase();
    const nameKey = `name:${first}|${last}`;
    if ((first || last) && persistentPlayerNicknames[nameKey]) return persistentPlayerNicknames[nameKey];

    return '';
}

function applyPersistentPlayerNickname(player = {}) {
    if (!player || typeof player !== 'object') return player;
    const savedNickname = getPersistentPlayerNickname(player);
    if (savedNickname) player.nickname = savedNickname;
    return player;
}

function rememberCurrentAdminRatings() {
    let rememberedCount = 0;
    const activeEntries = [
        ...(Array.isArray(players) ? players : []),
        ...(Array.isArray(waitlist) ? waitlist : [])
    ];

    for (const player of activeEntries) {
        if (!player) continue;

        const ratingValue =
            getPersistentAdminRating(player)
            ?? player.adminRating;

        if (ratingValue == null) continue;
        const before = JSON.stringify(normalizePersistentAdminRatings(persistentAdminRatings));
        if (rememberPersistentAdminRating(player, ratingValue)) {
            const after = JSON.stringify(normalizePersistentAdminRatings(persistentAdminRatings));
            if (before !== after) rememberedCount += 1;
        }
    }

    return rememberedCount;
}

function getPersistentAdminRating(player = {}) {
    persistentAdminRatings = normalizePersistentAdminRatings(persistentAdminRatings);
    const primaryKey = getPersistentRatingKeyForPlayer(player);
    if (primaryKey && persistentAdminRatings[primaryKey] != null) return Number(persistentAdminRatings[primaryKey]);

    const phoneKey = normalizePhoneDigits(player.phone || '');
    if (phoneKey && persistentAdminRatings[`phone:${phoneKey}`] != null) return Number(persistentAdminRatings[`phone:${phoneKey}`]);

    const first = String(player.firstName || '').trim().toLowerCase();
    const last = String(player.lastName || '').trim().toLowerCase();
    const nameKey = `name:${first}|${last}`;
    if ((first || last) && persistentAdminRatings[nameKey] != null) return Number(persistentAdminRatings[nameKey]);

    return null;
}

function applyPersistentAdminRating(player = {}) {
    if (!player || typeof player !== 'object') return player;
    const savedRating = getPersistentAdminRating(player);
    if (savedRating == null || !Number.isFinite(Number(savedRating))) return player;

    const rating = Math.max(1, Math.min(10, Math.round(Number(savedRating) * 10) / 10));
    const derived = Number.isFinite(Number(player.derivedRating)) ? Math.round(Number(player.derivedRating) * 10) / 10 : rating;
    player.adminRating = rating;
    player.adminAdjustment = Math.round((rating - derived) * 10) / 10;
    player.finalRating = rating;
    player.rating = rating;
    return player;
}

function formatPhoneNumber(phone) {
    const cleaned = normalizePhoneDigits(phone);
    const match = cleaned.match(/^(\d{3})(\d{3})(\d{4})$/);
    if (match) {
        return '(' + match[1] + ') ' + match[2] + '-' + match[3];
    }
    return phone;
}


function clampRating(value, min = 1, max = 10) {
    const num = Number(value);
    if (!Number.isFinite(num)) return min;
    return Math.max(min, Math.min(max, num));
}

function roundRating(value) {
    return Math.round(clampRating(value) * 10) / 10;
}

const LEVEL_PLAY_RATING_MAP = {
    beginner: 4.0,
    intermediate: 5.5,
    competitive: 7.0,
    junior: 8.5
};

const LEVEL_PLAY_BOOST_MAP = {
    beginner: 0.0,
    intermediate: 0.2,
    competitive: 0.45,
    junior: 0.7
};

function normalizeSkillProfile(input = {}) {
    const ratingMode = String(input.ratingMode || '').toLowerCase() === 'direct' ? 'direct' : 'profile';

    if (ratingMode === 'direct') {
        const directRatingNum = Number(input.directRating ?? input.rating);
        const missing = [];
        if (!Number.isFinite(directRatingNum)) missing.push('direct rating');
        const directRating = roundRating(directRatingNum);
        return {
            ratingMode: 'direct',
            directRating,
            skatingRating: null,
            puckSkillsRating: null,
            hockeySenseRating: null,
            conditioningRating: null,
            effortRating: null,
            passingRating: null,
            shootingRating: null,
            defensiveRating: null,
            shiftDisciplineRating: null,
            speedBurstRating: null,
            levelPlayed: '',
            positionPlayed: '',
            peerComparison: '',
            confidenceLevel: '',
            selfRatingRaw: directRating,
            derivedRating: directRating,
            finalRating: directRating,
            adminRating: null,
            adminAdjustment: 0,
            missing
        };
    }

    const skating = clampRating(input.skatingRating);
    const puckSkills = clampRating(input.puckSkillsRating);
    const hockeySense = clampRating(input.hockeySenseRating);
    const conditioning = clampRating(input.conditioningRating);
    const effort = clampRating(input.effortRating);
    const passing = clampRating(input.passingRating);
    const shooting = clampRating(input.shootingRating);
    const speedBurst = clampRating(input.speedBurstRating);
    const shiftDiscipline = clampRating(input.shiftDisciplineRating);

    const levelPlayed = ['beginner', 'intermediate', 'competitive', 'junior'].includes(String(input.levelPlayed || '').toLowerCase())
        ? String(input.levelPlayed).toLowerCase()
        : '';
    const positionPlayed = '';

    const missing = [];
    if (!Number.isFinite(Number(input.skatingRating))) missing.push('skating');
    if (!Number.isFinite(Number(input.puckSkillsRating))) missing.push('puck control');
    if (!Number.isFinite(Number(input.hockeySenseRating))) missing.push('hockey IQ');
    if (!Number.isFinite(Number(input.passingRating))) missing.push('passing / playmaking');
    if (!Number.isFinite(Number(input.shootingRating))) missing.push('shooting / finishing');
    if (!Number.isFinite(Number(input.speedBurstRating))) missing.push('first 3 strides / speed burst');
    if (!Number.isFinite(Number(input.conditioningRating))) missing.push('conditioning');
    if (!Number.isFinite(Number(input.effortRating))) missing.push('compete / effort');
    if (!Number.isFinite(Number(input.shiftDisciplineRating))) missing.push('shift discipline / line changes');
    if (!levelPlayed) missing.push('highest recent level played');

    // Phan Friday 1-10 formula: inputs are 1-5, converted to 3.0-9.8.
    // Weights: skating 17, speed burst 8, conditioning 15, puck 14, IQ 14, passing 10, shooting 8, compete 9, shift discipline 5.
    const weightedFivePointScore = (
        (skating * 17) +
        (speedBurst * 8) +
        (conditioning * 15) +
        (puckSkills * 14) +
        (hockeySense * 14) +
        (passing * 10) +
        (shooting * 8) +
        (effort * 9) +
        (shiftDiscipline * 5)
    ) / 100;

    const levelMinimums = { beginner: 3.0, intermediate: 5.0, competitive: 7.0, junior: 8.0 };
    let derivedRating = roundRating(weightedFivePointScore * 2);
    if (levelMinimums[levelPlayed]) derivedRating = Math.max(derivedRating, levelMinimums[levelPlayed]);
    derivedRating = roundRating(Math.max(3.0, Math.min(9.8, derivedRating)));
    const weightedSkill = derivedRating;

    return {
        ratingMode: 'profile',
        directRating: null,
        skatingRating: skating,
        puckSkillsRating: puckSkills,
        hockeySenseRating: hockeySense,
        conditioningRating: conditioning,
        effortRating: effort,
        passingRating: passing,
        shootingRating: shooting,
        defensiveRating: null,
        shiftDisciplineRating: shiftDiscipline,
        speedBurstRating: speedBurst,
        levelPlayed,
        positionPlayed: '',
        peerComparison: '',
        confidenceLevel: '',
        selfRatingRaw: weightedSkill,
        derivedRating,
        finalRating: derivedRating,
        adminRating: null,
        adminAdjustment: 0,
        missing
    };
}

function roundAdminAdjustment(value) {
    const numeric = Number(value);
    return Number.isFinite(numeric)
        ? Math.round(numeric * 10) / 10
        : 0;
}

function hydratePlayerRatingProfile(player = {}) {
    const fallbackRating = roundRating(player.rating ?? player.finalRating ?? player.derivedRating ?? 5);
    const savedPersistentRating = getPersistentAdminRating(player);
    const finalRating = roundRating(savedPersistentRating ?? player.adminRating ?? player.finalRating ?? player.rating ?? player.derivedRating ?? fallbackRating);
    const derivedRating = roundRating(player.derivedRating ?? finalRating);
    const adminRating = savedPersistentRating == null ? (player.adminRating == null ? null : roundRating(player.adminRating)) : roundRating(savedPersistentRating);
    const adminAdjustment = roundAdminAdjustment(player.adminAdjustment ?? ((adminRating == null ? finalRating : adminRating) - derivedRating));

    return {
        ...player,
        skatingRating: clampRating(player.skatingRating ?? derivedRating),
        puckSkillsRating: clampRating(player.puckSkillsRating ?? derivedRating),
        hockeySenseRating: clampRating(player.hockeySenseRating ?? derivedRating),
        conditioningRating: clampRating(player.conditioningRating ?? derivedRating),
        effortRating: clampRating(player.effortRating ?? derivedRating),
        passingRating: clampRating(player.passingRating ?? player.puckSkillsRating ?? derivedRating),
        shootingRating: clampRating(player.shootingRating ?? derivedRating),
        defensiveRating: clampRating(player.defensiveRating ?? player.hockeySenseRating ?? derivedRating),
        shiftDisciplineRating: clampRating(player.shiftDisciplineRating ?? player.hockeySenseRating ?? player.conditioningRating ?? derivedRating),
        speedBurstRating: clampRating(player.speedBurstRating ?? player.skatingRating ?? derivedRating),
        levelPlayed: player.levelPlayed || '',
        positionPlayed: player.positionPlayed || '',
        peerComparison: player.peerComparison || '',
        confidenceLevel: player.confidenceLevel || '',
        selfRatingRaw: roundRating(player.selfRatingRaw ?? derivedRating),
        derivedRating,
        adminRating,
        adminAdjustment,
        finalRating,
        rating: finalRating
    };
}

function buildPlayerFromSkillProfile(basePlayer, skillProfile = {}) {
    const profile = normalizeSkillProfile(skillProfile);
    return hydratePlayerRatingProfile({
        ...basePlayer,
        skatingRating: profile.skatingRating,
        puckSkillsRating: profile.puckSkillsRating,
        hockeySenseRating: profile.hockeySenseRating,
        conditioningRating: profile.conditioningRating,
        effortRating: profile.effortRating,
        passingRating: profile.passingRating,
        shootingRating: profile.shootingRating,
        defensiveRating: profile.defensiveRating,
        shiftDisciplineRating: profile.shiftDisciplineRating,
        speedBurstRating: profile.speedBurstRating,
        levelPlayed: profile.levelPlayed,
        positionPlayed: profile.positionPlayed,
        peerComparison: profile.peerComparison,
        confidenceLevel: profile.confidenceLevel,
        selfRatingRaw: profile.selfRatingRaw,
        derivedRating: profile.derivedRating,
        adminRating: null,
        adminAdjustment: 0,
        finalRating: profile.finalRating,
        rating: profile.finalRating
    });
}


function getNextAutoPromoteWaitlistIndex(options = {}) {
    const preferGoalie = options && typeof options.preferGoalie === 'boolean' ? options.preferGoalie : null;
    return waitlist.findIndex(p => {
        if (!p || p.bypassAutoPromote === true) return false;
        if (preferGoalie === null) return true;
        return !!p.isGoalie === preferGoalie;
    });
}

function extractWaitlistPlayerToPromote(options = {}) {
    const index = getNextAutoPromoteWaitlistIndex(options);
    if (index === -1) return null;
    const [player] = waitlist.splice(index, 1);
    return player || null;
}

function buildPromotedRosterPlayer(waitlistPlayer, team = null, metadata = {}) {
    if (!waitlistPlayer) return null;
    const subbedInForName = String(metadata.subbedInForName || '').trim();
    return hydratePlayerRatingProfile({
        id: waitlistPlayer.id,
        firstName: waitlistPlayer.firstName,
        lastName: waitlistPlayer.lastName,
        phone: waitlistPlayer.phone,
        paymentMethod: waitlistPlayer.paymentMethod,
        paid: false,
        paidAmount: null,
        rating: parseInt(waitlistPlayer.rating) || 5,
        skatingRating: waitlistPlayer.skatingRating,
        puckSkillsRating: waitlistPlayer.puckSkillsRating,
        hockeySenseRating: waitlistPlayer.hockeySenseRating,
        conditioningRating: waitlistPlayer.conditioningRating,
        effortRating: waitlistPlayer.effortRating,
        passingRating: waitlistPlayer.passingRating,
        shootingRating: waitlistPlayer.shootingRating,
        defensiveRating: waitlistPlayer.defensiveRating,
        shiftDisciplineRating: waitlistPlayer.shiftDisciplineRating,
        speedBurstRating: waitlistPlayer.speedBurstRating,
        levelPlayed: waitlistPlayer.levelPlayed,
        positionPlayed: waitlistPlayer.positionPlayed,
        peerComparison: waitlistPlayer.peerComparison,
        confidenceLevel: waitlistPlayer.confidenceLevel,
        selfRatingRaw: waitlistPlayer.selfRatingRaw,
        derivedRating: waitlistPlayer.derivedRating,
        finalRating: waitlistPlayer.finalRating,
        isGoalie: waitlistPlayer.isGoalie,
        bypassAutoPromote: false,
        team: team || null,
        registeredAt: waitlistPlayer.registeredAt || waitlistPlayer.joinedAt || new Date().toISOString(),
        rulesAgreed: true,
        promotedFromWaitlist: !!metadata.promotedFromWaitlist,
        lateAddedAfterRelease: !!metadata.lateAddedAfterRelease,
        subbedInForPlayerId: metadata.subbedInForPlayerId ?? null,
        subbedInForName: subbedInForName || null,
        subbedInAt: metadata.subbedInAt || new Date().toISOString()
    });
}

function syncCurrentWeekTeamsFromPlayers() {
    const whitePlayers = Array.isArray(players) ? players.filter(p => p && p.team === 'White') : [];
    const darkPlayers = Array.isArray(players) ? players.filter(p => p && p.team === 'Dark') : [];

    currentWeekData = {
        ...(currentWeekData || {}),
        whiteTeam: whitePlayers.map(player => ({ ...player })),
        darkTeam: darkPlayers.map(player => ({ ...player }))
    };
}

function chooseReleasedRosterTeam(player) {
    const white = players.filter(
        p => p !== player && p.team === 'White'
    );
    const dark = players.filter(
        p => p !== player && p.team === 'Dark'
    );

    const count = player.isGoalie
        ? countGoaliesOnTeam
        : countSkatersOnTeam;

    const whiteCount = count(white);
    const darkCount = count(dark);

    if (whiteCount < darkCount) return 'White';
    if (darkCount < whiteCount) return 'Dark';

    const whiteObjective = computeTeamBalanceObjective(
        [...white, player], dark
    );

    const darkObjective = computeTeamBalanceObjective(
        white, [...dark, player]
    );

    return whiteObjective <= darkObjective
        ? 'White'
        : 'Dark';
}

function rebalanceReleasedRoster(reason = 'roster-change') {
    if (!getEffectiveRosterReleasedState()) {
        syncCurrentWeekTeamsFromPlayers();
        return null;
    }

    rosterReleased = true;
    collectorPageEnabled = true;

    // Preserve all existing White/Dark assignments.
    // Assign only players without a valid team.
    for (const player of players) {
        if (player.team !== 'White' && player.team !== 'Dark') {
            player.team = chooseReleasedRosterTeam(player);
        }
    }

    syncCurrentWeekTeamsFromPlayers();

    return {
        whiteTeam: currentWeekData.whiteTeam,
        darkTeam: currentWeekData.darkTeam
    };
}

function isDuplicatePlayer(firstName, lastName, phone) {
    const normalizedName = (capitalizeFullName(firstName) + ' ' + capitalizeFullName(lastName)).toLowerCase().trim();
    const normalizedPhone = normalizePhoneDigits(phone);
    
    const inPlayers = players.find(p => 
        (p.firstName + ' ' + p.lastName).toLowerCase().trim() === normalizedName ||
        p.phone.replace(/\D/g, '') === normalizedPhone
    );
    
    const inWaitlist = waitlist.find(p => 
        (p.firstName + ' ' + p.lastName).toLowerCase().trim() === normalizedName ||
        p.phone.replace(/\D/g, '') === normalizedPhone
    );
    
    return inPlayers || inWaitlist;
}

function getPlayerCount() {
    return players.filter(p => !p.isGoalie).length;
}

function getGoalieCount() {
    return players.filter(p => p.isGoalie).length;
}

function isGoalieSpotsAvailable() {
    return getGoalieCount() < maxGoalies;
}

function getLevelPlayedBoost(levelPlayed) {
    return LEVEL_PLAY_BOOST_MAP[String(levelPlayed || '').toLowerCase()] ?? 0;
}

function getPlayerProfileScore(player) {
    const profile = hydratePlayerRatingProfile(player);
    return roundRating(
        (profile.skatingRating * 0.17) +
        (profile.speedBurstRating * 0.09) +
        (profile.puckSkillsRating * 0.13) +
        (profile.passingRating * 0.15) +
        (profile.shootingRating * 0.11) +
        (profile.hockeySenseRating * 0.22) +
        (profile.conditioningRating * 0.05) +
        (profile.effortRating * 0.08) +
        (getLevelPlayedBoost(profile.levelPlayed) * 0.06)
    );
}

function getPlayerBalanceScore(player) {
    const profile = hydratePlayerRatingProfile(player);
    const finalRating = roundRating(profile.finalRating ?? profile.rating ?? 5);
    if (profile.adminRating != null) {
        return roundRating(profile.adminRating);
    }

    const profileScore = getPlayerProfileScore(profile);
    return roundRating((finalRating * 0.75) + (profileScore * 0.25));
}

function summarizeTeamMetrics(team = []) {
    const skaters = team.filter(p => !p.isGoalie);
    const goalies = team.filter(p => p.isGoalie);

    const sumField = (arr, getter) => arr.reduce((sum, item) => sum + getter(hydratePlayerRatingProfile(item)), 0);
    const sumSkill = (arr, field) => sumField(
        arr,
        profile => profile.adminRating != null
            ? roundRating(profile.adminRating)
            : profile[field]
    );

    const goalieImpact = goalies.reduce((sum, goalie) => sum + (getPlayerBalanceScore(goalie) * 1.25), 0);

    return {
        skaterCount: skaters.length,
        totalBalance: sumField(skaters, p => getPlayerBalanceScore(p)) + goalieImpact,
        skating: sumSkill(skaters, 'skatingRating'),
        puckSkills: sumSkill(skaters, 'puckSkillsRating'),
        hockeySense: sumSkill(skaters, 'hockeySenseRating'),
        conditioning: sumSkill(skaters, 'conditioningRating'),
        effort: sumSkill(skaters, 'effortRating'),
        passing: sumSkill(skaters, 'passingRating'),
        shooting: sumSkill(skaters, 'shootingRating'),
        speedBurst: sumSkill(skaters, 'speedBurstRating'),
        defenceCount: skaters.filter(p => ['defence','both','utility'].includes(String(p.positionPlayed || '').toLowerCase())).length,
        forwardCount: skaters.filter(p => ['forward','both','utility'].includes(String(p.positionPlayed || '').toLowerCase())).length,
        goalieImpact,
        averageFinalRating: team.length ? roundRating(sumField(team, p => p.finalRating ?? p.rating ?? 5) / team.length) : 0
    };
}

function computeTeamBalanceObjective(whiteTeam = [], darkTeam = []) {
    const white = summarizeTeamMetrics(whiteTeam);
    const dark = summarizeTeamMetrics(darkTeam);
    return (
        Math.abs(white.totalBalance - dark.totalBalance) * 1.0 +
        Math.abs(white.skating - dark.skating) * 0.9 +
        Math.abs(white.hockeySense - dark.hockeySense) * 1.1 +
        Math.abs(white.effort - dark.effort) * 0.7 +
        Math.abs(white.puckSkills - dark.puckSkills) * 0.45 +
        Math.abs(white.passing - dark.passing) * 0.65 +
        Math.abs(white.shooting - dark.shooting) * 0.6 +
        Math.abs(white.speedBurst - dark.speedBurst) * 0.55 +
        Math.abs(white.conditioning - dark.conditioning) * 0.35 +
        Math.abs(white.defenceCount - dark.defenceCount) * 1.25 +
        Math.abs(white.forwardCount - dark.forwardCount) * 0.75 +
        Math.abs(white.goalieImpact - dark.goalieImpact) * 1.1 +
        Math.abs(white.skaterCount - dark.skaterCount) * 2.0
    );
}


function getTargetSkaterCounts(totalSkaters) {
    const total = Math.max(0, Number(totalSkaters) || 0);
    return {
        white: Math.ceil(total / 2),
        dark: Math.floor(total / 2)
    };
}

function countSkatersOnTeam(team = []) {
    return team.filter(p => p && !p.isGoalie).length;
}


function countGoaliesOnTeam(team = []) {
    return team.filter(p => p && p.isGoalie).length;
}

function buildRosterTeamRuleValidation(teams = {}) {
    const whiteTeam = Array.isArray(teams.whiteTeam) ? teams.whiteTeam : [];
    const darkTeam = Array.isArray(teams.darkTeam) ? teams.darkTeam : [];
    const whiteSkaters = countSkatersOnTeam(whiteTeam);
    const darkSkaters = countSkatersOnTeam(darkTeam);
    const whiteGoalies = countGoaliesOnTeam(whiteTeam);
    const darkGoalies = countGoaliesOnTeam(darkTeam);
    const totalSkaters = whiteSkaters + darkSkaters;
    const totalGoalies = whiteGoalies + darkGoalies;
    const totalPlayers = totalSkaters + totalGoalies;
    const problems = [];

    // Skaters must always be as even as mathematically possible.
    // With an even skater count, teams must have the same number of skaters.
    // With an odd skater count, one team may only have one extra skater.
    if (Math.abs(whiteSkaters - darkSkaters) > 1) {
        problems.push(`Skater count is uneven: White ${whiteSkaters}, Dark ${darkSkaters}.`);
    }
    if (totalSkaters % 2 === 0 && whiteSkaters !== darkSkaters) {
        problems.push(`Even skater count must split evenly: White ${whiteSkaters}, Dark ${darkSkaters}.`);
    }

    // If two goalies are present, force one goalie per team.
    if (totalGoalies === 2 && (whiteGoalies !== 1 || darkGoalies !== 1)) {
        problems.push(`Two-goalie roster must have one goalie per team: White ${whiteGoalies}, Dark ${darkGoalies}.`);
    }


    // Full-capacity hockey rule: 20 skaters + 2 goalies = 10 skaters and 1 goalie per team.
    if (totalPlayers === getMaxRosterSpots()) {
        if (totalSkaters !== skaterCapacity || totalGoalies !== maxGoalies) {
            problems.push(`Full roster must be ${skaterCapacity} skaters and ${maxGoalies} goalies; found ${totalSkaters} skaters and ${totalGoalies} goalies.`);
        }
        const targetWhiteSkaters = Math.ceil(skaterCapacity / 2);
        const targetDarkSkaters = Math.floor(skaterCapacity / 2);
        const targetWhiteGoalies = Math.ceil(maxGoalies / 2);
        const targetDarkGoalies = Math.floor(maxGoalies / 2);
        if (whiteSkaters !== targetWhiteSkaters || darkSkaters !== targetDarkSkaters || whiteGoalies !== targetWhiteGoalies || darkGoalies !== targetDarkGoalies) {
            problems.push(`Full roster must be White ${targetWhiteSkaters} skaters + ${targetWhiteGoalies} goalie(s) and Dark ${targetDarkSkaters} skaters + ${targetDarkGoalies} goalie(s); found White ${whiteSkaters}+${whiteGoalies}, Dark ${darkSkaters}+${darkGoalies}.`);
        }
    }

    return {
        ok: problems.length === 0,
        problems,
        totalPlayers,
        totalSkaters,
        totalGoalies,
        whiteSkaters,
        darkSkaters,
        whiteGoalies,
        darkGoalies
    };
}

function enforceRosterTeamRules(teams = {}, context = 'roster') {
    const validation = buildRosterTeamRuleValidation(teams);
    if (!validation.ok) {
        const message = `[ROSTER GUARD] ${context}: ${validation.problems.join(' ')}`;
        console.error(message);
        throw new Error(message);
    }
    return validation;
}

function generateFairTeams() {
    const sortByBalance = (a, b) => {
        const diff = getPlayerBalanceScore(b) - getPlayerBalanceScore(a);
        if (diff !== 0) return diff;
        const nameA = `${a.firstName} ${a.lastName}`.toLowerCase();
        const nameB = `${b.firstName} ${b.lastName}`.toLowerCase();
        return nameA.localeCompare(nameB);
    };

    const goalies = players.filter(p => p.isGoalie).map(hydratePlayerRatingProfile).sort(sortByBalance);
    const skaters = players.filter(p => !p.isGoalie).map(hydratePlayerRatingProfile).sort(sortByBalance);

    const sortTeamForDisplay = (team) => team.sort(compareRosterTeamDisplayOrder);

    const assignSkatersAndOptimize = (initialWhite = [], initialDark = [], label = 'default') => {
        let whiteTeam = initialWhite.map(p => ({ ...p, team: 'White' }));
        let darkTeam = initialDark.map(p => ({ ...p, team: 'Dark' }));
        const targetSkaters = getTargetSkaterCounts(skaters.length);

        const tierSize = Math.max(2, Math.min(4, Math.ceil(skaters.length / 5) || 2));
        let snakeLeftToRight = true;

        for (let start = 0; start < skaters.length; start += tierSize) {
            const tier = skaters.slice(start, start + tierSize);
            const preferredOrder = snakeLeftToRight ? ['White', 'Dark'] : ['Dark', 'White'];

            tier.forEach((skater, index) => {
                const preferredTeam = preferredOrder[index % preferredOrder.length];
                const canAddWhite = countSkatersOnTeam(whiteTeam) < targetSkaters.white;
                const canAddDark = countSkatersOnTeam(darkTeam) < targetSkaters.dark;
                const tryWhite = canAddWhite ? [...whiteTeam, { ...skater, team: 'White' }] : null;
                const tryDark = canAddDark ? [...darkTeam, { ...skater, team: 'Dark' }] : null;
                const whiteObjective = tryWhite ? computeTeamBalanceObjective(tryWhite, darkTeam) + (preferredTeam === 'White' ? -0.08 : 0) : Number.POSITIVE_INFINITY;
                const darkObjective = tryDark ? computeTeamBalanceObjective(whiteTeam, tryDark) + (preferredTeam === 'Dark' ? -0.08 : 0) : Number.POSITIVE_INFINITY;

                if (whiteObjective <= darkObjective) {
                    whiteTeam = tryWhite;
                } else if (tryDark) {
                    darkTeam = tryDark;
                }
            });

            snakeLeftToRight = !snakeLeftToRight;
        }

        let improved = true;
        let guard = 0;
        while (improved && guard < 60) {
            improved = false;
            guard += 1;
            let bestSwap = null;
            const currentObjective = computeTeamBalanceObjective(whiteTeam, darkTeam);

            for (const whitePlayer of whiteTeam.filter(p => !p.isGoalie)) {
                for (const darkPlayer of darkTeam.filter(p => !p.isGoalie)) {
                    const nextWhite = whiteTeam.filter(p => p.id !== whitePlayer.id).concat({ ...darkPlayer, team: 'White' });
                    const nextDark = darkTeam.filter(p => p.id !== darkPlayer.id).concat({ ...whitePlayer, team: 'Dark' });
                    const nextObjective = computeTeamBalanceObjective(nextWhite, nextDark);

                    if (nextObjective + 0.01 < currentObjective && (!bestSwap || nextObjective < bestSwap.objective)) {
                        bestSwap = { objective: nextObjective, nextWhite, nextDark };
                    }
                }
            }

            if (bestSwap) {
                whiteTeam = bestSwap.nextWhite;
                darkTeam = bestSwap.nextDark;
                improved = true;
            }
        }

        const finalWhite = sortTeamForDisplay(whiteTeam.map(p => ({ ...p, team: 'White' })));
        const finalDark = sortTeamForDisplay(darkTeam.map(p => ({ ...p, team: 'Dark' })));
        const whiteMetrics = summarizeTeamMetrics(finalWhite);
        const darkMetrics = summarizeTeamMetrics(finalDark);

        return {
            label,
            whiteTeam: finalWhite,
            darkTeam: finalDark,
            objective: computeTeamBalanceObjective(finalWhite, finalDark),
            whiteMetrics,
            darkMetrics
        };
    };

    const goalieCandidates = [];

    if (goalies.length >= 2) {
        goalieCandidates.push({ label: 'goalie-order-a', white: [{ ...goalies[0], team: 'White' }], dark: [{ ...goalies[1], team: 'Dark' }] });
        goalieCandidates.push({ label: 'goalie-order-b', white: [{ ...goalies[1], team: 'White' }], dark: [{ ...goalies[0], team: 'Dark' }] });

        for (const candidate of goalieCandidates) {
            for (let i = 2; i < goalies.length; i += 1) {
                const goalie = goalies[i];
                const addWhite = [...candidate.white, { ...goalie, team: 'White' }];
                const addDark = [...candidate.dark, { ...goalie, team: 'Dark' }];
                const whiteScore = computeTeamBalanceObjective(addWhite, candidate.dark);
                const darkScore = computeTeamBalanceObjective(candidate.white, addDark);
                if (whiteScore <= darkScore) candidate.white = addWhite;
                else candidate.dark = addDark;
            }
        }
    } else if (goalies.length === 1) {
        goalieCandidates.push({ label: 'single-goalie-white', white: [{ ...goalies[0], team: 'White' }], dark: [] });
        goalieCandidates.push({ label: 'single-goalie-dark', white: [], dark: [{ ...goalies[0], team: 'Dark' }] });
    } else {
        goalieCandidates.push({ label: 'no-goalies', white: [], dark: [] });
    }

    const best = goalieCandidates
        .map(candidate => assignSkatersAndOptimize(candidate.white, candidate.dark, candidate.label))
        .sort((a, b) => {
            const objectiveDiff = a.objective - b.objective;
            if (Math.abs(objectiveDiff) > 0.01) return objectiveDiff;
            const goalieDiffA = Math.abs(a.whiteMetrics.goalieImpact - a.darkMetrics.goalieImpact);
            const goalieDiffB = Math.abs(b.whiteMetrics.goalieImpact - b.darkMetrics.goalieImpact);
            if (Math.abs(goalieDiffA - goalieDiffB) > 0.01) return goalieDiffA - goalieDiffB;
            return Math.abs(a.whiteMetrics.skaterCount - a.darkMetrics.skaterCount) - Math.abs(b.whiteMetrics.skaterCount - b.darkMetrics.skaterCount);
        })[0];

    const whiteTeam = best.whiteTeam;
    const darkTeam = best.darkTeam;
    players = [...whiteTeam, ...darkTeam];

    const whiteSkaterCount = countSkatersOnTeam(whiteTeam);
    const darkSkaterCount = countSkatersOnTeam(darkTeam);
    const whiteGoalieCount = countGoaliesOnTeam(whiteTeam);
    const darkGoalieCount = countGoaliesOnTeam(darkTeam);

    const rosterRuleValidation = enforceRosterTeamRules({ whiteTeam, darkTeam }, 'generateFairTeams');

    console.log(`[TEAM BALANCE] Selected ${best.label}. White ${whiteSkaterCount} skater(s), ${whiteGoalieCount} goalie(s). Dark ${darkSkaterCount} skater(s), ${darkGoalieCount} goalie(s). White balance ${roundRating(best.whiteMetrics.totalBalance)}, Dark balance ${roundRating(best.darkMetrics.totalBalance)}, objective ${roundRating(best.objective)}.`);

    return {
        whiteTeam,
        darkTeam,
        whiteRating: best.whiteMetrics.averageFinalRating,
        darkRating: best.darkMetrics.averageFinalRating,
        whiteBalance: roundRating(best.whiteMetrics.totalBalance),
        darkBalance: roundRating(best.darkMetrics.totalBalance),
        balanceObjective: roundRating(best.objective),
        goalieAssignmentMode: best.label,
        whiteSkaterCount,
        darkSkaterCount,
        whiteGoalieCount,
        darkGoalieCount,
        rosterRuleValidation
    };
}


function escapeCsvValue(value) {
    if (value === null || value === undefined) return '';
    const str = String(value)
        .replaceAll('\r\n', ' ')
        .replaceAll('\n', ' ')
        .replaceAll('\r', ' ');
    return `"${str.replace(/"/g, '""')}"`;
}

function formatDateTime12HourForExport(value) {
    if (!value) return '';
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    const hours24 = date.getHours();
    const minutes = String(date.getMinutes()).padStart(2, '0');
    const ampm = hours24 >= 12 ? 'PM' : 'AM';
    const hours12 = hours24 % 12 || 12;
    const month = date.toLocaleDateString('en-US', { month: 'short' });
    return `${month} ${date.getDate()}, ${date.getFullYear()}, ${hours12}:${minutes} ${ampm}`;
}

function buildPaymentReportCsv() {
    const headers = ['Team', 'First Name', 'Last Name', 'Phone', 'Rating', 'Payment Method', 'Paid Amount', 'Payment Status', 'Goalie', 'Registered At'];
    const csvRows = [headers.join(',')];

    const addPlayerRow = (teamLabel, p, dateValue) => {
        const row = [
            escapeCsvValue(teamLabel),
            escapeCsvValue(p.firstName),
            escapeCsvValue(p.lastName),
            escapeCsvValue(p.phone),
            escapeCsvValue(roundRating(p.finalRating ?? p.rating ?? 0)),
            escapeCsvValue(p.paymentMethod || 'N/A'),
            escapeCsvValue(p.paidAmount == null ? 0 : p.paidAmount),
            escapeCsvValue(p.paid ? 'PAID' : 'UNPAID'),
            escapeCsvValue(p.isGoalie ? 'YES' : 'NO'),
            escapeCsvValue(formatDateTime12HourForExport(dateValue))
        ];
        csvRows.push(row.join(','));
    };

    const whiteTeam = players.filter(p => p.team === 'White' || (!p.team && !rosterReleased));
    whiteTeam.forEach(p => addPlayerRow('White', p, p.registeredAt));

    const darkTeam = players.filter(p => p.team === 'Dark');
    darkTeam.forEach(p => addPlayerRow('Dark', p, p.registeredAt));

    const unassigned = players.filter(p => !p.team && rosterReleased);
    unassigned.forEach(p => addPlayerRow('Unassigned', p, p.registeredAt));

    waitlist.forEach((p, index) => {
        const row = [
            escapeCsvValue(`Waitlist #${index + 1}`),
            escapeCsvValue(p.firstName),
            escapeCsvValue(p.lastName),
            escapeCsvValue(p.phone),
            escapeCsvValue(roundRating(p.finalRating ?? p.rating ?? 0)),
            escapeCsvValue(p.paymentMethod || 'N/A'),
            escapeCsvValue('N/A'),
            escapeCsvValue('N/A'),
            escapeCsvValue(p.isGoalie ? 'YES' : 'NO'),
            escapeCsvValue(formatDateTime12HourForExport(p.joinedAt))
        ];
        csvRows.push(row.join(','));
    });

    const totalCollected = players.reduce((sum, p) => sum + (parseFloat(p.paidAmount) || 0), 0);
    const paidCount = players.filter(p => normalizePaymentStatus(p.paymentStatus, p) !== 'owes' && !p.isGoalie && !isProtectedOrAdminOnlyPlayer(p)).length;
    const unpaidCount = players.filter(p => normalizePaymentStatus(p.paymentStatus, p) === 'owes' && !p.isGoalie && !isProtectedOrAdminOnlyPlayer(p)).length;

    csvRows.push('');
    csvRows.push([escapeCsvValue('SUMMARY'), '', '', '', '', '', '', '', '', ''].join(','));
    csvRows.push([escapeCsvValue('Total Collected'), escapeCsvValue(`$${totalCollected.toFixed(2)}`), '', '', '', '', '', '', '', ''].join(','));
    csvRows.push([escapeCsvValue('Paid Players'), escapeCsvValue(paidCount), '', '', '', '', '', '', '', ''].join(','));
    csvRows.push([escapeCsvValue('Unpaid Players'), escapeCsvValue(unpaidCount), '', '', '', '', '', '', '', ''].join(','));

    return csvRows.join('\n');
}

async function savePaymentReportSnapshot(triggerSource = 'manual') {
    if (!pool) {
        console.log('Payment report snapshot skipped: database unavailable.');
        return null;
    }

    try {
        const etTime = getCurrentETTime();
        const weekInfo = getHistoryWeekInfo();
        const activeWeek = weekInfo.week;
        const activeYear = weekInfo.year;
        const safeGameDate = gameDate || etTime.toISOString().split('T')[0];
        const reportName = buildBackupFileName({ date: etTime, reason: `payment-report-week-${activeWeek}`, ext: 'csv', includeSeconds: true });
        const csvContent = buildPaymentReportCsv();

        const result = await pool.query(
            `INSERT INTO payment_reports (
                report_name, report_csv, trigger_source, game_location, game_time, game_date,
                roster_released, week_number, year, created_at
            ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
            RETURNING id, report_name, created_at, trigger_source, week_number, year`,
            [
                reportName,
                csvContent,
                triggerSource,
                getCurrentRosterGameLocation(),
                getCurrentRosterGameTime(),
                getEffectiveRosterReleasedState() ? getCurrentRosterGameDate() : safeGameDate,
                rosterReleased,
                activeWeek,
                activeYear,
                new Date()
            ]
        );

        return result.rows[0] || null;
    } catch (err) {
        console.error('Error saving payment report snapshot:', err);
        return null;
    }
}

async function listPaymentReports(limit = 25) {
    if (!pool) return [];
    try {
        const cappedLimit = Math.max(1, Math.min(parseInt(limit, 10) || 25, 100));
        const res = await pool.query(
            `SELECT id, report_name, trigger_source, game_location, game_time, game_date, roster_released, week_number, year, created_at
             FROM payment_reports
             ORDER BY created_at DESC, id DESC
             LIMIT $1`,
            [cappedLimit]
        );
        return res.rows;
    } catch (err) {
        console.error('Error listing payment reports:', err);
        return [];
    }
}

async function getPaymentReportById(reportId) {
    if (!pool) return null;
    try {
        const res = await pool.query(
            `SELECT id, report_name, report_csv, trigger_source, game_location, game_time, game_date, roster_released, week_number, year, created_at
             FROM payment_reports
             WHERE id = $1`,
            [reportId]
        );
        return res.rows[0] || null;
    } catch (err) {
        console.error('Error reading payment report:', err);
        return null;
    }
}

async function getLatestPaymentReport() {
    if (!pool) return null;
    try {
        const res = await pool.query(
            `SELECT id, report_name, report_csv, trigger_source, game_location, game_time, game_date, roster_released, week_number, year, created_at
             FROM payment_reports
             ORDER BY created_at DESC, id DESC
             LIMIT 1`
        );
        return res.rows[0] || null;
    } catch (err) {
        console.error('Error reading latest payment report:', err);
        return null;
    }
}

async function deletePaymentReportById(reportId) {
    if (!pool) {
        return { success: false, error: 'Payment report snapshots require database storage.' };
    }
    try {
        const res = await pool.query(
            'DELETE FROM payment_reports WHERE id = $1 RETURNING id',
            [reportId]
        );

        if (res.rowCount > 0) {
            return { success: true, deleted: res.rowCount };
        }

        return { success: false, error: 'Payment report not found.' };
    } catch (err) {
        console.error('Error deleting payment report:', err);
        return { success: false, error: err.message };
    }
}

async function saveWeekHistory(
    year, weekNumber, whiteTeam, darkTeam,
    historyClient = pool, releaseGame = null
) {
    if (!historyClient) return;

    try {
        // Add payment info to team data before saving
        const whiteTeamWithPayment = whiteTeam.map(p => ({
            ...p,
            paid: p.paid,
            paidAmount: p.paidAmount,
            paymentMethod: p.paymentMethod
        }));

        const darkTeamWithPayment = darkTeam.map(p => ({
            ...p,
            paid: p.paid,
            paidAmount: p.paidAmount,
            paymentMethod: p.paymentMethod
        }));

        const whiteAvg = whiteTeam.length
            ? (whiteTeam.reduce((sum, p) => sum + (parseFloat(p.rating) || 0), 0) / whiteTeam.length).toFixed(1)
            : '0.0';
        const darkAvg = darkTeam.length
            ? (darkTeam.reduce((sum, p) => sum + (parseFloat(p.rating) || 0), 0) / darkTeam.length).toFixed(1)
            : '0.0';

        const historyResult = await historyClient.query(
            `INSERT INTO history (week_number, year, release_date, game_location, game_time, game_date, white_team, dark_team, white_avg, dark_avg)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT (year, week_number) DO UPDATE SET
                release_date = EXCLUDED.release_date,
                game_location = EXCLUDED.game_location,
                game_time = EXCLUDED.game_time,
                game_date = EXCLUDED.game_date,
                white_team = EXCLUDED.white_team,
                dark_team = EXCLUDED.dark_team,
                white_avg = EXCLUDED.white_avg,
                dark_avg = EXCLUDED.dark_avg
             WHERE history.game_date
                 IS NOT DISTINCT FROM EXCLUDED.game_date`,
            [
                weekNumber,
                year,
                releaseGame?.releaseDate
                    ? new Date(releaseGame.releaseDate)
                    : new Date(),
                releaseGame?.gameLocation ?? getCurrentRosterGameLocation(),
                releaseGame?.gameTime ?? getCurrentRosterGameTime(),
                releaseGame?.gameDate ?? getCurrentRosterGameDate(),
                JSON.stringify(whiteTeamWithPayment),
                JSON.stringify(darkTeamWithPayment),
                whiteAvg,
                darkAvg
            ]
        );
        if (historyResult.rowCount !== 1) {
            const conflict = new Error(
                'History week already belongs to a different game date'
            );

            conflict.code = 'HISTORY_WEEK_CONFLICT';
            throw conflict;
        }

    } catch (err) {
        console.error('Error saving week history:', err);

        if (
            historyClient !== pool ||
            err.code === 'HISTORY_WEEK_CONFLICT'
        ) throw err;
    }
}

async function getHistoryList() {
    if (!pool) return [];

    try {
        const res = await pool.query(
            `SELECT DISTINCT ON (year, week_number) week_number, year, release_date
             FROM history
             ORDER BY year DESC, week_number DESC, release_date DESC, id DESC`
        );
        return res.rows.map(row => ({
            weekNumber: row.week_number,
            year: row.year,
            created: row.release_date
        }));
    } catch (err) {
        console.error('Error reading history:', err);
        return [];
    }
}

async function getWeekHistory(year, weekNumber) {
    if (!pool) return null;

    try {
        const res = await pool.query(
            'SELECT * FROM history WHERE year = $1 AND week_number = $2 ORDER BY release_date DESC, id DESC LIMIT 1',
            [year, weekNumber]
        );

        if (res.rows.length > 0) {
            const row = res.rows[0];
            return {
                weekNumber: row.week_number,
                year: row.year,
                releaseDate: row.release_date,
                gameLocation: row.game_location,
                gameTime: row.game_time,
                gameDate: row.game_date,
                whiteTeam: row.white_team,
                darkTeam: row.dark_team,
                whiteTeamAvg: row.white_avg,
                darkTeamAvg: row.dark_avg
            };
        }
        return null;
    } catch (err) {
        console.error('Error reading week history:', err);
        return null;
    }
}

async function deleteWeekHistory(year, weekNumber) {
    try {
        const res = await pool.query(
            'DELETE FROM history WHERE year = $1 AND week_number = $2 RETURNING *',
            [year, weekNumber]
        );
        
        if (res.rowCount > 0) {
            return { success: true, deleted: res.rowCount };
        } else {
            return { success: false, error: "Week not found in history" };
        }
    } catch (err) {
        console.error('Error deleting history:', err);
        return { success: false, error: err.message };
    }
}

// --- ROUTES ---

// Debug routes
registerPortalRoute('get', '/api/debug-time', (req, res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({ error: 'Admin authentication required' });
    const now = new Date();
    const etTime = getCurrentETTime();
    const shouldLock = shouldBeLocked();
    const resetCheck = resetWeekSchedule && resetWeekSchedule.at
        ? shouldRunScheduledAction(resetWeekSchedule.at, lastExactResetRunAt, etTime, getWeeklyResetCatchupMinutes())
        : { shouldRun: false, reason: 'missing_schedule' };
    const resetSafety = resetWeekSchedule && resetWeekSchedule.at
        ? canSafelyRunWeeklyReset(etTime, resetWeekSchedule.at, resetCheck)
        : { ok: false, reason: 'No reset schedule configured.' };
    
    res.json({
        systemTimeUtc: now.toISOString(),
        easternTime: formatETDateTimeLong({
            year: etTime.getFullYear(),
            month: etTime.getMonth() + 1,
            day: etTime.getDate(),
            hour: etTime.getHours(),
            minute: etTime.getMinutes()
        }),
        etIsoWallClock: etTime.toISOString(),
        etDay: etTime.getDay(),
        etHour: etTime.getHours(),
        etMinute: etTime.getMinutes(),
        shouldBeLocked: shouldLock,
        signupLockSchedule,
        rosterReleaseSchedule,
        resetWeekSchedule,
        resetCatchupMinutes: getWeeklyResetCatchupMinutes(),
        resetMode: 'exact_minute_plus_catchup_once_per_occurrence',
        resetCheck,
        resetSafety,
        requirePlayerCode: requirePlayerCode,
        manualOverride: manualOverride,
        manualOverrideState: manualOverrideState,
        rosterReleased: rosterReleased,
        resetArmed: resetArmed,
        lastExactResetRunAt,
        lastExactResetMinuteKey,
        scheduler: {
            lastSchedulerRunAt,
            lastSchedulerMinuteKey,
            lastSchedulerError,
            backgroundEnabled: BACKGROUND_SCHEDULER_ENABLED,
            internalCronEnabled: ENABLE_INTERNAL_SCHEDULER_CRON,
            internalCron: process.env.INTERNAL_SCHEDULER_CRON || '* * * * *'
        }
    });
});

registerPortalRoute('get', '/api/force-check', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({ error: 'Admin authentication required' });
    const before = { rosterReleased, players: players.length, waitlist: waitlist.length, requirePlayerCode };
    await runSchedulerTickLocked();
    const result = checkAutoLock();
    res.json({ 
        message: 'Full Eastern-time scheduler check forced',
        before,
        after: { rosterReleased, players: players.length, waitlist: waitlist.length, requirePlayerCode },
        ...result,
        timestamp: new Date().toISOString()
    });
});

// HTML Page Routes - Fixed to use root-relative paths
function sendPublic(res, filename) {
    const p1 = path.join(__dirname, 'public', filename);
    const p2 = path.join(__dirname, filename);
    if (fs.existsSync(p1)) return res.sendFile(p1);
    if (fs.existsSync(p2)) return res.sendFile(p2);
    return res.status(404).send(`Missing ${filename}. Put it in /public or repo root.`);
}

app.get('/admin', (req, res) => {
    return sendPublic(res, 'admin.html');
});

app.get('/admin-phan-puck-you-9648.html', (req, res) => {
    return sendPublic(res, 'admin.html');
});

app.get('/waitlist', (req, res) => {
    return sendPublic(res, 'waitlist.html');
});

app.get('/roster', (req, res) => {
    return sendPublic(res, 'roster.html');
});

app.get('/history', (req, res) => {
    return sendPublic(res, 'history.html');
});

registerPortalRoute('get', '/api/rules', (req, res) => {
    syncNoShowPolicyWithRules();
    res.json({
        rules: GAME_RULES,
        cancellationCutoffHours,
        noShowPolicy: NO_SHOW_POLICY_TEXT,
        customTitle,
        gameDayName: getGameDayName()
    });
});

app.get('/rules', (req, res) => {
    return sendPublic(res, 'rules.html');
});

// Root route must be last among HTML routes
app.get('/', (req, res) => {
    return sendPublic(res, 'index.html');
});



function formatETDateTimeLong(etParts) {
    if (!etParts) return '';

    const base = new Date(Date.UTC(etParts.year, etParts.month - 1, etParts.day));
    const weekday = new Intl.DateTimeFormat('en-US', {
        timeZone: 'UTC',
        weekday: 'long'
    }).format(base);
    const monthName = new Intl.DateTimeFormat('en-US', {
        timeZone: 'UTC',
        month: 'long'
    }).format(base);
    const hour12 = ((etParts.hour + 11) % 12) + 1;
    const ampm = etParts.hour >= 12 ? 'PM' : 'AM';

    return `${weekday}, ${monthName} ${etParts.day}, ${etParts.year} at ${hour12}:${String(etParts.minute).padStart(2, '0')} ${ampm} ET`;
}

function etPartsToIso(etParts) {
    if (!etParts) return null;

    const probe = new Date(Date.UTC(etParts.year, etParts.month - 1, etParts.day, 12, 0, 0));
    const tzName = new Intl.DateTimeFormat('en-US', {
        timeZone: PORTAL_DEFAULTS.timezone,
        timeZoneName: 'short'
    }).formatToParts(probe).find(p => p.type === 'timeZoneName')?.value || 'EST';

    const offset = tzName === 'EDT' ? '-04:00' : '-05:00';

    return `${String(etParts.year).padStart(4, '0')}-${String(etParts.month).padStart(2, '0')}-${String(etParts.day).padStart(2, '0')}T${String(etParts.hour).padStart(2, '0')}:${String(etParts.minute).padStart(2, '0')}:00${offset}`;
}

function getSignupOpenMessageData() {
    const etNow = getCurrentETTime();
    let nextOpenAt = (signupLockSchedule && signupLockSchedule.enabled && signupLockSchedule.end)
        ? getCurrentOrNextOccurrenceEtParts(signupLockSchedule.end, etNow)
        : null;
    if (
        upcomingGamePresetState.exactCycle ||
        (
            upcomingGamePresetState.resetUnlockAt &&
            manualOverride &&
            String(manualOverrideState || '').startsWith('reset-lock:')
        )
    ) {
        const previousUnlock =
            upcomingGamePresetState.resetUnlockAt;

        const waitingForPreviousUnlock =
            previousUnlock &&
            manualOverride &&
            String(manualOverrideState || '').startsWith('reset-lock:') &&
            nowETMinuteKey(etNow) <
                presetLocalMinuteKey(previousUnlock);

        nextOpenAt = signupLockSchedule?.enabled
            ? parseDatetimeLocalToETDate(
                waitingForPreviousUnlock
                    ? previousUnlock
                    : signupLockEndAt
            )
            : null;
    }

    const openLabel = nextOpenAt ? formatETDateTimeLong(nextOpenAt) : null;

    let releaseAtParts = (rosterReleaseSchedule && rosterReleaseSchedule.enabled && rosterReleaseSchedule.at)
        ? getCurrentOrNextOccurrenceEtParts(rosterReleaseSchedule.at, etNow)
        : null;
    if (upcomingGamePresetState.exactCycle) {
        releaseAtParts = rosterReleaseSchedule?.enabled
            ? parseDatetimeLocalToETDate(rosterReleaseAt)
            : null;
    }

    if (!getEffectiveRosterReleasedState()) {
        releaseAtParts = rosterReleaseSchedule?.enabled
            ? parseDatetimeLocalToETDate(
                effectiveGameReleaseTarget()?.at || ''
            )
            : null;
    }

    const rosterReleaseLabel = releaseAtParts ? formatETDateTimeLong(releaseAtParts) : null;

    const gameDayName = getGameDayName();

    return {
        gameDayName,
        nextOpenAtIso: etPartsToIso(nextOpenAt),
        nextOpenAtLabel: openLabel,
        lockNoticeLine: '',
        openLine: openLabel
            ? `✅ Signup opens to all players on ${openLabel}`
            : '✅ Signup opens to all players at the scheduled unlock time',
        noCodeLine: 'No code required after signup opens to all players.',
        rosterReleaseAtIso: etPartsToIso(releaseAtParts),
        rosterReleaseLabel,
        rosterReleaseHeadline: rosterReleaseLabel
            ? `📅 Check Back ${rosterReleaseLabel}`
            : `📅 Check Back ${gameDayName} at the scheduled roster release time`,
        rosterReleaseLine: rosterReleaseLabel
            ? `Team rosters are released on ${rosterReleaseLabel}`
            : 'Team rosters are released weekly at the scheduled ET time'
    };
}

// ============================================
// MODIFIED PUBLIC API - ADD MAINTENANCE MODE & CUSTOM TITLE
// ============================================

function getEffectiveRosterReleasedState() {
    const assignedPlayersExist = Array.isArray(players) && players.some(p => p && (p.team === 'White' || p.team === 'Dark'));
    const savedWhite = Array.isArray(currentWeekData?.whiteTeam) ? currentWeekData.whiteTeam : [];
    const savedDark = Array.isArray(currentWeekData?.darkTeam) ? currentWeekData.darkTeam : [];
    return !!(rosterReleased || assignedPlayersExist || savedWhite.length > 0 || savedDark.length > 0);
}

function isLateCancelledPlayer(player = {}) {
    const playerId = String(player?.id ?? '').trim();
    const firstName = String(player?.firstName || '').trim().toLowerCase();
    const lastName = String(player?.lastName || '').trim().toLowerCase();
    return Array.isArray(cancelledRegistrations) && cancelledRegistrations.some(entry => {
        const entryAction = String(entry?.action || '').trim();
        const sameId = playerId && String(entry?.id ?? '').trim() === playerId;
        const sameName = firstName && lastName && String(entry?.firstName || '').trim().toLowerCase() == firstName && String(entry?.lastName || '').trim().toLowerCase() == lastName;
        return (sameId || sameName) && entryAction === 'late_cancel_no_show_owed';
    });
}

function buildPublicRosterPayload() {
    const sortPlayers = compareReleasedRosterTeamDisplayOrder;

    const cancellationTiming = getCancellationTimingStatus();
    const cancellationAllowedNow = !cancellationTiming.isLateCancelWindow;

    const sanitizePlayer = (p) => {
        const cancelled = isLateCancelledPlayer(p);
        const protectedPlayer = !!(p.protected || p.adminOnlyRemove);
        const cancelLockedPlayer = isPublicCancelLockedPlayer(p);
        const isGoalie = !!p.isGoalie;
        const canCancel = !isGoalie && !cancelled && cancellationAllowedNow && !protectedPlayer && !cancelLockedPlayer;
        return {
            id: p.id,
            firstName: getReleasedRosterFirstName(p),
            lastName: normalizeNickname(p.nickname) ? '' : p.lastName,
            isGoalie: !!p.isGoalie,
            cancelled,
            owes: cancelled,
            lateCancelOwes: cancelled,
            canCancel,
            cancellationAllowedNow,
            promotedFromWaitlist: !!p.promotedFromWaitlist,
            lateAddedAfterRelease: !!p.lateAddedAfterRelease,
            isLateAddition: !!p.lateAddedAfterRelease,
            subbedInForName: p.subbedInForName || null,
            subbedInForPlayerId: p.subbedInForPlayerId ?? null,
            subbedInAt: p.subbedInAt || null
        };
    };

    let whiteSource = Array.isArray(players) ? players.filter(p => p && p.team === 'White') : [];
    let darkSource = Array.isArray(players) ? players.filter(p => p && p.team === 'Dark') : [];

    if (!whiteSource.length && !darkSource.length) {
        whiteSource = Array.isArray(currentWeekData?.whiteTeam) ? currentWeekData.whiteTeam : [];
        darkSource = Array.isArray(currentWeekData?.darkTeam) ? currentWeekData.darkTeam : [];
    }

    whiteSource = [...whiteSource].sort(sortPlayers);
    darkSource = [...darkSource].sort(sortPlayers);

    const activeWhite = whiteSource.filter(p => !isLateCancelledPlayer(p));
    const activeDark = darkSource.filter(p => !isLateCancelledPlayer(p));

    const avgRating = (team) => {
        if (!team.length) return '0.0';
        const total = team.reduce((sum, p) => sum + (parseFloat(p.finalRating ?? p.rating) || 0), 0);
        return (total / team.length).toFixed(1);
    };

    return {
        released: getEffectiveRosterReleasedState(),
        timezone: PORTAL_DEFAULTS.timezone,
        whiteTeam: whiteSource.map(sanitizePlayer),
        darkTeam: darkSource.map(sanitizePlayer),
        whiteActiveCount: activeWhite.length,
        darkActiveCount: activeDark.length,
        whiteRating: avgRating(activeWhite),
        darkRating: avgRating(activeDark)
    };
}

registerPortalRoute('get', '/api/status', (req, res) => {
    const lockStatus = checkAutoLock();
    const etTime = getCurrentETTime();
    const { week, year } = getWeekNumber(etTime);
    const signupMessageData = getSignupOpenMessageData();
    const dynamicScheduleDates = getDynamicScheduleDatetimeLocalValues(etTime);
    
    const playerCount = getPlayerCount();
    const goalieCount = getGoalieCount();
    
    // STRIP all sensitive data from public players list
    // Players see: id, name, goalie status, cancel permission ONLY
    const cancellationTiming = getCancellationTimingStatus();
    const cancellationAllowedNow = !cancellationTiming.isLateCancelWindow;
    const publicPlayers = [...players].sort(compareWeeklyRegisteredOrder).map(p => ({
        id: p.id,
        firstName: p.firstName,
        lastName: p.lastName,
        isGoalie: p.isGoalie,
        // Public display-only rating marker beside registered names.
        // Uses the current saved player rating at render time; it is not frozen by weekly reset.
        rating: roundRating(p.finalRating ?? p.rating ?? p.derivedRating ?? p.selfRatingRaw ?? 5),
        finalRating: roundRating(p.finalRating ?? p.rating ?? p.derivedRating ?? p.selfRatingRaw ?? 5),
        // Protected/admin-only players cannot cancel from signup page - only admin can remove
        canCancel: cancellationAllowedNow && !p.isGoalie && !(p.protected || p.adminOnlyRemove) && !isPublicCancelLockedPlayer(p),
        protected: isPublicCancelLockedPlayer(p) ? false : !!p.protected,
        adminOnlyRemove: isPublicCancelLockedPlayer(p) ? false : !!p.adminOnlyRemove,
        // Public replacement display fields only. Still excludes payment and phone.
        promotedFromWaitlist: !!p.promotedFromWaitlist,
        lateAddedAfterRelease: !!p.lateAddedAfterRelease,
        isLateAddition: !!p.lateAddedAfterRelease,
        subbedInForName: p.subbedInForName || null,
        subbedInForPlayerId: p.subbedInForPlayerId ?? null,
        subbedInAt: p.subbedInAt || null
        // EXCLUDED: rating, paid, paidAmount, paymentMethod, phone
    }));

    const publicWaitlist = waitlist.map((p, index) => ({
        id: p.id,
        position: index + 1,
        firstName: p.firstName,
        lastName: p.lastName,
        fullName: `${p.firstName} ${p.lastName}`.trim(),
        isGoalie: p.isGoalie
    }));
    
    res.json({
        playerSpotsRemaining: remainingSkaterSpots > 0 ? remainingSkaterSpots : 0,
        goalieCount: goalieCount,
        goalieSpotsAvailable: maxGoalies - goalieCount,
        maxGoalies: maxGoalies,
        maxSkaters: skaterCapacity,
        maxRosterSpots: getMaxRosterSpots(),
        timezone: PORTAL_DEFAULTS.timezone,
        portalDefaults: PORTAL_DEFAULTS,
        totalPlayers: players.length,
        isFull: remainingSkaterSpots === 0,
        waitlistCount: waitlist.length,
        waitlist: publicWaitlist,
        requireCode: requirePlayerCode,
        signupLocked: requirePlayerCode,
        isLockedWindow: lockStatus.isLockedWindow,
        manualOverride: lockStatus.manualOverride,
        manualOverrideState: lockStatus.manualOverrideState,
        location: getCurrentRosterGameLocation(),
        time: getCurrentRosterGameTime(),
        date: getCurrentRosterGameDate(),
        formattedDate: formatGameDate(getCurrentRosterGameDate()),
        rosterReleased: getEffectiveRosterReleasedState(),
        resetArmed: resetArmed,
        cancellationCutoffHours,
        noShowPolicy: NO_SHOW_POLICY_TEXT,
        rosterReleaseTime: currentWeekData.rosterReleaseTime,
        currentWeek: week,
        currentYear: year,
        rules: GAME_RULES,
        players: publicPlayers,  // Sanitized - no ratings, no payment info
        // NEW FIELDS - ADD THESE
        maintenanceMode: maintenanceMode,
        customTitle: customTitle,
        announcementEnabled: announcementEnabled,
        announcementText: announcementText,
        announcementImages: announcementImages,
        paymentEmail: paymentEmail,
        rosterReleaseAnnouncementText: rosterReleaseAnnouncementText,
        arenaOptions: arenaOptions,
        dayTimeOptions: DAY_TIME_OPTIONS,
        gameDayName: signupMessageData.gameDayName,
        nextOpenAt: signupMessageData.nextOpenAtIso,
        nextOpenAtLabel: signupMessageData.nextOpenAtLabel,
        lockNoticeLine: signupMessageData.lockNoticeLine,
        openLine: signupMessageData.openLine,
        noCodeLine: signupMessageData.noCodeLine,
        rosterReleaseAt: signupMessageData.rosterReleaseAtIso,
        rosterReleaseLabel: signupMessageData.rosterReleaseLabel,
        rosterReleaseHeadline: signupMessageData.rosterReleaseHeadline,
        rosterReleaseLine: signupMessageData.rosterReleaseLine,
        signupLockSchedule,
        rosterReleaseSchedule,
        resetWeekSchedule,
        signupLockStartAt: dynamicScheduleDates.signupLockStartAt,
        signupLockEndAt: dynamicScheduleDates.signupLockEndAt,
        rosterReleaseAtLocal: dynamicScheduleDates.rosterReleaseAt,
        resetWeekAt: dynamicScheduleDates.resetWeekAt,
        resetWeekAtIso: etPartsToIso(parseDatetimeLocalToETDate(dynamicScheduleDates.resetWeekAt)),
        scheduleMode,
        cancellationCutoffHours,
        cancellationDeadlineLine: NO_SHOW_POLICY_TEXT,
        cancellationDeadlineNotice:
            buildCancellationDeadlineNotice(cancellationTiming),
        cancellationAllowedNow,
        hoursUntilGame: cancellationTiming.hoursUntilGame
    });
});

registerPortalRoute('get', '/api/waitlist', (req, res) => {
    // Waitlist view supports self-cancel, so include the id but keep private data hidden.
    const cancellationTiming = getCancellationTimingStatus();
    const cancellationAllowedNow = !cancellationTiming.isLateCancelWindow;
    const waitlistNames = waitlist.map((p, index) => ({
        id: p.id,
        position: index + 1,
        firstName: p.firstName,
        lastName: p.lastName,
        fullName: `${p.firstName} ${p.lastName}`,
        isGoalie: p.isGoalie,
        canCancel: !p.isGoalie && !isProtectedOrAdminOnlyPlayer(p) && !isPublicCancelLockedPlayer(p)
        // EXCLUDED: rating, phone, paymentMethod
    }));
    
    res.json({
        waitlist: waitlistNames,
        totalWaitlist: waitlist.length,
        location: getCurrentRosterGameLocation(),
        time: getCurrentRosterGameTime(),
        date: getCurrentRosterGameDate(),
        formattedDate: formatGameDate(getCurrentRosterGameDate()),
        rosterReleased
    });
});

registerPortalRoute('get', '/api/roster', (req, res) => {
    const rosterPayload = buildPublicRosterPayload();
    if (!rosterPayload.released) {
        const signupMessageData = getSignupOpenMessageData();
        return res.json({
            released: false,
            message: 'Roster has not been released yet',
            releaseTime: signupMessageData.rosterReleaseLine || 'Teams will be released at the scheduled time'
        });
    }

    res.json({
        released: true,
        whiteTeam: rosterPayload.whiteTeam,
        darkTeam: rosterPayload.darkTeam,
        whiteActiveCount: rosterPayload.whiteActiveCount,
        darkActiveCount: rosterPayload.darkActiveCount,
        whiteRating: rosterPayload.whiteRating,
        darkRating: rosterPayload.darkRating,
        cancellationCutoffHours,
        cancellationPolicy: NO_SHOW_POLICY_TEXT,
        cancellationAllowedNow: !getCancellationTimingStatus().isLateCancelWindow,
        hoursUntilGame: getCancellationTimingStatus().hoursUntilGame,
        location: getCurrentRosterGameLocation(),
        time: getCurrentRosterGameTime(),
        date: getCurrentRosterGameDate(),
        formattedDate: formatGameDate(getCurrentRosterGameDate()),
        weekNumber: currentWeekData.weekNumber,
        year: currentWeekData.year
    });
});

// History API - Public (no payment data shown)
registerPortalRoute('get', '/api/history', async (req, res) => {
    const history = await getHistoryList();
    res.json({ history });
});

registerPortalRoute('get', '/api/history/:year/:week', async (req, res) => {
    const { year, week } = req.params;
    const weekData = await getWeekHistory(parseInt(year), parseInt(week));
    
    if (weekData) {
        // Sanitize historical data too
        const sanitizeHistoricalPlayer = (p) => ({
            firstName: getRosterFirstName(p),
            lastName: p.lastName,
            isGoalie: p.isGoalie
            // EXCLUDED: nickname, rating, paid, paidAmount, paymentMethod, phone
        });
        
        const sanitizedData = {
            ...weekData,
            whiteTeam: weekData.whiteTeam.map(sanitizeHistoricalPlayer),
            darkTeam: weekData.darkTeam.map(sanitizeHistoricalPlayer)
        };
        
        res.json(sanitizedData);
    } else {
        res.status(404).json({ error: "Week not found" });
    }
});

registerPortalRoute('delete', '/api/admin/history/:year/:week', async (req, res) => {
    const { password, sessionToken } = req.body;
    
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized" });
    }
    
    const { year, week } = req.params;
    const yearNum = parseInt(year);
    const weekNum = parseInt(week);
    
    if (isNaN(yearNum) || isNaN(weekNum)) {
        return res.status(400).json({ error: "Invalid year or week number" });
    }
    
    const result = await deleteWeekHistory(yearNum, weekNum);
    
    if (result.success) {
        res.json({ 
            success: true, 
            message: `Week ${weekNum}, ${yearNum} deleted from history`,
            deleted: result.deleted
        });
    } else {
        res.status(404).json({ error: result.error });
    }
});

registerPortalRoute('post', '/api/verify-code', verifyCodeLimiter, (req, res) => {
    refreshDynamicSignupCode();
    checkAutoLock();
    
    const { code } = req.body;
    
    if (!requirePlayerCode) {
        return res.json({ valid: true, message: "Signup is open to all" });
    }
    
    if (code === playerSignupCode) {
        res.json({ valid: true });
    } else {
        res.status(401).json({ valid: false, error: "Invalid code" });
    }
});

registerPortalRoute('post', '/api/register-init', registrationLimiter, async (req, res) => {
    refreshDynamicSignupCode();
    checkAutoLock();

    const {
        firstName,
        lastName,
        nickname,
        phone,
        paymentMethod,
        rating,
        signupCode,
        skatingRating,
        puckSkillsRating,
        hockeySenseRating,
        conditioningRating,
        effortRating,
        passingRating,
        shootingRating,
        defensiveRating,
        speedBurstRating,
        shiftDisciplineRating,
        levelPlayed,
        positionPlayed,
        peerComparison,
        confidenceLevel,
        ratingMode,
        directRating
    } = req.body;


    const effectiveRosterReleased = getEffectiveRosterReleasedState();

    if (!firstName || !lastName || !phone || !paymentMethod) {
        return res.status(400).json({ error: "All fields are required." });
    }

    const cleanFirstName = capitalizeFullName(firstName);
    const cleanLastName = capitalizeFullName(lastName);
    const cleanNickname = normalizeNickname(nickname);
    const submittedPhone = formatPhoneNumber(phone);
    const savedPhoneOverride = getPersistentPhoneOverride({ firstName: cleanFirstName, lastName: cleanLastName });
    const cleanPhone = savedPhoneOverride || submittedPhone;

    if (!validatePhoneNumber(cleanPhone)) {
        return res.status(400).json({ error: "Please enter a valid 10-digit phone number." });
    }

    if (isDuplicatePlayer(cleanFirstName, cleanLastName, cleanPhone)) {
        return res.status(400).json({ error: "A player with this name or phone number is already registered." });
    }

    const skillProfile = normalizeSkillProfile({
        skatingRating,
        puckSkillsRating,
        hockeySenseRating,
        conditioningRating,
        effortRating,
        passingRating,
        shootingRating,
        defensiveRating,
        speedBurstRating,
        shiftDisciplineRating,
        levelPlayed,
        positionPlayed,
        peerComparison,
        confidenceLevel,
        ratingMode,
        directRating,
        rating
    });

    if (skillProfile.missing.length > 0) {
        return res.status(400).json({ error: `Please complete: ${skillProfile.missing.join(', ')}.` });
    }

    const submittedRating = Number(rating);
    if (Number.isFinite(submittedRating) && Math.abs(submittedRating - skillProfile.derivedRating) > 0.2) {
        return res.status(400).json({ error: "Skill profile changed. Please review your calculated rating and try again." });
    }

    const shouldWaitlistNewSkater = remainingSkaterSpots <= 0;

    if (shouldWaitlistNewSkater) {
        const waitlistPlayer = hydratePlayerRatingProfile({
            id: Date.now(),
            firstName: cleanFirstName,
            lastName: cleanLastName,
            nickname: cleanNickname,
            phone: cleanPhone,
            paymentMethod,
            rating: skillProfile.finalRating,
            finalRating: skillProfile.finalRating,
            derivedRating: skillProfile.derivedRating,
            selfRatingRaw: skillProfile.selfRatingRaw,
            skatingRating: skillProfile.skatingRating,
            puckSkillsRating: skillProfile.puckSkillsRating,
            hockeySenseRating: skillProfile.hockeySenseRating,
            conditioningRating: skillProfile.conditioningRating,
            effortRating: skillProfile.effortRating,
            passingRating: skillProfile.passingRating,
            shootingRating: skillProfile.shootingRating,
            defensiveRating: skillProfile.defensiveRating,
            speedBurstRating: skillProfile.speedBurstRating,
            shiftDisciplineRating: skillProfile.shiftDisciplineRating,
            levelPlayed: skillProfile.levelPlayed,
            positionPlayed: skillProfile.positionPlayed,
            peerComparison: skillProfile.peerComparison,
            confidenceLevel: skillProfile.confidenceLevel,
            isGoalie: false,
            bypassAutoPromote: false,
            joinedAt: new Date().toISOString()
        });

        waitlist.push(waitlistPlayer);
        await saveData();

        if (pool) {
            try {
                await pool.query(
                    `INSERT INTO waitlist (
                        id, first_name, last_name, nickname, phone, payment_method, rating,
                        skating_rating, puck_skills_rating, hockey_sense_rating, conditioning_rating, effort_rating,
                        passing_rating, shooting_rating, defensive_rating, speed_burst_rating, position_played,
                        level_played, peer_comparison, confidence_level, self_rating_raw, derived_rating, final_rating, is_goalie, bypass_auto_promote, joined_at
                    )
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26)`,
                    [
                        waitlistPlayer.id, waitlistPlayer.firstName, waitlistPlayer.lastName, normalizeNickname(waitlistPlayer.nickname) || null,
                        waitlistPlayer.phone, waitlistPlayer.paymentMethod, waitlistPlayer.rating,
                        waitlistPlayer.skatingRating, waitlistPlayer.puckSkillsRating, waitlistPlayer.hockeySenseRating, waitlistPlayer.conditioningRating, waitlistPlayer.effortRating,
                        waitlistPlayer.passingRating, waitlistPlayer.shootingRating, waitlistPlayer.defensiveRating, waitlistPlayer.speedBurstRating, waitlistPlayer.positionPlayed,
                        waitlistPlayer.levelPlayed, waitlistPlayer.peerComparison, waitlistPlayer.confidenceLevel,
                        waitlistPlayer.selfRatingRaw, waitlistPlayer.derivedRating, waitlistPlayer.finalRating, false, false, waitlistPlayer.joinedAt
                    ]
                );
            } catch (err) {
                console.error('Error adding to waitlist:', err.message);
            }
        }

        return res.json({
            success: true,
            inWaitlist: true,
            waitlistPosition: waitlist.length,
            message: "Game is full. You have been added to the waitlist."
        });
    }

    if (requirePlayerCode) {
        if (signupCode !== playerSignupCode) {
            return res.status(401).json({ error: "Invalid or missing signup code" });
        }
    }

    res.json({
        success: true,
        proceedToRules: true,
        isGoalie: false,
        tempData: {
            firstName: cleanFirstName,
            lastName: cleanLastName,
            nickname: cleanNickname,
            phone: cleanPhone,
            paymentMethod,
            rating: skillProfile.finalRating,
            finalRating: skillProfile.finalRating,
            derivedRating: skillProfile.derivedRating,
            selfRatingRaw: skillProfile.selfRatingRaw,
            skatingRating: skillProfile.skatingRating,
            puckSkillsRating: skillProfile.puckSkillsRating,
            hockeySenseRating: skillProfile.hockeySenseRating,
            conditioningRating: skillProfile.conditioningRating,
            effortRating: skillProfile.effortRating,
            passingRating: skillProfile.passingRating,
            shootingRating: skillProfile.shootingRating,
            defensiveRating: skillProfile.defensiveRating,
            speedBurstRating: skillProfile.speedBurstRating,
            shiftDisciplineRating: skillProfile.shiftDisciplineRating,
            levelPlayed: skillProfile.levelPlayed,
            positionPlayed: skillProfile.positionPlayed,
            peerComparison: skillProfile.peerComparison,
            confidenceLevel: skillProfile.confidenceLevel,
            ratingMode: skillProfile.ratingMode,
            directRating: skillProfile.directRating,
            isGoalie: false
        }
    });
});

registerPortalRoute('post', '/api/register-final', async (req, res) => {
    const { tempData, rulesAgreed } = req.body;
    
    if (!rulesAgreed) {
        return res.status(400).json({ error: "You must agree to the rules to register." });
    }
    
    if (!tempData || !tempData.firstName) {
        return res.status(400).json({ error: "Registration data missing." });
    }

    // Server-side defense: never trust the browser's tempData to bypass an admin phone correction.
    const finalPhoneOverride = getPersistentPhoneOverride(tempData);
    if (finalPhoneOverride) tempData.phone = finalPhoneOverride;
    
    if (isDuplicatePlayer(tempData.firstName, tempData.lastName, tempData.phone)) {
        return res.status(400).json({ error: "A player with this name or phone number is already registered." });
    }
    
    // This route already holds the shared portal state lock.
    if (remainingSkaterSpots <= 0) {
        return res.status(409).json({
            error: "The last available spot has been taken. Please restart registration to join the waitlist."
        });
    }

    const newPlayer = hydratePlayerRatingProfile({
        id: Date.now(),
        firstName: tempData.firstName,
        lastName: tempData.lastName,
        nickname: normalizeNickname(tempData.nickname),
        phone: tempData.phone,
        paymentMethod: tempData.paymentMethod,
        paid: false,
        paidAmount: null,
        paymentStatus: 'owes',
        rating: tempData.rating,
        skatingRating: tempData.skatingRating,
        puckSkillsRating: tempData.puckSkillsRating,
        hockeySenseRating: tempData.hockeySenseRating,
        conditioningRating: tempData.conditioningRating,
        effortRating: tempData.effortRating,
        passingRating: tempData.passingRating,
        shootingRating: tempData.shootingRating,
        defensiveRating: tempData.defensiveRating,
        speedBurstRating: tempData.speedBurstRating,
        levelPlayed: tempData.levelPlayed,
        positionPlayed: tempData.positionPlayed,
        peerComparison: tempData.peerComparison,
        confidenceLevel: tempData.confidenceLevel,
        selfRatingRaw: tempData.selfRatingRaw,
        derivedRating: tempData.derivedRating,
        finalRating: tempData.finalRating,
        isGoalie: false,
        team: null,
        registeredAt: new Date().toISOString(),
        rulesAgreed: true
    });

    // Returning players keep admin-managed profile corrections saved from prior weeks.
    applyPersistentPhoneOverride(newPlayer);
    applyPersistentPlayerNickname(newPlayer);
        applyPersistentAdminRating(newPlayer);
        applyPersistentPiaPayment(newPlayer);

    try {
        await runProtectedMutation('player-signup', req, async () => {
            const rosterWasReleased = getEffectiveRosterReleasedState();
            if (rosterWasReleased) {
                newPlayer.lateAddedAfterRelease = true;
                newPlayer.isLateAddition = true;
                newPlayer.subbedInAt = new Date().toISOString();
            }

            players.push(newPlayer);
            remainingSkaterSpots = Math.max(0, remainingSkaterSpots - 1);

            if (rosterWasReleased) {
                rebalanceReleasedRoster('post-release-signup-open-spot');
            }
        }, {
            playerId: newPlayer.id,
            firstName: newPlayer.firstName,
            lastName: newPlayer.lastName,
            rosterReleased: getEffectiveRosterReleasedState()
        });
    } catch (err) {
        console.error('Error saving player registration:', err.message);
        return res.status(500).json({ error: "Registration could not be saved safely. Please try again." });
    }

    res.json({ 
        success: true, 
        inWaitlist: false,
        message: `You're registered! E-Transfer payment must be received before stepping on the ice.`,
        paymentDeadline: "Before stepping on the ice",
        rosterReleaseTime: getSignupOpenMessageData().rosterReleaseLine || "Teams released after admin generates roster",
        isGoalie: false
    });
});

// CANCEL REGISTRATION / WAITLIST ENDPOINT
// Serialize cancellation mutations so two near-simultaneous requests can never
// operate on stale array indexes and remove the wrong player.
let cancellationMutationQueue = Promise.resolve();
async function withCancellationMutationLock(fn) {
    let releaseLock;
    const previous = cancellationMutationQueue;
    cancellationMutationQueue = new Promise(resolve => { releaseLock = resolve; });
    await previous;
    try {
        return await fn();
    } finally {
        releaseLock();
    }
}

registerPortalRoute('post', '/api/cancel-registration', cancelRegistrationLimiter, async (req, res) => {
    const { playerId, phone } = req.body;

    if (playerId === undefined || playerId === null || !phone) {
        return res.status(400).json({ error: "Player ID and phone number are required." });
    }

    const idToRemove = String(playerId).trim();
    if (!idToRemove) {
        return res.status(400).json({ error: "Invalid player ID." });
    }

    const submittedPhone = normalizePhoneDigits(phone);
    if (!submittedPhone) {
        return res.status(400).json({ error: "Phone number is required." });
    }

    // IMPORTANT: all roster/waitlist lookup and mutation happens while holding
    // this lock. This prevents duplicate clicks (or two different cancellations)
    // from using an index that became stale after another cancellation.
    return withCancellationMutationLock(async () => {
        const findById = (arr) => arr.findIndex(p => String(p.id).trim() === idToRemove);

        let playerIndex = findById(players);
        let waitlistIndex = findById(waitlist);
        let foundPlayer = playerIndex !== -1 ? players[playerIndex] : (waitlistIndex !== -1 ? waitlist[waitlistIndex] : null);
        const foundSource = playerIndex !== -1 ? 'players' : (waitlistIndex !== -1 ? 'waitlist' : '');

        // A duplicate cancellation request that arrives after the first one has
        // completed is harmless: the target is gone, so nothing else is touched.
        if (!foundPlayer) {
            return res.status(409).json({
                error: "This registration has already been cancelled or is no longer on the roster.",
                alreadyCancelled: true
            });
        }

        if (isProtectedOrAdminOnlyPlayer(foundPlayer) || isPublicCancelLockedPlayer(foundPlayer)) {
            return res.status(403).json({ error: "This player cannot be cancelled online. Please contact admin." });
        }

        if (foundPlayer.isGoalie) {
            return res.status(403).json({ error: "Goalies cannot cancel from the public roster. Please manage goalie changes through the Goalies portal." });
        }

        const storedPhone = normalizePhoneDigits(foundPlayer.phone);
        if (submittedPhone !== storedPhone) {
            return res.status(401).json({ error: "Phone number does not match registration." });
        }

        const cancellationTiming = getCancellationTimingStatus();
        const isLateCancelWindow = foundSource === 'players' && !!cancellationTiming.isLateCancelWindow;

        if (isLateCancelWindow) {
            return res.status(403).json({
                error: `Online cancellation is closed. Please contact the admin.`,
                lateCancel: false,
                cancellationAllowedNow: false,
                policy: NO_SHOW_POLICY_TEXT,
                hoursUntilGame: cancellationTiming.hoursUntilGame,
                spotsAvailable: remainingSkaterSpots
            });
        }

        if (playerIndex !== -1) {
            // Capture identity, but NEVER trust the old array index at mutation time.
            const player = { ...players[playerIndex] };
            let promotedPlayer = null;

            try {
                await runProtectedMutation('player-cancel', req, async () => {
                    // Defensive re-check immediately before mutation. Even if this
                    // endpoint changes later, we will only remove the requested ID.
                    const livePlayerIndex = findById(players);
                    if (livePlayerIndex === -1) {
                        const duplicateErr = new Error('Cancellation target is no longer on the roster.');
                        duplicateErr.code = 'ALREADY_CANCELLED';
                        throw duplicateErr;
                    }

                    if (
                        getCancellationTimingStatus()
                            .isLateCancelWindow
                    ) {
                        const deadlineError = new Error(
                            'Online cancellation is closed.'
                        );

                        deadlineError.code =
                            'CANCELLATION_DEADLINE_PASSED';

                        throw deadlineError;
                    }

                    const livePlayer = players[livePlayerIndex];
                    if (normalizePhoneDigits(livePlayer.phone) !== submittedPhone) {
                        const phoneErr = new Error('Phone number no longer matches registration.');
                        phoneErr.code = 'PHONE_MISMATCH';
                        throw phoneErr;
                    }

                    appendCancellationLog({
                        id: livePlayer.id,
                        firstName: livePlayer.firstName,
                        lastName: livePlayer.lastName,
                        phone: livePlayer.phone,
                        rating: livePlayer.rating,
                        isGoalie: livePlayer.isGoalie,
                        paymentMethod: livePlayer.paymentMethod,
                        source: 'players',
                        action: 'cancelled',
                        cancelledBy: 'player',
                        cancelledAt: new Date().toISOString()
                    });

                    const removedPlayer = players.splice(livePlayerIndex, 1)[0];
                    if (!removedPlayer.isGoalie) remainingSkaterSpots = Math.min(skaterCapacity, remainingSkaterSpots + 1);

                    const removedPlayerTeam = removedPlayer.team === 'White' || removedPlayer.team === 'Dark' ? removedPlayer.team : null;
                    const rosterWasReleased = getEffectiveRosterReleasedState();
                    const waitlistPlayer = extractWaitlistPlayerToPromote({ preferGoalie: !!removedPlayer.isGoalie });
                    if (waitlistPlayer) {
                        const assignedTeam = rosterWasReleased && removedPlayerTeam ? removedPlayerTeam : null;

                        promotedPlayer = buildPromotedRosterPlayer(waitlistPlayer, assignedTeam, {
                            promotedFromWaitlist: true,
                            lateAddedAfterRelease: rosterWasReleased,
                            subbedInForPlayerId: removedPlayer.id,
                            subbedInForName: `${removedPlayer.firstName || ''} ${removedPlayer.lastName || ''}`.trim(),
                            subbedInAt: new Date().toISOString()
                        });

                        players.push(promotedPlayer);
                        if (!promotedPlayer.isGoalie) remainingSkaterSpots = Math.max(0, remainingSkaterSpots - 1);

                        if (rosterWasReleased) {
                            rebalanceReleasedRoster('player-cancel-waitlist-auto-promotion');
                        }
                    } else if (rosterWasReleased && removedPlayerTeam) {
                        rebalanceReleasedRoster('player-cancel-open-spot');
                    }
                }, {
                    playerId: player.id,
                    waitlistPromotion: !!promotedPlayer
                });
            } catch (err) {
                if (err.code === 'ALREADY_CANCELLED') {
                    return res.status(409).json({
                        error: "This registration has already been cancelled or is no longer on the roster.",
                        alreadyCancelled: true
                    });
                }
                if (err.code === 'PHONE_MISMATCH') {
                    return res.status(401).json({ error: "Phone number does not match registration." });
                }
                if (
                    err.code ===
                    'CANCELLATION_DEADLINE_PASSED'
                ) {
                    return res.status(403).json({
                        error: 'Online cancellation is closed. Please contact the admin.',
                        lateCancel: false,
                        cancellationAllowedNow: false,
                        policy: NO_SHOW_POLICY_TEXT,
                        hoursUntilGame:
                            getCancellationTimingStatus()
                                .hoursUntilGame,
                        spotsAvailable: remainingSkaterSpots
                    });
                }

                console.error('Error cancelling registration:', err.message);
                return res.status(500).json({ error: "Cancellation could not be saved safely. Please try again." });
            }

            return res.json({
                success: true,
                lateCancel: false,
                message: "Registration cancelled successfully.",
                promotedPlayer: promotedPlayer ? {
                    firstName: promotedPlayer.firstName,
                    lastName: promotedPlayer.lastName,
                    subbedInForName: promotedPlayer.subbedInForName || null,
                    lateAddedAfterRelease: !!promotedPlayer.lateAddedAfterRelease,
                    promotedFromWaitlist: !!promotedPlayer.promotedFromWaitlist
                } : null,
                spotsAvailable: remainingSkaterSpots
            });
        }

        if (waitlistIndex !== -1) {
            const waitlistPlayer = { ...waitlist[waitlistIndex] };

            try {
                await runProtectedMutation('waitlist-cancel', req, async () => {
                    const liveWaitlistIndex = findById(waitlist);
                    if (liveWaitlistIndex === -1) {
                        const duplicateErr = new Error('Cancellation target is no longer on the waitlist.');
                        duplicateErr.code = 'ALREADY_CANCELLED';
                        throw duplicateErr;
                    }

                    const liveWaitlistPlayer = waitlist[liveWaitlistIndex];
                    if (normalizePhoneDigits(liveWaitlistPlayer.phone) !== submittedPhone) {
                        const phoneErr = new Error('Phone number no longer matches registration.');
                        phoneErr.code = 'PHONE_MISMATCH';
                        throw phoneErr;
                    }

                    appendCancellationLog({
                        id: liveWaitlistPlayer.id,
                        firstName: liveWaitlistPlayer.firstName,
                        lastName: liveWaitlistPlayer.lastName,
                        phone: liveWaitlistPlayer.phone,
                        rating: liveWaitlistPlayer.rating,
                        isGoalie: liveWaitlistPlayer.isGoalie,
                        paymentMethod: liveWaitlistPlayer.paymentMethod,
                        source: 'waitlist',
                        action: 'cancelled',
                        cancelledBy: 'player',
                        cancelledAt: new Date().toISOString()
                    });

                    waitlist.splice(liveWaitlistIndex, 1);
                }, {
                    playerId: waitlistPlayer.id,
                    source: 'waitlist'
                });
            } catch (err) {
                if (err.code === 'ALREADY_CANCELLED') {
                    return res.status(409).json({
                        error: "This waitlist registration has already been cancelled or is no longer on the waitlist.",
                        alreadyCancelled: true
                    });
                }
                if (err.code === 'PHONE_MISMATCH') {
                    return res.status(401).json({ error: "Phone number does not match registration." });
                }
                console.error('Error cancelling waitlist registration:', err.message);
                return res.status(500).json({ error: "Cancellation could not be saved safely. Please try again." });
            }

            return res.json({
                success: true,
                lateCancel: false,
                message: "Waitlist registration cancelled successfully.",
                fromWaitlist: true
            });
        }

        return res.status(404).json({ error: "Player not found." });
    });
});

// --- ADMIN API - FULL ACCESS TO ALL DATA ---

registerPortalRoute('post', '/api/admin/check-session', (req, res) => {
    const sessionToken = getAdminAuthToken(req);
    const decoded = decodeAdminSession(sessionToken);
    const jwtValid = !!decoded && isValidAdminSession(sessionToken);
    const persistentValid = isValidPersistentAdminSession(req);

    const persistentRenewed = persistentValid
        ? renewPersistentAdminCookie(req, res)
        : false;

    const loggedIn = jwtValid || persistentValid;
    res.json({
        loggedIn,
        persistent: persistentValid,
        persistentRenewed,
        expiresAt: jwtValid && decoded?.exp ? new Date(decoded.exp * 1000).toISOString() : null,
        remember: persistentValid || (jwtValid && !!decoded?.remember)
    });
});

registerPortalRoute('post', '/api/admin/login', (req, res, next) => authSecurity.check(req, res, next), (req, res) => {
    const { password, rememberMe, mfaCode, trustMfaDevice, stayLoggedIn } = req.body || {};
    const wantsPersistentSession = stayLoggedIn === true;
    if (!hasConfiguredAdminPassword()) {
        return res.status(500).json({ success:false, error:'ADMIN_PASSWORD is not configured on the server' });
    }
    if (!isValidAdminPassword(password)) {
        addAdminAuditEntry('login_failed',req,{reason:'invalid_password'});
        return authSecurity.fail(req,res);
    }
    if (adminMfa.enabled) {
        const trusted=adminMfa.isTrusted(req);
        if (!trusted && !mfaCode) {
            return res.status(401).json({ success:false, mfaRequired:true,
                error:'Enter your six-digit authenticator or recovery code.' });
        }
        if (!trusted) {
            let valid=false;
            try { valid=adminMfa.verify(mfaCode); }
            catch(err) {console.error('MFA login error:',err.message);return res.status(500).json({error:'MFA verification unavailable.'});}
            if (!valid) {
                addAdminAuditEntry('mfa_failed',req);
                return authSecurity.fail(req,res);
            }
            if (trustMfaDevice === true) {
                try { adminMfa.trust(req,res); }
                catch(err) {console.error('Could not trust MFA device:',err.message); /* login still requires verified MFA */}
            }
        }
    }
    if (wantsPersistentSession) {
        if (!issuePersistentAdminSession(req, res)) {
            return res.status(503).json({
                success: false,
                error: 'Persistent login could not be saved. Please try again.'
            });
        }
        addAdminAuditEntry('persistent_session_created', req);
    }
    authSecurity.success(req);
    const sessionToken = createAdminSessionToken(rememberMe !== false);
    const decoded = decodeAdminSession(sessionToken);
    addAdminAuditEntry('login_success',req,{ mfa:adminMfa.enabled, trustedDevice:adminMfa.isTrusted(req),
        expiresAt: decoded?.exp ? new Date(decoded.exp*1000).toISOString() : null });
    res.json({
        success:true,sessionToken,remember:rememberMe!==false,
        expiresInDays:rememberMe!==false?ADMIN_REMEMBER_TOKEN_TTL_DAYS:null,
        expiresInHours:rememberMe===false?ADMIN_SESSION_TOKEN_TTL_HOURS:null,
        expiresAt:decoded?.exp ? new Date(decoded.exp*1000).toISOString():null
    });
});

// ADMIN-MFA-V1: optional TOTP enrollment; enabled only after administrator confirms a code.
registerPortalRoute('get', '/api/admin/mfa/status', (req,res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({error:'Unauthorized'});
    return res.json(adminMfa.status());
});
registerPortalRoute('post', '/api/admin/mfa/setup', (req,res,next) => authSecurity.check(req,res,next), (req,res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({error:'Unauthorized'});
    if (!isValidAdminPassword(req.body?.password)) return authSecurity.fail(req,res);
    if (adminMfa.enabled) return res.status(409).json({error:'MFA is already enabled.'});
    try {
        const issuer = String(process.env.HOCKEY_MFA_ISSUER || process.env.LEAGUE_NAME || 'Phans Hockey Portal').slice(0,80);
        const setup=adminMfa.beginSetup(issuer);
        addAdminAuditEntry('mfa_setup_started',req);
        return res.json({success:true, ...setup});
    } catch(error) {console.error('MFA setup error:',error.message);return res.status(500).json({error:'Could not start MFA enrollment.'});}
});
registerPortalRoute('post', '/api/admin/mfa/confirm', (req,res,next) => authSecurity.check(req,res,next), (req,res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({error:'Unauthorized'});
    try {
        const codes=adminMfa.confirmSetup(req.body?.code);
        if (!codes) return authSecurity.fail(req,res);
        authSecurity.success(req);
        // Invalidate old sessions after MFA enrollment. Next login must satisfy TOTP.
        adminSessionState.logoutAllAfter=Math.floor(Date.now()/1000);
        adminSessionState.revokedJtis={};
        adminSessionState.persistentDevices={};
        adminSessionState.persistentEnrollment=null;
        if (!saveAdminSessionState()) {
            return res.status(503).json({error:'MFA enabled, but session revocation could not be saved.'});
        }
        revokePersistentAdminSession(req,res);
        addAdminAuditEntry('mfa_enabled',req);
        return res.json({success:true,recoveryCodes:codes,message:'Save the recovery codes now. They are displayed only once.'});
    } catch(error) {console.error('MFA confirmation error:',error.message);return res.status(500).json({error:'Could not enable MFA.'});}
});
registerPortalRoute('post', '/api/admin/mfa/revoke-devices', (req,res,next) => authSecurity.check(req,res,next), (req,res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({error:'Unauthorized'});
    if (!isValidAdminPassword(req.body?.password) || !adminMfa.enabled || !adminMfa.verify(req.body?.code)) return authSecurity.fail(req,res);
    adminMfa.revokeTrusted(res);
    adminSessionState.logoutAllAfter=Math.floor(Date.now()/1000);
    adminSessionState.revokedJtis={};
    adminSessionState.persistentDevices={};
    adminSessionState.persistentEnrollment=null;

    if (!saveAdminSessionState()) {
        return res.status(503).json({
            error:'Trusted devices revoked, but administrator session revocation could not be saved.'
        });
    }

    revokePersistentAdminSession(req,res);
    authSecurity.success(req);
    addAdminAuditEntry('mfa_trusted_devices_revoked',req);
    return res.json({success:true,sessionsRevoked:true});
});
registerPortalRoute('post', '/api/admin/mfa/disable', (req,res,next) => authSecurity.check(req,res,next), (req,res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({error:'Unauthorized'});
    if (!isValidAdminPassword(req.body?.password) || !adminMfa.enabled || !adminMfa.verify(req.body?.code)) return authSecurity.fail(req,res);
    adminMfa.disable(res); authSecurity.success(req);
    adminSessionState.logoutAllAfter=Math.floor(Date.now()/1000);
    adminSessionState.revokedJtis={};
    adminSessionState.persistentDevices={};
    adminSessionState.persistentEnrollment=null;
    if (!saveAdminSessionState()) {
        return res.status(503).json({error:'MFA disabled, but session revocation could not be saved.'});
    }
    revokePersistentAdminSession(req,res);
    addAdminAuditEntry('mfa_disabled',req);
    return res.json({success:true});
});

// HOCKEY-IP-LOCK-TOGGLE-V1: per-portal, Admin-only; security setting stored in /state.
registerPortalRoute('get', '/api/admin/security/ip-lock', (req,res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({error:'Admin session required.'});
    res.setHeader('Cache-Control','no-store');
    return res.json({enabled:authSecurity.state.lockoutEnabled!==false,mfaEnabled:adminMfa.enabled});
});
registerPortalRoute('post', '/api/admin/security/ip-lock', (req,res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({error:'Admin session required.'});
    const {enabled,currentPassword,mfaCode} = req.body || {};
    if (typeof enabled!=='boolean') return res.status(400).json({error:'Enabled must be true or false.'});
    if (!isValidAdminPassword(currentPassword)) {
        addAdminAuditEntry('ip_lock_change_denied',req,{reason:'invalid_password'});
        return res.status(403).json({error:'Current Admin password is incorrect.'});
    }
    // Always require a fresh second factor when MFA is enrolled, including on trusted browsers.
    if (adminMfa.enabled) {
        let verified=false;
        try { verified=adminMfa.verify(mfaCode); }
        catch(e) {console.error('IP-lock MFA verification failed:',e.message);
            return res.status(500).json({error:'MFA verification unavailable.'}); }
        if (!verified) return res.status(403).json({error:'A fresh MFA or recovery code is required.'});
    }
    try {
        authSecurity.setLockoutEnabled(enabled);
        addAdminAuditEntry('ip_lock_setting_changed',req,{enabled});
        res.setHeader('Cache-Control','no-store');
        return res.json({success:true,enabled});
    } catch(e) {
        console.error('IP lockout setting save failed:',e.message);
        return res.status(500).json({error:'Could not persist IP lockout setting.'});
    }
});

// ADMIN-PASSWORD-ROTATION-V1: MFA required even if browser is trusted.
registerPortalRoute('post', '/api/admin/security/change-admin-password', (req,res,next) => authSecurity.check(req,res,next), (req,res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({error:'Admin session required.'});
    if (!adminMfa.enabled) return res.status(409).json({error:'Enable Admin MFA before changing the Admin password.'});
    const {currentPassword,newPassword,confirmPassword,mfaCode}=req.body || {};
    if (!validNewPassword(newPassword)) {
        return res.status(400).json({error:'Use 12–128 characters, without leading/trailing spaces or control characters.'});
    }
    if (newPassword !== confirmPassword) return res.status(400).json({error:'New passwords do not match.'});
    if (isValidAdminPassword(newPassword)) return res.status(400).json({error:'Choose a different Admin password.'});
    if (!isValidAdminPassword(currentPassword)) {
        addAdminAuditEntry('admin_password_change_failed',req,{reason:'invalid_current_password'});
        return authSecurity.fail(req,res);
    }
    let verified=false;
    try { verified=adminMfa.verify(mfaCode); }
    catch(err) { console.error('Admin password MFA check failed:',err.message);
        return res.status(500).json({error:'MFA verification unavailable.'}); }
    if (!verified) {
        addAdminAuditEntry('admin_password_change_failed',req,{reason:'invalid_mfa'});
        return authSecurity.fail(req,res);
    }
    try {
        // Revoke trusted browser tokens before rotating the credential. If rotation
        // later fails, trust is still revoked but the previous password remains valid.
        adminMfa.revokeTrusted(res);
        const credentialVersion=adminPassword.rotate(newPassword);
        // Password-version changes invalidate all existing JWTs and
        // persistent browser credentials immediately.
        adminSessionState.persistentDevices = {};
        adminSessionState.persistentEnrollment = null;

        if (!saveAdminSessionState()) {
            console.error('Could not persist session cleanup after password rotation');
            return res.status(503).json({
                error: 'Password changed, but session cleanup could not be saved. Contact the administrator.'
            });
        }

        // Clear this browser's persistent credential as well.
        revokePersistentAdminSession(req, res);
        authSecurity.success(req);
        addAdminAuditEntry('admin_password_changed',req,{credentialVersion,trustedDevicesRevoked:true});
        res.setHeader('Cache-Control','no-store');
        return res.json({success:true,sessionsRevoked:true,trustedDevicesRevoked:true});
    } catch(err) {
        console.error('Admin password rotation error:',err.message);
        return res.status(500).json({error:'Could not save new Admin credential. Please check server logs.'});
    }
});

// Security: only a validated admin JWT may rotate goalie or payment passwords.
registerPortalRoute('post', '/api/admin/security/change-role-password', (req, res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({ error: 'Admin authentication required' });
    const role = req.body?.role;
    const password = req.body?.newPassword;
    if (role !== 'goalie' && role !== 'payment') return res.status(400).json({ error: 'Only goalie and payment passwords can be changed here.' });
    if (typeof password !== 'string' || password.length < 6 || password.length > 128 || password !== password.trim()) {
        return res.status(400).json({ error: 'Password must contain 6–128 characters and no leading or trailing spaces.' });
    }
    try {
        authSecurity.setRolePassword(role, password);
        addAdminAuditEntry('role_password_changed', req, { role });
        return res.json({ success: true, message: `${role} password changed. Previous ${role} sessions are no longer valid.` });
    } catch (error) {
        console.error('Could not persist changed role password:', error.message);
        return res.status(500).json({ error: 'Could not save the new password. Try again.' });
    }
});

registerPortalRoute('post', '/api/admin/logout', (req, res) => {
    const sessionToken = getAdminAuthToken(req);
    const decoded = decodeAdminSession(sessionToken);
    if (decoded?.jti && isValidAdminSession(sessionToken)) {
        adminSessionState.revokedJtis[decoded.jti] = Number(decoded.exp || 0);
        pruneAdminSessionState();

        if (!saveAdminSessionState()) {
            return res.status(503).json({
                success: false,
                error: 'Could not save administrator logout. Please try again.'
            });
        }
    }
    if (!revokePersistentAdminSession(req, res)) {
        return res.status(503).json({
            success: false,
            error: 'Logout could not be saved. Please try again.'
        });
    }
    addAdminAuditEntry('logout', req, {});
    res.json({ success: true });
});

registerPortalRoute('post', '/api/admin/logout-all', (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: 'Unauthorized' });
    }
    const previousSessionState = structuredClone(adminSessionState);

    adminSessionState.logoutAllAfter = Math.floor(Date.now() / 1000);
    adminSessionState.revokedJtis = {};
    adminSessionState.persistentDevices = {};
    adminSessionState.persistentEnrollment = null;
    pruneAdminSessionState();

    if (!saveAdminSessionState()) {
        adminSessionState = previousSessionState;
        return res.status(503).json({
            success: false,
            error: 'Could not save global logout. Please try again.'
        });
    }

    revokePersistentAdminSession(req, res);
    addAdminAuditEntry('logout_all_devices', req, {});
    res.json({
        success: true,
        message: 'All administrator sessions have been logged out.'
    });
});

registerPortalRoute('get', '/api/admin/session-info', (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: 'Unauthorized' });
    }
    const sessionToken = getAdminAuthToken(req);
    const jwtValid = isValidAdminSession(sessionToken);
    const decoded = jwtValid ? decodeAdminSession(sessionToken) : null;

    const persistentValid = isValidPersistentAdminSession(req);
    const persistentToken = persistentValid ? getPersistentAdminCookie(req) : '';
    const persistentDigest = persistentToken
        ? crypto.createHash('sha256').update(persistentToken).digest('hex')
        : '';
    const persistentRecord = persistentDigest
        ? adminSessionState.persistentDevices?.[persistentDigest]
        : null;

    const persistentExpiresAt = persistentRecord
        ? Number(persistentRecord.renewedAt ?? persistentRecord.createdAt) + 400 * 24 * 60 * 60 * 1000
        : null;

    res.json({
        remember: persistentValid || !!decoded?.remember,
        persistent: persistentValid,
        authenticationMethod: persistentValid ? 'persistent_cookie' : 'session_token',
        issuedAt: persistentValid
            ? new Date(Number(persistentRecord.createdAt)).toISOString()
            : decoded?.iat ? new Date(decoded.iat * 1000).toISOString() : null,
        expiresAt: persistentValid
            ? new Date(persistentExpiresAt).toISOString()
            : decoded?.exp ? new Date(decoded.exp * 1000).toISOString() : null
    });
});

registerPortalRoute('get', '/api/admin/audit-log', (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: 'Unauthorized' });
    }
    const limit = Math.max(1, Math.min(100, Number(req.query.limit || 25)));
    const entries = (adminSessionState.audit || []).slice(-limit).reverse();
    res.json({ entries });
});

// ============================================
// NEW ADMIN ENDPOINTS - ADD THESE HERE
// ============================================

// Get app settings (maintenance mode, title, etc.)
registerPortalRoute('post', '/api/admin/app-settings', (req, res) => {
    const { sessionToken } = req.body;
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized" });
    }
    
    res.json({
        maintenanceMode,
        customTitle,
        announcementEnabled,
        announcementText,
        announcementImages,
        paymentEmail,
        rosterReleaseAnnouncementText,
        collectorPageEnabled,
        cancellationCutoffHours,
        cancellationDeadlineNotice:
            buildCancellationDeadlineNotice(
                getCancellationTimingStatus()
            ),
        noShowPolicyText: NO_SHOW_POLICY_TEXT,
        gameRules: GAME_RULES,
        selectedDayTime: gameTime,
        selectedArena: gameLocation,
        gameDate,
        arenaOptions: arenaOptions,
        dayTimeOptions: DAY_TIME_OPTIONS,
        timezone: PORTAL_DEFAULTS.timezone,
        portalDefaults: PORTAL_DEFAULTS,
        maxGoalies,
        backupGoalies: BACKUP_GOALIES,
        extraGoalieContacts,
        regularSkatersByDay
    });
});

// Add an arena independently of game scheduling.
registerPortalRoute('post', '/api/admin/arena-options/add', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: 'Unauthorized' });
    }

    const arenaName = typeof req.body?.arenaName === 'string'
        ? req.body.arenaName.trim()
        : '';

    if (!arenaName) {
        return res.status(400).json({
            error: 'Enter a valid arena name.'
        });
    }

    try {
        let alreadyExists = false;

        await runProtectedMutation('update-app-settings', req, async () => {
            alreadyExists = arenaOptions.some(
                name => name.toLowerCase() === arenaName.toLowerCase()
            );

            if (!alreadyExists) {
                arenaOptions = normalizeArenaOptions([
                    ...arenaOptions,
                    arenaName
                ]);
            }
        }, { arenaName });

        return res.json({
            success: true,
            alreadyExists,
            arenaOptions,
            gameLocation
        });

    } catch (err) {
        console.error('Error adding arena:', err);
        return res.status(500).json({
            error: 'Failed to save arena.'
        });
    }
});

// Update app settings
registerPortalRoute('post', '/api/admin/update-app-settings', async (req, res) => {
    const { sessionToken, maintenanceMode: newMaintenance, customTitle: newTitle,
            announcementEnabled: newAnnouncementEnabled, announcementText: newAnnouncementText, announcementImages: newAnnouncementImages,
            rosterReleaseAnnouncementText: newRosterReleaseAnnouncementText, paymentEmail: newPaymentEmail, selectedDayTime, selectedArena, arenaOptions: newArenaOptions, gameDate: newGameDate,
            regularSkatersByDay: newRegularSkatersByDay, collectorPageEnabled: newCollectorPageEnabled,
            noShowPolicyText: newNoShowPolicyText, gameRules: newGameRules, maxGoalies: newMaxGoalies, cancellationCutoffHours: newCancellationCutoffHours } = req.body;

    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized" });
    }

    const protectedSchedule =
        hasProtectedPresetSchedule();

    if (protectedSchedule && (
        presetSettingChanged(selectedDayTime, gameTime) ||
        presetSettingChanged(selectedArena, gameLocation) ||
        presetSettingChanged(newGameDate, gameDate) ||
        (
            !rosterReleaseSchedule?.enabled &&
            newCancellationCutoffHours !== undefined &&
            Number(newCancellationCutoffHours) !==
                cancellationCutoffHours
        )
    )) {
        return res.status(409).json({
            error: presetScheduleProtectionMessage()
        });
    }

    try {
        await runProtectedMutation('update-app-settings', req, async () => {
            if (newMaintenance !== undefined) maintenanceMode = !!newMaintenance;
            if (newTitle !== undefined) customTitle = String(newTitle || '').trim() || customTitle;
            if (newAnnouncementEnabled !== undefined) announcementEnabled = !!newAnnouncementEnabled;
            if (newAnnouncementText !== undefined) announcementText = String(newAnnouncementText || '').trim();
            if (newRosterReleaseAnnouncementText !== undefined) rosterReleaseAnnouncementText = String(newRosterReleaseAnnouncementText || '').trim() || buildRosterReleasePaymentAnnouncement();
            if (newPaymentEmail !== undefined) paymentEmail = String(newPaymentEmail || '').trim();
            if (newGameRules !== undefined) {
                GAME_RULES = normalizeGameRules(newGameRules);
                NO_SHOW_POLICY_TEXT = extractNoShowPolicyFromRules(GAME_RULES) || NO_SHOW_POLICY_TEXT;
            }
            if (
                newCancellationCutoffHours !== undefined &&
                !rosterReleaseSchedule?.enabled &&
                !protectedSchedule
            ) {
                const previousDefault = DEFAULT_NO_SHOW_POLICY_TEXT;
                cancellationCutoffHours = normalizeCancellationCutoffHours(newCancellationCutoffHours, cancellationCutoffHours);
                DEFAULT_NO_SHOW_POLICY_TEXT = buildDefaultNoShowPolicyText();
                if (!newNoShowPolicyText && (!NO_SHOW_POLICY_TEXT || NO_SHOW_POLICY_TEXT === previousDefault || /Last-minute cancellations must be made at least \d+(?:\.\d+)? hours? before game time/i.test(NO_SHOW_POLICY_TEXT))) {
                    NO_SHOW_POLICY_TEXT = DEFAULT_NO_SHOW_POLICY_TEXT;
                }
            }
            if (newNoShowPolicyText !== undefined) NO_SHOW_POLICY_TEXT = String(newNoShowPolicyText || DEFAULT_NO_SHOW_POLICY_TEXT).trim() || DEFAULT_NO_SHOW_POLICY_TEXT;
            syncNoShowPolicyWithRules();
            if (newMaxGoalies !== undefined) { const mg = Number(newMaxGoalies); if (Number.isFinite(mg)) maxGoalies = Math.max(0, Math.floor(mg)); }
            if (newCollectorPageEnabled !== undefined) collectorPageEnabled = !!newCollectorPageEnabled;
            if (newAnnouncementImages !== undefined) {
                announcementImages = normalizeAnnouncementImages(newAnnouncementImages);
            }
            if (newRegularSkatersByDay !== undefined) {
                regularSkatersByDay = normalizeRegularSkatersByDayMap(newRegularSkatersByDay);
            }
            if (newArenaOptions !== undefined) {
                arenaOptions = normalizeArenaOptions(newArenaOptions);
            }
            if (selectedDayTime && !protectedSchedule) {
                // Preserve this released game's day/time before changing Game Setup for next week.
                if (getEffectiveRosterReleasedState() && currentWeekData) {
                    if (!String(currentWeekData.gameTime || '').trim()) currentWeekData.gameTime = gameTime;
                    if (!String(currentWeekData.gameDate || '').trim()) currentWeekData.gameDate = gameDate;
                }
                gameTime = selectedDayTime;
                if (canAutoRebuildSchedules()) {
                    gameDate = newGameDate || calculateNextGameDate();
                    buildAutoSchedulesFromGameTime(gameTime, gameDate);
                    const guardTime = getCurrentETTime();
                    const resetGuard = armScheduleGuardForCurrentWeek(resetWeekSchedule.at, guardTime);
                    const rosterGuard = armScheduleGuardForCurrentWeek(rosterReleaseSchedule.at, guardTime);
                    lastExactResetRunAt = resetGuard.occurrenceKey;
                    lastExactResetMinuteKey = resetGuard.minuteKey;
                    lastExactRosterReleaseRunAt = rosterGuard.occurrenceKey;
                    lastExactRosterReleaseMinuteKey = rosterGuard.minuteKey;
                }
            }
            if (selectedArena && !protectedSchedule) {
                // If this week's roster is already out, capture its current venue
                // before changing the admin selection for the following week.
                if (getEffectiveRosterReleasedState() && currentWeekData) {
                    if (!String(currentWeekData.gameLocation || '').trim()) currentWeekData.gameLocation = gameLocation;
                    if (!String(currentWeekData.gameTime || '').trim()) currentWeekData.gameTime = gameTime;
                    if (!String(currentWeekData.gameDate || '').trim()) currentWeekData.gameDate = gameDate;
                }
                gameLocation = String(selectedArena || '').trim();
                if (gameLocation && !arenaOptions.some(a => a.toLowerCase() === gameLocation.toLowerCase())) {
                    arenaOptions = normalizeArenaOptions([...arenaOptions, gameLocation]);
                }
            }
            if (newGameDate && !protectedSchedule) {
                gameDate = newGameDate;
                if (canAutoRebuildSchedules()) {
                    buildAutoSchedulesFromGameTime(gameTime, gameDate);
                }
            }
        }, { selectedDayTime, selectedArena, gameDate: newGameDate || gameDate });
        console.log('[ADMIN] App settings updated');

        res.json({
            success: true,
            maintenanceMode,
            customTitle,
            announcementEnabled,
            announcementText,
            rosterReleaseAnnouncementText,
            announcementImages,
            cancellationCutoffHours,
            noShowPolicyText: NO_SHOW_POLICY_TEXT,
            gameRules: GAME_RULES,
            regularSkatersByDay,
            collectorPageEnabled,
            gameTime,
            gameLocation,
            arenaOptions,
            gameDate
        });
    } catch (err) {
        console.error('Error saving app settings:', err);
        const message = err && err.message ? err.message : 'Failed to save settings';
        res.status(500).json({ error: message });
    }
});




function getRegularBucketsOrder() {
    return ['everyday','friday','sunday','wednesday','saturday','monday','tuesday','thursday'];
}

function findRegularBucketForPlayer(player) {
    regularSkatersByDay = normalizeRegularSkatersByDayMap(regularSkatersByDay || {});
    const normalizedPhone = normalizePhoneDigits(player && player.phone);
    const firstName = String(player && player.firstName || '').trim().toLowerCase();
    const lastName = String(player && player.lastName || '').trim().toLowerCase();

    for (const bucket of getRegularBucketsOrder()) {
        const list = Array.isArray(regularSkatersByDay[bucket]) ? regularSkatersByDay[bucket] : [];
        const match = list.find(existing => {
            const existingPhone = normalizePhoneDigits(existing.phone);
            if (normalizedPhone && existingPhone && normalizedPhone === existingPhone) return true;
            return String(existing.firstName || '').trim().toLowerCase() === firstName &&
                   String(existing.lastName || '').trim().toLowerCase() === lastName;
        });
        if (match) return bucket;
    }

    return null;
}

function removeRegularPlayerByPhone(phone) {
    regularSkatersByDay = normalizeRegularSkatersByDayMap(regularSkatersByDay || {});
    const normalizedPhone = normalizePhoneDigits(phone);
    let removed = false;

    for (const bucket of Object.keys(regularSkatersByDay)) {
        const before = Array.isArray(regularSkatersByDay[bucket]) ? regularSkatersByDay[bucket].length : 0;
        regularSkatersByDay[bucket] = (regularSkatersByDay[bucket] || []).filter(existing => {
            if (normalizedPhone && normalizePhoneDigits(existing.phone) === normalizedPhone) return false;
            return true;
        });
        if (regularSkatersByDay[bucket].length !== before) removed = true;
    }

    return removed;
}

function findRegularBucketForGoalie(goalie = {}) {
    regularGoaliesByDay = normalizeRegularGoaliesByDayMap(regularGoaliesByDay || {});
    const normalizedPhone = normalizePhoneDigits(goalie.phone);
    const firstName = String(goalie.firstName || '').trim().toLowerCase();
    const lastName = String(goalie.lastName || '').trim().toLowerCase();

    for (const bucket of getRegularBucketsOrder()) {
        const list = Array.isArray(regularGoaliesByDay[bucket]) ? regularGoaliesByDay[bucket] : [];
        const match = list.find(existing => {
            const existingPhone = normalizePhoneDigits(existing.phone);
            if (normalizedPhone && existingPhone && normalizedPhone === existingPhone) return true;
            return String(existing.firstName || '').trim().toLowerCase() === firstName &&
                   String(existing.lastName || '').trim().toLowerCase() === lastName;
        });
        if (match) return bucket;
    }
    return null;
}

function removeRegularGoalieByPhone(phone) {
    regularGoaliesByDay = normalizeRegularGoaliesByDayMap(regularGoaliesByDay || {});
    return removeAutoAddPlayerByPhone(regularGoaliesByDay, phone);
}

function normalizeRegularGoalieEntryFromPlayer(player = {}) {
    return normalizeAutoAddEntry({
        firstName: player.firstName,
        lastName: player.lastName,
        phone: player.phone,
        rating: Number(player.finalRating ?? player.rating ?? 7),
        isGoalie: true,
        isFree: false,
        paymentMethod: 'N/A',
        protected: false,
        adminOnlyRemove: false,
        regularGoalie: true
    }, {
        isGoalie: true,
        isFree: false,
        paymentMethod: 'N/A',
        protected: false,
        adminOnlyRemove: false,
        regularGoalie: true
    });
}


registerPortalRoute('post', '/api/admin/toggle-goalie-regular', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({ error: "Unauthorized" });
    try {
        const playerId = Number(req.body.playerId);
        if (!Number.isFinite(playerId)) return res.status(400).json({ error: 'Invalid goalie id' });
        const goalie = players.find(p => Number(p.id) === playerId && !!p.isGoalie);
        if (!goalie) return res.status(404).json({ error: 'Goalie not found in registered goalies' });

        const existingBucket = findRegularBucketForGoalie(goalie);
        if (existingBucket) {
            await runProtectedMutation('toggle-goalie-regular-remove', req, async () => {
                removeRegularGoalieByPhone(goalie.phone);
            }, { playerId, removedFrom: existingBucket });
            return res.json({ success: true, active: false, removedFrom: existingBucket, regularGoaliesByDay });
        }

        const regularGoalie = normalizeRegularGoalieEntryFromPlayer(goalie);
        await runProtectedMutation('toggle-goalie-regular-add', req, async () => {
            regularGoaliesByDay = normalizeRegularGoaliesByDayMap(regularGoaliesByDay || {});
            regularGoaliesByDay.everyday = Array.isArray(regularGoaliesByDay.everyday) ? regularGoaliesByDay.everyday : [];
            regularGoaliesByDay.everyday.push(regularGoalie);
        }, { playerId, bucket: 'everyday' });

        return res.json({ success: true, active: true, bucket: 'everyday', regularGoaliesByDay });
    } catch (err) {
        console.error('Error toggling goalie regular status:', err);
        return res.status(500).json({ error: 'Failed to update regular goalie' });
    }
});

registerPortalRoute('post', '/api/admin/promote-player-to-regular', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized" });
    }

    try {
        const playerId = Number(req.body.playerId);
        const bucketRaw = String(req.body.bucket || '').trim().toLowerCase();
        const allowedBuckets = new Set(['everyday','sunday','monday','tuesday','wednesday','thursday','friday','saturday']);

        if (!Number.isFinite(playerId)) return res.status(400).json({ error: 'Invalid player id' });
        if (!allowedBuckets.has(bucketRaw)) return res.status(400).json({ error: 'Invalid regular-player bucket' });

        const player = players.find(p => Number(p.id) === playerId);
        if (!player) return res.status(404).json({ error: 'Player not found in registered players' });

        regularSkatersByDay = normalizeRegularSkatersByDayMap(regularSkatersByDay || {});
        regularSkatersByDay[bucketRaw] = Array.isArray(regularSkatersByDay[bucketRaw]) ? regularSkatersByDay[bucketRaw] : [];

        const normalizedPhone = normalizePhoneDigits(player.phone);
        const alreadyExists = regularSkatersByDay[bucketRaw].some(existing => (
            String(existing.firstName || '').trim().toLowerCase() === String(player.firstName || '').trim().toLowerCase() &&
            String(existing.lastName || '').trim().toLowerCase() === String(player.lastName || '').trim().toLowerCase()
        ) || (normalizedPhone && normalizePhoneDigits(existing.phone) === normalizedPhone));

        if (alreadyExists) {
            return res.json({ success: true, alreadyExists: true, bucket: bucketRaw, regularSkatersByDay, message: `${player.firstName} ${player.lastName} is already a regular in ${bucketRaw}.` });
        }

        const promotedRegular = normalizeRegularSkaterEntry({
            firstName: player.firstName,
            lastName: player.lastName,
            phone: player.phone,
            rating: Number(player.finalRating ?? player.rating ?? 5),
            paymentMethod: player.paymentMethod || 'N/A',
            isFree: !!(player.paidAmount === 0 && String(player.paymentMethod || '').toUpperCase() === 'FREE'),
            protected: false,
            adminOnlyRemove: false
        });

        await runProtectedMutation('promote-player-to-regular', req, async () => {
            regularSkatersByDay = normalizeRegularSkatersByDayMap(regularSkatersByDay || {});
            regularSkatersByDay[bucketRaw] = Array.isArray(regularSkatersByDay[bucketRaw]) ? regularSkatersByDay[bucketRaw] : [];
            regularSkatersByDay[bucketRaw].push(promotedRegular);
        }, { bucket: bucketRaw, playerId });

        return res.json({ success: true, bucket: bucketRaw, regularSkatersByDay, promotedPlayer: { firstName: promotedRegular.firstName, lastName: promotedRegular.lastName } });
    } catch (err) {
        console.error('Error promoting player to regular:', err);
        return res.status(500).json({ error: 'Failed to promote player to regular' });
    }
});



registerPortalRoute('post', '/api/admin/toggle-player-regular', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({ error: "Unauthorized" });
    try {
        const playerId = Number(req.body.playerId);
        if (!Number.isFinite(playerId)) return res.status(400).json({ error: 'Invalid player id' });
        const player = players.find(p => Number(p.id) === playerId);
        if (!player) return res.status(404).json({ error: 'Player not found in registered players' });
        const existingBucket = findRegularBucketForPlayer(player);
        if (existingBucket) {
            await runProtectedMutation('toggle-player-regular-remove', req, async () => {
                removeRegularPlayerByPhone(player.phone);
            }, { playerId, removedFrom: existingBucket });
            return res.json({ success: true, active: false, removedFrom: existingBucket, regularSkatersByDay });
        }
        const promotedRegular = normalizeRegularSkaterEntry({
            firstName: player.firstName, lastName: player.lastName, phone: player.phone,
            rating: Number(player.finalRating ?? player.rating ?? 5), paymentMethod: player.paymentMethod || 'N/A',
            isFree: !!(player.paidAmount === 0 && String(player.paymentMethod || '').toUpperCase() === 'FREE'), protected: false, adminOnlyRemove: false
        });
        await runProtectedMutation('toggle-player-regular-add', req, async () => {
            regularSkatersByDay = normalizeRegularSkatersByDayMap(regularSkatersByDay || {});
            regularSkatersByDay.everyday = Array.isArray(regularSkatersByDay.everyday) ? regularSkatersByDay.everyday : [];
            regularSkatersByDay.everyday.push(promotedRegular);
        }, { playerId, bucket: 'everyday' });
        return res.json({ success: true, active: true, bucket: 'everyday', regularSkatersByDay });
    } catch (err) {
        console.error('Error toggling player regular status:', err);
        return res.status(500).json({ error: 'Failed to update regular player' });
    }
});

registerPortalRoute('post', '/api/admin/remove-regular-player', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({ error: "Unauthorized" });
    try {
        const phone = String(req.body.phone || '').trim();
        if (!phone) return res.status(400).json({ error: 'Phone is required' });
        let removed = false;
        await runProtectedMutation('remove-regular-player', req, async () => {
            removed = removeRegularPlayerByPhone(phone);
        }, { phone });
        return res.json({ success: true, removed, regularSkatersByDay });
    } catch (err) {
        console.error('Error removing regular player:', err);
        return res.status(500).json({ error: 'Failed to remove regular player' });
    }
});



registerPortalRoute('post', '/api/admin/regular-skaters', (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized" });
    }

    res.json({ success: true, regularSkatersByDay });
});

registerPortalRoute('post', '/api/admin/update-regular-skaters', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({ error: "Unauthorized" });
    try {
        await runProtectedMutation('update-regular-skaters', req, async () => {
            regularSkatersByDay = normalizeRegularSkatersByDayMap(req.body.regularSkatersByDay || {});
        });
        res.json({ success: true, regularSkatersByDay });
    } catch (err) {
        console.error('Error saving regular skaters:', err);
        res.status(500).json({ error: 'Failed to save regular skaters' });
    }
});

registerPortalRoute('post', '/api/admin/auto-add-settings', (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized" });
    }

    res.json({
        success: true,
        protectedPlayersByDay,
        regularGoaliesByDay,
        regularSkatersByDay
    });
});

registerPortalRoute('post', '/api/admin/update-protected-players', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({ error: "Unauthorized" });
    try {
        await runProtectedMutation('update-protected-players', req, async () => {
            protectedPlayersByDay = normalizeProtectedPlayersByDayMap(req.body.protectedPlayersByDay || {});
        });
        res.json({ success: true, protectedPlayersByDay });
    } catch (err) {
        console.error('Error saving protected players:', err);
        res.status(500).json({ error: 'Failed to save protected players' });
    }
});

registerPortalRoute('post', '/api/admin/update-regular-goalies', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({ error: "Unauthorized" });
    try {
        await runProtectedMutation('update-regular-goalies', req, async () => {
            regularGoaliesByDay = normalizeRegularGoaliesByDayMap(req.body.regularGoaliesByDay || {});
        });
        res.json({ success: true, regularGoaliesByDay });
    } catch (err) {
        console.error('Error saving regular goalies:', err);
        res.status(500).json({ error: 'Failed to save regular goalies' });
    }
});

registerPortalRoute('post', '/api/admin/remove-protected-player', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({ error: "Unauthorized" });
    try {
        const phone = String(req.body.phone || '').trim();
        if (!phone) return res.status(400).json({ error: 'Phone is required' });
        let removed = false;
        await runProtectedMutation('remove-protected-player', req, async () => {
            removed = removeAutoAddPlayerByPhone(protectedPlayersByDay, phone);
        }, { phone });
        return res.json({ success: true, removed, protectedPlayersByDay });
    } catch (err) {
        console.error('Error removing protected player:', err);
        return res.status(500).json({ error: 'Failed to remove protected player' });
    }
});

registerPortalRoute('post', '/api/admin/remove-regular-goalie', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({ error: "Unauthorized" });
    try {
        const phone = String(req.body.phone || '').trim();
        if (!phone) return res.status(400).json({ error: 'Phone is required' });
        let removed = false;
        await runProtectedMutation('remove-regular-goalie', req, async () => {
            removed = removeRegularGoalieByPhone(phone);
        }, { phone });
        return res.json({ success: true, removed, regularGoaliesByDay });
    } catch (err) {
        console.error('Error removing regular goalie:', err);
        return res.status(500).json({ error: 'Failed to remove regular goalie' });
    }
});


// Add backup goalie to roster
registerPortalRoute('post', '/api/admin/add-backup-goalie', async (req, res) => {
    const { sessionToken, goalieIndex } = req.body;
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({ error: "Unauthorized" });
    if (goalieIndex < 0 || goalieIndex >= BACKUP_GOALIES.length) return res.status(400).json({ error: "Invalid goalie selection" });
    if (!isGoalieSpotsAvailable()) {
        return res.status(409).json({
            error: 'All goalie positions are occupied.'
        });
    }
    const backupGoalie = BACKUP_GOALIES[goalieIndex];
    const normalizedPhone = backupGoalie.phone.replace(/\D/g, '');
    const exists = players.find(p => p.phone.replace(/\D/g, '') === normalizedPhone);
    if (exists) return res.status(400).json({ error: "This goalie is already registered" });
    const newGoalie = { id: Date.now(), firstName: backupGoalie.firstName, lastName: backupGoalie.lastName, phone: backupGoalie.phone, paymentMethod: "N/A", paid: true, paidAmount: 0, paymentStatus: 'paid', rating: backupGoalie.rating, isGoalie: true, team: null, registeredAt: new Date().toISOString(), rulesAgreed: true };
    try {
        await runProtectedMutation('add-backup-goalie', req, async () => {
            const released = getEffectiveRosterReleasedState();
            if (released) {
                newGoalie.lateAddedAfterRelease = true;
                newGoalie.isLateAddition = true;
                newGoalie.subbedInAt = new Date().toISOString();
            }
            players.push(newGoalie);
            if (released) {
                rebalanceReleasedRoster('backup-goalie-added');
            }
        }, { goalieIndex, playerId: newGoalie.id });
        res.json({ success: true, goalie: newGoalie, message: `${backupGoalie.firstName} ${backupGoalie.lastName} added as substitute goalie` });
    } catch (err) {
        console.error('Error adding backup goalie:', err);
        res.status(500).json({ error: "Failed to add backup goalie safely" });
    }
});

// END NEW ADMIN ENDPOINTS

// ADMIN ONLY: Get full player data with payment AND rating info
registerPortalRoute('post', '/api/admin/players-full', (req, res) => {
    const { sessionToken } = req.body;
    
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized" });
    }
    
    const playerCount = getPlayerCount();
    const goalieCount = getGoalieCount();
    
    // Calculate totals
    const totalPaid = players.reduce((sum, p) => {
        if (p.paidAmount && !isNaN(parseFloat(p.paidAmount))) {
            return sum + parseFloat(p.paidAmount);
        }
        return sum;
    }, 0);
    
    const paidCount = players.filter(p => normalizePaymentStatus(p.paymentStatus, p) !== 'owes' && !p.isGoalie && !isProtectedOrAdminOnlyPlayer(p)).length;
    const unpaidCount = players.filter(p => normalizePaymentStatus(p.paymentStatus, p) === 'owes' && !p.isGoalie && !isProtectedOrAdminOnlyPlayer(p)).length;
    
    // Return FULL data including payment info AND ratings (admin only)
    res.json({ 
        remainingSkaterSpots,
        playerSpots: remainingSkaterSpots,
        playerSpotsRemaining: remainingSkaterSpots,
        playerCount,
        goalieCount,
        maxGoalies: maxGoalies,
        maxSkaters: skaterCapacity,
        maxRosterSpots: getMaxRosterSpots(),
        totalPlayers: players.length,
        totalPaid: totalPaid.toFixed(2),
        paidCount: paidCount,
        unpaidCount: unpaidCount,
        players: players,  // Full data with payment AND rating
        waitlist: waitlist, // Full waitlist data
        cancellations: cancelledRegistrations,
        customSignupCode,
        usingCustomSignupCode: /^\d{4}$/.test(String(customSignupCode || '').trim()),
        location: gameLocation, 
        time: gameTime,
        date: gameDate,
        rosterReleased, 
        currentWeekData, 
        playerSignupCode, 
        requirePlayerCode,
        regularSkatersByDay,
        regularGoaliesByDay,
        extraGoalieContacts 
    });
});



// ADMIN ONLY: Download live signup backup JSON
registerPortalRoute('post', '/api/admin/clear-cancellations', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({ error: "Unauthorized" });
    try {
        await runProtectedMutation('clear-cancellations', req, async () => { cancelledRegistrations = []; });
    } catch (err) {
        return res.status(500).json({ error: 'Failed to clear cancellations safely' });
    }
    res.json({ success: true, cancellations: cancelledRegistrations });
});


async function getPortalHistoryRowsForBackup() {
    if (!pool) return [];
    try {
        const result = await pool.query(`
            SELECT week_number, year, release_date, game_location, game_time, game_date, white_team, dark_team, white_avg, dark_avg
            FROM history
            ORDER BY year ASC, week_number ASC, release_date ASC, id ASC
        `);
        return result.rows.map(row => ({
            weekNumber: row.week_number,
            year: row.year,
            releaseDate: row.release_date,
            gameLocation: row.game_location,
            gameTime: row.game_time,
            gameDate: row.game_date,
            whiteTeam: row.white_team,
            darkTeam: row.dark_team,
            whiteAvg: row.white_avg,
            darkAvg: row.dark_avg
        }));
    } catch (err) {
        console.error('Error reading history for portal backup:', err.message);
        return [];
    }
}

async function replacePortalHistoryFromBackup(historyRows = []) {
    if (!pool || !Array.isArray(historyRows)) return { restoredHistoryRows: 0, skippedHistoryRows: Array.isArray(historyRows) ? historyRows.length : 0 };
    const client = await pool.connect();
    let restored = 0;
    let skipped = 0;
    try {
        await client.query('BEGIN');
        await client.query('DELETE FROM history');
        for (const row of historyRows) {
            const weekNumber = Number(row.weekNumber ?? row.week_number);
            const year = Number(row.year);
            if (!Number.isFinite(weekNumber) || !Number.isFinite(year)) { skipped++; continue; }
            await client.query(
                `INSERT INTO history (week_number, year, release_date, game_location, game_time, game_date, white_team, dark_team, white_avg, dark_avg)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
                 ON CONFLICT (year, week_number)
                 DO UPDATE SET release_date = EXCLUDED.release_date,
                               game_location = EXCLUDED.game_location,
                               game_time = EXCLUDED.game_time,
                               game_date = EXCLUDED.game_date,
                               white_team = EXCLUDED.white_team,
                               dark_team = EXCLUDED.dark_team,
                               white_avg = EXCLUDED.white_avg,
                               dark_avg = EXCLUDED.dark_avg`,
                [
                    weekNumber,
                    year,
                    row.releaseDate || row.release_date || new Date().toISOString(),
                    row.gameLocation ?? row.game_location ?? null,
                    row.gameTime ?? row.game_time ?? null,
                    row.gameDate ?? row.game_date ?? null,
                    JSON.stringify(row.whiteTeam ?? row.white_team ?? []),
                    JSON.stringify(row.darkTeam ?? row.dark_team ?? []),
                    row.whiteAvg ?? row.white_avg ?? row.whiteTeamAvg ?? null,
                    row.darkAvg ?? row.dark_avg ?? row.darkTeamAvg ?? null
                ]
            );
            restored++;
        }
        await client.query('COMMIT');
        return { restoredHistoryRows: restored, skippedHistoryRows: skipped };
    } catch (err) {
        await client.query('ROLLBACK');
        console.error('Error restoring portal history from backup:', err.message);
        throw err;
    } finally {
        client.release();
    }
}

// Read-only change marker for the admin's optional device backup reminder.
// A SHA-256 digest avoids exposing player data in the status response.
registerPortalRoute('post', '/api/admin/backup-change-status', (req, res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const crypto = require('crypto');
        const fingerprint = buildPersistedStateFingerprint();
        const version = crypto.createHash('sha256').update(fingerprint).digest('hex');
        res.setHeader('Cache-Control', 'no-store');
        return res.json({ version });
    } catch (err) {
        console.error('Backup change status failed:', err);
        return res.status(500).json({ error: 'Unable to check backup changes' });
    }
});

registerPortalRoute('post', '/api/admin/download-backup', async (req, res) => {
    const { sessionToken } = req.body || {};

    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized" });
    }

    try {
        const etNow = getCurrentETTime();
        const yyyy = etNow.getFullYear();
        const mm = String(etNow.getMonth() + 1).padStart(2, '0');
        const dd = String(etNow.getDate()).padStart(2, '0');
        const hh = String(etNow.getHours()).padStart(2, '0');
        const mi = String(etNow.getMinutes()).padStart(2, '0');
        const ss = String(etNow.getSeconds()).padStart(2, '0');

        const fullSnapshot = buildFullDataSnapshot();
        const historyRows = await getPortalHistoryRowsForBackup();
        const backup = {
            portalBackupVersion: 1,
            exportedAt: new Date().toISOString(),
            exportedAtET: `${yyyy}-${mm}-${dd} ${hh}:${mi}:${ss} ET`,
            fullSnapshot,
            historyRows,
            // Backward-compatible top-level fields for older restore code/tools
            players,
            waitlist,
            currentWeekData,
            regularSkatersByDay,
            extraGoalieContacts,
            summary: {
                ...fullSnapshot.summary,
                totalPlayers: players.length,
                totalWaitlist: waitlist.length,
                totalHistoryRows: historyRows.length
            },
            appSettings: fullSnapshot.appSettings
        };

        const filename = getGameDayBackupDownloadName('json');
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
        return res.status(200).send(JSON.stringify(backup, null, 2));
    } catch (err) {
        console.error('Error downloading backup:', err);
        return res.status(500).json({ error: 'Failed to build backup file' });
    }
});




registerPortalRoute('post', '/api/admin/snapshots/create', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized" });
    }

    try {
        const note = String(req.body?.note || '').trim();
        const result = await createManualSnapshot('manual-create-snapshot', req, {
            note,
            triggeredBy: 'admin-panel'
        });
        return res.json({
            success: true,
            message: 'Manual snapshot created successfully.',
            ...result
        });
    } catch (err) {
        console.error('Error creating manual snapshot:', err);
        return res.status(500).json({ error: 'Failed to create manual snapshot' });
    }
});

registerPortalRoute('get', '/api/admin/snapshots', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized" });
    }

    try {
        const limit = Math.max(10, Math.min(Number(req.query.limit) || 100, 300));
        const snapshots = await listAvailableSnapshots(limit);
        return res.json({
            success: true,
            snapshots: snapshots.map(item => ({
                snapshotKey: item.snapshotKey,
                snapshotId: item.snapshotId,
                fingerprint: item.fingerprint,
                snapshotFile: item.file,
                snapshotSource: item.source || 'local',
                snapshotSavedAt: item.savedAt || null,
                snapshotReason: item.reason || null,
                snapshotPlayers: item.players || 0,
                snapshotWaitlist: item.waitlist || 0,
                rosterReleasedInSnapshot: item.rosterReleased,
                gameLocation: item.gameLocation || null,
                gameTime: item.gameTime || null,
                gameDate: item.gameDate || null,
                version: item.version || 2
            })),
            livePlayers: Array.isArray(players) ? players.length : 0,
            liveWaitlist: Array.isArray(waitlist) ? waitlist.length : 0
        });
    } catch (err) {
        console.error('Error listing snapshots:', err);
        return res.status(500).json({ error: 'Failed to list snapshots' });
    }
});

registerPortalRoute('get', '/api/admin/snapshots/preview', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized" });
    }

    try {
        const snapshotKey = String(req.query.snapshotKey || '').trim();
        if (!snapshotKey) return res.status(400).json({ error: 'snapshotKey is required' });
        const match = await getSnapshotByLookup(snapshotKey, String(req.query.fingerprint || '').trim());
        if (!match) return res.status(404).json({ error: 'Snapshot not found' });
        if (match.stale) {
            return res.status(409).json({ error: 'Snapshot changed. Refresh the list and try again.', latest: buildSnapshotPreviewPayload(match.latest) });
        }
        return res.json(buildSnapshotPreviewPayload(match));
    } catch (err) {
        console.error('Error previewing snapshot:', err);
        return res.status(500).json({ error: 'Failed to preview snapshot' });
    }
});

registerPortalRoute('post', '/api/admin/snapshots/restore', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized" });
    }

    try {
        const snapshotKey = String(req.body?.snapshotKey || '').trim();
        const fingerprint = String(req.body?.fingerprint || '').trim();
        if (!snapshotKey) return res.status(400).json({ error: 'snapshotKey is required' });
        const match = await getSnapshotByLookup(snapshotKey, fingerprint);
        if (!match) return res.status(404).json({ error: 'Snapshot not found' });
        if (match.stale) {
            return res.status(409).json({ error: 'Snapshot changed since preview. Refresh the list and try again.', latest: buildSnapshotPreviewPayload(match.latest) });
        }
        const result = await restoreSnapshotItem(match, req, 'restore-selected-snapshot');
        return res.status(result.status || 200).json(result.body);
    } catch (err) {
        console.error('Error restoring selected snapshot:', err);
        return res.status(500).json({ error: 'Failed to restore selected snapshot' });
    }
});

registerPortalRoute('get', '/api/admin/restore-latest-backup-preview', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized" });
    }

    try {
        const latest = await getBestAvailableSnapshot();
        if (!latest || !latest.data) {
            return res.status(404).json({ error: "No server snapshot found to preview." });
        }

        return res.json(buildSnapshotPreviewPayload(buildSnapshotListItem(latest)));
    } catch (err) {
        console.error('Error previewing latest server snapshot:', err);
        return res.status(500).json({ error: 'Failed to preview latest server snapshot' });
    }
});


registerPortalRoute('post', '/api/admin/restore-latest-backup', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized" });
    }

    try {
        const latest = await getBestAvailableSnapshot();
        if (!latest || !latest.data) {
            return res.status(404).json({ error: "No server snapshot found to restore." });
        }
        const latestItem = buildSnapshotListItem(latest);
        const providedFingerprint = String(req.body?.fingerprint || '').trim();
        if (providedFingerprint && providedFingerprint !== latestItem.fingerprint) {
            return res.status(409).json({ error: 'Latest snapshot changed since preview. Preview again before restoring.', latest: buildSnapshotPreviewPayload(latestItem) });
        }
        const result = await restoreSnapshotItem(latestItem, req, 'restore-latest-backup-replace');
        return res.status(result.status || 200).json(result.body);
    } catch (err) {
        console.error('Error restoring latest server snapshot:', err);
        return res.status(500).json({ error: 'Failed to restore latest server snapshot' });
    }
});

// ADMIN ONLY: Safer restore players and waitlist from a previously downloaded backup JSON
registerPortalRoute('post', '/api/admin/restore-backup', async (req, res) => {
    const {
        sessionToken,
        backupData,
        restoreMode = 'merge',
        forceReplace = false,
        restoreSettings = false
    } = req.body || {};

    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized" });
    }

    function clonePlain(value) {
        return JSON.parse(JSON.stringify(value));
    }

    function normalizeRestoreList(list) {
        return Array.isArray(list) ? list.filter(item => item && typeof item === 'object') : null;
    }

    function buildRestoreKey(item) {
        const idPart = item && item.id != null ? `id:${String(item.id)}` : '';
        const phoneDigits = normalizePhoneDigits(item && item.phone);
        if (phoneDigits) return `phone:${phoneDigits}`;
        const first = String(item && item.firstName || '').trim().toLowerCase();
        const last = String(item && item.lastName || '').trim().toLowerCase();
        if (first || last) return `name:${first}|${last}`;
        return idPart || '';
    }

    function mergeUnique(currentList, backupList) {
        const merged = Array.isArray(currentList) ? currentList.map(clonePlain) : [];
        const seen = new Set(merged.map(buildRestoreKey).filter(Boolean));

        for (const rawItem of Array.isArray(backupList) ? backupList : []) {
            const item = clonePlain(rawItem);
            const key = buildRestoreKey(item);
            if (key && seen.has(key)) continue;
            if (key) seen.add(key);
            merged.push(item);
        }

        return merged;
    }

    try {
        if (!backupData || typeof backupData !== 'object') {
            return res.status(400).json({ error: "Invalid backup file" });
        }

        const portalSnapshot = (backupData.fullSnapshot && typeof backupData.fullSnapshot === 'object') ? backupData.fullSnapshot : null;
        const restoredPlayers = normalizeRestoreList(portalSnapshot?.players || backupData.players);
        const restoredWaitlist = normalizeRestoreList(portalSnapshot?.waitlist || backupData.waitlist);

        if (!restoredPlayers || !restoredWaitlist) {
            return res.status(400).json({ error: "Backup file is missing players or waitlist" });
        }

        const requestedMode = String(restoreMode || 'merge').trim().toLowerCase();
        const mode = requestedMode === 'replace' ? 'replace' : 'merge';

        const beforeCounts = {
            players: Array.isArray(players) ? players.length : 0,
            waitlist: Array.isArray(waitlist) ? waitlist.length : 0
        };

        if (
            mode === 'replace' &&
            !forceReplace &&
            (
                restoredPlayers.length < beforeCounts.players ||
                restoredWaitlist.length < beforeCounts.waitlist
            )
        ) {
            return res.status(409).json({
                error: "Backup has fewer records than live data. Replace blocked for safety.",
                requiresForce: true,
                currentPlayers: beforeCounts.players,
                currentWaitlist: beforeCounts.waitlist,
                backupPlayers: restoredPlayers.length,
                backupWaitlist: restoredWaitlist.length
            });
        }

        const originalPlayers = Array.isArray(players) ? players.map(clonePlain) : [];
        const originalWaitlist = Array.isArray(waitlist) ? waitlist.map(clonePlain) : [];

        if (mode === 'replace') {
            players = restoredPlayers.map(clonePlain).map(applyProtectedPlayerFlags);
            waitlist = restoredWaitlist.map(clonePlain);
        } else {
            players = mergeUnique(originalPlayers, restoredPlayers).map(applyProtectedPlayerFlags);
            waitlist = mergeUnique(originalWaitlist, restoredWaitlist);
        }

        // Restore full portal settings only when explicitly requested on a full replace.
        if (mode === 'replace' && restoreSettings === true && portalSnapshot) {
            applySnapshotToMemory(portalSnapshot);
        } else if (mode === 'replace' && restoreSettings === true) {
            if (backupData.currentWeekData && typeof backupData.currentWeekData === 'object') {
                currentWeekData = backupData.currentWeekData;
            }

            if (backupData.summary && typeof backupData.summary === 'object') {
                if (typeof backupData.summary.gameLocation === 'string') gameLocation = backupData.summary.gameLocation;
                if (typeof backupData.summary.gameTime === 'string') gameTime = backupData.summary.gameTime;
                if (typeof backupData.summary.gameDate === 'string') gameDate = backupData.summary.gameDate;
                if (typeof backupData.summary.rosterReleased === 'boolean') rosterReleased = backupData.summary.rosterReleased;
            }

            if (backupData.appSettings && typeof backupData.appSettings === 'object') {
                const s = backupData.appSettings;
                if (typeof s.maintenanceMode === 'boolean') maintenanceMode = s.maintenanceMode;
                if (typeof s.customTitle === 'string') customTitle = s.customTitle;
                if (typeof s.announcementEnabled === 'boolean') announcementEnabled = s.announcementEnabled;
                if (typeof s.announcementText === 'string') announcementText = s.announcementText;
                if (typeof s.rosterReleaseAnnouncementText === 'string') rosterReleaseAnnouncementText = s.rosterReleaseAnnouncementText.trim() || buildRosterReleasePaymentAnnouncement();
                if (Array.isArray(s.announcementImages)) announcementImages = s.announcementImages;
                if (typeof s.paymentEmail === 'string') paymentEmail = s.paymentEmail.trim() || paymentEmail;
                if (typeof s.collectorPageEnabled === 'boolean') collectorPageEnabled = s.collectorPageEnabled;
                if (typeof s.requirePlayerCode === 'boolean') requirePlayerCode = s.requirePlayerCode;
                if (typeof s.playerSignupCode === 'string') playerSignupCode = s.playerSignupCode;
                if (Array.isArray(s.arenaOptions)) arenaOptions = normalizeArenaOptions(s.arenaOptions);
            }
        }

        // Always recalculate spots from the resulting live roster instead of trusting backup counts.
        remainingSkaterSpots = Math.max(0, skaterCapacity - players.filter(p => !(p && p.isGoalie)).length);

        let historyRestoreResult = { restoredHistoryRows: 0, skippedHistoryRows: 0 };
        if (mode === 'replace' && restoreSettings === true && Array.isArray(backupData.historyRows)) {
            historyRestoreResult = await replacePortalHistoryFromBackup(backupData.historyRows);
        }

        // Migration fix: a failed database save must not be reported as a successful restore.
        const saveResult = await saveData('restore-portal-backup', { forcePersist: true });
        if (!saveResult || !saveResult.ok) {
            console.error('Restore database persistence failed:', saveResult?.error || 'unknown error');
            return res.status(500).json({
                error: 'Restore was not fully persisted; do not use this staging portal until repaired.',
                code: 'RESTORE_PERSISTENCE_FAILED'
            });
        }

        try {
            if (typeof addAdminAuditEntry === 'function') {
                addAdminAuditEntry(`restore-backup-${mode}`, req, {
                    beforePlayers: beforeCounts.players,
                    beforeWaitlist: beforeCounts.waitlist,
                    backupPlayers: restoredPlayers.length,
                    backupWaitlist: restoredWaitlist.length,
                    afterPlayers: players.length,
                    afterWaitlist: waitlist.length,
                    restoreSettings: mode === 'replace' && restoreSettings === true
                });
            }
        } catch (auditErr) {
            console.error('Error auditing restore action:', auditErr.message);
        }

        return res.json({
            success: true,
            mode,
            restoredPlayers: players.length,
            restoredWaitlist: waitlist.length,
            currentPlayersBefore: beforeCounts.players,
            currentWaitlistBefore: beforeCounts.waitlist,
            backupPlayers: restoredPlayers.length,
            backupWaitlist: restoredWaitlist.length,
            restoreSettingsApplied: mode === 'replace' && restoreSettings === true,
            restoredHistoryRows: historyRestoreResult.restoredHistoryRows || 0,
            skippedHistoryRows: historyRestoreResult.skippedHistoryRows || 0,
            portalBackupVersion: backupData.portalBackupVersion || null,
            message: mode === 'merge'
                ? "Backup merged safely with live data"
                : "Backup replaced live data successfully"
        });
    } catch (err) {
        console.error('Error restoring backup:', err);
        return res.status(500).json({ error: "Failed to restore backup" });
    }
});

// Backward-compatible admin players endpoint
registerPortalRoute('post', '/api/admin/players', (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized" });
    }

    const playerCount = getPlayerCount();
    const goalieCount = getGoalieCount();
    const totalPaid = players.reduce((sum, p) => {
        if (p.paidAmount && !isNaN(parseFloat(p.paidAmount))) {
            return sum + parseFloat(p.paidAmount);
        }
        return sum;
    }, 0);
    const paidCount = players.filter(p => p.paid && !p.isGoalie && !isProtectedOrAdminOnlyPlayer(p)).length;
    const unpaidCount = players.filter(p => !p.paid && !p.isGoalie && !isProtectedOrAdminOnlyPlayer(p)).length;

    return res.json({
        remainingSkaterSpots,
        playerSpots: remainingSkaterSpots,
        playerSpotsRemaining: remainingSkaterSpots,
        playerCount,
        goalieCount,
        maxGoalies: maxGoalies,
        maxSkaters: skaterCapacity,
        maxRosterSpots: getMaxRosterSpots(),
        totalPlayers: players.length,
        totalPaid: totalPaid.toFixed(2),
        paidCount,
        unpaidCount,
        players,
        waitlist,
        location: gameLocation,
        time: gameTime,
        date: gameDate,
        rosterReleased,
        currentWeekData,
        playerSignupCode,
        requirePlayerCode
    });
});

registerPortalRoute('post', '/api/admin/settings', (req, res) => {
    const { password, sessionToken } = req.body;
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).send("Unauthorized");
    }
    
    const lockStatus = checkAutoLock();
    const dynamicScheduleDates = getDynamicScheduleDatetimeLocalValues();
    
    res.json({
        code: playerSignupCode,
        requireCode: requirePlayerCode,
        isLockedWindow: lockStatus.isLockedWindow,
        manualOverride: manualOverride,
        manualOverrideState: manualOverrideState,
        location: gameLocation,
        time: gameTime,
        date: gameDate,
        rosterReleased,
        resetArmed,
        signupLockSchedule,
        rosterReleaseSchedule,
        resetWeekSchedule,
        signupLockStartAt: dynamicScheduleDates.signupLockStartAt,
        signupLockEndAt: dynamicScheduleDates.signupLockEndAt,
        rosterReleaseAt: dynamicScheduleDates.rosterReleaseAt,
        resetWeekAt: dynamicScheduleDates.resetWeekAt,
        storedSignupLockStartAt: signupLockStartAt,
        storedSignupLockEndAt: signupLockEndAt,
        storedRosterReleaseAt: rosterReleaseAt,
        storedResetWeekAt: resetWeekAt,
        scheduleMode,
        customSignupCode,
        usingCustomSignupCode: /^\d{4}$/.test(String(customSignupCode || '').trim()),
        regularSkatersByDay,
                defaultSignupCode: getDynamicSignupCode(),
        weeklyDefaultSignupCodes,
        cancellationCutoffHours,
        cancellationDeadlineNotice:
            buildCancellationDeadlineNotice(
                getCancellationTimingStatus()
            ),
        noShowPolicyText: NO_SHOW_POLICY_TEXT,
        portalDefaults: PORTAL_DEFAULTS,
        portalSettingsWarnings
    });
});


// --- UPCOMING GAME PRESETS ---

function isValidPresetDate(value) {
    if (typeof value !== 'string' ||
        !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;

    const date = new Date(value + 'T00:00:00Z');

    return Number.isFinite(date.getTime()) &&
        date.toISOString().slice(0, 10) === value;
}

function getRegularPresetSettings() {
    const { active, regular } = upcomingGamePresetState;

    return {
        gameLocation: active && regular &&
            gameLocation === active.gameLocation
            ? regular.gameLocation
            : gameLocation,
        gameTime: active && regular &&
            gameTime === active.gameTime
            ? regular.gameTime
            : gameTime
    };
}




// BEGIN DYNAMIC PRESET SCHEDULE CALCULATOR

function buildDynamicPresetSchedule(
    dateValue,
    parsedTime,
    cutoffHours = 5
) {
    cutoffHours = 5;

    const date = parsePresetCalendarDate(dateValue);

    if (!date || !parsedTime ||
        date.getUTCDay() !== parsedTime.dayIndex ||
        !Number.isInteger(parsedTime.hour24) ||
        parsedTime.hour24 < 0 ||
        parsedTime.hour24 > 23 ||
        !Number.isInteger(parsedTime.minute) ||
        parsedTime.minute < 0 ||
        parsedTime.minute > 59 ||
        !Number.isFinite(cutoffHours) ||
        cutoffHours < 0 ||
        cutoffHours > 72) {
        return null;
    }

    // Eastern wall-clock arithmetic, consistent with
    // the existing local schedule representation.
    const game = Date.UTC(
        date.getUTCFullYear(),
        date.getUTCMonth(),
        date.getUTCDate(),
        parsedTime.hour24,
        parsedTime.minute
    );

    const atOffset = minutes =>
        new Date(game + minutes * 60000)
            .toISOString().slice(0, 16);

    return {
        gameAt: atOffset(0),
        cancellationDeadlineAt: atOffset(-cutoffHours * 60),
        signupLockStartAt: atOffset(-240),
        rosterReleaseAt: atOffset(-240),
        signupLockEndAt: atOffset(120),
        resetWeekAt: atOffset(120)
    };
}

// END DYNAMIC PRESET SCHEDULE CALCULATOR

// BEGIN PRESET SCHEDULE PLANNER

function planPresetSchedules(
    dateValue,
    parsedTime,
    regular,
    cutoffHours,
    previousResetAt = null
) {
    const defaults = buildDynamicPresetSchedule(
        dateValue, parsedTime, cutoffHours
    );

    if (!defaults || !regular) {
        return { ok: false, error: 'Invalid game or regular schedules' };
    }

    const game = Date.parse(defaults.gameAt + ':00Z');
    const previous = previousResetAt
        ? Date.parse(previousResetAt + ':00Z')
        : null;

    if (previousResetAt && !Number.isFinite(previous)) {
        return { ok: false, error: 'Invalid previous reset target' };
    }

    const day = 86400000;
    const minute = 60000;
    const midnight = Date.parse(dateValue + 'T00:00:00Z');

    const validPoint = point =>
        point &&
        Number.isInteger(point.dow) &&
        point.dow >= 0 && point.dow <= 6 &&
        Number.isInteger(point.hour) &&
        point.hour >= 0 && point.hour <= 23 &&
        Number.isInteger(point.minute) &&
        point.minute >= 0 && point.minute <= 59;

    const pointAt = (point, direction) => {
        if (!validPoint(point)) return null;

        const offset = direction === 'before'
            ? -((parsedTime.dayIndex - point.dow + 7) % 7)
            : ((point.dow - parsedTime.dayIndex + 7) % 7);

        return midnight + offset * day +
            (point.hour * 60 + point.minute) * minute;
    };

    const format = value => Number.isFinite(value)
        ? new Date(value).toISOString().slice(0, 16)
        : '';

    const parse = value => Date.parse(value + ':00Z');

    const pointFromTime = value => {
        if (!Number.isFinite(value)) return null;
        const d = new Date(value);
        return {
            dow: d.getUTCDay(),
            hour: d.getUTCHours(),
            minute: d.getUTCMinutes()
        };
    };

    const adjusted = [];

    const releaseEnabled = !!regular.rosterReleaseSchedule?.enabled;
    const resetEnabled = !!regular.resetWeekSchedule?.enabled;
    const lockEnabled = !!regular.signupLockSchedule?.enabled;

    let release = pointAt(
        regular.rosterReleaseSchedule?.at, 'before'
    );

    let reset = pointAt(
        regular.resetWeekSchedule?.at, 'after'
    );

    let lockStart = pointAt(
        regular.signupLockSchedule?.start, 'before'
    );

    let lockEnd = null;

    if (Number.isFinite(lockStart) &&
        validPoint(regular.signupLockSchedule?.end)) {

        const end = regular.signupLockSchedule.end;

        const startDate = new Date(lockStart);
        const startMinute =
            startDate.getUTCDay() * 1440 +
            startDate.getUTCHours() * 60 +
            startDate.getUTCMinutes();

        const endMinute =
            end.dow * 1440 + end.hour * 60 + end.minute;

        const duration =
            (endMinute - startMinute + 10080) % 10080;

        if (duration > 0) {
            lockEnd = lockStart + duration * minute;
        }
    }

    const regularTime =
        parseGameTimeStringLoose(regular.gameTime);

    const regularGame = regularTime &&
        regularTime.dayIndex === parsedTime.dayIndex
        ? midnight +
            (regularTime.hour24 * 60 +
             regularTime.minute) * minute
        : null;

    const lockFollowsGame =
        lockEnabled &&
        Number.isFinite(regularGame) &&
        lockStart === regularGame;



    const target = game - 5 * 3600000;

    if (release !== target) {
        adjusted.push('rosterRelease');
    }

    release = target;

    // Preserve a compatible weekly reset.
    if (resetEnabled &&
        (!Number.isFinite(reset) || reset <= game)) {

        reset = parse(defaults.resetWeekAt);
        adjusted.push('weeklyReset');
    }


    if (lockEnabled) {
        if (!Number.isFinite(lockStart) ||
            !Number.isFinite(lockEnd) ||
            lockEnd <= lockStart) {

            return {
                ok: false,
                error: 'Invalid regular registration lock window'
            };
        }

        if (lockFollowsGame) {
            if (lockStart !== game) {
                adjusted.push('registrationLock');
            }

            lockStart = game;

        } else if (previous !== null) {
            while (lockEnd <= previous) {
                lockStart += 7 * day;
                lockEnd += 7 * day;
            }
        }
    }

    // Never permit the next game or roster release to occur
    // before the preceding weekly reset has completed.
    if (previous !== null &&
        (game <= previous ||
         (releaseEnabled && release <= previous))) {

        return {
            ok: false,
            error: 'Insufficient time after previous weekly reset'
        };
    }

    if (releaseEnabled && !(release < game)) {
        return {
            ok: false,
            error: 'Roster release must precede game'
        };
    }

    if (resetEnabled && !(reset > game)) {
        return {
            ok: false,
            error: 'Weekly reset must follow game'
        };
    }

    if (lockEnabled &&
        !(lockEnd > lockStart)) {

        return {
            ok: false,
            error: 'Invalid registration lock window'
        };
    }

    return {
        ok: true,
        adjusted,
        gameAt: defaults.gameAt,
        cancellationDeadlineAt: releaseEnabled
            ? format(release)
            : defaults.cancellationDeadlineAt,

        signupLockStartAt: format(lockStart),
        signupLockEndAt: format(lockEnd),
        rosterReleaseAt: format(release),
        resetWeekAt: format(reset),

        signupLockSchedule: {
            enabled: lockEnabled,
            start: pointFromTime(lockStart),
            end: pointFromTime(lockEnd)
        },

        rosterReleaseSchedule: {
            enabled: releaseEnabled,
            at: pointFromTime(release)
        },

        resetWeekSchedule: {
            enabled: resetEnabled,
            at: pointFromTime(reset)
        }
    };
}

// END PRESET SCHEDULE PLANNER

// BEGIN PRESET SCHEDULE INTEGRATION


function planRescheduledGame(
    slotDate,
    actualDate,
    parsedTime,
    regular,
    cutoffHours,
    previousResetAt = null,
    previousUnlockAt = null
) {
    const fail = error => ({ ok: false, error });

    const slot = parsePresetCalendarDate(slotDate);
    const actual = parsePresetCalendarDate(actualDate);
    const regularTime =
        parseGameTimeStringLoose(regular?.gameTime);

    if (!slot || !actual || !regularTime || !parsedTime) {
        return fail('Invalid regular or rescheduled game date');
    }

    if (slot.getUTCDay() !== regularTime.dayIndex) {
        return fail('Original date must match regular league weekday');
    }

    if (actual.getUTCDay() !== parsedTime.dayIndex) {
        return fail('New game date and weekday do not match');
    }

    const DAY = 86400000;
    const MINUTE = 60000;

    const movedDays =
        (actual.getTime() - slot.getTime()) / DAY;

    if (Math.abs(movedDays) > 6) {
        return fail('Game must remain within six days of its original date');
    }

    if (!regular.resetWeekSchedule?.enabled) {
        return fail('Automatic weekly reset must be enabled');
    }

    const base = planPresetSchedules(
        slotDate,
        regularTime,
        regular,
        cutoffHours
    );

    if (!base.ok) return base;

    const parse = value => {
        if (
            typeof value !== 'string' ||
            !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value)
        ) return NaN;

        const ms = Date.parse(value + ':00Z');

        return Number.isFinite(ms) &&
            new Date(ms).toISOString().slice(0,16) === value
            ? ms
            : NaN;
    };

    const format = value =>
        Number.isFinite(value)
            ? new Date(value).toISOString().slice(0,16)
            : '';

    const point = value => {
        if (!Number.isFinite(value)) return null;

        const d = new Date(value);

        return {
            dow: d.getUTCDay(),
            hour: d.getUTCHours(),
            minute: d.getUTCMinutes()
        };
    };

    const previousReset = previousResetAt
        ? parse(previousResetAt)
        : null;

    const previousUnlock = previousUnlockAt
        ? parse(previousUnlockAt)
        : null;

    if (
        (previousResetAt && !Number.isFinite(previousReset)) ||
        (previousUnlockAt && !Number.isFinite(previousUnlock))
    ) {
        return fail('Invalid preceding game schedule');
    }

    const defaults = buildDynamicPresetSchedule(
        actualDate,
        parsedTime,
        cutoffHours
    );

    if (!defaults) return fail('Invalid rescheduled game time');

    const game = parse(defaults.gameAt);

    const releaseEnabled =
        !!regular.rosterReleaseSchedule?.enabled;

    const lockEnabled =
        !!regular.signupLockSchedule?.enabled;

    const adjusted = [];

    let release;
    let reset;
    let lockStart;
    let lockEnd;

    if (movedDays === 0) {
        // Preserve existing same-weekday scheduling behaviour.
        const existing = planPresetSchedules(
            actualDate,
            parsedTime,
            regular,
            cutoffHours,
            previousResetAt
        );

        if (!existing.ok) return existing;

        release = parse(existing.rosterReleaseAt);
        reset = parse(existing.resetWeekAt);
        lockStart = parse(existing.signupLockStartAt);
        lockEnd = parse(existing.signupLockEndAt);

        adjusted.push(...existing.adjusted);

    } else {
        const baseGame = parse(base.gameAt);
        const baseRelease = parse(base.rosterReleaseAt);
        const baseReset = parse(base.resetWeekAt);
        const baseLockStart = parse(base.signupLockStartAt);
        const baseLockEnd = parse(base.signupLockEndAt);

        // Preserve the original release-to-game interval.
        release = game - 5 * 3600000;

        // Preserve the original registration lock relationship.
        lockStart = game + (baseLockStart - baseGame);

        // Keep the original reset when it still follows the game.
        reset = baseReset;

        if (!(reset > game)) {
            reset = game + (baseReset - baseGame);
            adjusted.push('weeklyReset');
        }

        // Preserve the regular reopening date where compatible.
        lockEnd = baseLockEnd;

        if (lockEnabled) {
            const originalUnlockAfterReset =
                baseLockEnd >= baseReset;

            if (
                lockEnd <= game ||
                lockEnd <= lockStart ||
                (originalUnlockAfterReset && lockEnd < reset)
            ) {
                lockEnd = originalUnlockAfterReset
                    ? reset + (baseLockEnd - baseReset)
                    : game + (baseLockEnd - baseGame);

                adjusted.push('registrationUnlock');
            }
        }

        adjusted.push('gameDate');

        if (releaseEnabled) adjusted.push('rosterRelease');
        if (lockEnabled) adjusted.push('registrationLock');
    }

    if (!(reset > game)) {
        return fail('Weekly reset must follow the game');
    }

    if (releaseEnabled && !(release < game)) {
        return fail('Roster release must precede the game');
    }

    if (lockEnabled && !(lockEnd > lockStart)) {
        return fail('Invalid registration lock window');
    }

    if (lockEnabled && lockEnd - lockStart >= 7 * DAY) {
        return fail('Registration lock cannot span a full weekly cycle');
    }

    const readyAfter = Math.max(
        previousReset ?? -Infinity,
        previousUnlock ?? -Infinity
    );

    if (game <= readyAfter) {
        return fail('Game overlaps the preceding weekly cycle');
    }

    if (releaseEnabled && release <= readyAfter) {
        return fail('Roster release overlaps the preceding weekly cycle');
    }

    if (lockEnabled && lockStart <= readyAfter) {
        return fail('Registration lock overlaps the preceding weekly cycle');
    }

    return {
        ok: true,
        slotDate,
        gameDate: actualDate,
        movedDays,
        adjusted: [...new Set(adjusted)],

        gameAt: defaults.gameAt,
        cancellationDeadlineAt: releaseEnabled
            ? format(release)
            : defaults.cancellationDeadlineAt,

        rosterReleaseAt: format(release),
        signupLockStartAt: format(lockStart),
        signupLockEndAt: format(lockEnd),
        resetWeekAt: format(reset),

        rosterReleaseSchedule: {
            enabled: releaseEnabled,
            at: point(release)
        },

        signupLockSchedule: {
            enabled: lockEnabled,
            start: point(lockStart),
            end: point(lockEnd)
        },

        resetWeekSchedule: {
            enabled: true,
            at: point(reset)
        }
    };
}


function captureRegularPresetSchedules() {
    return JSON.parse(JSON.stringify({
        gameTime: getRegularPresetSettings().gameTime,
        scheduleMode,
        signupLockSchedule,
        rosterReleaseSchedule,
        resetWeekSchedule
    }));
}

function presetEtLocalString(etDate) {
    return new Date(Date.UTC(
        etDate.getFullYear(),
        etDate.getMonth(),
        etDate.getDate(),
        etDate.getHours(),
        etDate.getMinutes()
    )).toISOString().slice(0,16);
}

function applyPlannedPresetSchedules(plan, regular, temporary) {
    if (!plan?.ok) {
        throw new Error('Cannot apply invalid preset schedule');
    }

    signupLockSchedule = plan.signupLockSchedule;
    rosterReleaseSchedule = plan.rosterReleaseSchedule;
    resetWeekSchedule = plan.resetWeekSchedule;

    signupLockStartAt = plan.signupLockStartAt;
    signupLockEndAt = plan.signupLockEndAt;
    rosterReleaseAt = plan.rosterReleaseAt;
    resetWeekAt = plan.resetWeekAt;

    scheduleMode = temporary || plan.adjusted.length
        ? 'manual'
        : regular.scheduleMode;

    upcomingGamePresetState.regularSchedules =
        temporary || plan.adjusted.length > 0
        ? JSON.parse(JSON.stringify(regular))
        : null;
}

function getPresetResetUnlockKey(
    completedDate,
    completedTime,
    oldLock,
    etNow
) {
    if (!oldLock?.enabled || !oldLock.end) return null;

    const parsed = parseGameTimeStringLoose(completedTime);
    const date = parsePresetCalendarDate(completedDate);
    const end = oldLock.end;

    if (!parsed || !date ||
        date.getUTCDay() !== parsed.dayIndex) return null;

    if (!Number.isInteger(end.dow) ||
        end.dow < 0 || end.dow > 6 ||
        !Number.isInteger(end.hour) ||
        end.hour < 0 || end.hour > 23 ||
        !Number.isInteger(end.minute) ||
        end.minute < 0 || end.minute > 59) return null;

    const base = date.getTime();

    const game = base +
        (parsed.hour24 * 60 + parsed.minute) * 60000;

    let unlock = base +
        ((end.dow - parsed.dayIndex + 7) % 7) * 86400000 +
        (end.hour * 60 + end.minute) * 60000;

    if (unlock < game) unlock += 7 * 86400000;

    const now = Date.parse(presetEtLocalString(etNow) + ':00Z');

    return Number(new Date(Math.max(unlock, now))
        .toISOString().slice(0,16).replace(/\D/g, ''));
}

// END PRESET SCHEDULE INTEGRATION




// BEGIN EXACT PRESET SCHEDULE VALIDATION

function getExactPresetTransitionConflict(
    nextDate,
    parsedTime,
    completedResetAt,
    nextReleaseAt,
    releaseEnabled
) {
    const date = parsePresetCalendarDate(nextDate);

    if (!date || !parsedTime ||
        date.getUTCDay() !== parsedTime.dayIndex) {
        return 'Invalid next game date or time';
    }

    const toMinute = value => {
        if (typeof value !== 'string' ||
            !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value)) {
            return NaN;
        }

        const timestamp = Date.parse(value + ':00Z');

        if (!Number.isFinite(timestamp) ||
            new Date(timestamp).toISOString().slice(0,16) !== value) {
            return NaN;
        }

        return timestamp / 60000;
    };

    const gameMinute = Date.UTC(
        date.getUTCFullYear(),
        date.getUTCMonth(),
        date.getUTCDate(),
        parsedTime.hour24,
        parsedTime.minute
    ) / 60000;

    const completedReset = toMinute(completedResetAt);

    if (!Number.isFinite(completedReset)) {
        return 'Invalid saved weekly reset target';
    }

    const nextReset = completedReset + 7 * 24 * 60;

    if (completedReset >= gameMinute) {
        return 'Next game must be after the current weekly reset';
    }

    if (nextReset <= gameMinute) {
        return 'Next weekly reset must be after the preset game';
    }

    if (releaseEnabled) {
        const release = toMinute(nextReleaseAt);

        if (!Number.isFinite(release)) {
            return 'Invalid saved roster release target';
        }

        if (release <= completedReset) {
            return 'Next roster release must be after the current reset';
        }

        if (release >= gameMinute) {
            return 'Next roster release must be before the preset game';
        }
    }

    return '';
}

// END EXACT PRESET SCHEDULE VALIDATION


function getGamePresetTimeConflict(selectedTime) {
    const parsed = parseGameTimeStringLoose(selectedTime);

    if (!parsed) return 'Invalid game time';

    if (!resetWeekSchedule?.enabled || !resetWeekSchedule.at) {
        return 'Automatic weekly reset must be enabled';
    }

    return '';
}


function validateUpcomingPresetSequence(
    currentSlot,
    currentResetAt,
    currentUnlockAt,
    regular,
    presets,
    cutoffHours
) {
    const fail = error => ({ ok: false, error });

    const current = parsePresetCalendarDate(currentSlot);

    const regularTime =
        parseGameTimeStringLoose(regular?.gameTime);

    if (!current || !regularTime ||
        current.getUTCDay() !== regularTime.dayIndex) {
        return fail('Invalid current league slot');
    }

    if (!regular.resetWeekSchedule?.enabled) {
        return fail('Automatic weekly reset must be enabled');
    }

    const validLocal = value => {
        if (
            typeof value !== 'string' ||
            !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value)
        ) return false;

        const ms = Date.parse(value + ':00Z');

        return Number.isFinite(ms) &&
            new Date(ms).toISOString().slice(0,16) === value;
    };

    if (!validLocal(currentResetAt)) {
        return fail('Invalid current weekly reset target');
    }

    if (currentUnlockAt && !validLocal(currentUnlockAt)) {
        return fail('Invalid current registration reopening target');
    }

    const WEEK = 7 * 86400000;
    const currentMs = current.getTime();

    const scheduled = new Map();

    // Include regular weeks adjacent to each preset.
    // This avoids iterating through years of empty weeks.

    const slots = new Set([
        currentMs + WEEK,
        currentMs + 2 * WEEK
    ]);

    for (const p of presets) {
        if (p.status !== 'scheduled') continue;

        const date = parsePresetCalendarDate(p.slotDate);

        if (
            !date ||
            date.getTime() <= currentMs ||
            date.getUTCDay() !== regularTime.dayIndex
        ) {
            return fail('Invalid future league slot: ' + p.slotDate);
        }

        if (
            !['game','venue'].includes(p.kind) ||
            p.cancelled
        ) {
            return fail('Unsupported game preset');
        }

        const ms = date.getTime();

        if (scheduled.has(ms)) {
            return fail('Duplicate preset: ' + p.slotDate);
        }

        scheduled.set(ms,p);

        for (let offset = -2; offset <= 2; offset++) {
            const adjacent = ms + offset * WEEK;

            if (adjacent > currentMs) {
                slots.add(adjacent);
            }
        }
    }

    let previousReset = currentResetAt;
    let previousUnlock = currentUnlockAt || null;

    const plans = [];

    for (const ms of [...slots].sort((a,b)=>a-b)) {
        const slot = new Date(ms).toISOString().slice(0,10);

        const preset = scheduled.get(ms);

        const actualDate = preset?.gameDate || slot;

        const selectedTime = preset?.kind === 'game'
            ? preset.gameTime
            : regular.gameTime;

        const plan = planRescheduledGame(
            slot,
            actualDate,
            parseGameTimeStringLoose(selectedTime),
            regular,
            cutoffHours,
            previousReset,
            previousUnlock
        );

        if (!plan.ok) {
            return fail(slot + ': ' + plan.error);
        }

        plans.push(plan);

        previousReset = plan.resetWeekAt;

        previousUnlock = plan.signupLockSchedule?.enabled
            ? plan.signupLockEndAt
            : null;
    }

    return { ok:true, plans };
}

function validateGamePresetChanges(presets) {
    const etNow = getCurrentETTime();

    const regular =
        upcomingGamePresetState.regularSchedules ||
        captureRegularPresetSchedules();

    const schedule =
        getDynamicScheduleDatetimeLocalValues(etNow);

    const unlockAt =
        getCurrentPresetCycleUnlockAt(etNow);

    if (signupLockSchedule?.enabled && !unlockAt) {
        return {
            ok:false,
            error:'Current registration reopening target is missing'
        };
    }

    const nowAt = presetEtLocalString(etNow);

    const readyAfter = schedule.resetWeekAt > nowAt
        ? schedule.resetWeekAt
        : nowAt;

    return validateUpcomingPresetSequence(
        getCurrentLeagueSlotDate(),
        readyAfter,
        unlockAt,
        regular,
        presets,
        cancellationCutoffHours
    );
}



function hasProtectedPresetSchedule() {
    return !!(
        upcomingGamePresetState.active ||
        upcomingGamePresetState.exactCycle ||
        upcomingGamePresetState.presets.some(
            p => p.status === 'scheduled'
        )
    );
}

function presetSettingChanged(requested,current) {
    if (
        requested === undefined ||
        requested === null ||
        String(requested).trim() === ''
    ) {
        return false;
    }

    return String(requested).trim() !==
        String(current ?? '').trim();
}

function presetScheduleProtectionMessage() {
    return 'Game dates, times, arenas and schedules are protected ' +
        'while a game preset is pending or active. ' +
        'Use Upcoming Game Presets to manage future games.';
}


function getUpcomingPresetResponse() {
    return {
        success: true,
        regular: getRegularPresetSettings(),
        active: upcomingGamePresetState.active,
        presets: [...upcomingGamePresetState.presets]
            .sort((a, b) => a.slotDate.localeCompare(b.slotDate)),
        gameDate,
        currentSlot: getCurrentLeagueSlotDate(),
        arenaOptions,
        dayTimeOptions: DAY_TIME_OPTIONS
    };
}

registerPortalRoute('post', '/api/admin/game-presets', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: 'Unauthorized' });
    }

    const body = req.body || {};
    const action = body.action || 'list';

    if (action === 'list') {
        return res.json(getUpcomingPresetResponse());
    }

    if (!pool) {
        return res.status(503).json({
            error: 'Database unavailable'
        });
    }

    if (!['save', 'delete', 'preview'].includes(action)) {
        return res.status(400).json({
            error: 'Invalid preset action'
        });
    }

    const slotDate = String(body.slotDate || '').trim();

    if (!isValidPresetDate(slotDate)) {
        return res.status(400).json({
            error: 'Invalid scheduled game date'
        });
    }

    const existing = upcomingGamePresetState.presets.find(
        p => p.slotDate === slotDate
    );

    if (existing && existing.status !== 'scheduled') {
        return res.status(409).json({
            error: 'Previously applied presets cannot be changed'
        });
    }

    try {
        if (action === 'delete') {
            if (!existing) {
                return res.status(404).json({
                    error: 'Preset not found'
                });
            }

            const remainingPresets =
                upcomingGamePresetState.presets.filter(
                    p => p.slotDate !== slotDate
                );

            const validation =
                validateGamePresetChanges(remainingPresets);

            if (!validation.ok) {
                return res.status(409).json({
                    error:validation.error
                });
            }

            await runProtectedMutation('delete-game-preset', req, async () => {
                upcomingGamePresetState = {
                    ...upcomingGamePresetState,
                    presets: upcomingGamePresetState.presets.filter(
                        p => p.slotDate !== slotDate
                    )
                };
            }, { slotDate });

            return res.json(getUpcomingPresetResponse());
        }

        const regular = getRegularPresetSettings();
        const actualDate = String(body.gameDate || slotDate).trim();
        let selectedTime = String(
            body.gameTime || regular.gameTime
        ).trim();
        const selectedLocation = String(
            body.gameLocation || regular.gameLocation
        ).trim();

        const currentSlot = upcomingGamePresetState.active?.slotDate || gameDate;

        if (!isValidPresetDate(actualDate) ||
            slotDate <= currentSlot ||
            actualDate <= gameDate) {
            return res.status(400).json({
                error: 'Presets must be for a future game'
            });
        }

        if (body.cancelled === true) {
            return res.status(400).json({
                error: 'Game cancellation presets are not supported'
            });
        }

        if (actualDate !== slotDate && !body.gameTime) {
            const regularClock =
                parseGameTimeStringLoose(regular.gameTime);

            const movedDate =
                parsePresetCalendarDate(actualDate);

            if (!regularClock || !movedDate) {
                return res.status(400).json({
                    error:'Invalid rescheduled game date'
                });
            }

            selectedTime =
                INDEX_TO_DAY_NAME[movedDate.getUTCDay()] +
                ' ' +
                (((regularClock.hour24 + 11) % 12) + 1) +
                ':' +
                String(regularClock.minute).padStart(2,'0') +
                ' ' +
                (regularClock.hour24 >= 12 ? 'PM' : 'AM');
        }

        if (body.gameTime || actualDate !== slotDate) {
            const conflict = getGamePresetTimeConflict(selectedTime);
            if (conflict) {
                return res.status(400).json({ error: conflict });
            }
        }

        const parsed = parseGameTimeStringLoose(selectedTime);
        const regularTime = parseGameTimeStringLoose(regular.gameTime);

        if (!regularTime ||
            new Date(slotDate + 'T00:00:00Z').getUTCDay() !== regularTime.dayIndex) {
            return res.status(400).json({
                error: 'Select a regular weekly game date'
            });
        }

        if (!parsed ||
            new Date(actualDate + 'T00:00:00Z').getUTCDay() !== parsed.dayIndex) {
            return res.status(400).json({
                error: 'Game date and selected weekday must match'
            });
        }

        if (!selectedLocation || selectedLocation.length > 250) {
            return res.status(400).json({
                error: 'Invalid game location'
            });
        }

        const timestamp = new Date().toISOString();

        const preset = {
            kind: (body.gameTime || actualDate !== slotDate)
                ? 'game'
                : 'venue',
            slotDate,
            gameDate: actualDate,
            gameTime: selectedTime,
            gameLocation: selectedLocation,
            cancelled: body.cancelled === true,
            status: 'scheduled',
            createdAt: existing?.createdAt || timestamp,
            updatedAt: timestamp
        };

        const proposedPresets = [
            ...upcomingGamePresetState.presets.filter(
                p => p.slotDate !== slotDate
            ),
            preset
        ];

        const validation =
            validateGamePresetChanges(proposedPresets);

        if (!validation.ok) {
            return res.status(409).json({
                error:validation.error
            });
        }

        if (action === 'preview') {
            const preview = validation.plans.find(
                p => p.slotDate === slotDate
            );

            if (!preview) {
                return res.status(400).json({
                    error: 'Unable to calculate schedule preview'
                });
            }

            return res.json({
                ...getUpcomingPresetResponse(),
                preview
            });
        }

        await runProtectedMutation('save-game-preset', req, async () => {
            upcomingGamePresetState = {
                ...upcomingGamePresetState,
                presets: [
                    ...upcomingGamePresetState.presets.filter(
                        p => p.slotDate !== slotDate
                    ),
                    preset
                ]
            };
        }, { slotDate });

        return res.json(getUpcomingPresetResponse());

    } catch (err) {
        console.error('[GAME PRESETS]', err);
        return res.status(500).json({
            error: 'Failed to save game preset safely'
        });
    }
});

registerPortalRoute('post', '/api/admin/update-details', async (req, res) => {
    const { password, sessionToken, location, time, date } = req.body;
    if (!isAuthorizedAdminRequest(req)) return res.status(401).send("Unauthorized");
    const protectedSchedule =
        hasProtectedPresetSchedule();

    if (protectedSchedule && (
        presetSettingChanged(location, gameLocation) ||
        presetSettingChanged(time, gameTime) ||
        presetSettingChanged(date, gameDate)
    )) {
        return res.status(409).json({
            error: presetScheduleProtectionMessage()
        });
    }

    try {
        await runProtectedMutation('update-details', req, async () => {
            if (getEffectiveRosterReleasedState() && currentWeekData) {
                if (!String(currentWeekData.gameLocation || '').trim()) currentWeekData.gameLocation = gameLocation;
                if (!String(currentWeekData.gameTime || '').trim()) currentWeekData.gameTime = gameTime;
                if (!String(currentWeekData.gameDate || '').trim()) currentWeekData.gameDate = gameDate;
            }
            if (!protectedSchedule && location && location.trim().length > 0) gameLocation = location.trim();
            if (!protectedSchedule && time && time.trim().length > 0) gameTime = time.trim();
            if (!protectedSchedule && date && date.trim().length > 0) gameDate = date.trim();
        }, { location, time, date });
    } catch (err) {
        return res.status(500).json({ error: 'Failed to save game details safely' });
    }
    res.json({ success: true, location: gameLocation, time: gameTime, date: gameDate, formattedDate: formatGameDate(gameDate) });
});



registerPortalRoute('post', '/api/admin/update-weekly-default-codes', async (req, res) => {
    const { weeklyCodes } = req.body || {};

    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized - invalid session" });
    }

    const days = ['sunday','monday','tuesday','wednesday','thursday','friday','saturday'];
    const submitted = weeklyCodes || {};
    const normalized = {};
    const invalidDays = [];

    for (const day of days) {
        const value = String(submitted[day] || '').trim();
        if (!/^\d{4}$/.test(value)) {
            invalidDays.push(day);
        } else {
            normalized[day] = value;
        }
    }

    if (invalidDays.length) {
        return res.status(400).json({ error: "Each day code must be exactly 4 digits", invalidDays });
    }

    try {
        await runProtectedMutation('update-weekly-default-codes', req, async () => {
            weeklyDefaultSignupCodes = normalized;
            editableDefaultSignupCode = normalized[String(getLeagueDayName() || '').toLowerCase()] || DEFAULT_SIGNUP_CODE;
            playerSignupCode = getDynamicSignupCode();
        }, { weeklyDefaultSignupCodes: normalized });
    } catch (err) {
        return res.status(500).json({ error: 'Failed to save weekly default signup codes safely' });
    }

    res.json({
        success: true,
        code: playerSignupCode,
        weeklyDefaultSignupCodes,
        customSignupCode,
        usingCustomSignupCode: /^\d{4}$/.test(String(customSignupCode || '').trim()),
        requireCode: requirePlayerCode
    });
});


registerPortalRoute('post', '/api/admin/update-default-code', async (req, res) => {
    const { newCode } = req.body || {};

    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized - invalid session" });
    }

    if (!newCode || !/^\d{4}$/.test(String(newCode).trim())) {
        return res.status(400).json({ error: "Default code must be exactly 4 digits" });
    }

    try {
        await runProtectedMutation('update-default-code', req, async () => {
            editableDefaultSignupCode = String(newCode).trim();
            playerSignupCode = getDynamicSignupCode();
        }, { newDefaultCode: String(newCode).trim() });
    } catch (err) {
        return res.status(500).json({ error: 'Failed to save default signup code safely' });
    }

    res.json({
        success: true,
        code: playerSignupCode,
        defaultSignupCode: getDynamicSignupCode(),
        weeklyDefaultSignupCodes,
        customSignupCode,
        usingCustomSignupCode: /^\d{4}$/.test(String(customSignupCode || '').trim()),
        requireCode: requirePlayerCode
    });
});

registerPortalRoute('post', '/api/admin/update-code', async (req, res) => {
    const { password, sessionToken, newCode } = req.body;

    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized - invalid session" });
    }

    if (!newCode || !/^\d{4}$/.test(newCode)) {
        return res.status(400).json({ error: "Code must be exactly 4 digits" });
    }

    try {
        await runProtectedMutation('update-code', req, async () => {
            customSignupCode = String(newCode).trim();
            playerSignupCode = getDynamicSignupCode();
        }, { newCode: String(newCode).trim() });
    } catch (err) {
        return res.status(500).json({ error: 'Failed to save signup code safely' });
    }

    res.json({ 
        success: true, 
        code: playerSignupCode,
        customSignupCode,
        usingCustomSignupCode: true,
        requireCode: requirePlayerCode 
    });
});

registerPortalRoute('post', '/api/admin/clear-code-override', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized - invalid session" });
    }

    try {
        await runProtectedMutation('clear-code-override', req, async () => {
            customSignupCode = '';
            playerSignupCode = getDynamicSignupCode();
        });
    } catch (err) {
        return res.status(500).json({ error: 'Failed to clear signup code override safely' });
    }

    res.json({
        success: true,
        code: playerSignupCode,
        customSignupCode,
        usingCustomSignupCode: false,
        requireCode: requirePlayerCode
    });
});


registerPortalRoute(
    'post',
    '/api/admin/roster-release-override',
    async (req,res) => {

    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({
            error:'Unauthorized'
        });
    }

    if (!pool) {
        return res.status(503).json({
            error:'Database unavailable'
        });
    }

    const body = req.body || {};

    if (body.gameDate !== gameDate ||
        body.gameTime !== gameTime) {
        return res.status(409).json({
            error:'Game changed. Refresh and try again.'
        });
    }

    if (getEffectiveRosterReleasedState()) {
        return res.status(409).json({
            error:'Roster already released.'
        });
    }

    const now = getCurrentETTime();
    const gameStart = getGameStartEtDate();
    const existing = getScheduledCancellationDeadline(gameStart);
    const defaults = fiveHourReleaseTarget(gameDate,gameTime);

    if (!defaults || !gameStart || !existing?.deadline ||
        now >= existing.deadline) {
        return res.status(409).json({
            error:'Existing cancellation deadline has passed.'
        });
    }

    const restoring = body.restoreDefault === true;

    const at = restoring
        ? defaults.at
        : body.rosterReleaseAt;

    if (typeof at !== 'string' ||
        !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(at)) {
        return res.status(400).json({
            error:'Select a valid release date and time.'
        });
    }

    const parsed = new Date(at + ':00Z');

    const deadline = parseCancellationDeadlineLocal(at);

    if (!Number.isFinite(parsed.getTime()) ||
        parsed.toISOString().slice(0,16) !== at ||
        !deadline ||
        deadline <= now ||
        deadline >= gameStart) {
        return res.status(400).json({
            error:'Release must be in the future and before the game.'
        });
    }

    const previousUnlock = parseCancellationDeadlineLocal(
        upcomingGamePresetState.resetUnlockAt
    );

    if (previousUnlock && deadline <= previousUnlock) {
        return res.status(400).json({
            error:'Release must follow registration reopening.'
        });
    }

    try {
        await runProtectedMutation(
            'update-schedules',req,async()=>{

            const next = {
                ...rosterReleaseSchedule
            };

            if (restoring || at === defaults.at) {
                delete next.currentGameOverride;
            } else {
                next.currentGameOverride = {
                    gameDate,
                    gameTime,
                    at
                };
            }

            rosterReleaseSchedule = next;

            synchronizeFiveHourRosterRelease();

            lastExactRosterReleaseRunAt = '';
            lastExactRosterReleaseMinuteKey = '';

        }, {
            rosterReleaseAt:at,
            gameDate,
            restoreDefault:restoring
        });

        return res.json({
            success:true,
            rosterReleaseAt,
            rosterReleaseSchedule,
            cancellationDeadlineAt:rosterReleaseAt
        });

    } catch (err) {
        console.error('Release override save failed:',err);

        return res.status(500).json({
            error:'Failed to save release time safely.'
        });
    }
});

registerPortalRoute('post', '/api/admin/update-schedules', async (req, res) => {
        const body = req.body || {};
    const { password, sessionToken, signupLockEnabled, signupLockStart, signupLockEnd, rosterReleaseEnabled, resetWeekEnabled, resetWeekAt: resetWeekAtInput } = body;
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).send("Unauthorized");
    }

    if (hasProtectedPresetSchedule()) {
        return res.status(409).json({
            error: presetScheduleProtectionMessage()
        });
    }

    const rosterReleaseAtInput =
        fiveHourReleaseTarget(gameDate,gameTime)?.at || '';

    const validationError = validateScheduleInputs({
        signupLockEnabled: !!signupLockEnabled,
        signupLockStart,
        signupLockEnd,
        rosterReleaseEnabled: !!rosterReleaseEnabled,
        rosterReleaseAt: rosterReleaseAtInput,
        resetWeekEnabled: !!resetWeekEnabled,
        resetWeekAt: resetWeekAtInput
    });
    if (validationError) {
        return res.status(400).json({ error: validationError });
    }

    try {
        await runProtectedMutation('update-schedules', req, async () => {
            upcomingGamePresetState.regularSchedules = null;
            upcomingGamePresetState.resetUnlock = null;
            upcomingGamePresetState.resetUnlockAt = null;
            upcomingGamePresetState.exactCycle = false;
            scheduleMode = 'manual';
            signupLockStartAt = signupLockStart || '';
            signupLockEndAt = signupLockEnd || '';
            rosterReleaseAt = rosterReleaseAtInput || '';
            resetWeekAt = resetWeekAtInput || '';

            signupLockSchedule.enabled = !!signupLockEnabled;
            rosterReleaseSchedule.enabled = !!rosterReleaseEnabled;
            resetWeekSchedule.enabled = !!resetWeekEnabled;

            signupLockSchedule.start = signupLockStartAt ? parseDatetimeLocalToDowTime(signupLockStartAt) : null;
            signupLockSchedule.end = signupLockEndAt ? parseDatetimeLocalToDowTime(signupLockEndAt) : null;
            rosterReleaseSchedule.at = rosterReleaseAt ? parseDatetimeLocalToDowTime(rosterReleaseAt) : null;
            resetWeekSchedule.at = resetWeekAt ? parseDatetimeLocalToDowTime(resetWeekAt) : null;

            const guardTime = getCurrentETTime();
            // A newly saved future release must NOT be pre-marked as executed.
            // Keep the marker only when it corresponds to an actual released roster.
            const rosterGuard = armScheduleGuardForCurrentWeek(rosterReleaseSchedule.at, guardTime);
            const resetGuard = armScheduleGuardForCurrentWeek(resetWeekSchedule.at, guardTime);
            if (!rosterReleased) {
                lastExactRosterReleaseRunAt = '';
                lastExactRosterReleaseMinuteKey = '';
            } else if (rosterGuard.occurrenceKey && !lastExactRosterReleaseRunAt) {
                lastExactRosterReleaseRunAt = rosterGuard.occurrenceKey;
                lastExactRosterReleaseMinuteKey = rosterGuard.minuteKey;
            }
            lastExactResetRunAt = resetGuard.occurrenceKey;
            lastExactResetMinuteKey = resetGuard.minuteKey;
        }, { signupLockEnabled, rosterReleaseEnabled, resetWeekEnabled });
        console.log('[ADMIN] Schedules updated');
    } catch (err) {
        return res.status(500).json({ error: 'Failed to save schedules safely' });
    }
    const lockStatus = checkAutoLock();
    const dynamicScheduleDates = getDynamicScheduleDatetimeLocalValues();

    res.json({
        success: true,
        signupLockSchedule,
        rosterReleaseSchedule,
        resetWeekSchedule,
        signupLockStartAt: dynamicScheduleDates.signupLockStartAt,
        signupLockEndAt: dynamicScheduleDates.signupLockEndAt,
        rosterReleaseAt: dynamicScheduleDates.rosterReleaseAt,
        resetWeekAt: dynamicScheduleDates.resetWeekAt,
        storedSignupLockStartAt: signupLockStartAt,
        storedSignupLockEndAt: signupLockEndAt,
        storedRosterReleaseAt: rosterReleaseAt,
        storedResetWeekAt: resetWeekAt,
        scheduleMode,
        resetArmed,
        requireCode: requirePlayerCode,
        isLockedWindow: lockStatus.isLockedWindow
    });
});

registerPortalRoute('post', '/api/admin/toggle-code', async (req, res) => {
    const { password, sessionToken } = req.body;
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).send("Unauthorized");
    }
    
    try {
        await runProtectedMutation('toggle-code', req, async () => {
            const newRequireCode = !requirePlayerCode;
            requirePlayerCode = newRequireCode;
            manualOverride = true;
            manualOverrideState = newRequireCode ? 'locked' : 'open';
        });
    } catch (err) {
        return res.status(500).json({ error: 'Failed to toggle code safely' });
    }
    
    res.json({ 
        success: true, 
        requireCode: requirePlayerCode,
        manualOverride: manualOverride,
        manualOverrideState: manualOverrideState,
        code: playerSignupCode 
    });
});

registerPortalRoute('post', '/api/admin/reset-schedule', async (req, res) => {
    const { password, sessionToken } = req.body;
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).send("Unauthorized");
    }
    
    try {
        await runProtectedMutation('reset-schedule', req, async () => {
            scheduleMode = 'auto';
            manualOverride = false;
            manualOverrideState = null;
            buildAutoSchedulesFromGameTime(gameTime, gameDate || calculateNextGameDate());
            checkAutoLock();
        });
    } catch (err) {
        return res.status(500).json({ error: 'Failed to restore auto schedule safely' });
    }
    
    const dynamicScheduleDates = getDynamicScheduleDatetimeLocalValues();

    res.json({ 
        success: true, 
        requireCode: requirePlayerCode,
        manualOverride: manualOverride,
        manualOverrideState: manualOverrideState,
        scheduleMode,
        signupLockSchedule,
        rosterReleaseSchedule,
        resetWeekSchedule,
        signupLockStartAt: dynamicScheduleDates.signupLockStartAt,
        signupLockEndAt: dynamicScheduleDates.signupLockEndAt,
        rosterReleaseAt: dynamicScheduleDates.rosterReleaseAt,
        resetWeekAt: dynamicScheduleDates.resetWeekAt,
        storedSignupLockStartAt: signupLockStartAt,
        storedSignupLockEndAt: signupLockEndAt,
        storedRosterReleaseAt: rosterReleaseAt,
        storedResetWeekAt: resetWeekAt,
        message: "Auto-schedule restored"
    });
});

registerPortalRoute('post', '/api/admin/toggle-waitlist-bypass', async (req, res) => {
    const { waitlistId, bypassAutoPromote } = req.body;
    if (!isAuthorizedAdminRequest(req)) return res.status(401).send("Unauthorized");

    const index = waitlist.findIndex(p => String(p.id) === String(waitlistId));
    if (index === -1) return res.status(404).json({ error: "Player not found in waitlist" });

    const nextValue = !!bypassAutoPromote;

    try {
        await runProtectedMutation('toggle-waitlist-bypass', req, async () => {
            waitlist[index] = hydratePlayerRatingProfile({
                ...waitlist[index],
                bypassAutoPromote: nextValue
            });
        }, { waitlistId, bypassAutoPromote: nextValue });
    } catch (err) {
        console.error('Error toggling waitlist bypass:', err);
        return res.status(500).json({ error: "Failed to update waitlist bypass safely" });
    }

    return res.json({ success: true, waitlistId, bypassAutoPromote: nextValue });
});

registerPortalRoute('post', '/api/admin/swap-released-roster-waitlist', async (req, res) => {
    const { rosterPlayerId, waitlistId } = req.body || {};
    if (!isAuthorizedAdminRequest(req)) return res.status(401).send("Unauthorized");
    if (!getEffectiveRosterReleasedState()) return res.status(409).json({ error: "Roster must be released before swapping players." });

    const rosterIndex = players.findIndex(p => String(p.id) === String(rosterPlayerId));
    const waitlistIndex = waitlist.findIndex(p => String(p.id) === String(waitlistId));
    if (rosterIndex === -1) return res.status(404).json({ error: "Roster player not found." });
    if (waitlistIndex === -1) return res.status(404).json({ error: "Waitlist player not found." });

    const outgoing = players[rosterIndex];
    const incoming = waitlist[waitlistIndex];
    const assignedTeam = outgoing && (outgoing.team === 'White' || outgoing.team === 'Dark') ? outgoing.team : null;
    if (!assignedTeam) return res.status(409).json({ error: "Selected roster player is not assigned to White or Dark." });
    if (!!outgoing.isGoalie !== !!incoming.isGoalie) {
        return res.status(409).json({ error: "Swap must be skater-for-skater or goalie-for-goalie." });
    }

    const outgoingName = `${outgoing.firstName || ''} ${outgoing.lastName || ''}`.trim();
    const incomingName = `${incoming.firstName || ''} ${incoming.lastName || ''}`.trim();
    const nowIso = new Date().toISOString();
    const replacement = buildPromotedRosterPlayer(incoming, assignedTeam, {
        promotedFromWaitlist: true,
        lateAddedAfterRelease: true,
        subbedInForPlayerId: outgoing.id,
        subbedInForName: outgoingName,
        subbedInAt: nowIso
    });
    try {
        await runProtectedMutation('swap-released-roster-waitlist', req, async () => {
            // Replace the released-roster player in-place with the selected waitlist player.
            // The outgoing player is treated as cancelled/removed and is NOT returned to the waitlist.
            // Deliberately DO NOT call rebalanceReleasedRoster().
            players.splice(rosterIndex, 1, replacement);
            waitlist.splice(waitlistIndex, 1);
            appendCancellationLog({
                id: outgoing.id,
                firstName: outgoing.firstName,
                lastName: outgoing.lastName,
                phone: outgoing.phone,
                rating: outgoing.rating,
                isGoalie: outgoing.isGoalie,
                paymentMethod: outgoing.paymentMethod,
                source: 'players',
                action: 'cancelled',
                cancelledBy: 'admin-swap',
                cancelledAt: nowIso,
                notes: `Replaced on released roster by ${incomingName}; not returned to waitlist.`
            });
            syncCurrentWeekTeamsFromPlayers();
        }, {
            rosterPlayerId: outgoing.id,
            waitlistId: incoming.id,
            assignedTeam,
            outgoingName,
            incomingName,
            rebalanced: false
        });
    } catch (err) {
        console.error('Error swapping released roster player with waitlist:', err);
        return res.status(500).json({ error: "Failed to swap players safely." });
    }

    return res.json({
        success: true,
        rebalanced: false,
        team: assignedTeam,
        outgoing: { id: outgoing.id, firstName: outgoing.firstName, lastName: outgoing.lastName },
        incoming: { id: replacement.id, firstName: replacement.firstName, lastName: replacement.lastName }
    });
});

registerPortalRoute('post', '/api/admin/add-waitlist-to-released-roster-no-rebalance', async (req, res) => {
    const { waitlistId, assignTeam } = req.body || {};
    if (!isAuthorizedAdminRequest(req)) return res.status(401).send("Unauthorized");
    if (!getEffectiveRosterReleasedState()) return res.status(409).json({ error: "Roster must be released before adding a waitlist player directly." });

    const team = assignTeam === 'White' || assignTeam === 'Dark' ? assignTeam : null;
    if (!team) return res.status(400).json({ error: "Choose Team White or Team Dark." });
    const index = waitlist.findIndex(p => String(p.id) === String(waitlistId));
    if (index === -1) return res.status(404).json({ error: "Player not found in waitlist." });

    const player = waitlist[index];
    if (player.isGoalie && !isGoalieSpotsAvailable()) {
        return res.status(400).json({ error: "Goalie spots are full (maximum 2)." });
    }
    const nowIso = new Date().toISOString();
    const newPlayer = buildPromotedRosterPlayer(player, team, {
        promotedFromWaitlist: true,
        lateAddedAfterRelease: true,
        subbedInAt: nowIso
    });

    try {
        await runProtectedMutation('add-waitlist-to-released-roster-no-rebalance', req, async () => {
            // Direct add only. Deliberately DO NOT call rebalanceReleasedRoster().
            waitlist.splice(index, 1);
            players.push(newPlayer);
            if (!player.isGoalie) remainingSkaterSpots = Math.max(0, remainingSkaterSpots - 1);
            syncCurrentWeekTeamsFromPlayers();
        }, { waitlistId, promotedPlayerId: newPlayer.id, assignTeam: team, rebalanced: false });
    } catch (err) {
        console.error('Error adding waitlist player to released roster without rebalance:', err);
        return res.status(500).json({ error: "Failed to add waitlist player safely." });
    }

    return res.json({ success: true, player: newPlayer, team, rebalanced: false });
});

registerPortalRoute('post', '/api/admin/promote-waitlist', async (req, res) => {
    const { password, sessionToken, waitlistId, assignTeam } = req.body;
    if (!isAuthorizedAdminRequest(req)) return res.status(401).send("Unauthorized");
    const index = waitlist.findIndex(p => String(p.id) === String(waitlistId));
    if (index === -1) return res.status(404).json({ error: "Player not found in waitlist" });

    const requestedTeam = assignTeam === 'White' || assignTeam === 'Dark' ? assignTeam : null;
    const player = waitlist[index];
    const releasedForPromotion = getEffectiveRosterReleasedState();
    const teamForPromotion = releasedForPromotion ? requestedTeam : null;
    const newPlayer = buildPromotedRosterPlayer(player, teamForPromotion, {
        promotedFromWaitlist: releasedForPromotion,
        lateAddedAfterRelease: releasedForPromotion,
        subbedInAt: new Date().toISOString()
    });

    try {
        await runProtectedMutation('promote-waitlist', req, async () => {
            waitlist.splice(index, 1);
            players.push(newPlayer);
            if (!player.isGoalie) remainingSkaterSpots = Math.max(0, remainingSkaterSpots - 1);
            if (releasedForPromotion) {
                rebalanceReleasedRoster('admin-promote-waitlist');
            }
        }, { waitlistId, promotedPlayerId: newPlayer.id, assignTeam: teamForPromotion });
    } catch (err) {
        console.error('Error promoting player:', err);
        return res.status(500).json({ error: "Failed to promote waitlist player safely" });
    }
    res.json({ success: true, player: newPlayer, spots: remainingSkaterSpots, override: remainingSkaterSpots <= 0 && !player.isGoalie, assignTeam: newPlayer.team, rosterReleased });
});

registerPortalRoute('post', '/api/admin/remove-waitlist', async (req, res) => {
    const { password, sessionToken, waitlistId } = req.body;
    if (!isAuthorizedAdminRequest(req)) return res.status(401).send("Unauthorized");
    const index = waitlist.findIndex(p => String(p.id) === String(waitlistId));
    if (index === -1) return res.status(404).json({ error: "Player not found in waitlist" });
    const player = waitlist[index];
    try {
        await runProtectedMutation('remove-waitlist', req, async () => {
            appendCancellationLog({ id: player.id, firstName: player.firstName, lastName: player.lastName, phone: player.phone, rating: player.rating, isGoalie: player.isGoalie, paymentMethod: player.paymentMethod, source: 'waitlist', action: 'removed', cancelledBy: 'admin', cancelledAt: new Date().toISOString() });
            waitlist.splice(index, 1);
        }, { waitlistId });
    } catch (err) {
        console.error('Error removing from waitlist:', err);
        return res.status(500).json({ error: "Failed to remove waitlist player safely" });
    }
    res.json({ success: true });
});

registerPortalRoute('post', '/api/admin/add-player', async (req, res) => {
    const { password, sessionToken, firstName, lastName, nickname, phone, paymentMethod, piaDate, rating, isGoalie, toWaitlist, assignTeam } = req.body;
    if (!isAuthorizedAdminRequest(req)) return res.status(401).send("Unauthorized");
    if (!firstName || !lastName || !phone || !rating) return res.status(400).json({ error: "First name, last name, phone, and rating required" });
    const cleanFirstName = capitalizeFullName(firstName);
    const cleanLastName = capitalizeFullName(lastName);
    const cleanNickname = normalizeNickname(nickname);
    if (!validatePhoneNumber(phone)) return res.status(400).json({ error: "Invalid phone number format" });
    const formattedPhone = formatPhoneNumber(phone);
    const ratingNum = roundRating(parseFloat(rating) || 5);
    const isGoalieBool = isGoalie || false;
    const normalizedPaymentMethod = isGoalieBool ? 'FREE' : (paymentMethod || 'Cash');
    const newPlayerPaymentStatus = isGoalieBool ? 'paid' : (String(normalizedPaymentMethod).toLowerCase() === 'pia' ? 'pia' : 'owes');
    const cleanPiaDate = newPlayerPaymentStatus === 'pia' ? normalizePiaDate(piaDate) : '';
    const requestedTeam = assignTeam === 'White' || assignTeam === 'Dark' ? assignTeam : null;
    const teamForLateAdd = getEffectiveRosterReleasedState() ? requestedTeam : null;
    if (false && rosterReleased && !toWaitlist && !teamForLateAdd) {
        return res.status(400).json({ error: "Roster is already released. Choose Team White or Team Dark for this late player." });
    }
    if (toWaitlist) {
        const waitlistPlayer = hydratePlayerRatingProfile({ id: Date.now(), firstName: cleanFirstName, lastName: cleanLastName, nickname: cleanNickname, phone: formattedPhone, paymentMethod: normalizedPaymentMethod, paymentStatus: newPlayerPaymentStatus, piaDate: cleanPiaDate, rating: ratingNum, derivedRating: ratingNum, finalRating: ratingNum, selfRatingRaw: ratingNum, isGoalie: isGoalieBool, bypassAutoPromote: false, joinedAt: new Date() });
        applyPersistentPlayerNickname(waitlistPlayer);
        applyPersistentAdminRating(waitlistPlayer);
        try { await runProtectedMutation('admin-add-waitlist-player', req, async () => { waitlist.push(waitlistPlayer); }, { playerId: waitlistPlayer.id }); }
        catch (err) { console.error('Error adding to waitlist:', err); return res.status(500).json({ error: "Failed to add waitlist player safely" }); }
        return res.json({ success: true, player: waitlistPlayer, inWaitlist: true });
    }
    if (isGoalieBool && !isGoalieSpotsAvailable()) return res.status(400).json({ error: "Goalie spots are full (maximum 2)." });
    if (!isGoalieBool && remainingSkaterSpots <= 0) return res.status(400).json({ error: "Skater spots are full. Add this player to the waitlist instead." });
    const nowIso = new Date().toISOString();
    const isLateRosterAddition = getEffectiveRosterReleasedState();
    const newPlayer = hydratePlayerRatingProfile({
        id: Date.now(),
        firstName: cleanFirstName,
        lastName: cleanLastName,
        nickname: cleanNickname,
        phone: formattedPhone,
        paymentMethod: normalizedPaymentMethod,
        paid: isGoalieBool ? true : false,
        paidAmount: isGoalieBool ? 0 : null,
        paymentStatus: newPlayerPaymentStatus,
        piaDate: cleanPiaDate,
        rating: ratingNum,
        derivedRating: ratingNum,
        finalRating: ratingNum,
        selfRatingRaw: ratingNum,
        isGoalie: isGoalieBool,
        team: teamForLateAdd,
        registeredAt: nowIso,
        lateAddedAfterRelease: isLateRosterAddition,
        isLateAddition: isLateRosterAddition,
        subbedInAt: isLateRosterAddition ? nowIso : null
    });
    applyPersistentPlayerNickname(newPlayer);
        applyPersistentAdminRating(newPlayer);
        applyPersistentPiaPayment(newPlayer);
    try { await runProtectedMutation('admin-add-player', req, async () => { players.push(newPlayer); if (!isGoalieBool) remainingSkaterSpots = Math.max(0, remainingSkaterSpots - 1); if (isLateRosterAddition) rebalanceReleasedRoster('admin-add-player-after-release'); }, { playerId: newPlayer.id, rosterReleased, assignTeam: teamForLateAdd }); }
    catch (err) { console.error('Error adding player:', err); return res.status(500).json({ error: "Failed to add player safely" }); }
    res.json({ success: true, player: newPlayer, inWaitlist: false, assignTeam: newPlayer.team, rosterReleased });
});

// ADMIN REMOVE PLAYER - WORKS ON ANY PLAYER AT ANY TIME (NO RESTRICTIONS)
registerPortalRoute('post', '/api/admin/remove-player', async (req, res) => {
    const { password, sessionToken, playerId } = req.body;
    if (!isAuthorizedAdminRequest(req)) return res.status(401).send("Unauthorized");
    const idToRemove = parseInt(playerId);
    if (isNaN(idToRemove)) return res.status(400).json({ error: "Invalid player ID" });
    const index = players.findIndex(p => String(p.id) === String(idToRemove));
    if (index === -1) return res.status(404).json({ error: "Player not found" });
    const player = players[index];
    let autoPromotedPlayer = null;
    try {
        await runProtectedMutation('remove-player', req, async () => {
            const removedPlayer = players.splice(index, 1)[0];
            appendCancellationLog({ id: removedPlayer.id, firstName: removedPlayer.firstName, lastName: removedPlayer.lastName, phone: removedPlayer.phone, rating: removedPlayer.rating, isGoalie: removedPlayer.isGoalie, paymentMethod: removedPlayer.paymentMethod, source: 'players', action: 'removed', cancelledBy: 'admin', cancelledAt: new Date().toISOString() });
            if (!removedPlayer.isGoalie) remainingSkaterSpots = Math.min(skaterCapacity, remainingSkaterSpots + 1);

            // Admin removal is a direct deletion, including after roster release.
            // Do not promote a waitlisted player or rebalance the remaining teams.
            // Rebuild the published team lists from unchanged player team assignments.
            if (getEffectiveRosterReleasedState()) {
                syncCurrentWeekTeamsFromPlayers();
            }
        }, { playerId: idToRemove, rosterReleased, removedTeam: player.team || null });
    } catch (err) {
        console.error('Error removing player:', err);
        return res.status(500).json({ error: "Failed to remove player safely" });
    }
    res.json({ success: true, spots: remainingSkaterSpots, removedPlayer: player, autoPromotedPlayer, rosterReleased, rebalanced: false });
});

registerPortalRoute('post', '/api/admin/update-spots', async (req, res) => {
    const { password, sessionToken, newSpots } = req.body;
    if (!isAuthorizedAdminRequest(req)) return res.status(401).send("Unauthorized");
    const spotCount = normalizeSkaterCapacity(newSpots, NaN);
    if (!Number.isFinite(spotCount) || spotCount < 0 || spotCount > 50) return res.status(400).json({ error: "Invalid player spot capacity (0-50 allowed)" });
    const nonGoalieCount = players.filter(p => !(p && p.isGoalie)).length;
    try {
        await runProtectedMutation('update-spots', req, async () => {
            skaterCapacity = spotCount;
            remainingSkaterSpots = Math.max(0, skaterCapacity - nonGoalieCount);
        }, { skaterCapacity: spotCount, nonGoalieCount });
    }
    catch (err) { return res.status(500).json({ error: 'Failed to update spots safely' }); }
    res.json({ success: true, spots: skaterCapacity, playerSpotsRemaining: remainingSkaterSpots, maxSkaters: skaterCapacity });
});

// Update paid amount endpoint
registerPortalRoute('post', '/api/admin/update-paid-amount', async (req, res) => {
    const { password, sessionToken, playerId, amount, paymentMethod } = req.body;
    if (!isAuthorizedAdminRequest(req)) return res.status(401).send("Unauthorized");

    const normalizedPlayerId = parseInt(playerId, 10);
    const player = players.find(p => parseInt(p.id, 10) === normalizedPlayerId);
    if (!player) return res.status(404).json({ error: "Player not found" });

    let paidAmount = null;
    if (amount !== '' && amount !== null && amount !== undefined) {
        const parsed = parseFloat(amount);
        if (!isNaN(parsed) && parsed >= 0) {
            paidAmount = parsed;
        }
    }

    try {
        player.paidAmount = paidAmount;

        if (normalizePaymentStatus(player.paymentStatus, player) === 'pia') {
            applyPaymentStatusToPlayer(player, 'pia', {
                paidAmount,
                paymentMethod: normalizeCollectionPaymentMethod(paymentMethod, player.paymentMethod || 'E-Transfer')
            });
        } else if (paidAmount !== null && paidAmount > 0) {
            player.paymentMethod = normalizeCollectionPaymentMethod(paymentMethod, player.paymentMethod || 'E-Transfer');
            applyPaymentStatusToPlayer(player, 'paid');
        } else {
            applyPaymentStatusToPlayer(player, 'owes');
        }

        if (normalizePaymentStatus(player.paymentStatus, player) === 'pia') {
            rememberPersistentPiaPayment(player);
        } else {
            forgetPersistentPiaPayment(player);
        }

        if (pool) {
            await pool.query(
                'UPDATE players SET paid = $1, paid_amount = $2, payment_status = $3, payment_method = $4, pia_date = $5 WHERE id = $6',
                [player.paid, player.paidAmount, normalizePaymentStatus(player.paymentStatus, player), player.paymentMethod || null, normalizePiaDate(player.piaDate) || null, normalizedPlayerId]
            );
        }

        await saveData();

        const totalPaid = players.reduce((sum, p) => {
            const value = parseFloat(p && p.paidAmount);
            return sum + (Number.isFinite(value) ? value : 0);
        }, 0);

        res.json({ success: true, player, totalPaid: totalPaid.toFixed(2) });
    } catch (err) {
        console.error('Error updating paid amount:', err);
        res.status(500).json({ error: "Failed to update payment safely" });
    }
});

// Update payment status endpoint: paid / pia / owes without adding another admin-table column
registerPortalRoute('post', '/api/admin/update-payment-status', async (req, res) => {
    const { password, sessionToken, playerId, status, piaDate, amount, paymentMethod } = req.body;
    if (!isAuthorizedAdminRequest(req)) return res.status(401).send("Unauthorized");

    const normalizedPlayerId = parseInt(playerId, 10);
    const player = players.find(p => parseInt(p.id, 10) === normalizedPlayerId);
    if (!player) return res.status(404).json({ error: "Player not found" });

    const paymentStatus = normalizePaymentStatus(status, player);

    try {
        if (paymentStatus === 'paid') {
            player.paymentMethod = normalizeCollectionPaymentMethod(req.body?.paymentMethod, player.paymentMethod || 'E-Transfer');
            applyPaymentStatusToPlayer(player, 'paid', { ensureAmount: true, defaultAmount: 15 });
        } else if (paymentStatus === 'pia') {
            applyPaymentStatusToPlayer(player, 'pia', {
                piaDate,
                paidAmount: amount,
                paymentMethod: normalizeCollectionPaymentMethod(paymentMethod, player.paymentMethod || 'E-Transfer')
            });
        } else {
            applyPaymentStatusToPlayer(player, 'owes');
        }

        if (normalizePaymentStatus(player.paymentStatus, player) === 'pia') {
            rememberPersistentPiaPayment(player);
        } else {
            forgetPersistentPiaPayment(player);
        }

        if (pool) {
            await pool.query(
                'UPDATE players SET paid = $1, paid_amount = $2, payment_status = $3, payment_method = $4, pia_date = $5 WHERE id = $6',
                [player.paid, player.paidAmount, normalizePaymentStatus(player.paymentStatus, player), player.paymentMethod || null, normalizePiaDate(player.piaDate) || null, normalizedPlayerId]
            );
        }

        await saveData();

        const totalPaid = players.reduce((sum, p) => {
            const value = parseFloat(p && p.paidAmount);
            return sum + (Number.isFinite(value) ? value : 0);
        }, 0);

        res.json({ success: true, player, totalPaid: totalPaid.toFixed(2) });
    } catch (err) {
        console.error('Error updating payment status:', err);
        res.status(500).json({ error: "Failed to update payment status safely" });
    }
});

// Admin override for optional player nickname. Real signup name stays unchanged.
registerPortalRoute('post', '/api/admin/update-nickname', async (req, res) => {
    const { password, sessionToken, playerId, nickname } = req.body;
    if (!isAuthorizedAdminRequest(req)) return res.status(401).send("Unauthorized");

    const normalizedPlayerId = parseInt(playerId, 10);
    if (!Number.isFinite(normalizedPlayerId)) return res.status(400).json({ error: "Invalid player id" });

    const cleanNickname = normalizeNickname(nickname);
    const player = players.find(p => parseInt(p.id, 10) === normalizedPlayerId) || waitlist.find(p => parseInt(p.id, 10) === normalizedPlayerId);
    if (!player) return res.status(404).json({ error: "Player not found" });

    try {
        await runProtectedMutation('update-nickname', req, async () => {
            player.nickname = cleanNickname;
            rememberPersistentPlayerNickname(player, cleanNickname);

            for (const teamKey of ['whiteTeam', 'darkTeam']) {
                if (!Array.isArray(currentWeekData?.[teamKey])) continue;
                const currentPlayer = currentWeekData[teamKey].find(p => parseInt(p.id, 10) === normalizedPlayerId);
                if (currentPlayer) currentPlayer.nickname = cleanNickname;
            }

            if (pool) {
                await pool.query('UPDATE players SET nickname = $1 WHERE id = $2', [cleanNickname || null, normalizedPlayerId]);
                await pool.query('UPDATE waitlist SET nickname = $1 WHERE id = $2', [cleanNickname || null, normalizedPlayerId]).catch(() => {});
            }

            if (rosterReleased) {
                const etNow = getCurrentETTime();
                const { week, year } = getHistoryWeekInfo();
                await saveWeekHistory(year, week, currentWeekData.whiteTeam || [], currentWeekData.darkTeam || []);
            }
        }, { playerId: normalizedPlayerId, nickname: cleanNickname });

        await saveData();
        res.json({ success: true, player, displayName: getRosterFullName(player) });
    } catch (err) {
        console.error('Error updating nickname:', err);
        res.status(500).json({ error: "Failed to update nickname safely" });
    }
});


// Admin override for player phone number. Updates registered players, waitlist, current roster history payload, and persistent profile keys.
registerPortalRoute('post', '/api/admin/update-phone', async (req, res) => {
    const { password, sessionToken, playerId, phone } = req.body;
    if (!isAuthorizedAdminRequest(req)) return res.status(401).send("Unauthorized");

    const normalizedPlayerId = parseInt(playerId, 10);
    if (!Number.isFinite(normalizedPlayerId)) return res.status(400).json({ error: "Invalid player id" });
    if (!validatePhoneNumber(phone)) return res.status(400).json({ error: "Please enter a valid 10-digit phone number." });

    const cleanPhone = formatPhoneNumber(phone);
    const cleanPhoneDigits = normalizePhoneDigits(cleanPhone);
    const player = players.find(p => parseInt(p.id, 10) === normalizedPlayerId) || waitlist.find(p => parseInt(p.id, 10) === normalizedPlayerId);
    if (!player) return res.status(404).json({ error: "Player not found" });

    const duplicate = [...players, ...waitlist].find(p =>
        parseInt(p.id, 10) !== normalizedPlayerId &&
        normalizePhoneDigits(p.phone) === cleanPhoneDigits
    );
    if (duplicate) {
        return res.status(400).json({ error: `That phone number already belongs to ${duplicate.firstName || 'another'} ${duplicate.lastName || 'player'}.` });
    }

    try {
        await runProtectedMutation('update-phone', req, async () => {
            const existingAdminRating =
                getPersistentAdminRating(player)
                ?? player.adminRating;

            player.phone = cleanPhone;
            rememberPersistentPhoneOverride(player, cleanPhone);
            rememberPersistentPlayerNickname(player, player.nickname);

            if (existingAdminRating != null) {
                rememberPersistentAdminRating(
                    player,
                    existingAdminRating
                );
            }

            for (const teamKey of ['whiteTeam', 'darkTeam']) {
                if (!Array.isArray(currentWeekData?.[teamKey])) continue;
                const currentPlayer = currentWeekData[teamKey].find(p => parseInt(p.id, 10) === normalizedPlayerId);
                if (currentPlayer) currentPlayer.phone = cleanPhone;
            }

            if (pool) {
                await pool.query('UPDATE players SET phone = $1 WHERE id = $2', [cleanPhone, normalizedPlayerId]);
                await pool.query('UPDATE waitlist SET phone = $1 WHERE id = $2', [cleanPhone, normalizedPlayerId]).catch(() => {});
            }

            if (rosterReleased) {
                const etNow = getCurrentETTime();
                const { week, year } = getHistoryWeekInfo();
                await saveWeekHistory(year, week, currentWeekData.whiteTeam || [], currentWeekData.darkTeam || []);
            }
        }, { playerId: normalizedPlayerId, phone: cleanPhone });

        await saveData();
        res.json({ success: true, player, displayName: getRosterFullName(player) });
    } catch (err) {
        console.error('Error updating phone:', err);
        res.status(500).json({ error: "Failed to update phone safely" });
    }
});

// Admin override for a registered goalie's legal/display name.
// Keeps the active roster, weekly auto-add goalie record, and saved spare contact in sync.
registerPortalRoute('post', '/api/admin/update-goalie-name', async (req, res) => {
    const { playerId, firstName, lastName } = req.body || {};
    if (!isAuthorizedAdminRequest(req)) return res.status(401).send("Unauthorized");

    const normalizedPlayerId = parseInt(playerId, 10);
    if (!Number.isFinite(normalizedPlayerId)) return res.status(400).json({ error: "Invalid player id" });

    const cleanFirstName = String(firstName || '').trim().replace(/\s+/g, ' ');
    const cleanLastName = String(lastName || '').trim().replace(/\s+/g, ' ');
    if (!cleanFirstName || !cleanLastName) {
        return res.status(400).json({ error: "Goalie first and last name are required." });
    }
    if (cleanFirstName.length > 60 || cleanLastName.length > 60) {
        return res.status(400).json({ error: "Goalie name is too long." });
    }

    const player = players.find(p => parseInt(p.id, 10) === normalizedPlayerId);
    if (!player) return res.status(404).json({ error: "Registered goalie not found" });
    if (!player.isGoalie) return res.status(400).json({ error: "Only registered goalies can be renamed here." });

    const oldFirstName = String(player.firstName || '').trim();
    const oldLastName = String(player.lastName || '').trim();
    const phoneDigits = normalizePhoneDigits(player.phone || '');

    try {
        await runProtectedMutation('update-goalie-name', req, async () => {
            player.firstName = cleanFirstName;
            player.lastName = cleanLastName;

            for (const teamKey of ['whiteTeam', 'darkTeam']) {
                if (!Array.isArray(currentWeekData?.[teamKey])) continue;
                const currentPlayer = currentWeekData[teamKey].find(p => parseInt(p.id, 10) === normalizedPlayerId);
                if (currentPlayer) {
                    currentPlayer.firstName = cleanFirstName;
                    currentPlayer.lastName = cleanLastName;
                }
            }

            for (const day of Object.keys(regularGoaliesByDay || {})) {
                regularGoaliesByDay[day] = (Array.isArray(regularGoaliesByDay[day]) ? regularGoaliesByDay[day] : []).map(goalie => {
                    const samePhone = phoneDigits && normalizePhoneDigits(goalie.phone || '') === phoneDigits;
                    const sameOldName = String(goalie.firstName || '').trim().toLowerCase() === oldFirstName.toLowerCase()
                        && String(goalie.lastName || '').trim().toLowerCase() === oldLastName.toLowerCase();
                    return (samePhone || sameOldName) ? { ...goalie, firstName: cleanFirstName, lastName: cleanLastName } : goalie;
                });
            }

            extraGoalieContacts = (Array.isArray(extraGoalieContacts) ? extraGoalieContacts : []).map(goalie => {
                const samePhone = phoneDigits && normalizePhoneDigits(goalie.phone || '') === phoneDigits;
                const sameOldName = String(goalie.firstName || '').trim().toLowerCase() === oldFirstName.toLowerCase()
                    && String(goalie.lastName || '').trim().toLowerCase() === oldLastName.toLowerCase();
                return (samePhone || sameOldName) ? normalizeGoalieContact({ ...goalie, firstName: cleanFirstName, lastName: cleanLastName }) : goalie;
            });

            if (pool) {
                await pool.query('UPDATE players SET first_name = $1, last_name = $2 WHERE id = $3', [cleanFirstName, cleanLastName, normalizedPlayerId]);
            }

            if (rosterReleased) {
                const etNow = getCurrentETTime();
                const { week, year } = getHistoryWeekInfo();
                await saveWeekHistory(year, week, currentWeekData.whiteTeam || [], currentWeekData.darkTeam || []);
            }
        }, { playerId: normalizedPlayerId, oldFirstName, oldLastName, firstName: cleanFirstName, lastName: cleanLastName });

        await saveData();
        res.json({ success: true, player, regularGoaliesByDay, extraGoalieContacts });
    } catch (err) {
        console.error('Error updating goalie name:', err);
        res.status(500).json({ error: "Failed to update goalie name safely" });
    }
});

// Admin override for final player rating
registerPortalRoute('post', '/api/admin/update-rating', async (req, res) => {
    const { password, sessionToken, playerId, newRating } = req.body;
    if (!isAuthorizedAdminRequest(req)) return res.status(401).send("Unauthorized");
    const ratingNum = roundRating(parseFloat(newRating));
    if (!Number.isFinite(ratingNum) || ratingNum < 1 || ratingNum > 10) return res.status(400).json({ error: "Rating must be a number between 1 and 10" });
    const player = players.find(p => p.id === parseInt(playerId)) || waitlist.find(p => p.id === parseInt(playerId));
    if (!player) return res.status(404).json({ error: "Player not found" });
    const oldRating = roundRating(player.finalRating ?? player.rating ?? 5);
    const derivedRating = roundRating(player.derivedRating ?? oldRating);
    try {
        await runProtectedMutation('update-rating', req, async () => {
            player.adminRating = ratingNum;
            rememberPersistentAdminRating(player, ratingNum);
            player.adminAdjustment = roundAdminAdjustment(ratingNum - derivedRating);
            player.finalRating = ratingNum;
            player.rating = ratingNum;
        }, { playerId, oldRating, newRating: ratingNum });
        res.json({ success: true, player: hydratePlayerRatingProfile(player), oldRating, newRating: ratingNum });
    } catch (err) {
        console.error('Error updating rating:', err);
        res.status(500).json({ error: "Failed to update rating safely" });
    }
});


// Admin-only add/update for spare goalie contacts used by both Admin and the goalie panel
registerPortalRoute('post', '/api/admin/save-spare-goalie-contact', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({ error: 'Unauthorized' });

    const goalie = normalizeGoalieContact(req.body?.goalie || req.body || {});
    if (!goalie.firstName || !goalie.lastName || normalizePhoneDigits(goalie.phone).length !== 10) {
        return res.status(400).json({ error: 'First name, last name, and a valid 10-digit phone number are required.' });
    }

    try {
        let updatedExisting = false;
        await runProtectedMutation('admin-save-spare-goalie-contact', req, async () => {
            extraGoalieContacts = Array.isArray(extraGoalieContacts) ? extraGoalieContacts : [];
            const key = normalizeGoalieContactKey(goalie);
            const index = extraGoalieContacts.findIndex(g => normalizeGoalieContactKey(g) === key);
            if (index >= 0) {
                extraGoalieContacts[index] = normalizeGoalieContact({
                    ...extraGoalieContacts[index],
                    ...goalie
                });
                updatedExisting = true;
            } else {
                extraGoalieContacts.push(goalie);
            }
        }, { goalie });

        res.json({
            success: true,
            updatedExisting,
            goalie,
            extraGoalieContacts
        });
    } catch (err) {
        console.error('Error saving spare goalie contact from admin:', err.message);
        res.status(500).json({ error: 'Could not save spare goalie contact.' });
    }
});


// Admin-only rating update for spare goalie contacts saved from the goalie panel
registerPortalRoute('post', '/api/admin/update-spare-goalie-rating', async (req, res) => {
    const { index, newRating } = req.body || {};
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({ error: 'Unauthorized' });

    const goalieIndex = Number(index);
    const ratingNum = roundRating(parseFloat(newRating));
    if (!Number.isInteger(goalieIndex) || goalieIndex < 0) {
        return res.status(400).json({ error: 'Invalid spare goalie selection.' });
    }
    if (!Number.isFinite(ratingNum) || ratingNum < 1 || ratingNum > 10) {
        return res.status(400).json({ error: 'Rating must be a number between 1 and 10.' });
    }

    extraGoalieContacts = Array.isArray(extraGoalieContacts) ? extraGoalieContacts : [];
    const goalie = extraGoalieContacts[goalieIndex];
    if (!goalie) return res.status(404).json({ error: 'Spare goalie not found.' });

    const oldRating = goalie.rating;
    try {
        await runProtectedMutation('update-spare-goalie-rating', req, async () => {
            extraGoalieContacts[goalieIndex] = normalizeGoalieContact({
                ...goalie,
                rating: ratingNum
            });
        }, { goalieIndex, oldRating, newRating: ratingNum });

        res.json({
            success: true,
            goalie: extraGoalieContacts[goalieIndex],
            extraGoalieContacts,
            oldRating,
            newRating: ratingNum
        });
    } catch (err) {
        console.error('Error updating spare goalie rating:', err);
        res.status(500).json({ error: 'Failed to update spare goalie rating safely.' });
    }
});


// Admin-only delete for spare goalie contacts used by both Admin and the goalie panel
registerPortalRoute('post', '/api/admin/delete-spare-goalie-contact', async (req, res) => {
    const { index } = req.body || {};
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({ error: 'Unauthorized' });

    const goalieIndex = Number(index);
    if (!Number.isInteger(goalieIndex) || goalieIndex < 0) {
        return res.status(400).json({ error: 'Invalid spare goalie selection.' });
    }

    extraGoalieContacts = Array.isArray(extraGoalieContacts) ? extraGoalieContacts : [];
    const goalie = extraGoalieContacts[goalieIndex];
    if (!goalie) return res.status(404).json({ error: 'Spare goalie not found.' });

    try {
        let deleted = null;
        await runProtectedMutation('delete-spare-goalie-contact', req, async () => {
            const removed = extraGoalieContacts.splice(goalieIndex, 1);
            deleted = removed && removed[0] ? removed[0] : null;
        }, { goalieIndex, goalie });

        res.json({
            success: true,
            deleted,
            extraGoalieContacts
        });
    } catch (err) {
        console.error('Error deleting spare goalie contact:', err);
        res.status(500).json({ error: 'Failed to delete spare goalie safely.' });
    }
});


function buildAdminRosterContactExport() {
    const rosterPayload = buildPublicRosterPayload();
    const fullById = new Map((Array.isArray(players) ? players : []).map(p => [String(p.id), p]));

    const hydrate = (publicPlayer, teamName) => {
        const full = fullById.get(String(publicPlayer.id)) || publicPlayer || {};
        const firstName = String(full.firstName || publicPlayer.firstName || '').trim();
        const lastName = String(full.lastName || publicPlayer.lastName || '').trim();
        const phoneRaw = String(full.phone || '').trim();
        const phoneDigits = normalizePhoneDigits(phoneRaw);
        return {
            id: full.id ?? publicPlayer.id,
            firstName,
            lastName,
            name: `${firstName} ${lastName}`.trim(),
            phone: phoneRaw,
            phoneDigits,
            team: teamName,
            isGoalie: !!(full.isGoalie || publicPlayer.isGoalie),
            protected: !!(full.protected || publicPlayer.protected),
            adminOnlyRemove: !!(full.adminOnlyRemove || publicPlayer.adminOnlyRemove),
            cancelled: !!publicPlayer.cancelled
        };
    };

    const shouldIncludeInAndroidMassTextExport = (player) => {
        if (!player || player.cancelled) return false;
        if (player.phoneDigits.length !== 10) return false;
        if (player.isGoalie) return false;
        const first = String(player.firstName || '').trim().toLowerCase();
        const last = String(player.lastName || '').trim().toLowerCase();
        if (first === 'phan' && last === 'ly') return false;

        const normalizedName = String(player.name || '')
            .trim()
            .toLowerCase()
            .replace(/\s+/g, ' ');

        // Exclude protected/admin-only players from Android Mass Text Export contact lists.
        if (isProtectedOrAdminOnlyPlayer(player)) return false;

        return true;
    };

    const whiteTeam = (rosterPayload.whiteTeam || [])
        .map(p => hydrate(p, 'White'))
        .filter(shouldIncludeInAndroidMassTextExport);
    const darkTeam = (rosterPayload.darkTeam || [])
        .map(p => hydrate(p, 'Dark'))
        .filter(shouldIncludeInAndroidMassTextExport);
    const all = [...whiteTeam, ...darkTeam];

    const phoneOnly = all.map(p => p.phoneDigits).join(',');
    const namePhoneLines = all.map(p => `${p.name} - ${p.phone || p.phoneDigits} (${p.team}${p.isGoalie ? ' goalie' : ''})`).join('\n');
    const csvLines = ['Team,Name,Phone,Goalie'].concat(all.map(p => [
        p.team,
        `"${String(p.name).replace(/"/g, '""')}"`,
        p.phoneDigits,
        p.isGoalie ? 'Yes' : 'No'
    ].join(',')));

    return {
        released: rosterPayload.released,
        gameDate,
        formattedDate: formatGameDate(gameDate),
        location: gameLocation,
        time: gameTime,
        total: all.length,
        whiteCount: whiteTeam.length,
        darkCount: darkTeam.length,
        whiteTeam,
        darkTeam,
        all,
        phoneOnly,
        namePhoneLines,
        csv: csvLines.join('\n'),
        smsBody: 'Roster Released.'
    };
}

registerPortalRoute('get', '/api/admin/roster-contacts', (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: 'Unauthorized - Admin access only' });
    }

    if (!getEffectiveRosterReleasedState()) {
        return res.status(400).json({ error: 'Roster has not been released yet.' });
    }

    res.json(buildAdminRosterContactExport());
});

registerPortalRoute('get', '/api/admin/roster-contacts.csv', (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).send('Unauthorized');
    }

    if (!getEffectiveRosterReleasedState()) {
        return res.status(400).send('Roster has not been released yet.');
    }

    const exportData = buildAdminRosterContactExport();
    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', `attachment; filename="hockey-roster-contacts-${gameDate || 'current'}.csv"`);
    res.send(exportData.csv);
});

registerPortalRoute('post', '/api/admin/release-roster', async (req, res) => {
    const { password, sessionToken } = req.body;
    if (!isAuthorizedAdminRequest(req)) return res.status(401).json({ error: "Unauthorized" });
    if (getEffectiveRosterReleasedState()) {
        return res.status(409).json({
            error: "Roster is already released. Existing team assignments are protected."
        });
    }

    if (players.length === 0) return res.status(400).json({ error: "No players registered yet" });
    try {
        const etTime = getCurrentETTime();
        const { week, year } = getHistoryWeekInfo();
        const cancellationTiming =
            getCancellationTimingStatus(etTime);

        const releaseGameDate =
            getCurrentRosterGameDate();

        const releaseGameTime =
            getCurrentRosterGameTime();

        const releaseGameLocation =
            getCurrentRosterGameLocation();

        let teams;

        await runProtectedMutation('release-roster', req, async () => {
            teams = generateFairTeams();
            rosterReleased = true;
            collectorPageEnabled = true;
            resetArmed = true;
            syncScheduledActionRunMarker(rosterReleaseSchedule.at, 'release', etTime);
            // Preserve the admin-controlled announcement state/text. The automatic
            // roster-release information is rendered separately on the player page.
            currentWeekData = {
                weekNumber: week,
                year,
                releaseDate: new Date().toISOString(),
                rosterReleaseTime: Date.now(),

                cancellationDeadlineAt:
                    formatCancellationDeadlineLocal(
                        cancellationTiming.deadline
                    ),

                cancellationDeadlineSource:
                    cancellationTiming.deadlineSource,

                gameLocation: releaseGameLocation,
                gameTime: releaseGameTime,
                gameDate: releaseGameDate,
                whiteTeam: teams.whiteTeam,
                darkTeam: teams.darkTeam
            };
        }, { week, year });
        await saveWeekHistory(year, week, teams.whiteTeam, teams.darkTeam);
        res.json({ success: true, message: "Roster released successfully. Reset arm is now ON.", whiteTeam: teams.whiteTeam, darkTeam: teams.darkTeam, whiteRating: teams.whiteRating.toFixed(1), darkRating: teams.darkRating.toFixed(1), signupLocked: requirePlayerCode, rosterReleased: true });
    } catch (error) {
        console.error('Release roster error:', error);
        res.status(500).json({ error: "Server error: " + error.message });
    }
});


function rebuildCurrentWeekTeamsFromPlayers() {
    const whiteTeam = players.filter(p => p && p.team === 'White').map(p => ({ ...p, team: 'White' }));
    const darkTeam = players.filter(p => p && p.team === 'Dark').map(p => ({ ...p, team: 'Dark' }));
    const sortedWhite = whiteTeam.sort(compareRosterTeamDisplayOrder);
    const sortedDark = darkTeam.sort(compareRosterTeamDisplayOrder);
    const whiteMetrics = summarizeTeamMetrics(sortedWhite);
    const darkMetrics = summarizeTeamMetrics(sortedDark);
    return {
        whiteTeam: sortedWhite,
        darkTeam: sortedDark,
        whiteRating: whiteMetrics.averageFinalRating,
        darkRating: darkMetrics.averageFinalRating,
        whiteBalance: roundRating(whiteMetrics.totalBalance),
        darkBalance: roundRating(darkMetrics.totalBalance),
        balanceObjective: roundRating(computeTeamBalanceObjective(sortedWhite, sortedDark)),
        rosterRuleValidation: enforceRosterTeamRules({ whiteTeam: sortedWhite, darkTeam: sortedDark }, 'manual-rebalance')
    };
}

registerPortalRoute('post', '/api/admin/rebalance-roster', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: 'Unauthorized' });
    }

    return res.status(409).json({
        error: 'Released roster team assignments are protected. Rebalancing is disabled.'
    });
});

registerPortalRoute('post', '/api/admin/manual-reset', async (req, res) => {
    const { password, sessionToken } = req.body;
    if (!isAuthorizedAdminRequest(req)) return res.status(401).send("Unauthorized");
    if (hasProtectedPresetSchedule()) {
        const completed = await checkWeeklyReset();

        if (!completed) {
            return res.status(409).json({
                error: 'A game preset is pending or active. ' +
                    'Weekly reset must occur within its safe scheduled window.'
            });
        }

        return res.json({
            success: true,
            message: 'Preset-aware weekly reset completed',
            code: playerSignupCode
        });
    }

    await savePaymentReportSnapshot('manual_reset');
    if (rosterReleased && currentWeekData.weekNumber) {
        await saveWeekHistory(currentWeekData.year, currentWeekData.weekNumber, currentWeekData.whiteTeam, currentWeekData.darkTeam);
    }
    const etTime = getCurrentETTime();
    const { week, year } = getWeekNumber(etTime);
    try {
        await runProtectedMutation('manual-reset', req, async () => {
            // Preserve persistent player profile fields before clearing the weekly roster.
            rememberCurrentAdminRatings();
            rememberCurrentPlayerNicknames();
            rememberCurrentPiaPaymentsAndExpire(etTime);
            const weeklyAutoAdds = mergeAutoAddPlayers(getWeeklyAutoAddPlayers(), getWeeklyCarryoverPlayersFromRoster());
            remainingSkaterSpots = skaterCapacity; players = []; waitlist = []; rosterReleased = false; resetArmed = false; lastResetWeek = week; gameDate = calculateNextGameDate();
            if (canAutoRebuildSchedules()) {
                buildAutoSchedulesFromGameTime(gameTime, gameDate);
            }
            currentWeekData = { weekNumber: week, year, releaseDate: null, whiteTeam: [], darkTeam: [] };
            manualOverride = true; manualOverrideState = `reset-lock:${nowETMinuteKey(etTime)}`; requirePlayerCode = true; clearAnnouncementState();
            syncScheduledActionRunMarker(resetWeekSchedule.at, 'reset', etTime);
            syncScheduledActionRunMarker(rosterReleaseSchedule.at, 'release', etTime);
            await addAutoPlayers(weeklyAutoAdds);
        }, { week, year });
    } catch (err) {
        console.error('Error resetting:', err);
        return res.status(500).json({ error: 'Manual reset could not be saved safely' });
    }
    res.json({ success: true, message: "Manual reset completed", code: playerSignupCode });
});

// ADMIN ONLY: Export payment data to CSV
registerPortalRoute('get', '/api/admin/export-payments', async (req, res) => {
    const { sessionToken } = req.query;

    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: "Unauthorized - Admin access only" });
    }

    try {
        const csvContent = buildPaymentReportCsv();
        res.setHeader('Content-Type', 'text/csv');
        // Prefix the CSV with the weekday of the game date (e.g. sunday-hockey-payments-2026-10-18.csv).
        // Parse as UTC to avoid timezone shifts changing the weekday.
        const exportDate = /^\d{4}-\d{2}-\d{2}$/.test(gameDate || '')
            ? gameDate
            : new Intl.DateTimeFormat('en-CA', {
                timeZone: 'America/Toronto', year: 'numeric', month: '2-digit', day: '2-digit'
            }).format(new Date());
        const exportWeekday = new Intl.DateTimeFormat('en-US', {
            weekday: 'long', timeZone: 'UTC'
        }).format(new Date(`${exportDate}T12:00:00Z`)).toLowerCase();
        res.setHeader('Content-Disposition', `attachment; filename="${exportWeekday}-hockey-payments-${exportDate}.csv"`);
        res.send(csvContent);
    } catch (err) {
        console.error('Export error:', err);
        res.status(500).json({ error: 'Failed to export payment report' });
    }
});

registerPortalRoute('get', '/api/admin/payment-reports', async (req, res) => {
    const { sessionToken, limit } = req.query;

    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: 'Unauthorized - Admin access only' });
    }

    const reports = await listPaymentReports(limit);
    res.json({ reports });
});

registerPortalRoute('get', '/api/admin/payment-reports/latest', async (req, res) => {
    const { sessionToken } = req.query;

    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: 'Unauthorized - Admin access only' });
    }

    const report = await getLatestPaymentReport();
    if (!report) {
        return res.status(404).json({ error: 'No saved payment reports found yet.' });
    }

    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', `attachment; filename="${report.report_name}"`);
    res.send(report.report_csv);
});

registerPortalRoute('get', '/api/admin/payment-reports/:id/download', async (req, res) => {
    const { sessionToken } = req.query;

    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: 'Unauthorized - Admin access only' });
    }

    const reportId = parseInt(req.params.id, 10);
    if (!Number.isFinite(reportId)) {
        return res.status(400).json({ error: 'Invalid report ID.' });
    }

    const report = await getPaymentReportById(reportId);
    if (!report) {
        return res.status(404).json({ error: 'Payment report not found.' });
    }

    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', `attachment; filename="${report.report_name}"`);
    res.send(report.report_csv);
});

registerPortalRoute('delete', '/api/admin/payment-reports/:id', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: 'Unauthorized - Admin access only' });
    }

    const reportId = parseInt(req.params.id, 10);
    if (!Number.isFinite(reportId)) {
        return res.status(400).json({ error: 'Invalid report ID.' });
    }

    const result = await deletePaymentReportById(reportId);
    if (!result.success) {
        return res.status(result.error === 'Payment report not found.' ? 404 : 500).json({
            error: result.error || 'Failed to delete payment report.'
        });
    }

    res.json({ success: true, deleted: result.deleted || 1, id: reportId });
});


function readLocalBackupSummary() {
    try {
        const best = getBestLocalSnapshot();
        if (!best || !best.data) {
            return { exists: false, players: 0, waitlist: 0, savedAt: null };
        }
        const raw = best.data;
        return {
            exists: true,
            file: best.file,
            players: Array.isArray(raw.players) ? raw.players.length : 0,
            waitlist: Array.isArray(raw.waitlist) ? raw.waitlist.length : 0,
            savedAt: raw.savedAt || null
        };
    } catch (err) {
        return {
            exists: false,
            players: 0,
            waitlist: 0,
            savedAt: null,
            error: err.message
        };
    }
}

function getSystemWarnings(dbInfo, backupInfo) {
    const warnings = [];
    const nowMs = Date.now();

    if (!lastSchedulerRunAt) {
        warnings.push('Scheduler has not run yet on this process.');
    } else if (nowMs - new Date(lastSchedulerRunAt).getTime() > 10 * 60 * 1000) {
        warnings.push('Scheduler has not run in the last 10 minutes.');
    }

    if (lastCronHeartbeatAt && nowMs - new Date(lastCronHeartbeatAt).getTime() > 10 * 60 * 1000) {
        warnings.push('No cron heartbeat received in the last 10 minutes.');
    }

    if (dbInfo && dbInfo.mode === 'postgres' && !dbInfo.ok) {
        warnings.push('Postgres ping failed. Running app may be degraded until Neon reconnects.');
    }

    if (consecutiveDbFailures >= 3) {
        warnings.push(`Database ping has failed ${consecutiveDbFailures} times in a row.`);
    }

    if (backupInfo && backupInfo.exists) {
        if (backupInfo.players !== players.length || backupInfo.waitlist !== waitlist.length) {
            warnings.push('Local backup counts do not match in-memory counts yet.');
        }
    } else {
        warnings.push('Local backup file is missing.');
    }

    return warnings;
}

registerPortalRoute('get', '/api/admin/system-status', async (req, res) => {
    if (!isAuthorizedAdminRequest(req)) {
        return res.status(401).json({ error: 'Unauthorized' });
    }

    const db = await pingDatabase();
    const backup = readLocalBackupSummary();
    const mem = process.memoryUsage();

    return res.json({
        ok: db.ok || db.mode === 'file',
        database: db,
        persistence: {
            strictDatabaseMode: STRICT_DATABASE_MODE,
            hasDatabaseUrl: HAS_DB,
            databaseGuardRetries: DB_GUARD_RETRIES,
            databaseGuardRetryDelayMs: DB_GUARD_RETRY_DELAY_MS,
            localSnapshotsAreEmergencyOnly: STRICT_DATABASE_MODE && HAS_DB
        },
        service: process.env.LEAGUE_NAME || 'hockey',
        uptimeSeconds: Math.round(process.uptime()),
        scheduler: {
            running: schedulerRunning,
            lastRunAt: lastSchedulerRunAt,
            lastDurationMs: lastSchedulerDurationMs,
            lastMinuteKey: lastSchedulerMinuteKey,
            lastError: lastSchedulerError || null
        },
        heartbeat: {
            lastCronHeartbeatAt,
            lastHealthPingAt,
            lastCronUserAgent
        },
        counts: {
            players: players.length,
            skaters: getPlayerCount(),
            goalies: getGoalieCount(),
            waitlist: waitlist.length,
            playerSpotsRemaining: remainingSkaterSpots
        },
        consistency: {
            memoryPlayers: players.length,
            memoryWaitlist: waitlist.length,
            backupPlayers: backup.players,
            backupWaitlist: backup.waitlist,
            backupSavedAt: backup.savedAt,
            backupExists: backup.exists,
            latestSnapshotMeta: latestLocalSnapshotMeta
        },
        dataAudit: recentDataAudit,
        process: {
            rssMb: Math.round(mem.rss / 1024 / 1024),
            heapUsedMb: Math.round(mem.heapUsed / 1024 / 1024),
            heapTotalMb: Math.round(mem.heapTotal / 1024 / 1024),
            nodeEnv: process.env.NODE_ENV || 'development'
        },
        warnings: getSystemWarnings(db, backup),
        timestamp: new Date().toISOString()
    });
});

function shouldIncludeDatabaseInHealthResponse(req) {
    const raw = String(req?.query?.db ?? req?.query?.full ?? '').trim().toLowerCase();
    return raw === '1' || raw === 'true' || raw === 'yes';
}

function buildHealthPayload(extra = {}) {
    return {
        ok: true,
        service: process.env.LEAGUE_NAME || 'hockey',
        uptime: process.uptime(),
        schedulerRunning,
        lastSchedulerMinuteKey,
        gameDay: getGameDayName(),
        rosterReleased,
        playerCount: players.length,
        waitlistCount: waitlist.length,
        timestamp: new Date().toISOString(),
        ...extra
    };
}

async function respondWithHealthPayload(req, res, extra = {}) {
    if (shouldIncludeDatabaseInHealthResponse(req)) {
        const db = await pingDatabase();
        return res
            .status(db.ok || db.mode === 'file' ? 200 : 503)
            .json(buildHealthPayload({
                ...extra,
                ok: db.ok || db.mode === 'file',
                database: db
            }));
    }

    return res.status(200).json(buildHealthPayload({
        ...extra,
        database: {
            skipped: true,
            reason: 'lightweight_healthcheck'
        }
    }));
}

registerPortalRoute('get', '/api/cron/heartbeat', async (req, res) => {
    lastCronHeartbeatAt = new Date().toISOString();
    lastCronUserAgent = req.headers['user-agent'] || '';
    return respondWithHealthPayload(req, res, { scheduler: 'ran' });
});

app.head('/api/cron/heartbeat', async (req, res) => {
    lastCronHeartbeatAt = new Date().toISOString();
    lastCronUserAgent = req.headers['user-agent'] || '';
    res.sendStatus(200);
});

// Health check endpoint (for Render + cron-job.org)
app.get('/health', async (req, res) => {
    lastHealthPingAt = new Date().toISOString();
    return respondWithHealthPayload(req, res);
});

app.head('/health', async (req, res) => {
    lastHealthPingAt = new Date().toISOString();
    res.sendStatus(200);
});

registerPortalRoute('get', '/api/health', async (req, res) => {
    lastHealthPingAt = new Date().toISOString();
    return respondWithHealthPayload(req, res);
});

app.head('/api/health', async (req, res) => {
    lastHealthPingAt = new Date().toISOString();
    res.sendStatus(200);
});


async function flushAndExit(code = 0, signal = 'exit') {
    if (portalShuttingDown) return;
    portalShuttingDown = true;

    try {
        await withPortalStateLock(async () => {
            const result = await saveData(
                `shutdown-${String(signal).toLowerCase()}`
            );

            if (!result?.ok) {
                throw new Error(
                    result?.error || 'Shutdown save failed'
                );
            }

            await appendDataAudit(
                'shutdown_flush', 'success', { signal, code }
            );
        });
    } catch (err) {
        console.error('Shutdown flush error:', err.message);
        if (code === 0) code = 1;
    } finally {
        process.exit(code);
    }
}

process.on('SIGINT', () => { flushAndExit(0, 'SIGINT'); });
process.on('SIGTERM', () => { flushAndExit(0, 'SIGTERM'); });
process.on('uncaughtException', (err) => {
    console.error('Uncaught exception:', err);
    flushAndExit(1, 'uncaughtException');
});
process.on('unhandledRejection', (err) => {
    console.error('Unhandled rejection:', err);
    flushAndExit(1, 'unhandledRejection');
});

// Initialize and start
const PAYMENT_PASSWORD = readSecretOrEnv('PAYMENT_PASSWORD', 'PAYMENT_PASSWORD_FILE') || String(process.env.COLLECTOR_PASSWORD || '').trim();
function isPaymentExcludedPlayer(player = {}) {
    const first = String(player.firstName || '').trim().toLowerCase();
    const last = String(player.lastName || '').trim().toLowerCase();
    return !!player.isGoalie || (first === 'phan' && last === 'ly');
}
function getPaymentPlayers() {
    return (Array.isArray(players) ? players : []).filter(p => !isPaymentExcludedPlayer(p));
}

const ROLE_SESSION_TTL_HOURS = 24;

const ROLE_SESSION_COOKIE_OPTIONS = {
    httpOnly:true,
    secure:true,
    sameSite:'strict',
    path:'/'
};

function roleSessionCookieName(role) {
    return role === 'goalie'
        ? '__Host-phansGoalieSession'
        : '__Host-phansPaymentSession';
}

function setRoleSessionCookie(res,role,token) {
    res.cookie(
        roleSessionCookieName(role),
        token,
        {
            ...ROLE_SESSION_COOKIE_OPTIONS,
            maxAge:ROLE_SESSION_TTL_HOURS * 3600000
        }
    );
}

function clearRoleSessionCookie(res,role) {
    res.clearCookie(
        roleSessionCookieName(role),
        ROLE_SESSION_COOKIE_OPTIONS
    );
}

function readRoleSessionCookie(req,role) {
    const prefix = roleSessionCookieName(role) + '=';

    const value = String(req.headers.cookie || '')
        .split(';')
        .map(part=>part.trim())
        .find(part=>part.startsWith(prefix));

    if (!value) return '';

    const token = value.slice(prefix.length);

    return /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/
        .test(token) ? token : '';
}

function createPaymentSessionToken(rememberMe = false) {
    return jwt.sign({ role: 'payment', jti: crypto.randomUUID(), pv: authSecurity.roleVersion('payment') }, ADMIN_TOKEN_SECRET, { expiresIn: `${ROLE_SESSION_TTL_HOURS}h` });
}
function isValidPaymentSession(token) {
    if (isValidAdminSession(token)) return true;
    try {
        const decoded = jwt.verify(String(token || '').trim(), ADMIN_TOKEN_SECRET);
        return !!decoded && decoded.role === 'payment' && decoded.pv === authSecurity.roleVersion('payment') && !adminSessionState.revokedJtis?.[decoded.jti];
    } catch (err) {
        return false;
    }
}
function getPaymentAuthToken(req) {
    const authHeader = req.headers['authorization'] || '';
    const bearerToken = typeof authHeader === 'string' && authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    return req.headers['x-admin-auth'] || req.headers['x-admin-token'] || bearerToken || (req.body && req.body.sessionToken) || '';
}
function requirePaymentPageEnabled(req, res) {
    if (collectorPageEnabled !== false) return true;
    res.status(403).json({ error: 'Payment page is currently turned off by admin.' });
    return false;
}
function requirePaymentAuth(req, res) {
    if (isValidPaymentSession(getPaymentAuthToken(req))) return true;
    res.status(401).json({ error: 'Unauthorized' });
    return false;
}


// GOALIE CONTACT PAGE: private access for substitute goalie contacts
const GOALIE_PASSWORD = readSecretOrEnv('GOALIE_PASSWORD', 'GOALIE_PASSWORD_FILE');
const EXTRA_GOALIE_CONTACTS = [];

let extraGoalieContacts = EXTRA_GOALIE_CONTACTS.map(goalie => ({ ...goalie }));

function normalizeGoalieContact(input = {}) {
    const firstName = capitalizeFullName(String(input.firstName || '').trim());
    const lastName = capitalizeFullName(String(input.lastName || '').trim());
    const phoneDigits = normalizePhoneDigits(input.phone);
    const phone = formatPhoneNumber(phoneDigits || String(input.phone || '').trim());
    const ratingNumber = Number(input.rating);
    const rating = Number.isFinite(ratingNumber) ? Math.max(1, Math.min(10, Number(ratingNumber.toFixed(1)))) : 7;
    const priorityNumber = Number(input.priority);
    const priority = Number.isFinite(priorityNumber) && priorityNumber > 0 ? Math.max(1, Math.min(999, Math.round(priorityNumber))) : 99;
    const note = String(input.note || '').trim();
    return { firstName, lastName, phone, rating, priority, note };
}

function formatSmsPhone(phone) {
    const digits = normalizePhoneDigits(phone);
    return digits ? `+1${digits}` : '';
}

function getPublicBaseUrl(req = null) {
    const envUrl = String(
        process.env.PUBLIC_BASE_URL ||
        process.env.APP_BASE_URL ||
        process.env.RENDER_EXTERNAL_URL ||
        ''
    ).trim().replace(/\/+$/, '');

    if (envUrl) return envUrl;

    const forwardedProto = String(req?.headers?.['x-forwarded-proto'] || '').split(',')[0].trim();
    const forwardedHost = String(req?.headers?.['x-forwarded-host'] || '').split(',')[0].trim();
    const proto = forwardedProto || req?.protocol || 'https';
    const host = forwardedHost || (typeof req?.get === 'function' ? req.get('host') : '') || String(req?.headers?.host || '').trim();

    return host ? `${proto}://${host}` : '';
}

function buildGoalieInText(goalie = {}, req = null) {
    const firstName = String(goalie.firstName || '').trim();
    const name = `${goalie.firstName || ''} ${goalie.lastName || ''}`.trim() || 'Goalie';
    const greeting = firstName ? `Hi ${firstName},` : `Hi ${name},`;
    const portalUrl = getPublicBaseUrl(req);

    if (portalUrl) {
        return `${greeting} you're in. Check ${portalUrl} for details.`;
    }

    return `${greeting} you're in. Check the Hockey Portal for details.`;
}

function createGoalieSessionToken(rememberMe = false) {
    return jwt.sign({ role: 'goalie', jti: crypto.randomUUID(), pv: authSecurity.roleVersion('goalie') }, ADMIN_TOKEN_SECRET, { expiresIn: `${ROLE_SESSION_TTL_HOURS}h` });
}

function isValidGoalieSession(token) {
    if (isValidAdminSession(token)) return true;
    try {
        const decoded = jwt.verify(String(token || '').trim(), ADMIN_TOKEN_SECRET);
        return !!decoded && decoded.role === 'goalie' && decoded.pv === authSecurity.roleVersion('goalie') && !adminSessionState.revokedJtis?.[decoded.jti];
    } catch (err) {
        return false;
    }
}

function getGoalieAuthToken(req) {
    const authHeader = req.headers['authorization'] || '';
    const bearerToken = typeof authHeader === 'string' && authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    return req.headers['x-goalie-auth'] || req.headers['x-admin-auth'] || req.headers['x-admin-token'] || bearerToken || (req.body && req.body.sessionToken) || '';
}

function requireGoalieAuth(req, res) {
    if (isValidGoalieSession(getGoalieAuthToken(req))) return true;
    res.status(401).json({ error: 'Unauthorized' });
    return false;
}

function normalizeGoalieContactKey(goalie = {}) {
    const phoneDigits = String(goalie.phone || '').replace(/\D/g, '');
    if (phoneDigits) return `phone:${phoneDigits}`;
    return `name:${String(goalie.firstName || '').trim().toLowerCase()}-${String(goalie.lastName || '').trim().toLowerCase()}`;
}

function addUniqueGoalieContact(map, goalie = {}, extras = {}) {
    const firstName = String(goalie.firstName || '').trim();
    const lastName = String(goalie.lastName || '').trim();
    if (!firstName && !lastName) return;
    const key = normalizeGoalieContactKey(goalie);
    if (!key || map.has(key)) return;
    map.set(key, {
        firstName,
        lastName,
        phone: String(goalie.phone || '').trim(),
        rating: Number(goalie.finalRating ?? goalie.rating ?? 7),
        priority: Number.isFinite(Number(goalie.priority ?? extras.priority)) ? Math.max(1, Math.min(999, Math.round(Number(goalie.priority ?? extras.priority)))) : 99,
        note: String(goalie.note || extras.note || '').trim(),
        ...extras
    });
}

function getCurrentGoalieContacts() {
    const map = new Map();
    for (const goalie of (Array.isArray(players) ? players : []).filter(p => !!p.isGoalie)) {
        addUniqueGoalieContact(map, goalie, {
            id: goalie.id,
            source: 'registered',
            team: goalie.team || null,
            registeredAt: goalie.registeredAt || null
        });
    }
    for (const goalie of (Array.isArray(waitlist) ? waitlist : []).filter(p => !!p.isGoalie)) {
        addUniqueGoalieContact(map, goalie, {
            source: 'waitlist',
            note: 'Currently on waitlist',
            registeredAt: goalie.registeredAt || null
        });
    }
    return Array.from(map.values()).sort(sortGoalieContacts);
}

function isCurrentlyRegisteredGoalieContact(goalie = {}) {
    const targetPhone = normalizePhoneDigits(goalie.phone || '');
    const targetName = `${goalie.firstName || ''} ${goalie.lastName || ''}`.trim().toLowerCase();

    return (Array.isArray(players) ? players : []).some(player => {
        if (!player || !player.isGoalie) return false;
        const playerPhone = normalizePhoneDigits(player.phone || '');
        const playerName = `${player.firstName || ''} ${player.lastName || ''}`.trim().toLowerCase();
        return (targetPhone && playerPhone === targetPhone) || (!!targetName && playerName === targetName);
    });
}

function getRegularGoalieContacts() {
    const list = [];
    for (const [day, goalies] of Object.entries(regularGoaliesByDay || {})) {
        for (const goalie of (Array.isArray(goalies) ? goalies : [])) {
            if (isCurrentlyRegisteredGoalieContact(goalie)) continue;
            list.push({
                ...goalie,
                dayLabel: `${day.charAt(0).toUpperCase()}${day.slice(1)} regular goalie`
            });
        }
    }
    return list.sort(sortGoalieContacts);
}

function getBackupGoalieContacts() {
    const map = new Map();
    for (const goalie of BACKUP_GOALIES || []) {
        if (isCurrentlyRegisteredGoalieContact(goalie)) continue;
        addUniqueGoalieContact(map, goalie, { note: 'Backup / substitute goalie' });
    }
    for (const goalie of extraGoalieContacts || []) {
        if (isCurrentlyRegisteredGoalieContact(goalie)) continue;
        const key = normalizeGoalieContactKey(goalie);
        // Saved admin/goalie-panel records override the built-in backup defaults by phone/name.
        if (key && map.has(key)) map.delete(key);
        addUniqueGoalieContact(map, goalie, { note: goalie.note || 'Extra goalie contact' });
    }
    return Array.from(map.values()).sort(sortGoalieContacts);
}

function sortGoalieContacts(a, b) {
    const ap = Number.isFinite(Number(a.priority)) ? Number(a.priority) : 99;
    const bp = Number.isFinite(Number(b.priority)) ? Number(b.priority) : 99;
    if (ap !== bp) return ap - bp;
    const lastCompare = String(a.lastName || '').localeCompare(String(b.lastName || ''));
    if (lastCompare !== 0) return lastCompare;
    return String(a.firstName || '').localeCompare(String(b.firstName || ''));
}


app.get('/goalies', (req, res) => {
    return sendPublic(res, 'goalies.html');
});

registerPortalRoute('post', '/api/goalies/login', (req, res, next) => authSecurity.check(req, res, next), (req, res) => {
    const { password, rememberMe } = req.body || {};
    if (!GOALIE_PASSWORD) return res.status(503).json({ error: 'GOALIE_PASSWORD is not configured.' });
    if (!authSecurity.validRolePassword('goalie', password, GOALIE_PASSWORD)) return authSecurity.fail(req, res);
    authSecurity.success(req);
    
    const sessionToken = createGoalieSessionToken(false);

    setRoleSessionCookie(res,'goalie',sessionToken);

    res.set('Cache-Control','no-store');

    res.json({
        success:true,
        sessionToken
    });

});


registerPortalRoute(
    'post',
    '/api/goalies/resume-session',
    (req,res) => {


    res.set('Cache-Control','no-store');

    const token = readRoleSessionCookie(req,'goalie');

    if (!token ||
        !isValidGoalieSession(token) ||
        jwt.decode(token)?.role !== 'goalie') {

        clearRoleSessionCookie(res,'goalie');

        return res.status(401).json({
            error:'Session expired. Please log in again.'
        });
    }

    // Resume the original token without extending expiry.

    return res.json({
        success:true,
        sessionToken:token
    });
});

registerPortalRoute('post', '/api/goalies/logout', (req,res) => {

    res.set('Cache-Control','no-store');

    const tokens = [...new Set([
        getGoalieAuthToken(req),
        readRoleSessionCookie(req,'goalie')
    ].filter(Boolean))].filter(
        token => isValidGoalieSession(token)
    );

    const revoked = [];

    for (const token of tokens) {

        const decoded = jwt.decode(token);

        if (!decoded?.jti) continue;

        revoked.push({
            jti:decoded.jti,
            previous:adminSessionState.revokedJtis[decoded.jti]
        });

        adminSessionState.revokedJtis[decoded.jti] =
            Number(decoded.exp || 0);
    }

    if (revoked.length && !saveAdminSessionState()) {

        for (const entry of revoked) {

            if (entry.previous === undefined) {
                delete adminSessionState.revokedJtis[entry.jti];
            } else {
                adminSessionState.revokedJtis[entry.jti] =
                    entry.previous;
            }
        }

        return res.status(503).json({
            success:false,
            error:'Could not save session logout. Please try again.'
        });
    }

    clearRoleSessionCookie(res,'goalie');

    if (!tokens.length) {
        return res.status(401).json({
            error:'Session already expired.'
        });
    }

    return res.json({success:true});
});

registerPortalRoute('post', '/api/goalies/list', (req, res) => {
    if (!requireGoalieAuth(req, res)) return;
    res.json({
        success: true,
        date: gameDate,
        time: gameTime,
        location: gameLocation,
        currentGoalies: getCurrentGoalieContacts(),
        regularGoalies: getRegularGoalieContacts(),
        backupGoalies: getBackupGoalieContacts(),
        rosterReleased: getEffectiveRosterReleasedState()
    });
});


registerPortalRoute('get', '/api/goalies/export', (req, res) => {
    if (!requireGoalieAuth(req, res)) return;
    const rawBackupGoalies = (Array.isArray(extraGoalieContacts) ? extraGoalieContacts : [])
        .map(normalizeGoalieContact)
        .filter(g => g.firstName && g.lastName);

    res.json({
        success: true,
        exportType: 'phans-hockey-goalie-contacts',
        version: 1,
        exportedAt: new Date().toISOString(),
        gameDate,
        gameTime,
        gameLocation,
        importScope: 'backupGoalies',
        backupGoalies: rawBackupGoalies,
        regularGoalies: getRegularGoalieContacts(),
        currentGoalies: getCurrentGoalieContacts()
    });
});

registerPortalRoute('post', '/api/goalies/import', async (req, res) => {
    if (!requireGoalieAuth(req, res)) return;

    const mode = String(req.body?.mode || 'merge').trim().toLowerCase() === 'replace' ? 'replace' : 'merge';
    const incoming = Array.isArray(req.body?.goalies)
        ? req.body.goalies
        : Array.isArray(req.body?.backupGoalies)
            ? req.body.backupGoalies
            : [];

    const normalizedIncoming = incoming
        .map(normalizeGoalieContact)
        .filter(g => g.firstName && g.lastName);

    if (!normalizedIncoming.length) {
        return res.status(400).json({ error: 'No valid goalie contacts found in import file.' });
    }

    try {
        let importedCount = 0;
        let skippedCount = 0;

        await runProtectedMutation(`goalie-import-${mode}`, req, async () => {
            if (mode === 'replace') {
                const map = new Map();
                for (const goalie of normalizedIncoming) {
                    const key = normalizeGoalieContactKey(goalie);
                    if (!key) continue;
                    if (!map.has(key)) {
                        map.set(key, goalie);
                        importedCount++;
                    } else {
                        skippedCount++;
                    }
                }
                extraGoalieContacts = Array.from(map.values());
                return;
            }

            extraGoalieContacts = Array.isArray(extraGoalieContacts) ? extraGoalieContacts : [];
            const existingKeys = new Set(extraGoalieContacts.map(normalizeGoalieContactKey).filter(Boolean));
            for (const goalie of normalizedIncoming) {
                const key = normalizeGoalieContactKey(goalie);
                if (!key || existingKeys.has(key)) {
                    skippedCount++;
                    continue;
                }
                extraGoalieContacts.push(goalie);
                existingKeys.add(key);
                importedCount++;
            }
        }, { mode, incomingCount: normalizedIncoming.length });

        res.json({
            success: true,
            mode,
            importedCount,
            skippedCount,
            backupGoalies: getBackupGoalieContacts()
        });
    } catch (err) {
        console.error('Error importing goalie contacts:', err.message);
        res.status(500).json({ error: 'Could not import goalie contacts.' });
    }
});


registerPortalRoute('post', '/api/goalies/add-contact', async (req, res) => {
    if (!requireGoalieAuth(req, res)) return;
    const goalie = normalizeGoalieContact(req.body?.goalie || req.body || {});
    if (!goalie.firstName || !goalie.lastName || normalizePhoneDigits(goalie.phone).length !== 10) {
        return res.status(400).json({ error: 'First name, last name, and a valid 10-digit phone number are required.' });
    }

    const key = normalizeGoalieContactKey(goalie);
    const existing = (extraGoalieContacts || []).some(g => normalizeGoalieContactKey(g) === key)
        || (BACKUP_GOALIES || []).some(g => normalizeGoalieContactKey(g) === key);
    if (existing) {
        return res.json({ success: true, alreadyExists: true, backupGoalies: getBackupGoalieContacts() });
    }

    try {
        await runProtectedMutation('goalie-add-spare-contact', req, async () => {
            extraGoalieContacts = Array.isArray(extraGoalieContacts) ? extraGoalieContacts : [];
            extraGoalieContacts.push(goalie);
        }, { goalie });
        res.json({ success: true, goalie, backupGoalies: getBackupGoalieContacts() });
    } catch (err) {
        console.error('Error adding spare goalie contact:', err.message);
        res.status(500).json({ error: 'Could not save spare goalie contact.' });
    }
});


registerPortalRoute('post', '/api/goalies/cancel', async (req, res) => {
    if (!requireGoalieAuth(req, res)) return;

    // Goalie panel rule:
    // There must always be 2 registered goalies.
    // Do not allow "cancel only" from the goalie panel. Use /api/goalies/substitute
    // so the cancelling goalie is removed and the replacement goalie is added in one safe mutation.
    return res.status(400).json({
        error: 'Goalies cannot be cancelled without a replacement. Two goalies are required at all times. Please select a substitute goalie and use Cancel + Sub In.'
    });
});

registerPortalRoute('post', '/api/goalies/substitute', async (req, res) => {
    if (!requireGoalieAuth(req, res)) return;
    const cancelGoalieId = String(req.body?.cancelGoalieId || '').trim();
    const substitute = normalizeGoalieContact(req.body?.substitute || {});

    if (!cancelGoalieId) return res.status(400).json({ error: 'Select the goalie who is cancelling.' });
    if (!substitute.firstName || !substitute.lastName || normalizePhoneDigits(substitute.phone).length !== 10) {
        return res.status(400).json({ error: 'Substitute goalie first name, last name, and 10-digit phone are required.' });
    }

    const goalieIndex = players.findIndex(p => String(p.id) === cancelGoalieId && !!p.isGoalie);
    if (goalieIndex === -1) return res.status(404).json({ error: 'Registered goalie not found.' });

    const cancellingGoalie = players[goalieIndex];

    const substitutePhone = normalizePhoneDigits(substitute.phone);
    const duplicate = players.find(p => normalizePhoneDigits(p.phone) === substitutePhone && String(p.id) !== cancelGoalieId);
    if (duplicate) return res.status(400).json({ error: 'That substitute is already registered as a goalie/player. Select a goalie who is not currently registered.' });

    let newGoalie = null;
    const nowIso = new Date().toISOString();
    const rosterWasReleased = getEffectiveRosterReleasedState();
    const cancelledTeam = cancellingGoalie.team === 'White' || cancellingGoalie.team === 'Dark' ? cancellingGoalie.team : null;

    try {
        await runProtectedMutation('goalie-self-cancel-substitute', req, async () => {
            appendCancellationLog({
                id: cancellingGoalie.id,
                firstName: cancellingGoalie.firstName,
                lastName: cancellingGoalie.lastName,
                phone: cancellingGoalie.phone,
                rating: cancellingGoalie.rating,
                isGoalie: true,
                paymentMethod: cancellingGoalie.paymentMethod,
                source: 'players',
                action: 'goalie-subbed-out',
                cancelledBy: 'goalie-panel',
                cancelledAt: nowIso
            });

            players.splice(goalieIndex, 1);
            newGoalie = hydratePlayerRatingProfile({
                id: Date.now(),
                firstName: substitute.firstName,
                lastName: substitute.lastName,
                phone: substitute.phone,
                paymentMethod: 'N/A',
                paid: true,
                paidAmount: 0,
                paymentStatus: 'paid',
                rating: substitute.rating,
                derivedRating: substitute.rating,
                finalRating: substitute.rating,
                selfRatingRaw: substitute.rating,
                isGoalie: true,
                team: rosterWasReleased ? cancelledTeam : null,
                registeredAt: nowIso,
                rulesAgreed: true,
                promotedFromWaitlist: false,
                lateAddedAfterRelease: rosterWasReleased,
                isLateAddition: rosterWasReleased,
                subbedInForPlayerId: cancellingGoalie.id,
                subbedInForName: `${cancellingGoalie.firstName || ''} ${cancellingGoalie.lastName || ''}`.trim(),
                subbedInAt: nowIso
            });
            players.push(newGoalie);

            const spareKey = normalizeGoalieContactKey(substitute);
            extraGoalieContacts = Array.isArray(extraGoalieContacts) ? extraGoalieContacts : [];
            if (!extraGoalieContacts.some(g => normalizeGoalieContactKey(g) === spareKey) && !(BACKUP_GOALIES || []).some(g => normalizeGoalieContactKey(g) === spareKey)) {
                extraGoalieContacts.push({ ...substitute, note: 'Added from goalie substitute panel' });
            }

            if (rosterWasReleased && cancelledTeam) {
                syncCurrentWeekTeamsFromPlayers();
            } else if (rosterWasReleased) {
                rebalanceReleasedRoster('goalie-substitute-no-team');
            }
        }, { cancelledGoalieId: cancellingGoalie.id, substitutePhone, rosterWasReleased, cancelledTeam });
    } catch (err) {
        console.error('Error substituting goalie:', err.message);
        return res.status(500).json({ error: 'Goalie substitution could not be saved safely.' });
    }

    const smsBody = buildGoalieInText(newGoalie, req);
    const smsPhone = formatSmsPhone(newGoalie.phone);
    const smsLink = smsPhone ? `sms:${smsPhone}?&body=${encodeURIComponent(smsBody)}` : '';
    res.json({
        success: true,
        cancelledGoalie: { firstName: cancellingGoalie.firstName, lastName: cancellingGoalie.lastName, team: cancelledTeam },
        subbedInGoalie: newGoalie,
        rosterReleased: rosterWasReleased,
        smsBody,
        smsLink,
        currentGoalies: getCurrentGoalieContacts(),
        backupGoalies: getBackupGoalieContacts()
    });
});

app.get('/payment', (req, res) => {
    if (collectorPageEnabled === false) {
        return res.status(403).send('<!doctype html><html><head><meta name="viewport" content="width=device-width, initial-scale=1"><title>Payment Page Off</title><style>body{margin:0;background:#1a1a1a;color:#fff;font-family:Arial;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:20px}.box{max-width:520px;background:#2d2d2d;border:2px solid #ff6b00;border-radius:14px;padding:24px;text-align:center}h1{color:#ff6b00}</style></head><body><div class="box"><h1>Payment Page Off</h1><p>This page is currently turned off by admin.</p></div></body></html>');
    }
    return sendPublic(res, 'collector.html');
});

registerPortalRoute('post', '/api/collector/login', (req, res, next) => authSecurity.check(req, res, next), (req, res) => {
    if (!requirePaymentPageEnabled(req, res)) return;
    const { password, rememberMe } = req.body || {};
    if (!PAYMENT_PASSWORD) return res.status(503).json({ error: 'PAYMENT_PASSWORD or COLLECTOR_PASSWORD is not configured.' });
    if (!authSecurity.validRolePassword('payment', password, PAYMENT_PASSWORD)) return authSecurity.fail(req, res);
    authSecurity.success(req);
    
    const sessionToken = createPaymentSessionToken(false);

    setRoleSessionCookie(res,'payment',sessionToken);

    res.set('Cache-Control','no-store');

    res.json({
        success:true,
        sessionToken
    });

});


registerPortalRoute(
    'post',
    '/api/collector/resume-session',
    (req,res) => {

    if (!requirePaymentPageEnabled(req,res)) return;

    res.set('Cache-Control','no-store');

    const token = readRoleSessionCookie(req,'payment');

    if (!token ||
        !isValidPaymentSession(token) ||
        jwt.decode(token)?.role !== 'payment') {

        clearRoleSessionCookie(res,'payment');

        return res.status(401).json({
            error:'Session expired. Please log in again.'
        });
    }

    // Resume the original token without extending expiry.

    return res.json({
        success:true,
        sessionToken:token
    });
});

registerPortalRoute('post', '/api/collector/logout', (req,res) => {

    res.set('Cache-Control','no-store');

    const tokens = [...new Set([
        getPaymentAuthToken(req),
        readRoleSessionCookie(req,'payment')
    ].filter(Boolean))].filter(
        token => isValidPaymentSession(token)
    );

    const revoked = [];

    for (const token of tokens) {

        const decoded = jwt.decode(token);

        if (!decoded?.jti) continue;

        revoked.push({
            jti:decoded.jti,
            previous:adminSessionState.revokedJtis[decoded.jti]
        });

        adminSessionState.revokedJtis[decoded.jti] =
            Number(decoded.exp || 0);
    }

    if (revoked.length && !saveAdminSessionState()) {

        for (const entry of revoked) {

            if (entry.previous === undefined) {
                delete adminSessionState.revokedJtis[entry.jti];
            } else {
                adminSessionState.revokedJtis[entry.jti] =
                    entry.previous;
            }
        }

        return res.status(503).json({
            success:false,
            error:'Could not save session logout. Please try again.'
        });
    }

    clearRoleSessionCookie(res,'payment');

    if (!tokens.length) {
        return res.status(401).json({
            error:'Session already expired.'
        });
    }

    return res.json({success:true});
});

registerPortalRoute('post', '/api/collector/players', (req, res) => {
    if (!requirePaymentPageEnabled(req, res)) return;
    if (!requirePaymentAuth(req, res)) return;
    const paymentPlayers = getPaymentPlayers().map(p => ({ ...p, firstName: getRosterFirstName(p) }));
    const totalPaid = paymentPlayers.reduce((sum, p) => {
        const amount = Number(p.paidAmount);
        return Number.isFinite(amount) && amount > 0 ? sum + amount : sum;
    }, 0);
    const paidCount = paymentPlayers.filter(p => normalizePaymentStatus(p.paymentStatus, p) !== 'owes').length;
    const unpaidCount = paymentPlayers.filter(p => normalizePaymentStatus(p.paymentStatus, p) === 'owes').length;
    res.json({
        success: true,
        rosterReleased,
        date: gameDate,
        time: gameTime,
        location: gameLocation,
        totalPaid: totalPaid.toFixed(2),
        paidCount,
        unpaidCount,
        playerCount: paymentPlayers.length,
        goalieCount: 0,
        players: rosterReleased ? paymentPlayers : []
    });
});

registerPortalRoute('post', '/api/collector/update-paid-amount', async (req, res) => {
    if (!requirePaymentPageEnabled(req, res)) return;
    if (!requirePaymentAuth(req, res)) return;
    if (!rosterReleased) return res.status(403).json({ error: 'Payment page opens after roster release.' });
    const playerId = String(req.body?.playerId || '').trim();
    const player = (Array.isArray(players) ? players : []).find(p => String(p.id) === playerId);
    if (!player || isPaymentExcludedPlayer(player)) return res.status(404).json({ error: 'Player not found on payment list.' });
    const amountRaw = req.body?.amount;
    const paymentMethodRaw = req.body?.paymentMethod;
    try {
        await runProtectedMutation('payment-page-update-paid-amount', req, async () => {
            if (amountRaw === null || amountRaw === '' || amountRaw === undefined) {
                applyPaymentStatusToPlayer(player, 'owes');
            } else {
                const amount = Number(amountRaw);
                if (!Number.isFinite(amount) || amount < 0) throw new Error('Enter a valid payment amount.');
                player.paidAmount = amount;
                player.paid = amount > 0;
                player.paymentStatus = amount > 0 ? 'paid' : 'owes';
                if (amount > 0) player.paymentMethod = normalizeCollectionPaymentMethod(paymentMethodRaw, player.paymentMethod || 'E-Transfer');
            }
            if (pool) {
                await pool.query('UPDATE players SET paid = $1, paid_amount = $2, payment_status = $3, payment_method = $4 WHERE id = $5', [!!player.paid, player.paidAmount == null ? null : Number(player.paidAmount), normalizePaymentStatus(player.paymentStatus, player), player.paymentMethod || null, player.id]);
            }
        });
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err && err.message ? err.message : 'Payment update failed.' });
    }
});


initDatabase().then(async () => {
    if (!STRICT_DATABASE_MODE) {
        await reconcileFromFileBackup();
        await runDatabaseSelfHeal('startup');
    }
    // Persist required portal settings after bootstrap migration so normal runtime has a saved source of truth.
    await saveData('startup-required-settings-check');
    checkAutoLock();
    refreshPersistedStateFingerprint();
    await runSchedulerTick();

    if (BACKGROUND_SCHEDULER_ENABLED && ENABLE_INTERNAL_SCHEDULER_CRON) {
        cron.schedule(process.env.INTERNAL_SCHEDULER_CRON || '* * * * *', async () => {
            await runSchedulerTick();
        }, {
            timezone: PORTAL_DEFAULTS.timezone
        });
    }

    if (BACKGROUND_SCHEDULER_ENABLED && WARM_TICK_ENABLED) {
        setInterval(() => {
            runSchedulerTick().catch(err => console.error('Warm scheduler tick error:', err));
        }, WARM_TICK_MS);
    }
    
    


// Backward-compatible redirects for old payment collection URLs
app.get('/collect', (req, res) => res.redirect('/payment'));
app.get('/collector', (req, res) => res.redirect('/payment'));

app.listen(PORT, () => {
        console.log(`Phan's dynamic Hockey Portal running on port ${PORT}`);
        console.log(`Location: ${gameLocation}`);
        console.log(`Time: ${gameTime}`);
        console.log(`Date: ${gameDate}`);
        console.log(`Current signup code: ${getDynamicSignupCode()}`);
        console.log(`Auto-add goalies for ${getGameDayName()}: ${getWeeklyAutoAddPlayers().filter(p => p.isGoalie).map(p => `${p.firstName} ${p.lastName}`).join(', ')}`);
        console.log(`Current players registered: ${players.length}`);
        console.log(`Background scheduler: ${BACKGROUND_SCHEDULER_ENABLED ? 'enabled' : 'disabled (request-driven mode)'}`);
        console.log('Internal scheduler runs locally; no external keepalive cron required.');
    });
}).catch(err => {
    console.error('Failed to initialize database:', err);
    if (HAS_DB) {
        console.error('FATAL: PostgreSQL required for this instance; refusing file-mode fallback.');
        process.exit(1);
        return;
    }
    console.error('Starting standalone file mode because DATABASE_URL and DB_HOST are both unset.');
    loadDataFromFile();
    refreshPersistedStateFingerprint();
    
    checkAutoLock();
    runSchedulerTick();
    
    if (BACKGROUND_SCHEDULER_ENABLED && ENABLE_INTERNAL_SCHEDULER_CRON) {
        cron.schedule(process.env.INTERNAL_SCHEDULER_CRON || '* * * * *', async () => {
            await runSchedulerTick();
        }, {
            timezone: PORTAL_DEFAULTS.timezone
        });
    }

    if (BACKGROUND_SCHEDULER_ENABLED && WARM_TICK_ENABLED) {
        setInterval(() => {
            runSchedulerTick().catch(err => console.error('Warm scheduler tick error:', err));
        }, WARM_TICK_MS);
    }
    
    app.listen(PORT, () => {
        console.log(`Server running on port ${PORT} (file fallback mode)`);
        console.log(`Background scheduler: ${BACKGROUND_SCHEDULER_ENABLED ? 'enabled' : 'disabled (request-driven mode)'}`);
    });
});

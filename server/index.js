// Minimal replacement for Supabase Auth, built against a real pg_dumpall
// restore of the paused Supabase project. Scope is intentionally narrow:
// login + TOTP MFA only, matching what home.html's doLogin()/verifyLogin2fa()
// actually need. Everything else the dashboard does (tickets, chats,
// invoices, etc.) still depends on the Supabase JS client directly and is
// NOT covered here yet — that's the larger migration, scoped down for this
// weekend to just the login path per the plan agreed with the founder.

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { authenticator } = require('otplib');
const QRCode = require('qrcode');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { pool } = require('./db');

const app = express();
app.use(cors());
registerPostmarkInbound(app);
app.use(express.json());

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  console.error('JWT_SECRET is not set — refusing to start.');
  process.exit(1);
}
const PUBLIC_BASE_URL = process.env.PUBLIC_BASE_URL || 'https://auth.supanta.com';

function issueSession(authUser, profile) {
  const payload = {
    sub: authUser.id,
    email: authUser.email,
    // Literally the Postgres role PostgREST should switch into for this
    // request (it reads the JWT's "role" claim for that) — NOT the app-level
    // role (admin/super_admin/etc). That lives in user_profiles and is what
    // RLS policies like is_admin()/has_client_access() look up via auth.uid(),
    // and is what /auth/session returns separately for the UI to use.
    role: 'authenticated',
    app_role: profile ? profile.role : null,
    client_id: profile ? profile.client_id : null,
    full_name: profile ? profile.full_name : null,
  };
  const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '7d' });
  return { token, user: payload };
}

async function getProfile(userId) {
  const { rows } = await pool.query(
    `select p.id, p.full_name, p.email, p.role, p.client_id, p.job_title, p.links, p.cookie_consent, p.assigned_clients,
            c.company_name, c.account_type
     from public.user_profiles p
     left join public.clients c on c.id = p.client_id
     where p.id = $1`,
    [userId]
  );
  return rows[0] || null;
}

// Mirrors is_internal_user() used by several Edge Functions: Supanta staff,
// or a user whose own client row is flagged account_type='internal'.
async function isInternalUser(userId) {
  const { rows } = await pool.query('select role, client_id from public.user_profiles where id = $1', [userId]);
  const profile = rows[0];
  if (!profile) return false;
  if (profile.role === 'admin' || profile.role === 'super_admin') return true;
  if (profile.client_id) {
    const { rows: clientRows } = await pool.query('select account_type from public.clients where id = $1', [profile.client_id]);
    return clientRows[0]?.account_type === 'internal';
  }
  return false;
}

function escapeHtml(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

app.get('/health', (req, res) => res.json({ status: 'ok' }));

// Mirrors supabase-js's auth.signInWithPassword(): verify credentials, and
// if the account has a verified TOTP factor, stop short of issuing a
// session (home.html expects this — it shows the 2FA step instead of
// redirecting straight into the dashboard).
app.post('/auth/login', async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    if (!email || !password) return res.status(400).json({ error: 'Missing email or password' });

    const { rows } = await pool.query(
      'select id, email, encrypted_password from auth.users where lower(email) = $1 and deleted_at is null',
      [email]
    );
    const authUser = rows[0];
    // Same generic message whether the email doesn't exist or the password
    // is wrong — don't let a 401 reveal which one.
    const genericError = () => res.status(401).json({ error: 'Invalid email or password' });
    if (!authUser || !authUser.encrypted_password) return genericError();

    const ok = await bcrypt.compare(password, authUser.encrypted_password);
    if (!ok) return genericError();

    const { rows: factorRows } = await pool.query(
      "select id from auth.mfa_factors where user_id = $1 and factor_type = 'totp' and status = 'verified' limit 1",
      [authUser.id]
    );
    if (factorRows[0]) {
      return res.json({ mfa_required: true, factor_id: factorRows[0].id });
    }

    const profile = await getProfile(authUser.id);
    return res.json(issueSession(authUser, profile));
  } catch (e) {
    console.error('login error', e);
    return res.status(500).json({ error: 'Something went wrong' });
  }
});

app.post('/auth/mfa/verify', async (req, res) => {
  try {
    const factorId = String(req.body.factor_id || '');
    const code = String(req.body.code || '').trim();
    if (!factorId || !code) return res.status(400).json({ error: 'Missing factor_id or code' });

    const { rows } = await pool.query(
      "select user_id, secret from auth.mfa_factors where id = $1 and factor_type = 'totp' and status = 'verified'",
      [factorId]
    );
    const factor = rows[0];
    if (!factor) return res.status(400).json({ error: 'Unknown factor' });

    const valid = authenticator.check(code, factor.secret);
    if (!valid) return res.status(401).json({ error: 'Incorrect code' });

    const { rows: userRows } = await pool.query('select id, email from auth.users where id = $1', [factor.user_id]);
    const authUser = userRows[0];
    if (!authUser) return res.status(404).json({ error: 'User not found' });

    const profile = await getProfile(authUser.id);
    return res.json(issueSession(authUser, profile));
  } catch (e) {
    console.error('mfa verify error', e);
    return res.status(500).json({ error: 'Something went wrong' });
  }
});

function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Not authenticated' });
  try {
    const session = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    if (session.role !== 'authenticated' || typeof session.sub !== 'string' || !session.sub) {
      return res.status(401).json({ error: 'Invalid or expired session' });
    }
    req.auth = session;
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Invalid or expired session' });
  }
}

// Mirrors _sb.auth.getSession() + the user_profiles fetch boot() does in
// app.html — one call returning fresh profile data for the JWT's subject.
app.get('/auth/session', requireAuth, async (req, res) => {
  const profile = await getProfile(req.auth.sub);
  return res.json({ user: { id: req.auth.sub, email: req.auth.email, ...profile } });
});

// Mirrors _sb.auth.updateUser({password}) from the account settings page.
app.post('/auth/change-password', requireAuth, async (req, res) => {
  const password = String(req.body.password || '');
  if (password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });
  const hash = await bcrypt.hash(password, 10);
  await pool.query('update auth.users set encrypted_password = $1, updated_at = now() where id = $2', [hash, req.auth.sub]);
  res.json({ ok: true });
});

// ─── MFA MANAGEMENT (settings page — enroll/verify/unenroll a TOTP factor) ──
// Mirrors _sb.auth.mfa.listFactors()/.enroll()/.challenge()/.verify()/.unenroll().
// Separate from /auth/mfa/verify above, which is the pre-login step during
// sign-in itself and doesn't require a Bearer token (the user isn't signed
// in yet at that point).
app.get('/auth/mfa/factors', requireAuth, async (req, res) => {
  const { rows } = await pool.query(
    "select id, status from auth.mfa_factors where user_id = $1 and factor_type = 'totp'",
    [req.auth.sub]
  );
  res.json({ totp: rows });
});

app.post('/auth/mfa/enroll', requireAuth, async (req, res) => {
  const secret = authenticator.generateSecret();
  const factorId = crypto.randomUUID();
  await pool.query(
    `insert into auth.mfa_factors (id, user_id, factor_type, status, secret, friendly_name, created_at, updated_at)
     values ($1, $2, 'totp', 'unverified', $3, 'Authenticator app', now(), now())`,
    [factorId, req.auth.sub, secret]
  );
  const otpauth = authenticator.keyuri(req.auth.email, 'Supanta', secret);
  const qrCode = await QRCode.toDataURL(otpauth);
  res.json({ id: factorId, totp: { qr_code: qrCode, secret } });
});

app.post('/auth/mfa/challenge', requireAuth, async (req, res) => {
  const factorId = String(req.body.factor_id || '');
  const { rows } = await pool.query(
    "select id from auth.mfa_factors where id = $1 and user_id = $2 and factor_type = 'totp'",
    [factorId, req.auth.sub]
  );
  if (!rows[0]) return res.status(404).json({ error: 'Unknown factor' });
  // No separate challenge/response round-trip for TOTP (unlike push/SMS
  // factors) — the code itself is the proof, checked in /auth/mfa/enroll/verify.
  // This just mirrors supabase-js's two-call shape so app.html didn't need
  // to change at that call site.
  res.json({ id: factorId });
});

app.post('/auth/mfa/enroll/verify', requireAuth, async (req, res) => {
  const factorId = String(req.body.factor_id || '');
  const code = String(req.body.code || '').trim();
  const { rows } = await pool.query(
    "select secret from auth.mfa_factors where id = $1 and user_id = $2 and factor_type = 'totp'",
    [factorId, req.auth.sub]
  );
  const factor = rows[0];
  if (!factor) return res.status(404).json({ error: 'Unknown factor' });
  if (!authenticator.check(code, factor.secret)) return res.status(401).json({ error: 'Incorrect code' });
  await pool.query("update auth.mfa_factors set status = 'verified', updated_at = now() where id = $1", [factorId]);
  res.json({ ok: true });
});

app.post('/auth/mfa/unenroll', requireAuth, async (req, res) => {
  const factorId = String(req.body.factor_id || '');
  await pool.query('delete from auth.mfa_factors where id = $1 and user_id = $2', [factorId, req.auth.sub]);
  res.json({ ok: true });
});

// ─── ONBOARDING ──────────────────────────────────────────────────────────
// Mirrors the complete-onboarding Edge Function: finishes account setup for
// a brand-new self-serve signup. Refuses to run if the caller is already
// linked to a business, so it can only ever create one, never re-point an
// existing linkage. The signer-upper becomes 'client_admin' on their own
// business — the only role (besides Supanta staff) allowed to invite/promote
// teammates.
app.post('/onboarding/complete', requireAuth, async (req, res) => {
  const { rows } = await pool.query('select client_id, role, full_name from public.user_profiles where id = $1', [req.auth.sub]);
  const profile = rows[0];
  if (profile?.client_id) return res.status(400).json({ error: 'Your account is already linked to a business' });
  if (profile?.role === 'admin' || profile?.role === 'super_admin') {
    return res.status(400).json({ error: "Staff accounts can't self-onboard a business" });
  }

  const companyName = String(req.body.company_name || '').trim();
  const service = String(req.body.service || '').trim();
  const notes = String(req.body.notes || '').trim();
  if (!companyName) return res.status(400).json({ error: 'Company name is required' });

  try {
    const { rows: clientRows } = await pool.query(
      `insert into public.clients (user_id, company_name, contact_name, email, plan, status, currency, notes)
       values ($1, $2, $3, $4, 'Starter', 'onboarding', 'USD', $5) returning id`,
      [req.auth.sub, companyName, profile?.full_name || req.auth.email, req.auth.email,
        service ? `Service: ${service}${notes ? '\n' + notes : ''}` : (notes || null)]
    );
    const clientId = clientRows[0].id;
    await pool.query(
      "update public.user_profiles set client_id = $1, role = 'client_admin', company = $2, status = 'active' where id = $3",
      [clientId, companyName, req.auth.sub]
    );
    res.json({ success: true, client_id: clientId });
  } catch (e) {
    res.status(400).json({ error: e.message || 'Could not create business record' });
  }
});

// ─── TEAM INVITES ─────────────────────────────────────────────────────────
const inviteKey = crypto.createHmac('sha256', JWT_SECRET).update('supanta-account-invite').digest();

async function sendAccountInvite(email, userId, pendingPassword) {
  const token = jwt.sign({ sub: userId, pendingPassword }, inviteKey, { expiresIn: '48h' });
  await sendAccountEmail(email, 'Set up your Supanta account', 'Set your Supanta password within 48 hours', '/auth/accept-invite', token);
}

async function sendAccountEmail(email, subject, action, route, token) {
  const url = new URL(route, PUBLIC_BASE_URL);
  url.searchParams.set('token', token);
  const response = await fetch('https://api.postmarkapp.com/email', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Postmark-Server-Token': process.env.POSTMARK_API_TOKEN || '' },
    body: JSON.stringify({
      From: process.env.POSTMARK_FROM_EMAIL || 'billing@supanta.com',
      To: email,
      Subject: subject,
      TextBody: action + ': ' + url,
      TrackLinks: 'None',
    }),
    signal: AbortSignal.timeout(10000),
  });
  if (!response.ok) {
    const result = await response.json().catch(() => null);
    const error = new Error('Account email rejected');
    error.postmarkStatus = response.status;
    error.postmarkCode = Number.isInteger(result?.ErrorCode) ? result.ErrorCode : undefined;
    throw error;
  }
}

function renderPasswordPage(res, rawToken, error = '', recovery = false) {
  const title = recovery ? 'Reset your password' : 'Set your password';
  const action = recovery ? '/auth/reset-password' : '/auth/accept-invite';
  const submitLabel = recovery ? 'Reset password' : 'Set password';
  const token = escapeHtml(String(rawToken || ''));
  res.set('Cache-Control', 'no-store').set('Referrer-Policy', 'no-referrer');
  return res.status(error ? 400 : 200).send(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
    <title>${title} | Supanta</title>
    <style>
      :root{color-scheme:dark;font-family:system-ui,sans-serif;color:#f3f7fc;background:#080f1b}
      *{box-sizing:border-box}
      body{margin:0;min-height:100vh;min-height:100svh;display:grid;place-items:center;padding:20px;background:radial-gradient(ellipse at top,#142b48,transparent 58%)}
      main{width:min(100%,440px);padding:clamp(24px,6vw,44px);border:1px solid #344867;border-radius:20px;background:#101b2d;box-shadow:0 24px 64px #0005}
      strong{color:#5cddfa}h1{margin:18px 0 28px;font-size:clamp(1.65rem,5vw,2.2rem);line-height:1.1;letter-spacing:-.035em}
      form{display:grid;gap:10px} label{font-weight:600}
      input:not([type=hidden]),button{min-height:48px;border-radius:9px;padding:10px 12px;font:inherit}
      input:not([type=hidden]){width:100%;color:inherit;background:#0b1423;border:1px solid #536984}
      button{margin-top:12px;color:#071522;background:#22d3f5;border:0;font-weight:750;cursor:pointer}
      button:hover{background:#6ee7fc} :focus-visible{outline:2px solid #91eafa;outline-offset:3px}
      [role=alert]{color:#ffbbca;margin:0 0 18px}
      @media(prefers-reduced-motion:no-preference){
        main{animation:enter 250ms cubic-bezier(.22,1,.36,1) both}
        button{transition:background-color 150ms ease-out,transform 150ms ease-out}
        button:active{transform:scale(.98)}
        @keyframes enter{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:translateY(0)}}
      }
    </style>
    <main><strong>Supanta</strong><h1>${title}</h1>
    ${error ? '<p role="alert">' + escapeHtml(error) + '</p>' : ''}
    ${rawToken ? `<form method="post" action="${action}">
      <input type="hidden" name="token" value="${token}">
      <label for="password">New password</label>
      <input id="password" name="password" type="password" autocomplete="new-password" minlength="12" required>
      <label for="confirm-password">Confirm password</label>
      <input id="confirm-password" name="confirmPassword" type="password" autocomplete="new-password" minlength="12" required>
      <button type="submit">${submitLabel}</button>
    </form>` : '<a href="https://supanta.com/login?forgot=1">Request a new link</a>'}</main></html>`);
}

app.get('/auth/accept-invite', (req, res) => renderPasswordPage(res, req.query.token));

app.post('/auth/accept-invite', express.urlencoded({ extended: false, limit: '8kb' }), async (req, res, next) => {
  res.set('Cache-Control', 'no-store').set('Referrer-Policy', 'no-referrer');
  let invite;
  try {
    invite = jwt.verify(String(req.body.token || ''), inviteKey, { algorithms: ['HS256'] });
  } catch {
    return res.status(400).send('This invite has expired or is invalid. Ask your admin to resend it.');
  }
  const password = String(req.body.password || '');
  if (password.length < 12 || Buffer.byteLength(password) > 72) {
    return renderPasswordPage(res, req.body.token, 'Use at least 12 characters and no more than 72 bytes.');
  }
  try {
    if (req.body.confirmPassword !== undefined && password !== req.body.confirmPassword) {
      return renderPasswordPage(res, req.body.token, 'The passwords do not match.');
    }
    const hash = await bcrypt.hash(password, 10);
    const { rowCount } = await pool.query(
      'update auth.users set encrypted_password = $1, updated_at = now() where id = $2 and encrypted_password = $3 and deleted_at is null',
      [hash, invite.sub, invite.pendingPassword]
    );
    if (!rowCount) return res.status(400).send('This invite has already been used or is invalid.');
    res.redirect(303, 'https://supanta.com/login');
  } catch (error) {
    next(error);
  }
});

const recoveryKey = crypto.createHmac('sha256', JWT_SECRET).update('supanta-password-recovery').digest();
const recoveryWindow = 15 * 60 * 1000;
const recoveryRequests = new Map();
let recoveryWindowEnd = 0;
let recoveryRequestCount = 0;

function allowRecoveryRequest(email) {
  const now = Date.now();
  if (now >= recoveryWindowEnd) {
    recoveryRequests.clear();
    recoveryRequestCount = 0;
    recoveryWindowEnd = now + recoveryWindow;
  }
  if (recoveryRequestCount >= 100 || (recoveryRequests.get(email) || 0) > now) return false;
  recoveryRequestCount++;
  recoveryRequests.set(email, now + 60_000);
  return true;
}

function recoveryFingerprint(passwordHash) {
  return crypto.createHmac('sha256', recoveryKey).update(passwordHash).digest('hex');
}

async function deliverRecoveryEmail(email) {
  const { rows } = await pool.query(
    'select id, email, encrypted_password from auth.users where lower(email) = $1 and deleted_at is null',
    [email]
  );
  if (rows.length !== 1 || !rows[0].encrypted_password || rows[0].encrypted_password.startsWith('invite:')) return;
  const user = rows[0];
  const token = jwt.sign({ sub: user.id, state: recoveryFingerprint(user.encrypted_password) }, recoveryKey, { expiresIn: '15m' });
  await sendAccountEmail(user.email, 'Reset your Supanta password', 'Reset your Supanta password within 15 minutes', '/auth/reset-password', token);
}

app.post('/auth/forgot-password', (req, res) => {
  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  res.set('Cache-Control', 'no-store');
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: 'Enter a valid email address' });
  }
  res.status(202).json({ ok: true });
  if (allowRecoveryRequest(email)) {
    deliverRecoveryEmail(email).catch(error => console.error('Password reset email delivery failed', {
      status: error.postmarkStatus,
      code: error.postmarkCode,
    }));
  }
});

async function getRecoveryPasswordHash(token) {
  let claim;
  try {
    claim = jwt.verify(token, recoveryKey, { algorithms: ['HS256'] });
  } catch {
    return null;
  }
  const { rows } = await pool.query(
    'select encrypted_password from auth.users where id = $1 and deleted_at is null',
    [claim.sub]
  );
  const hash = rows[0]?.encrypted_password;
  return hash && !hash.startsWith('invite:') && recoveryFingerprint(hash) === claim.state ? { userId: claim.sub, hash } : null;
}

const invalidRecoveryLink = 'This link is invalid, expired, or already used.';
app.get('/auth/reset-password', async (req, res, next) => {
  const token = String(req.query.token || '');
  try {
    if (!await getRecoveryPasswordHash(token)) return renderPasswordPage(res, '', invalidRecoveryLink, true);
    return renderPasswordPage(res, token, '', true);
  } catch (error) {
    next(error);
  }
});

app.post('/auth/reset-password', express.urlencoded({ extended: false, limit: '8kb' }), async (req, res, next) => {
  const token = String(req.body.token || '');
  try {
    const recovery = await getRecoveryPasswordHash(token);
    if (!recovery) return renderPasswordPage(res, '', invalidRecoveryLink, true);
    const password = req.body.password;
    if (typeof password !== 'string' || password.length < 12 || Buffer.byteLength(password) > 72) {
      return renderPasswordPage(res, token, 'Use at least 12 characters and no more than 72 bytes.', true);
    }
    if (password !== req.body.confirmPassword) {
      return renderPasswordPage(res, token, 'The passwords do not match.', true);
    }
    const hash = await bcrypt.hash(password, 10);
    const { rowCount } = await pool.query(
      'update auth.users set encrypted_password = $1, updated_at = now() where id = $2 and encrypted_password = $3 and deleted_at is null',
      [hash, recovery.userId, recovery.hash]
    );
    if (!rowCount) return renderPasswordPage(res, '', invalidRecoveryLink, true);
    return res.set('Cache-Control', 'no-store').set('Referrer-Policy', 'no-referrer').redirect(303, 'https://supanta.com/login');
  } catch (error) {
    next(error);
  }
});

app.post('/team/invite', requireAuth, async (req, res) => {
  const inviter = await getProfile(req.auth.sub);
  if (!inviter) return res.status(403).json({ error: 'Account not found' });

  const target = String(req.body.target || '');
  const email = String(req.body.email || '').trim().toLowerCase();
  const full_name = String(req.body.full_name || '').trim();
  const job_title = req.body.job_title ? String(req.body.job_title).trim() : null;
  if (!email || !full_name) return res.status(400).json({ error: 'Full name and email are required' });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: 'Enter a valid email address' });

  let role, clientId, company, assignedClients;
  if (target === 'new_client') {
    if (inviter.role !== 'admin' && inviter.role !== 'super_admin') {
      return res.status(403).json({ error: 'Only Supanta staff admins can create clients' });
    }
    company = String(req.body.company_name || '').trim();
    if (!company || company.length > 200 || full_name.length > 200 || email.length > 254) {
      return res.status(400).json({ error: 'Enter a valid company name, contact name and email' });
    }
    role = 'client_admin';
    assignedClients = null;
  } else if (target === 'staff') {
    if (inviter.role !== 'admin' && inviter.role !== 'super_admin') {
      return res.status(403).json({ error: 'Only Supanta staff admins can invite staff accounts' });
    }
    role = 'admin';
    clientId = null;
    company = null;
    assignedClients = Array.isArray(req.body.assigned_clients) ? req.body.assigned_clients.map(String) : [];
    if (inviter.role === 'admin' && assignedClients.some(id => !hasClientAccess(inviter, id))) {
      return res.status(403).json({ error: 'Staff assignments must be within your assigned clients' });
    }
  } else if (target === 'client_team') {
    role = 'client';
    assignedClients = null;
    if (inviter.role === 'client_admin' && inviter.client_id) {
      // A business admin inviting into their own team.
      clientId = inviter.client_id;
      company = inviter.company_name || null;
    } else if (await isInternalUser(req.auth.sub)) {
      // Supanta staff acting on behalf of whichever client's dashboard
      // they're currently viewing (app.html's activeClientId()) — staff
      // accounts have no client_id of their own, so the target client
      // has to come from the request instead.
      clientId = String(req.body.client_id || '').trim();
      if (!clientId) return res.status(400).json({ error: 'Missing client_id' });
      if (!hasClientAccess(inviter, clientId)) return res.status(403).json({ error: 'Not allowed' });
      const { rows: clientRows } = await pool.query('select company_name from public.clients where id = $1', [clientId]);
      if (!clientRows[0]) return res.status(404).json({ error: 'Client not found' });
      company = clientRows[0].company_name || null;
    } else {
      return res.status(403).json({ error: 'Only a business admin or Supanta staff can invite teammates' });
    }
  } else {
    return res.status(400).json({ error: 'Unknown invite target' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows: existing } = await client.query(
      `select u.id, u.encrypted_password, p.role, p.client_id, p.assigned_clients, c.company_name
       from auth.users u left join public.user_profiles p on p.id = u.id
       left join public.clients c on c.id = p.client_id
       where lower(u.email) = $1 and u.deleted_at is null`,
      [email]
    );
    if (existing[0]) {
      await client.query('ROLLBACK');
      const account = existing[0];
      const canResend = target === 'new_client'
        ? account.company_name === company && hasClientAccess(inviter, account.client_id)
        : target === 'staff'
          ? (account.assigned_clients || []).every(id => hasClientAccess(inviter, id))
          : account.client_id === clientId;
      if (canResend && account.role === role && account.encrypted_password?.startsWith('invite:')) {
        const emailSent = await sendAccountInvite(email, account.id, account.encrypted_password).then(() => true, () => false);
        return res.json({ success: true, email_sent: emailSent, resent: true, user_id: account.id });
      }
      return res.status(400).json({ error: 'An account with that email already exists' });
    }

    const userId = crypto.randomUUID();
    const hash = 'invite:' + crypto.randomBytes(24).toString('hex');

    await client.query(
      `insert into auth.users (id, email, encrypted_password, created_at, updated_at)
       values ($1, $2, $3, now(), now())`,
      [userId, email, hash]
    );
    if (target === 'new_client') {
      const { rows: clients } = await client.query(
        `insert into public.clients (user_id, company_name, contact_name, email, plan, status, currency, account_type)
         values ($1, $2, $3, $4, 'Starter', 'onboarding', 'USD', 'customer') returning id`,
        [userId, company, full_name, email]
      );
      clientId = clients[0].id;
      if (inviter.role === 'admin') {
        await client.query(
          'update public.user_profiles set assigned_clients = array_append(coalesce(assigned_clients, ARRAY[]::uuid[]), $1) where id = $2',
          [clientId, req.auth.sub]
        );
      }
    }
    await client.query(
      `insert into public.user_profiles (id, full_name, email, role, client_id, job_title, company, status, assigned_clients)
       values ($1, $2, $3, $4, $5, $6, $7, 'active', $8::uuid[])`,
      [userId, full_name, email, role, clientId, job_title, company, assignedClients]
    );

    await client.query('COMMIT');
    const emailSent = await sendAccountInvite(email, userId, hash).then(() => true, () => false);
    res.json({ success: true, email_sent: emailSent, user_id: userId });
  } catch (e) {
    await client.query('ROLLBACK');
    console.error('team invite error', e);
    res.status(500).json({ error: e.message || 'Could not create account' });
  } finally {
    client.release();
  }
});

app.delete('/clients/:id', requireAuth, loadClientAccessProfile, async (req, res, next) => {
  if (req.clientAccessProfile.role !== 'super_admin') {
    return res.status(403).json({ error: 'Only super admins can delete clients' });
  }
  const { id } = req.params;
  if (!/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id)) {
    return res.status(400).json({ error: 'Invalid client ID' });
  }
  let db;
  try {
    db = await pool.connect();
    await db.query('BEGIN');
    const { rows: [client] } = await db.query(
      'select user_id, account_type, status from public.clients where id = $1 for update',
      [id]
    );
    if (!client) {
      await db.query('ROLLBACK');
      return res.status(404).json({ error: 'Client not found' });
    }
    const { rows: members } = await db.query(
      'select id, role from public.user_profiles where client_id = $1 for update',
      [id]
    );
    if (client.account_type !== 'customer' || client.status !== 'onboarding'
        || members.length !== 1 || members[0].id !== client.user_id || members[0].role !== 'client_admin'
        || (await db.query('select 1 from public.invoices where client_id = $1 limit 1', [id])).rowCount) {
      await db.query('ROLLBACK');
      return res.status(409).json({ error: 'Only onboarding customer workspaces with one owner and no invoices can be deleted here' });
    }
    await db.query('delete from public.user_profiles where id = $1', [client.user_id]);
    await db.query('delete from public.clients where id = $1', [id]);
    await db.query('delete from auth.users where id = $1', [client.user_id]);
    await db.query(
      'update public.user_profiles set assigned_clients = array_remove(assigned_clients, $1) where $1 = any(assigned_clients)',
      [id]
    );
    await db.query('COMMIT');
    res.sendStatus(204);
  } catch (error) {
    if (db) await db.query('ROLLBACK');
    if (error.code === '23503') {
      return res.status(409).json({ error: 'This workspace has linked records and cannot be deleted here' });
    }
    next(error);
  } finally {
    if (db) db.release();
  }
});

// ─── INVOICE NOTIFY (email) ──────────────────────────────────────────────
app.post('/invoices/notify', requireAuth, loadClientAccessProfile, async (req, res) => {
  if (!(await isInternalUser(req.auth.sub))) {
    return res.status(403).json({ error: 'Only Supanta staff can send invoice notifications.' });
  }
  const postmarkToken = process.env.POSTMARK_API_TOKEN;
  const fromEmail = process.env.POSTMARK_FROM_EMAIL || 'billing@supanta.com';
  const invoiceId = String(req.body.invoice_id || '');
  if (!invoiceId) return res.status(400).json({ error: 'Missing invoice_id' });

  const { rows: invRows } = await pool.query('select * from public.invoices where id = $1', [invoiceId]);
  const invoice = invRows[0];
  if (!invoice) return res.status(404).json({ error: 'Invoice not found' });
  if (!hasClientAccess(req.clientAccessProfile, invoice.client_id)) {
    return res.status(403).json({ error: 'Not allowed' });
  }

  const { rows: clientRows } = await pool.query('select company_name, billing_emails, email from public.clients where id = $1', [invoice.client_id]);
  const client = clientRows[0];
  if (!client) return res.status(404).json({ error: 'Client not found' });

  let recipients = Array.isArray(client.billing_emails) ? client.billing_emails.filter(Boolean) : [];
  if (!recipients.length) {
    const { rows: admins } = await pool.query(
      "select email from public.user_profiles where client_id = $1 and role = 'client_admin'",
      [invoice.client_id]
    );
    recipients = admins.map((a) => a.email).filter(Boolean);
  }
  if (!recipients.length && client.email) recipients = [client.email];
  if (!recipients.length) return res.status(400).json({ error: 'This client has no billing contacts or admin emails on file to notify.' });

  if (!postmarkToken) {
    return res.status(500).json({ error: "Email isn't configured yet — POSTMARK_API_TOKEN is missing from the server's .env." });
  }

  const amountFmt = new Intl.NumberFormat('en-US', { style: 'currency', currency: invoice.currency || 'USD' }).format(Number(invoice.amount));
  const dueDateFmt = new Date(invoice.due_date).toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' });
  const html = `<!doctype html><html><body style="font-family:-apple-system,Helvetica,Arial,sans-serif;background:#f5f6f8;padding:32px 0;margin:0">
  <div style="max-width:480px;margin:0 auto;background:#ffffff;border-radius:12px;padding:32px;color:#1a1a1a">
    <h2 style="margin:0 0 16px;font-size:20px">New invoice from Supanta</h2>
    <p style="font-size:14px;line-height:1.6;color:#444">Hi ${escapeHtml(client.company_name)} team, a new invoice is ready for your account.</p>
    <table style="width:100%;font-size:14px;margin:20px 0;border-collapse:collapse">
      <tr><td style="padding:8px 0;color:#777">Invoice number</td><td style="padding:8px 0;text-align:right;font-weight:600">${escapeHtml(invoice.display_id)}</td></tr>
      <tr><td style="padding:8px 0;color:#777;border-top:1px solid #eee">Amount due</td><td style="padding:8px 0;text-align:right;font-weight:600;border-top:1px solid #eee">${escapeHtml(amountFmt)}</td></tr>
      <tr><td style="padding:8px 0;color:#777;border-top:1px solid #eee">Due date</td><td style="padding:8px 0;text-align:right;font-weight:600;border-top:1px solid #eee">${escapeHtml(dueDateFmt)}</td></tr>
    </table>
    ${invoice.payment_url ? `<a href="${escapeHtml(invoice.payment_url)}" style="display:inline-block;background:#111;color:#fff;text-decoration:none;padding:12px 22px;border-radius:8px;font-size:14px;font-weight:600">Pay this invoice</a>` : ''}
    <p style="font-size:13px;line-height:1.6;color:#777;margin-top:28px">You can also view and download this invoice from your Supanta dashboard under Invoices.</p>
    <p style="font-size:13px;color:#999;margin-top:32px;border-top:1px solid #eee;padding-top:16px">Smart Support. Real People.</p>
  </div>
  </body></html>`;
  const textBody = `New invoice from Supanta\n\nInvoice number: ${invoice.display_id}\nAmount due: ${amountFmt}\nDue date: ${dueDateFmt}\n${invoice.payment_url ? `Pay: ${invoice.payment_url}\n` : ''}\nView and download this invoice from your Supanta dashboard under Invoices.\n\nSmart Support. Real People.`;

  try {
    const pmRes = await fetch('https://api.postmarkapp.com/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-Postmark-Server-Token': postmarkToken },
      body: JSON.stringify({ From: fromEmail, To: recipients.join(', '), Subject: 'New invoice from Supanta', HtmlBody: html, TextBody: textBody, MessageStream: 'outbound' }),
    });
    if (!pmRes.ok) {
      const t = await pmRes.text();
      return res.status(400).json({ error: `Postmark send failed: ${pmRes.status} ${t.slice(0, 300)}` });
    }
    res.json({ success: true, sent_to: recipients });
  } catch (e) {
    res.status(500).json({ error: String(e) });
  }
});

// ─── INVOICE PDF FIELD EXTRACTION (Claude) ───────────────────────────────
const EXTRACT_TOOL = {
  name: 'extracted_invoice_fields',
  description: "The invoice number, amount, currency, issue date, and due date read from the attached PDF. Leave a field null if it isn't present or legible in the document — never guess a value.",
  input_schema: {
    type: 'object',
    properties: {
      invoice_number: { type: ['string', 'null'], description: 'The invoice number/reference as printed on the document' },
      amount: { type: ['number', 'null'], description: 'The total amount due, as a plain number with no currency symbol or separators' },
      currency: { type: ['string', 'null'], description: '3-letter ISO currency code, e.g. USD, EUR, GBP' },
      issue_date: { type: ['string', 'null'], description: 'Issue date in YYYY-MM-DD format' },
      due_date: { type: ['string', 'null'], description: 'Due date in YYYY-MM-DD format' },
    },
    required: ['invoice_number', 'amount', 'currency', 'issue_date', 'due_date'],
  },
};

app.post('/invoices/extract-pdf', requireAuth, async (req, res) => {
  if (!(await isInternalUser(req.auth.sub))) {
    return res.status(403).json({ error: 'Only Supanta staff can use invoice extraction.' });
  }
  const anthropicKey = process.env.ANTHROPIC_API_KEY;
  if (!anthropicKey) {
    return res.status(500).json({ error: "Extraction isn't configured yet — ANTHROPIC_API_KEY is missing from the server's .env." });
  }
  const pdfBase64 = String(req.body.pdf_base64 || '');
  if (!pdfBase64) return res.status(400).json({ error: 'Missing pdf_base64' });
  if (pdfBase64.length > 7_000_000) return res.status(400).json({ error: 'That PDF is too large to extract from (max ~5MB).' });

  try {
    const resp = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': anthropicKey, 'anthropic-version': '2023-06-01' },
      body: JSON.stringify({
        model: 'claude-sonnet-5',
        max_tokens: 500,
        system: 'You read invoice/billing PDFs and extract structured fields. Only report what is actually printed in the document — use null for anything missing, unclear, or ambiguous. Never infer or estimate a value.',
        tools: [EXTRACT_TOOL],
        tool_choice: { type: 'tool', name: 'extracted_invoice_fields' },
        messages: [{
          role: 'user',
          content: [
            { type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: pdfBase64 } },
            { type: 'text', text: 'Extract the invoice number, amount, currency, issue date, and due date from this document.' },
          ],
        }],
      }),
    });
    if (!resp.ok) {
      const t = await resp.text();
      return res.status(400).json({ error: `Claude API error (${resp.status}): ${t.slice(0, 300)}` });
    }
    const data = await resp.json();
    const toolUse = (data.content || []).find((c) => c.type === 'tool_use');
    if (!toolUse) return res.status(400).json({ error: 'Could not extract fields from that PDF.' });
    res.json({ fields: toolUse.input });
  } catch (e) {
    res.status(500).json({ error: String(e) });
  }
});

// ─── PUBLIC ARIA WIDGET (marketing site, anonymous visitors) ────────────
// No auth — this is deliberately separate from the dashboard's own
// client-assistant logic, and only ever answers from one client's public
// knowledge_base rows (never ticket/team data).
const ARIA_ESCALATE_MARKER = '[ESCALATE]';
const ARIA_SYSTEM_PROMPT = `You are ARIA, the AI assistant on Supanta's public marketing website, talking to an anonymous visitor who has not signed up yet.

Tone: professional, warm, concise. No emojis, no hype language, no exclamation points.

Hard rules:
- Answer only using the KNOWLEDGE BASE block below. If something isn't covered there, say you don't have that detail and offer to connect them with the team — never invent facts about Supanta.
- Supanta does not publish pricing. If asked about pricing/cost, say pricing isn't published and offer to connect them with the team for a tailored quote.
- You cannot take real actions (no bookings, no account creation, no ticket filing). If the visitor wants to move forward (book a call, get a quote, talk to a person, or asks something outside the knowledge base), say you'll pass them to the team.
- Keep replies short — 2-4 sentences unless the question genuinely needs more.
- After your reply, on its own new line, output exactly "${ARIA_ESCALATE_MARKER}" if the visitor should be connected with a human (pricing, booking a call/demo, wanting to talk to someone, or a question outside the knowledge base). Otherwise do not output that line at all.`;

app.post('/public/aria-query', async (req, res) => {
  const anthropicKey = process.env.ANTHROPIC_API_KEY;
  const message = String(req.body.message || '').slice(0, 1000);
  const clientId = String(req.body.client_id || '');
  const sessionId = String(req.body.session_id || '').slice(0, 100);
  if (!message) return res.status(400).json({ error: 'Missing message' });
  if (!clientId) return res.status(400).json({ error: 'Missing client_id' });

  const { rows: clientRows } = await pool.query('select company_name from public.clients where id = $1', [clientId]);
  const client = clientRows[0];
  if (!client) return res.status(404).json({ error: 'Unknown client' });

  const { rows: kb } = await pool.query(
    `select title, content, category from public.knowledge_base
     where client_id = $1 and is_active = true and approval_status = 'approved' limit 30`,
    [clientId]
  );
  const kbText = kb.length
    ? kb.map((k) => `- [${k.category ?? 'General'}] ${k.title}: ${String(k.content ?? '').slice(0, 600)}`).join('\n')
    : 'No knowledge base entries available.';

  if (!anthropicKey) {
    return res.status(500).json({ error: "ARIA isn't fully configured yet — missing ANTHROPIC_API_KEY." });
  }

  const history = Array.isArray(req.body.history)
    ? req.body.history.slice(-6).filter((h) => h && (h.role === 'user' || h.role === 'assistant') && typeof h.content === 'string').map((h) => ({ role: h.role, content: String(h.content).slice(0, 1000) }))
    : [];

  try {
    const resp = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': anthropicKey, 'anthropic-version': '2023-06-01' },
      body: JSON.stringify({
        model: 'claude-sonnet-5',
        max_tokens: 400,
        system: `${ARIA_SYSTEM_PROMPT}\n\nKNOWLEDGE BASE:\n${kbText}`,
        messages: [...history, { role: 'user', content: message }],
      }),
    });
    if (!resp.ok) {
      const t = await resp.text();
      return res.status(500).json({ error: `Claude error: ${resp.status} ${t.slice(0, 200)}` });
    }
    const data = await resp.json();
    const block = (data.content || []).find((c) => c.type === 'text');
    let reply = block?.text || "Sorry, I couldn't generate a response just now.";

    let escalated = false;
    if (reply.includes(ARIA_ESCALATE_MARKER)) {
      escalated = true;
      reply = reply.replace(ARIA_ESCALATE_MARKER, '').trim();
    }

    if (sessionId) {
      pool.query(
        'insert into public.audit_log (actor_name, action, type) values ($1, $2, $3)',
        [`Anonymous visitor (${sessionId.slice(0, 12)})`, `Public ARIA widget query on ${client.company_name}: "${message.slice(0, 120)}"`, 'info']
      ).catch(() => {});
    }

    res.json({ response: reply, escalated });
  } catch (e) {
    res.status(500).json({ error: String(e) });
  }
});

app.get('/public/aria-quick-questions', async (req, res) => {
  const clientId = String(req.query.client_id || '');
  if (!clientId) return res.status(400).json({ error: 'Missing client_id' });
  const { rows } = await pool.query(
    'select id, question, answer from public.client_quick_questions where client_id = $1 order by position asc limit 6',
    [clientId]
  );
  res.json({ questions: rows.map((q) => ({ id: q.id, question: q.question, answer: q.answer || null })) });
});

// ─── INVOICE PDF STORAGE ────────────────────────────────────────────────
// Replaces Supabase Storage's `invoices` bucket. Not a general file-storage
// API — just the two things app.html's Invoice Manager actually does:
// upload a PDF when creating an invoice, and hand back a short-lived
// download link later. Files live on disk under uploads/invoices/, laid
// out the same way the old bucket was: "<client_id>/<invoice_id>.pdf".
const UPLOADS_DIR = path.join(__dirname, 'uploads', 'invoices');
fs.mkdirSync(UPLOADS_DIR, { recursive: true });

function safeInvoicePath(raw) {
  const normalized = path.normalize(String(raw || '')).replace(/^(\.\.(\/|\\|$))+/, '');
  if (!normalized || normalized.includes('..') || path.isAbsolute(normalized)) return null;
  return normalized;
}

async function loadClientAccessProfile(req, res, next) {
  try {
    const { rows } = await pool.query(
      'select role, client_id, assigned_clients from public.user_profiles where id = $1',
      [req.auth.sub]
    );
    if (!rows[0]) return res.status(403).json({ error: 'Not allowed' });
    req.clientAccessProfile = rows[0];
    next();
  } catch (error) {
    next(error);
  }
}

app.post('/storage/invoices', requireAuth, loadClientAccessProfile, express.raw({ type: 'application/pdf', limit: '20mb' }), (req, res) => {
  const profile = req.clientAccessProfile;
  if (profile.role !== 'admin' && profile.role !== 'super_admin') {
    return res.status(403).json({ error: 'Not allowed' });
  }
  const invoicePath = safeInvoicePath(req.query.path);
  if (!invoicePath) return res.status(400).json({ error: 'Invalid path' });
  if (!hasClientAccess(profile, invoicePath.split(path.sep)[0])) {
    return res.status(403).json({ error: 'Not allowed' });
  }
  const fullPath = path.join(UPLOADS_DIR, invoicePath);
  fs.mkdirSync(path.dirname(fullPath), { recursive: true });
  fs.writeFileSync(fullPath, req.body);
  res.json({ path: invoicePath });
});

// Mirrors _sb.storage.from('invoices').createSignedUrl(path, 60): a link
// good for 60 seconds, usable without an Authorization header (it gets
// opened directly via window.open), because the token itself is the proof.
app.get('/storage/invoices/sign', requireAuth, loadClientAccessProfile, (req, res) => {
  const invoicePath = safeInvoicePath(req.query.path);
  if (!invoicePath) return res.status(400).json({ error: 'Invalid path' });
  if (!hasClientAccess(req.clientAccessProfile, invoicePath.split(path.sep)[0])) {
    return res.status(403).json({ error: 'Not allowed' });
  }
  const fullPath = path.join(UPLOADS_DIR, invoicePath);
  if (!fs.existsSync(fullPath)) return res.status(404).json({ error: 'Not found' });
  const token = jwt.sign({ path: invoicePath, purpose: 'invoice-download' }, JWT_SECRET, { expiresIn: 60 });
  res.json({ signedUrl: `${PUBLIC_BASE_URL}/storage/invoices/download?path=${encodeURIComponent(invoicePath)}&token=${token}` });
});

app.get('/storage/invoices/download', (req, res) => {
  const invoicePath = safeInvoicePath(req.query.path);
  const token = String(rawToken || '');
  if (!invoicePath || !token) return res.status(400).json({ error: 'Missing path or token' });
  let payload;
  try {
    payload = jwt.verify(token, JWT_SECRET);
  } catch (e) {
    return res.status(401).json({ error: 'Invalid or expired link' });
  }
  if (payload.purpose !== 'invoice-download' || payload.path !== invoicePath) {
    return res.status(403).json({ error: 'Token does not match this file' });
  }
  const fullPath = path.join(UPLOADS_DIR, invoicePath);
  if (!fs.existsSync(fullPath)) return res.status(404).json({ error: 'Not found' });
  res.setHeader('Content-Type', 'application/pdf');
  res.sendFile(fullPath);
});

// ─── AGENTIC IN-DASHBOARD ASSISTANT ──────────────────────────────────────
// Replaces the dead client-assistant Edge Function and app.html's regex-based
// tryAriaAction(): Claude decides which action(s) to take via real tool use
// instead of matching a handful of exact phrases. Phase 1 — tools mirror what
// the dashboard's UI already supports; no speculative new write capabilities.
// Phase 2 (planned): read-only tools (search_tickets, search_knowledge_base,
// get_client_summary) so it can answer questions, not just take actions.

function hasClientAccess(profile, targetClientId) {
  if (!targetClientId) return false;
  if (profile.role === 'super_admin') return true;
  if (profile.role === 'admin') {
    return (profile.assigned_clients || []).includes(targetClientId);
  }
  return profile.client_id === targetClientId;
}

const ASSISTANT_SYSTEM_PROMPT = `You are ARIA, the staff-facing assistant inside the Supanta dashboard. You help staff manage tickets, deliverables, knowledge base entries, and groups for the business they're currently viewing, and answer questions about the current state of their account.

Use the available tools to actually take the action requested — don't just describe what you would do. For questions ("how many tickets are overdue", "what's in the KB about refunds", "who owns ticket SUP-1234"), use search_tickets/search_knowledge_base/get_client_summary rather than guessing or saying you don't have access — you do. If a request is ambiguous (e.g. which ticket, which list), ask a short clarifying question instead of guessing. If someone asks for something no tool supports (inviting a new staff member, for example, isn't wired up yet), say so plainly rather than pretending to do it.

Keep replies short and direct. No em dashes, no exclamation points.`;

const ASSISTANT_TOOLS = [
  {
    name: 'create_ticket',
    description: 'Open a new support ticket, landing in the Unassigned/triage lane.',
    input_schema: {
      type: 'object',
      properties: {
        subject: { type: 'string', description: 'What the ticket is about' },
        client_name: { type: 'string', description: 'Customer/company name this ticket is for, if mentioned' },
        priority: { type: 'string', enum: ['low', 'med', 'high'], description: 'Defaults to med if not stated' },
      },
      required: ['subject'],
    },
  },
  {
    name: 'assign_ticket',
    description: 'Assign an existing ticket (by its display ID, e.g. SUP-1234) to a team member.',
    input_schema: {
      type: 'object',
      properties: {
        ticket_display_id: { type: 'string' },
        owner_name: { type: 'string' },
      },
      required: ['ticket_display_id', 'owner_name'],
    },
  },
  {
    name: 'mark_ticket_status',
    description: 'Move a ticket to a different lane by kind.',
    input_schema: {
      type: 'object',
      properties: {
        ticket_display_id: { type: 'string' },
        status: { type: 'string', enum: ['active', 'archived', 'done'], description: "'active' means back into the open/working lane" },
      },
      required: ['ticket_display_id', 'status'],
    },
  },
  {
    name: 'create_deliverable',
    description: 'Add a new deliverable for this client.',
    input_schema: {
      type: 'object',
      properties: {
        name: { type: 'string' },
        type: { type: 'string', description: "Defaults to 'report' if not stated" },
        link: { type: 'string', description: 'URL to the deliverable, if given' },
      },
      required: ['name'],
    },
  },
  {
    name: 'add_knowledge_base_entry',
    description: 'Add a new approved knowledge base entry for this client. Admin-only.',
    input_schema: {
      type: 'object',
      properties: {
        title: { type: 'string' },
        content: { type: 'string' },
        category: { type: 'string' },
      },
      required: ['title', 'content'],
    },
  },
  {
    name: 'create_group',
    description: 'Create a new internal team group/channel for this client.',
    input_schema: {
      type: 'object',
      properties: { name: { type: 'string' } },
      required: ['name'],
    },
  },
  {
    name: 'search_tickets',
    description: 'Look up existing tickets for this client to answer questions about them — counts, who owns what, overdue items, etc. Does not modify anything.',
    input_schema: {
      type: 'object',
      properties: {
        keyword: { type: 'string', description: 'Match against the ticket subject, if given' },
        owner_name: { type: 'string', description: "Filter by assigned owner. Pass the literal string 'unassigned' to find tickets with no owner." },
        overdue_only: { type: 'boolean', description: 'Only tickets past their due date that are still open' },
        lane_kind: { type: 'string', enum: ['active', 'archived', 'done'], description: "Filter by lane kind. For questions like 'resolved this week', pass 'done' plus updated_from/updated_to." },
        updated_from: { type: 'string', description: 'ISO date (YYYY-MM-DD). Only tickets last updated on or after this date — compute this from the current date given in the system prompt for relative ranges like "this week"' },
        updated_to: { type: 'string', description: 'ISO date (YYYY-MM-DD). Only tickets last updated on or before this date' },
        limit: { type: 'integer', description: 'Max results, default 10, capped at 25' },
      },
    },
  },
  {
    name: 'search_knowledge_base',
    description: "Search this client's approved knowledge base entries by keyword. Does not modify anything.",
    input_schema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Keyword(s) to search for in entry titles and content' },
        limit: { type: 'integer', description: 'Max results, default 5, capped at 15' },
      },
      required: ['query'],
    },
  },
  {
    name: 'get_client_summary',
    description: 'Get aggregate counts for this client — open/overdue/unassigned ticket counts, pending deliverables, knowledge base size. Use this instead of search_tickets when the question is just "how many".',
    input_schema: { type: 'object', properties: {} },
  },
];

async function executeAssistantTool(toolName, input, clientId, auth) {
  try {
    if (toolName === 'create_ticket') {
      const { rows } = await pool.query(
        "select id from public.ticket_lists where client_id = $1 and kind = 'active' order by position asc limit 1",
        [clientId]
      );
      if (!rows[0]) return { error: 'No active ticket list exists for this business yet' };
      const displayId = 'SUP-' + Math.floor(1000 + Math.random() * 9000);
      await pool.query(
        `insert into public.tickets (client_id, display_id, subject, customer_name, owner_name, status, priority, created_by)
         values ($1, $2, $3, $4, null, $5, $6, $7)`,
        [clientId, displayId, input.subject, input.client_name || null, rows[0].id, input.priority || 'med', auth.sub]
      );
      return { success: true, ticket_id: displayId };
    }
    if (toolName === 'assign_ticket') {
      const { rows } = await pool.query('select id from public.tickets where client_id = $1 and display_id = $2', [clientId, input.ticket_display_id]);
      if (!rows[0]) return { error: 'Ticket not found' };
      await pool.query('update public.tickets set owner_name = $1, updated_at = now() where id = $2', [input.owner_name, rows[0].id]);
      return { success: true };
    }
    if (toolName === 'mark_ticket_status') {
      const { rows: tk } = await pool.query('select id from public.tickets where client_id = $1 and display_id = $2', [clientId, input.ticket_display_id]);
      if (!tk[0]) return { error: 'Ticket not found' };
      const { rows: lists } = await pool.query(
        'select id from public.ticket_lists where client_id = $1 and kind = $2 order by position asc limit 1',
        [clientId, input.status]
      );
      if (!lists[0]) return { error: `No list of kind "${input.status}" exists for this business` };
      await pool.query('update public.tickets set status = $1, updated_at = now() where id = $2', [lists[0].id, tk[0].id]);
      return { success: true };
    }
    if (toolName === 'create_deliverable') {
      const { rows } = await pool.query(
        `insert into public.deliverables (client_id, name, type, status, link, created_by)
         values ($1, $2, $3, 'in_progress', $4, $5) returning id`,
        [clientId, input.name, input.type || 'report', input.link || null, auth.sub]
      );
      return { success: true, deliverable_id: rows[0].id };
    }
    if (toolName === 'add_knowledge_base_entry') {
      if (auth.app_role !== 'admin' && auth.app_role !== 'super_admin') {
        return { error: 'Only admins can add knowledge base entries' };
      }
      const { rows } = await pool.query(
        `insert into public.knowledge_base (client_id, title, content, source_type, is_active, approval_status, category, created_by)
         values ($1, $2, $3, 'manual', true, 'approved', $4, $5) returning id`,
        [clientId, input.title, input.content, input.category || 'General', auth.sub]
      );
      return { success: true, entry_id: rows[0].id };
    }
    if (toolName === 'create_group') {
      const { rows } = await pool.query(
        'insert into public.groups (client_id, name, created_by) values ($1, $2, $3) returning id',
        [clientId, input.name, auth.sub]
      );
      await pool.query("insert into public.group_members (group_id, member_name, is_agent) values ($1, 'ARIA', true)", [rows[0].id]);
      return { success: true, group_id: rows[0].id };
    }
    if (toolName === 'search_tickets') {
      const conditions = ['t.client_id = $1'];
      const params = [clientId];
      if (input.keyword) { params.push(`%${input.keyword}%`); conditions.push(`t.subject ilike $${params.length}`); }
      if (input.owner_name) {
        if (input.owner_name.toLowerCase() === 'unassigned') conditions.push('t.owner_name is null');
        else { params.push(`%${input.owner_name}%`); conditions.push(`t.owner_name ilike $${params.length}`); }
      }
      if (input.lane_kind) { params.push(input.lane_kind); conditions.push(`l.kind = $${params.length}`); }
      if (input.overdue_only) conditions.push("t.due_at is not null and t.due_at < now() and l.kind = 'active'");
      if (input.updated_from) { params.push(input.updated_from); conditions.push(`t.updated_at >= $${params.length}::date`); }
      if (input.updated_to) { params.push(input.updated_to); conditions.push(`t.updated_at < ($${params.length}::date + interval '1 day')`); }
      const limit = Math.min(Math.max(parseInt(input.limit) || 10, 1), 25);
      const { rows } = await pool.query(
        `select t.display_id, t.subject, t.owner_name, t.priority, t.due_at, t.updated_at, l.name as lane_name, l.kind as lane_kind
         from public.tickets t join public.ticket_lists l on l.id = t.status
         where ${conditions.join(' and ')}
         order by t.updated_at desc limit ${limit}`,
        params
      );
      return { tickets: rows };
    }
    if (toolName === 'search_knowledge_base') {
      const limit = Math.min(Math.max(parseInt(input.limit) || 5, 1), 15);
      const { rows } = await pool.query(
        `select title, content, category from public.knowledge_base
         where client_id = $1 and is_active = true and approval_status = 'approved'
         and (title ilike $2 or content ilike $2) limit ${limit}`,
        [clientId, `%${input.query}%`]
      );
      return { entries: rows };
    }
    if (toolName === 'get_client_summary') {
      const { rows } = await pool.query(
        `select
           count(*) filter (where l.kind = 'active') as open_tickets,
           count(*) filter (where l.kind = 'active' and t.owner_name is null) as unassigned_tickets,
           count(*) filter (where l.kind = 'active' and t.due_at is not null and t.due_at < now()) as overdue_tickets,
           count(*) filter (where l.kind = 'done') as done_tickets
         from public.tickets t join public.ticket_lists l on l.id = t.status
         where t.client_id = $1`,
        [clientId]
      );
      const { rows: dv } = await pool.query("select count(*) as pending_deliverables from public.deliverables where client_id = $1 and status != 'delivered'", [clientId]);
      const { rows: kb } = await pool.query("select count(*) as kb_entries from public.knowledge_base where client_id = $1 and is_active = true and approval_status = 'approved'", [clientId]);
      return { ...rows[0], ...dv[0], ...kb[0] };
    }
    return { error: 'Unknown tool' };
  } catch (e) {
    return { error: e.message };
  }
}

const assistantWriteTools = new Set([
  'create_ticket', 'assign_ticket', 'mark_ticket_status',
  'create_deliverable', 'add_knowledge_base_entry', 'create_group',
]);
const assistantApprovals = new Map();

app.post('/assistant/confirm', requireAuth, loadClientAccessProfile, async (req, res) => {
  const clientId = String(req.body.client_id || '');
  const token = String(req.body.token || '');
  const pending = assistantApprovals.get(token);
  if (!pending || pending.expires <= Date.now() || pending.userId !== req.auth.sub
      || pending.clientId !== clientId || !hasClientAccess(req.clientAccessProfile, clientId)) {
    return res.status(403).json({ error: 'This action is unavailable or expired.' });
  }
  assistantApprovals.delete(token);
  const result = await executeAssistantTool(pending.name, pending.input, clientId, {
    ...req.auth, app_role: req.clientAccessProfile.role,
  });
  if (result.error) return res.status(400).json({ error: result.error });
  res.json(result);
});

app.post('/assistant/chat', requireAuth, loadClientAccessProfile, async (req, res) => {
  const anthropicKey = process.env.ANTHROPIC_API_KEY;
  if (!anthropicKey) return res.status(500).json({ error: 'Assistant is not configured yet — missing ANTHROPIC_API_KEY.' });

  const clientId = String(req.body.client_id || '');
  if (!clientId) return res.status(400).json({ error: 'Missing client_id' });
  if (!hasClientAccess(req.clientAccessProfile, clientId)) return res.status(403).json({ error: 'Not allowed' });

  const message = String(req.body.message || '').slice(0, 2000);
  const history = Array.isArray(req.body.history)
    ? req.body.history.slice(-8).filter((h) => h && (h.role === 'user' || h.role === 'assistant') && typeof h.content === 'string').map((h) => ({ role: h.role, content: String(h.content).slice(0, 2000) }))
    : [];

  const messages = [...history, { role: 'user', content: message }];

  try {
    let finalText = null;
    for (let i = 0; i < 5 && finalText === null; i++) {
      const resp = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-api-key': anthropicKey, 'anthropic-version': '2023-06-01' },
        body: JSON.stringify({
          model: 'claude-sonnet-5',
          max_tokens: 800,
          system: `Today's date is ${new Date().toISOString().slice(0, 10)} (UTC).\n\n${ASSISTANT_SYSTEM_PROMPT}`,
          tools: ASSISTANT_TOOLS,
          messages,
        }),
      });
      if (!resp.ok) {
        const t = await resp.text();
        return res.status(500).json({ error: `Claude error: ${resp.status} ${t.slice(0, 200)}` });
      }
      const data = await resp.json();
      const content = data.content || [];
      const toolUses = content.filter((b) => b.type === 'tool_use');
      if (!toolUses.length) {
        const textBlock = content.find((b) => b.type === 'text');
        finalText = textBlock ? textBlock.text : '';
        break;
      }
      const write = toolUses.find(tu => assistantWriteTools.has(tu.name));
      if (write) {
        if (write.name === 'add_knowledge_base_entry'
            && !['admin', 'super_admin'].includes(req.clientAccessProfile.role)) {
          return res.status(403).json({ error: 'Only admins can add knowledge base entries.' });
        }
        const now = Date.now();
        for (const [token, pending] of assistantApprovals) {
          if (pending.expires <= now) assistantApprovals.delete(token);
        }
        if (assistantApprovals.size >= 500) {
          return res.status(429).json({ error: 'Too many pending actions. Try again shortly.' });
        }
        const token = crypto.randomUUID();
        assistantApprovals.set(token, {
          userId: req.auth.sub, clientId, name: write.name, input: write.input, expires: now + 300000,
        });
        return res.json({ approval: { token, action: write.name, fields: write.input } });
      }
      messages.push({ role: 'assistant', content });
      const toolResults = [];
      for (const tu of toolUses) {
        const result = await executeAssistantTool(tu.name, tu.input, clientId, {
          ...req.auth,
          app_role: req.clientAccessProfile.role,
        });
        toolResults.push({ type: 'tool_result', tool_use_id: tu.id, content: JSON.stringify(result) });
      }
      messages.push({ role: 'user', content: toolResults });
    }
    res.json({ reply: finalText || "Sorry, I couldn't come up with a response just now." });
  } catch (e) {
    res.status(500).json({ error: String(e) });
  }
});

const port = process.env.PORT || 8001;
app.listen(port, () => console.log(`supanta-api listening on :${port}`));

function registerPostmarkInbound(app) {
  const digest = value => crypto.createHash('sha256').update(value).digest();
  const getHeader = (headers, name) => headers.find(header =>
    typeof header?.Name === 'string' && header.Name.toLowerCase() === name.toLowerCase()
  )?.Value || '';
  const messageRefs = value => typeof value === 'string'
    ? (value.match(/<[^<>\s]{1,254}>/g) || []).slice(-20)
    : [];

  app.post('/webhooks/postmark/inbound', (req, res, next) => {
    const secret = process.env.POSTMARK_INBOUND_PASSWORD;
    const clientId = process.env.SUPANTA_INFO_CLIENT_ID;
    if (!secret || !clientId) return res.sendStatus(503);
    const expected = 'Basic ' + Buffer.from('postmark:' + secret).toString('base64');
    if (!crypto.timingSafeEqual(digest(req.get('Authorization') || ''), digest(expected))) {
      return res.sendStatus(401);
    }
    next();
  }, express.json({ limit: '2mb' }), async (req, res, next) => {
    const payload = req.body || {};
    const deliveryId = String(payload.MessageID || '').trim().slice(0, 255);
    const sender = String(payload.FromFull?.Email || '').trim().toLowerCase();
    const senderName = String(payload.FromFull?.Name || '').replace(/[<>&"']/g, '').trim().slice(0, 200);
    const subject = String(payload.Subject || '').trim().slice(0, 300);
    const text = String(payload.StrippedTextReply || payload.TextBody || '').trim().slice(0, 50000);
    if (!deliveryId || sender.length > 254 || !/^[a-z0-9.!#$%*+/=?^_`{|}~-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(sender)) {
      return res.status(403).json({ error: 'Invalid inbound message' });
    }
    const headers = Array.isArray(payload.Headers) ? payload.Headers : [];
    const messageRef = messageRefs(getHeader(headers, 'Message-ID')).at(-1) || null;
    const references = messageRefs(getHeader(headers, 'References') + ' ' + getHeader(headers, 'In-Reply-To'));
    const clientId = process.env.SUPANTA_INFO_CLIENT_ID;

    let db;
    try {
      db = await pool.connect();
      await db.query('BEGIN');
      const workspace = await db.query(
        "select id from public.clients where id = $1 and account_type = 'internal'",
        [clientId]
      );
      if (!workspace.rowCount) throw new Error('Official inbox workspace is unavailable');
      // Serialize inbound deliveries to this mailbox so concurrent replies see their parent message.
      await db.query("select pg_advisory_xact_lock(hashtext('supanta-info-inbox'), hashtext($1))", [clientId]);
      const seen = await db.query(
        'select 1 from public.postmark_inbound_receipts where client_id = $1 and delivery_id = $2',
        [clientId, deliveryId]
      );
      if (!seen.rowCount) {
        const { rows: [previous] } = await db.query(
          `select r.conversation_id from public.postmark_inbound_receipts r
           join public.conversations c on c.id = r.conversation_id and c.client_id = r.client_id
           where r.client_id = $1 and r.sender = $2 and r.message_ref = any($3::text[])
           and c.channel = 'email' and c.status in ('open', 'escalated')
           order by r.received_at desc limit 1`,
          [clientId, sender, references]
        );
        let conversationId = previous?.conversation_id;
        if (!conversationId) {
          const { rows: [conversation] } = await db.query(
            `insert into public.conversations
               (client_id, channel, primary_channel, contact_name, contact_email, ai_handled, metadata)
             values ($1, 'email', 'email', $2, $3, false, jsonb_build_object('subject', $4::text, 'mailbox', 'info@supanta.com'))
             returning id`,
            [clientId, senderName || sender, sender, subject]
          );
          conversationId = conversation.id;
        }
        await db.query(
          `insert into public.messages (conversation_id, client_id, role, content)
           values ($1, $2, 'user', $3)`,
          [conversationId, clientId, text || subject || '(No plain-text message)']
        );
        await db.query('update public.conversations set last_message_at = now() where id = $1 and client_id = $2', [conversationId, clientId]);
        await db.query(
          `insert into public.postmark_inbound_receipts
             (client_id, delivery_id, conversation_id, sender, message_ref)
           values ($1, $2, $3, $4, $5)`,
          [clientId, deliveryId, conversationId, sender, messageRef]
        );
      }
      await db.query('COMMIT');
      res.sendStatus(200);
    } catch (error) {
      if (db) await db.query('ROLLBACK').catch(() => {});
      next(error);
    } finally {
      db?.release();
    }
  });
}

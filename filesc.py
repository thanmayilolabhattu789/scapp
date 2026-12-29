 SecretPad - a private, end-to-end encrypted, offline-capable notepad.

This ONE file contains everything:
  PART 1  Settings
  PART 2  Web page (HTML)
  PART 3  Styles (CSS)
  PART 4  Browser program (JavaScript): encryption, offline storage, sync
  PART 5  Service worker, app manifest and icons (offline + install)
  PART 6  Database
  PART 7  Security helpers
  PART 8  API routes

Run on your computer:   python scapp.py      then open http://localhost:5000
Run on Render:          gunicorn --workers 1 --threads 8 --timeout 120 scapp:app
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import struct
import threading
import time
import zlib
from collections import deque
from functools import wraps
from urllib.parse import urlsplit

from flask import Flask, Response, g, jsonify, request
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

# =====================================================================
# PART 1 - SETTINGS (read from environment variables)
# =====================================================================
ON_RENDER = os.environ.get("RENDER") == "true"          # Render sets this itself
PRODUCTION = ON_RENDER or os.environ.get("FLASK_ENV") == "production"

SECRET_KEY = os.environ.get("SECRET_KEY", "")
if not SECRET_KEY:
    if PRODUCTION:
        raise RuntimeError("Set the SECRET_KEY environment variable before starting.")
    SECRET_KEY = secrets.token_hex(32)                   # fine for local testing

DATABASE_PATH = os.environ.get("DATABASE_PATH") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "secretpad.db")
ALLOW_REGISTRATION = os.environ.get("ALLOW_REGISTRATION", "true").lower() == "true"

SESSION_COOKIE = "sp_session"
SESSION_SECONDS = 30 * 24 * 3600
MIN_ITERATIONS = 600_000
MAX_ITERATIONS = 2_000_000
MAX_DATA_CHARS = 900_000          # size limit of one encrypted note
MAX_NOTES_PER_USER = 10_000       # includes deleted-note markers
MAX_CHANGES_PER_SYNC = 20

# =====================================================================
# PART 2 - WEB PAGE
# =====================================================================
INDEX_HTML = r'''<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <meta name="theme-color" content="#4f46e5">
  <title>SecretPad</title>
  <link rel="manifest" href="/manifest.webmanifest">
  <link rel="icon" href="/icon.svg" type="image/svg+xml">
  <link rel="apple-touch-icon" href="/icon-192.png">
  <link rel="stylesheet" href="/app.css">
</head>
<body>
  <section id="auth">
    <form id="authForm" class="card" autocomplete="on">
      <img src="/icon.svg" alt="SecretPad logo" width="64" height="64">
      <h1>SecretPad</h1>
      <p class="muted">Your private, encrypted notepad</p>
      <div class="tabs">
        <button type="button" id="tabLogin" class="tab active">Log in</button>
        <button type="button" id="tabRegister" class="tab">Create account</button>
      </div>
      <label>Username
        <input id="username" name="username" autocomplete="username" autocapitalize="none"
               spellcheck="false" required minlength="3" maxlength="32">
      </label>
      <label>Master password
        <input id="password" name="password" type="password" autocomplete="current-password" required>
      </label>
      <label id="confirmRow" hidden>Repeat master password
        <input id="confirm" type="password" autocomplete="new-password">
      </label>
      <p id="warning" class="warn" hidden>If you forget this password, your notes cannot be recovered by anyone.</p>
      <p id="authError" class="error" role="alert"></p>
      <button id="authSubmit" class="primary" type="submit">Log in</button>
      <p class="muted small">The first login on a new device needs internet. After that, you can
        unlock your notes on that device even when offline.</p>
    </form>
  </section>

  <section id="app" hidden>
    <header>
      <div class="brand"><img src="/icon.svg" alt="" width="28" height="28"><strong>SecretPad</strong></div>
      <div class="badges">
        <span id="netBadge" class="badge">Online</span>
        <button id="syncBadge" class="badge" title="Click to sync now">Synced</button>
      </div>
      <div class="actions">
        <button id="themeBtn" title="Dark or light mode">Theme</button>
        <button id="logoutBtn">Log out</button>
        <button id="wipeBtn" title="Delete this account's local copy from this device">Remove from device</button>
      </div>
    </header>
    <p id="notice" class="notice" hidden></p>
    <main>
      <aside>
        <button id="newBtn" class="primary">+ New Note</button>
        <input id="search" type="search" placeholder="Search title or content" aria-label="Search notes">
        <ul id="noteList"></ul>
        <p id="emptyList" class="muted">No notes yet.</p>
      </aside>
      <article>
        <p id="placeholder" class="muted">Choose a note, or create a new one.</p>
        <div id="editor" hidden>
          <div class="toolbar">
            <button id="backBtn">&larr; Notes</button>
            <span id="saveState" class="muted small"></span>
            <button id="saveBtn" class="primary">Save</button>
            <button id="deleteBtn" class="danger">Delete</button>
          </div>
          <input id="title" placeholder="Title" maxlength="200" aria-label="Note title">
          <p id="times" class="muted small"></p>
          <textarea id="body" placeholder="Start writing..." maxlength="100000" aria-label="Note text"></textarea>
        </div>
      </article>
    </main>
  </section>
  <script src="/app.js" defer></script>
</body>
</html>
'''

# =====================================================================
# PART 3 - STYLES
# =====================================================================
APP_CSS = r'''
:root { --bg:#f5f6fb; --panel:#fff; --text:#1c1e2b; --muted:#666b80; --line:#dfe1ec;
        --accent:#4f46e5; --danger:#c62828; --ok:#1b7f3b; --warn:#9a5b00; }
:root[data-theme="dark"] { --bg:#12131a; --panel:#1b1d27; --text:#e8e9f1; --muted:#9a9fb5;
        --line:#30333f; --accent:#7c74ff; --danger:#ff7070; --ok:#5fd583; --warn:#ffbf5c; }
* { box-sizing:border-box; }
[hidden] { display:none !important; }
html, body { margin:0; height:100%; }
body { font:16px/1.5 system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
       background:var(--bg); color:var(--text); }
button, input, textarea { font:inherit; color:inherit; }
button { background:var(--panel); border:1px solid var(--line); border-radius:8px;
         padding:7px 12px; cursor:pointer; }
button:disabled { opacity:.6; cursor:wait; }
button.primary { background:var(--accent); border-color:var(--accent); color:#fff; }
button.danger { color:var(--danger); }
input, textarea { width:100%; background:var(--panel); border:1px solid var(--line);
                  border-radius:8px; padding:9px 11px; }
.muted { color:var(--muted); } .small { font-size:13px; }
.error { color:var(--danger); min-height:1.5em; margin:0; }
.warn { color:var(--warn); font-size:14px; margin:0; }
#auth { min-height:100%; display:flex; align-items:center; justify-content:center; padding:16px; }
.card { width:100%; max-width:380px; background:var(--panel); border:1px solid var(--line);
        border-radius:16px; padding:24px; display:flex; flex-direction:column; gap:12px; text-align:center; }
.card img { align-self:center; } .card h1, .card p { margin:0; }
.card label { text-align:left; font-size:14px; }
.tabs { display:flex; gap:6px; } .tab { flex:1; }
.tab.active { border-color:var(--accent); color:var(--accent); font-weight:600; }
#app { height:100vh; height:100dvh; display:flex; flex-direction:column; }
header { display:flex; flex-wrap:wrap; gap:8px; align-items:center; justify-content:space-between;
         padding:8px 12px; background:var(--panel); border-bottom:1px solid var(--line); }
.brand, .badges, .actions { display:flex; align-items:center; gap:8px; }
.badge { font-size:13px; border:1px solid var(--line); border-radius:99px; padding:2px 10px; }
.badge.ok { color:var(--ok); } .badge.warn-b { color:var(--warn); } .badge.bad { color:var(--danger); }
.notice { margin:0; padding:8px 12px; background:var(--panel); color:var(--warn);
          border-bottom:1px solid var(--line); font-size:14px; }
main { flex:1; display:flex; min-height:0; }
aside { width:300px; border-right:1px solid var(--line); padding:12px; display:flex;
        flex-direction:column; gap:10px; min-height:0; }
#noteList { list-style:none; margin:0; padding:0; overflow-y:auto; flex:1; }
#noteList button { width:100%; text-align:left; margin-bottom:6px; overflow:hidden; }
#noteList button.selected { border-color:var(--accent); }
#noteList span { display:block; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
article { flex:1; padding:12px; display:flex; flex-direction:column; min-width:0; min-height:0; }
#editor { flex:1; display:flex; flex-direction:column; gap:8px; min-height:0; }
.toolbar { display:flex; gap:8px; align-items:center; }
#saveState { flex:1; text-align:right; }
#title { font-size:20px; font-weight:600; } #times { margin:0; }
#body { flex:1; resize:none; }
#backBtn { display:none; }
@media (max-width:700px) {
  aside { width:100%; border-right:0; }
  article { display:none; }
  body.editing aside { display:none; }
  body.editing article { display:flex; }
  #backBtn { display:inline-block; }
  .actions button { font-size:13px; padding:5px 8px; }
}
'''

# =====================================================================
# PART 4 - BROWSER PROGRAM
# =====================================================================
APP_JS = r'''
"use strict";

const ITERATIONS = 600000;
const enc = new TextEncoder();
const dec = new TextDecoder();
const $ = (id) => document.getElementById(id);

let session = null;        // {user, key, authKey, csrf} - kept in memory only
let current = null;        // the open note: {id, ver, created}
let typed = false;         // true when the editor has unsaved text
let mode = "login";
let saveTimer = null, syncTimer = null;
let saveChain = Promise.resolve();
let syncing = false, syncAgain = false;
let listRun = 0;
const plainCache = new Map();   // decrypted notes, memory only

/* ---------- small helpers ---------- */
function toB64(bytes) {
  const a = new Uint8Array(bytes);
  let s = "";
  for (let i = 0; i < a.length; i += 32768) s += String.fromCharCode.apply(null, a.subarray(i, i + 32768));
  return btoa(s);
}
const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));
const randomId = () => Array.from(randomBytes(16), (b) => b.toString(16).padStart(2, "0")).join("");

/* ---------- encryption (Web Crypto API) ---------- */
// master password --PBKDF2--> master bits --HKDF--> (1) login key  (2) key that locks the vault key
async function deriveKeys(password, salt, iterations) {
  const material = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const master = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: fromB64(salt), iterations }, material, 256);
  const hk = await crypto.subtle.importKey("raw", master, "HKDF", false, ["deriveBits", "deriveKey"]);
  const params = (label) => ({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode(label) });
  const authKey = toB64(await crypto.subtle.deriveBits(params("secretpad-auth"), hk, 256));
  const kek = await crypto.subtle.deriveKey(params("secretpad-vault"), hk,
    { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  return { authKey, kek };
}
// AES-256-GCM with a fresh random 12-byte IV every time. "label" ties the data to its owner.
async function seal(key, bytes, label) {
  const iv = randomBytes(12);
  const data = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(label) }, key, bytes);
  return { iv: toB64(iv), data: toB64(data) };
}
async function unseal(key, iv, data, label) {
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromB64(iv), additionalData: enc.encode(label) }, key, fromB64(data)));
}
const importVault = (raw) => crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
const sealNote = (key, id, note) => seal(key, enc.encode(JSON.stringify(note)), "note:" + id);
const openNote = async (key, rec) => JSON.parse(dec.decode(await unseal(key, rec.iv, rec.data, "note:" + rec.id)));

// Returns the vault key (raw bytes) if the password is right for this account record, else null.
async function tryUnlock(record, password) {
  const k = await deriveKeys(password, record.salt, record.iterations);
  try {
    const raw = await unseal(k.kek, record.wrappedIv, record.wrappedKey, "vault:" + record.username);
    return { raw, authKey: k.authKey };
  } catch (e) { return null; }
}

/* ---------- IndexedDB (encrypted notes on this device) ---------- */
let dbPromise = null;
function openDb() {
  if (!dbPromise) dbPromise = new Promise((resolve, reject) => {
    const r = indexedDB.open("secretpad", 1);
    r.onupgradeneeded = () => {
      r.result.createObjectStore("users", { keyPath: "username" });
      r.result.createObjectStore("notes", { keyPath: ["user", "id"] }).createIndex("user", "user");
    };
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
  return dbPromise;
}
const wait = (r) => new Promise((ok, no) => { r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
// Run several database steps as ONE all-or-nothing transaction.
// Inside "work" only await database requests (never encryption or network).
async function tx(mode_, work) {
  const db = await openDb();
  const t = db.transaction(["users", "notes"], mode_);
  const done = new Promise((ok, no) => {
    t.oncomplete = ok;
    t.onabort = t.onerror = () => no(t.error || new Error("Could not write to device storage"));
  });
  const result = await work(t.objectStore("users"), t.objectStore("notes"));
  await done;
  return result;
}
const getUser = (name) => tx("readonly", (u) => wait(u.get(name)));
const putUser = (rec) => tx("readwrite", (u) => wait(u.put(rec)));
const getNote = (user, id) => tx("readonly", (u, n) => wait(n.get([user, id])));
const allNotes = (user) => tx("readonly", (u, n) => wait(n.index("user").getAll(user)));

/* ---------- talking to the server ---------- */
class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
async function api(path, { method = "GET", body, csrf, timeout = 75000 } = {}) {
  const headers = { "X-SecretPad": "1" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (csrf) headers["X-CSRF-Token"] = csrf;
  const res = await fetch(path, {
    method, headers, credentials: "same-origin", cache: "no-store",
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(timeout),
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(res.status, json.error || "Server error " + res.status);
  return json;
}
async function connect(s) {
  const me = await api("/api/auth/me");
  if (me.authenticated && me.username === s.user) { s.csrf = me.csrf; return; }
  const r = await api("/api/auth/login", { method: "POST", body: { username: s.user, auth_key: s.authKey } });
  s.csrf = r.csrf;
}

/* ---------- login, registration, logout ---------- */
function setMode(m) {
  mode = m;
  $("tabLogin").classList.toggle("active", m === "login");
  $("tabRegister").classList.toggle("active", m === "register");
  $("confirmRow").hidden = $("warning").hidden = m !== "register";
  $("authSubmit").textContent = m === "login" ? "Log in" : "Create account";
  $("password").autocomplete = m === "login" ? "current-password" : "new-password";
  $("authError").textContent = "";
}

async function register(username, password) {
  if (password.length < 10) throw new Error("Use a master password of at least 10 characters.");
  if (password !== $("confirm").value) throw new Error("The two passwords do not match.");
  const local = await getUser(username);
  let record, raw, keys;
  if (local) {
    // This device already has notes for this name (for example the server database was reset).
    const open = await tryUnlock(local, password);
    if (!open) throw new Error("This device holds notes for this username under a different password.");
    record = local; raw = open.raw; keys = { authKey: open.authKey };
  } else {
    const salt = toB64(randomBytes(16));
    keys = await deriveKeys(password, salt, ITERATIONS);
    raw = randomBytes(32);                      // the key that actually encrypts notes
    const wrapped = await seal(keys.kek, raw, "vault:" + username);
    record = { username, salt, iterations: ITERATIONS, wrappedKey: wrapped.data, wrappedIv: wrapped.iv };
  }
  const r = await api("/api/auth/register", { method: "POST", body: {
    username, auth_key: keys.authKey, salt: record.salt, iterations: record.iterations,
    wrapped_key: record.wrappedKey, wrapped_iv: record.wrappedIv } });
  await putUser({ ...record, cursor: 0, dbId: r.db_id });
  if (local) await requeueAll(username);
  await enterApp({ user: username, key: await importVault(raw), authKey: keys.authKey, csrf: r.csrf });
}

async function login(username, password) {
  const local = await getUser(username);
  const open = local ? await tryUnlock(local, password) : null;
  const openLocal = async (notice) => {
    await enterApp({ user: username, key: await importVault(open.raw), authKey: open.authKey, csrf: null });
    if (notice) showNotice(notice);
  };
  if (open) {
    // Unlock straight away unless the server says the account keys have changed.
    let remote = null;
    if (navigator.onLine) {
      try { remote = await api("/api/auth/params", { method: "POST", body: { username }, timeout: 4000 }); }
      catch (e) { /* offline or server asleep: use the local copy */ }
    }
    if (!remote || remote.salt === local.salt) return openLocal();
  }
  let r, keys;
  try {
    const p = await api("/api/auth/params", { method: "POST", body: { username } });
    keys = await deriveKeys(password, p.salt, p.iterations);
    r = await api("/api/auth/login", { method: "POST", body: { username, auth_key: keys.authKey } });
  } catch (e) {
    if (open) return openLocal(e.status === 401
      ? "The server does not recognise this account. If the server data was reset: log out, then use Create account with the same password to restore your notes."
      : "");
    if (e instanceof ApiError) throw e;
    if (local) throw new Error("Wrong password for the notes saved on this device.");
    throw new Error("Cannot reach the server. The first login on a device needs internet.");
  }
  const raw = await unseal(keys.kek, r.wrapped_iv, r.wrapped_key, "vault:" + username);
  const key = await importVault(raw);
  if (local && local.wrappedKey !== r.wrapped_key) await adoptServerKey(local, password, raw, key);
  const sameKeys = local && local.wrappedKey === r.wrapped_key;
  await putUser({ username, salt: r.salt, iterations: r.iterations, wrappedKey: r.wrapped_key,
                  wrappedIv: r.wrapped_iv, cursor: sameKeys ? local.cursor : 0,
                  dbId: sameKeys ? local.dbId : r.db_id });
  await enterApp({ user: username, key, authKey: keys.authKey, csrf: r.csrf });
}

// The account was re-created on the server: re-encrypt this device's notes with the new key.
async function adoptServerKey(local, password, newRaw, newKey) {
  const old = await tryUnlock(local, password);
  const notes = await allNotes(local.username);
  if (!old) {
    if (notes.some((n) => n.dirty)) throw new Error(
      "This device has unsynced notes locked with an older password, so they were left untouched.");
    await tx("readwrite", async (u, n) => { for (const x of notes) await wait(n.delete([x.user, x.id])); });
    return;
  }
  if (toB64(old.raw) === toB64(newRaw)) return;
  const oldKey = await importVault(old.raw);
  const converted = [];
  for (const rec of notes) {
    if (rec.deleted) continue;
    const sealed = await sealNote(newKey, rec.id, await openNote(oldKey, rec));
    converted.push({ ...rec, ...sealed, ver: randomId(), rev: 0, dirty: true, sent: [] });
  }
  await tx("readwrite", async (u, n) => { for (const x of converted) await wait(n.put(x)); });
}

// Mark every local note "not yet uploaded".
function requeueAll(user) {
  return tx("readwrite", async (u, n) => {
    for (const x of await wait(n.index("user").getAll(user))) await wait(n.put({ ...x, rev: 0, dirty: true }));
  });
}

async function enterApp(s) {
  session = s;
  storage("sp_logout_pending", null);
  $("authForm").reset();
  $("auth").hidden = true;
  $("app").hidden = false;
  showNotice("");
  closeEditor();
  if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
  await refreshList();
  syncNow();
}

function lockApp() {
  clearTimeout(saveTimer); clearTimeout(syncTimer);
  session = null;
  closeEditor();
  plainCache.clear();
  $("noteList").textContent = "";
  $("search").value = "";
  $("app").hidden = true;
  $("auth").hidden = false;
  setMode("login");
}

async function serverLogout() {
  try {
    const me = await api("/api/auth/me", { timeout: 8000 });
    if (session) return;                          // signed in again meanwhile: keep that login
    if (me.authenticated) await api("/api/auth/logout", { method: "POST", body: {}, csrf: me.csrf, timeout: 8000 });
    storage("sp_logout_pending", null);
  } catch (e) {
    storage("sp_logout_pending", "1");          // finish logging out when internet returns
  }
}

async function logout(wipe) {
  const s = session;
  await save();
  if (navigator.onLine) await Promise.race([syncNow(), new Promise((r) => setTimeout(r, 8000))]);
  if (wipe) {
    const pending = (await allNotes(s.user)).filter((n) => n.dirty).length;
    const message = pending
      ? pending + " change(s) have NOT reached the server and will be lost. Remove anyway?"
      : "Remove this account's notes from this device? They stay on the server.";
    if (!confirm(message)) return;
  }
  lockApp();
  if (wipe) await tx("readwrite", async (u, n) => {
    for (const x of await wait(n.index("user").getAll(s.user))) await wait(n.delete([x.user, x.id]));
    await wait(u.delete(s.user));
  });
  await serverLogout();
}

/* ---------- note list and editor ---------- */
function showNotice(text) { $("notice").textContent = text; $("notice").hidden = !text; }
const when = (ms) => new Date(ms).toLocaleString();

async function plain(s, rec) {
  const cacheKey = rec.id + ":" + rec.ver + ":" + rec.iv;
  if (!plainCache.has(cacheKey)) plainCache.set(cacheKey, await openNote(s.key, rec));
  return plainCache.get(cacheKey);
}

async function refreshList() {
  const s = session, run = ++listRun;
  if (!s) return;
  const items = [];
  for (const rec of await allNotes(s.user)) {
    if (rec.deleted) continue;
    try { items.push({ rec, note: await plain(s, rec) }); }
    catch (e) { showNotice("One note could not be decrypted and is hidden."); }
  }
  if (run !== listRun || s !== session) return;
  const q = $("search").value.trim().toLowerCase();
  const shown = items
    .filter((i) => !q || (i.note.title + "\n" + i.note.body).toLowerCase().includes(q))
    .sort((a, b) => b.note.updated - a.note.updated);
  const list = $("noteList");
  list.textContent = "";
  for (const { rec, note } of shown) {
    const li = document.createElement("li");
    const button = document.createElement("button");
    if (current && current.id === rec.id) button.className = "selected";
    const title = document.createElement("span");
    title.textContent = note.title || "Untitled";
    const info = document.createElement("span");
    info.className = "muted small";
    info.textContent = when(note.updated) + (rec.dirty ? " - waiting to sync" : "");
    button.append(title, info);
    button.addEventListener("click", () => openInEditor(rec.id));
    li.append(button);
    list.append(li);
  }
  $("emptyList").hidden = shown.length > 0;
  $("emptyList").textContent = q ? "No matching notes." : "No notes yet.";
}

function fillEditor(rec, note) {
  current = { id: rec.id, ver: rec.ver, created: note.created };
  typed = false;
  $("title").value = note.title;
  $("body").value = note.body;
  $("times").textContent = "Created " + when(note.created) + " - Updated " + when(note.updated);
  $("saveState").textContent = "Saved on device";
  $("editor").hidden = false;
  $("placeholder").hidden = true;
  document.body.classList.add("editing");
}

function closeEditor() {
  current = null; typed = false;
  $("title").value = $("body").value = "";
  $("editor").hidden = true;
  $("placeholder").hidden = false;
  document.body.classList.remove("editing");
}

async function openInEditor(id) {
  await save();
  const s = session;
  if (!s) return;
  const rec = await getNote(s.user, id);
  if (!rec || rec.deleted) return refreshList();
  fillEditor(rec, await plain(s, rec));
  refreshList();
}

async function newNote() {
  await save();
  const now = Date.now();
  $("search").value = "";
  fillEditor({ id: randomId(), ver: null }, { title: "", body: "", created: now, updated: now });
  typed = true;
  await save();
  $("title").focus();
}

function onTyping() {
  typed = true;
  $("saveState").textContent = "Saving...";
  clearTimeout(saveTimer);
  saveTimer = setTimeout(save, 500);
}

// Encrypt the editor content and store it in IndexedDB (works with or without internet).
function save() {
  clearTimeout(saveTimer);
  saveChain = saveChain.then(doSave).catch((e) => {
    typed = true;
    $("saveState").textContent = "NOT saved";
    showNotice("Could not save: " + e.message);
  });
  return saveChain;
}
async function doSave() {
  const s = session, open = current;
  if (!s || !open || !typed) return;
  const note = { title: $("title").value, body: $("body").value, created: open.created, updated: Date.now() };
  typed = false;
  const ver = randomId(), copyId = randomId();
  const copy = { ...note, title: (note.title || "Untitled") + " (conflicted copy)" };
  const sealed = await sealNote(s.key, open.id, note);
  const sealedCopy = await sealNote(s.key, copyId, copy);
  const wroteCopy = await tx("readwrite", async (u, n) => {
    const old = await wait(n.get([s.user, open.id]));
    // Did sync (or another tab) change this note after we opened it? Then keep BOTH versions.
    const clash = open.ver !== null && (!old || old.deleted || old.ver !== open.ver);
    await wait(n.put({ user: s.user, id: clash ? copyId : open.id, ver, deleted: false, dirty: true,
                       rev: clash || !old ? 0 : old.rev, sent: clash || !old ? [] : old.sent,
                       ...(clash ? sealedCopy : sealed) }));
    return clash;
  });
  if (wroteCopy) {
    open.id = copyId;
    if (current === open) $("title").value = copy.title;
    showNotice("This note changed somewhere else, so your text was saved as a separate copy.");
  }
  open.ver = ver;
  if (current === open && !typed) {
    $("saveState").textContent = "Saved on device";
    $("times").textContent = "Created " + when(note.created) + " - Updated " + when(note.updated);
  }
  await refreshList();
  scheduleSync(1500);
}

async function deleteNote() {
  if (!current || !confirm("Delete this note on all your devices?")) return;
  await save();
  const s = session, id = current.id;
  await tx("readwrite", async (u, n) => {
    const rec = await wait(n.get([s.user, id]));
    if (!rec) return;
    if (!rec.rev && !rec.sent.length) return wait(n.delete([s.user, id]));   // server never saw it
    // Keep a "tombstone" so the deletion reaches the server and your other devices.
    return wait(n.put({ ...rec, ver: randomId(), deleted: true, dirty: true, iv: "", data: "" }));
  });
  closeEditor();
  await refreshList();
  scheduleSync(100);
}

/* ---------- synchronisation ---------- */
function setStatus(text, kind, pending) {
  const b = $("syncBadge");
  b.textContent = text + (pending ? " (" + pending + " pending)" : "");
  b.className = "badge " + kind;
}
function showNetwork() {
  $("netBadge").textContent = navigator.onLine ? "Online" : "Offline";
  $("netBadge").className = "badge " + (navigator.onLine ? "ok" : "warn-b");
}
function scheduleSync(ms) {
  clearTimeout(syncTimer);
  syncTimer = setTimeout(syncNow, ms);
}
const pendingCount = async (user) => (await allNotes(user)).filter((n) => n.dirty).length;

function syncNow() {
  if (!session) return Promise.resolve();
  if (syncing) { syncAgain = true; return syncing; }
  const s = session;
  const job = () => runSync(s);
  syncing = (navigator.locks ? navigator.locks.request("secretpad-sync", job) : job())
    .finally(() => {
      syncing = false;
      if (syncAgain) { syncAgain = false; scheduleSync(100); }
    });
  return syncing;
}

async function runSync(s) {
  try {
    await save();
    if (!navigator.onLine) return setStatus("Offline", "warn-b", await pendingCount(s.user));
    setStatus("Syncing", "");
    await connect(s);
    const rejected = new Set();
    for (let round = 0; round < 1000 && s === session; round++) {
      const user = await getUser(s.user);
      if (!user) return;
      // 1. choose queued changes to upload
      const changes = [];
      let size = 0;
      for (const rec of await allNotes(s.user)) {
        if (!rec.dirty || rejected.has(rec.id)) continue;
        if (changes.length >= 20 || (changes.length && size + rec.data.length > 1500000)) break;
        const sent = [...rec.sent.filter((v) => v !== rec.ver), rec.ver].slice(-20);
        // remember what we are about to send, in case the reply gets lost
        const still = await tx("readwrite", async (u, n) => {
          const now = await wait(n.get([s.user, rec.id]));
          if (!now || now.ver !== rec.ver) return false;
          await wait(n.put({ ...now, sent }));
          return true;
        });
        if (!still) continue;
        size += rec.data.length;
        changes.push({ id: rec.id, change_id: rec.ver, sent_ids: sent, base_rev: rec.rev,
                       deleted: rec.deleted, iv: rec.iv, data: rec.data });
      }
      // 2. send them and receive what other devices changed
      const r = await api("/api/sync", { method: "POST", csrf: s.csrf,
        body: { username: s.user, since: user.cursor, changes } });
      if (r.db_id !== user.dbId) {          // server database is new: upload everything again
        await putUser({ ...user, dbId: r.db_id, cursor: 0 });
        await requeueAll(s.user);
        continue;
      }
      for (const result of r.results) {
        const change = changes.find((c) => c.id === result.id);
        if (result.status === "ok") await acknowledge(s, change, result.rev);
        else if (result.status === "conflict") await resolveConflict(s, result.server);
        else { rejected.add(result.id); showNotice(result.error || "The server refused a change."); }
      }
      for (const remote of r.notes) await applyRemote(s, remote);
      await putUser({ ...user, cursor: r.cursor });
      if (!r.has_more && !(await allNotes(s.user)).some((n) => n.dirty && !rejected.has(n.id))) break;
    }
    if (s !== session) return;
    await refreshOpenNote(s);
    await refreshList();
    const pending = await pendingCount(s.user);
    setStatus(rejected.size ? "Sync failed" : "Synced", rejected.size ? "bad" : "ok", pending);
  } catch (e) {
    if (s !== session) return;
    const offline = !navigator.onLine || e instanceof TypeError;
    setStatus(offline ? "Offline" : "Sync failed", offline ? "warn-b" : "bad", await pendingCount(s.user));
    if (e.status === 401) showNotice("The server did not accept this login. Log out and sign in again while online. Your notes are still on this device.");
    else if (!offline) console.warn("Sync failed:", e.message);
    await refreshList();
  }
}

function acknowledge(s, change, rev) {
  return tx("readwrite", async (u, n) => {
    const rec = await wait(n.get([s.user, change.id]));
    if (!rec) return;
    const unchanged = rec.ver === change.change_id;      // edited again during upload?
    await wait(n.put({ ...rec, rev, dirty: !unchanged, sent: unchanged ? [] : rec.sent }));
  });
}

const fromServer = (s, r) => ({ user: s.user, id: r.id, ver: r.change_id, rev: r.rev, iv: r.iv,
                                data: r.data, deleted: r.deleted, dirty: false, sent: [] });

// A change from another device. Never overwrite something still waiting to be uploaded.
function applyRemote(s, remote) {
  return tx("readwrite", async (u, n) => {
    const rec = await wait(n.get([s.user, remote.id]));
    if (rec && (rec.dirty || rec.rev >= remote.rev)) return;
    await wait(n.put(fromServer(s, remote)));
  });
}

// The same note was changed on two devices. Nothing typed is ever thrown away.
async function resolveConflict(s, server) {
  const mine = await getNote(s.user, server.id);
  if (!mine) return;
  let copy = null;
  if (!mine.deleted) {
    const note = await openNote(s.key, mine);
    note.title = (note.title || "Untitled") + (server.deleted ? " (recovered copy)" : " (conflicted copy)");
    const id = randomId();
    copy = { user: s.user, id, ver: randomId(), rev: 0, deleted: false, dirty: true, sent: [],
             ...(await sealNote(s.key, id, note)) };
  }
  const done = await tx("readwrite", async (u, n) => {
    const now = await wait(n.get([s.user, server.id]));
    if (!now || now.ver !== mine.ver) return false;       // edited meanwhile: retry next round
    if (copy) await wait(n.put(copy));
    await wait(n.put(fromServer(s, server)));
    return true;
  });
  if (!done) return;
  if (copy) {
    showNotice(server.deleted
      ? "A note you edited was deleted elsewhere. Your version was kept as a recovered copy."
      : "A note was edited on two devices. Both versions were kept.");
    if (current && current.id === server.id && current.ver === mine.ver) {
      current.id = copy.id; current.ver = copy.ver;
      if (!typed) fillEditor(copy, await plain(s, copy));
    }
  } else if (!server.deleted) {
    showNotice("A note you deleted had been edited on another device, so it was kept.");
  }
}

// Update the editor if the open note changed because of sync.
async function refreshOpenNote(s) {
  const open = current;
  if (!open || typed) return;
  const rec = await getNote(s.user, open.id);
  if (current !== open || typed) return;
  if (!rec || rec.deleted) {
    closeEditor();
    showNotice("The open note was deleted on another device.");
  } else if (rec.ver !== open.ver) {
    const note = await plain(s, rec);
    if (current === open && !typed) fillEditor(rec, note);
  }
}

/* ---------- start-up ---------- */
function storage(key, value) {
  try {
    if (value === undefined) return localStorage.getItem(key);
    if (value === null) localStorage.removeItem(key); else localStorage.setItem(key, value);
  } catch (e) { return null; }
}
function applyTheme(theme) { document.documentElement.dataset.theme = theme; }

function start() {
  applyTheme(storage("sp_theme") || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
  if (!window.isSecureContext || !window.crypto.subtle) {
    $("authError").textContent = "SecretPad needs HTTPS (or http://localhost) to encrypt notes.";
    $("authSubmit").disabled = true;
    return;
  }
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});

  $("tabLogin").addEventListener("click", () => setMode("login"));
  $("tabRegister").addEventListener("click", () => setMode("register"));
  $("authForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const username = $("username").value.trim().toLowerCase();
    const password = $("password").value;
    $("authError").textContent = "";
    if (!/^[a-z0-9_.-]{3,32}$/.test(username)) {
      $("authError").textContent = "Username: 3-32 letters, numbers, dot, dash or underscore.";
      return;
    }
    $("authSubmit").disabled = true;
    $("authSubmit").textContent = "Please wait...";
    try {
      await (mode === "register" ? register : login)(username, password);
    } catch (e) {
      $("authError").textContent = e instanceof TypeError || e.name === "TimeoutError"
        ? "Cannot reach the server. Check your internet and try again." : e.message;
    } finally {
      $("authSubmit").disabled = false;
      $("authSubmit").textContent = mode === "login" ? "Log in" : "Create account";
    }
  });

  $("newBtn").addEventListener("click", newNote);
  $("saveBtn").addEventListener("click", async () => { typed = true; await save(); syncNow(); });
  $("deleteBtn").addEventListener("click", deleteNote);
  $("backBtn").addEventListener("click", async () => { await save(); closeEditor(); refreshList(); });
  $("title").addEventListener("input", onTyping);
  $("body").addEventListener("input", onTyping);
  $("search").addEventListener("input", refreshList);
  $("syncBadge").addEventListener("click", syncNow);
  $("logoutBtn").addEventListener("click", () => logout(false));
  $("wipeBtn").addEventListener("click", () => logout(true));
  $("themeBtn").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    applyTheme(next);
    storage("sp_theme", next);
  });

  window.addEventListener("online", () => {
    showNetwork();
    if (session) syncNow(); else if (storage("sp_logout_pending")) serverLogout();
  });
  window.addEventListener("offline", () => { showNetwork(); syncNow(); });
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") save(); else syncNow();
  });
  window.addEventListener("beforeunload", (event) => {
    if (typed) { save(); event.preventDefault(); event.returnValue = ""; }
  });
  setInterval(() => { if (document.visibilityState === "visible") syncNow(); }, 30000);

  showNetwork();
  if (storage("sp_logout_pending") && navigator.onLine) serverLogout();
}
start();
'''

# =====================================================================
# PART 5 - SERVICE WORKER, MANIFEST AND ICONS
# =====================================================================
SERVICE_WORKER = r'''
"use strict";
const CACHE = "secretpad-__VERSION__";
const FILES = ["/", "/app.js", "/app.css", "/manifest.webmanifest", "/icon.svg", "/icon-192.png", "/icon-512.png"];

// Download the whole app once, so it can open with no internet.
self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE)
    .then((c) => c.addAll(FILES.map((url) => new Request(url, { cache: "reload" }))))
    .then(() => self.skipWaiting()));
});
// Remove files from older versions.
self.addEventListener("activate", (event) => {
  event.waitUntil(caches.keys()
    .then((keys) => Promise.all(keys.filter((k) => k.startsWith("secretpad-") && k !== CACHE)
      .map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});
// Serve app files from the cache first. API calls are never cached.
self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== "GET" || url.origin !== location.origin ||
      url.pathname.startsWith("/api/") || url.pathname === "/healthz") return;
  const key = event.request.mode === "navigate" ? "/" : url.pathname;
  event.respondWith(caches.open(CACHE)
    .then((c) => c.match(key))
    .then((hit) => hit || fetch(event.request)));
});
'''

MANIFEST = json.dumps({
    "name": "SecretPad",
    "short_name": "SecretPad",
    "description": "Private encrypted offline notepad",
    "id": "/",
    "start_url": "/",
    "scope": "/",
    "display": "standalone",
    "background_color": "#12131a",
    "theme_color": "#4f46e5",
    "icons": [
        {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"},
        {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"},
    ],
})

ICON_SVG = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">'
            '<rect width="100" height="100" rx="22" fill="#4f46e5"/>'
            '<path d="M35 48V37a15 15 0 0 1 30 0v11" fill="none" stroke="#fff" stroke-width="8"/>'
            '<rect x="26" y="46" width="48" height="34" rx="6" fill="#fff"/>'
            '<circle cx="50" cy="63" r="6" fill="#4f46e5"/></svg>')


def make_png(size):
    """Draw the lock icon as a PNG using only Python's standard library."""
    rows = bytearray()
    for py in range(size):
        rows.append(0)                                   # PNG "no filter" byte
        y = (py + 0.5) * 100 / size
        for px in range(size):
            x = (px + 0.5) * 100 / size
            d = ((x - 50) ** 2 + (y - 38) ** 2) ** 0.5
            shackle = (y <= 38 and 11 <= d <= 19) or (38 < y <= 48 and 11 <= abs(x - 50) <= 19)
            body = 26 <= x <= 74 and 46 <= y <= 80
            keyhole = (x - 50) ** 2 + (y - 63) ** 2 <= 36
            white = (shackle or body) and not keyhole
            rows += b"\xff\xff\xff" if white else b"\x4f\x46\xe5"

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    header = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
            + chunk(b"IDAT", zlib.compress(bytes(rows), 9)) + chunk(b"IEND", b""))


ASSETS = {
    "/": ("text/html; charset=utf-8", INDEX_HTML.encode()),
    "/app.css": ("text/css; charset=utf-8", APP_CSS.encode()),
    "/app.js": ("text/javascript; charset=utf-8", APP_JS.encode()),
    "/manifest.webmanifest": ("application/manifest+json", MANIFEST.encode()),
    "/icon.svg": ("image/svg+xml", ICON_SVG.encode()),
    "/icon-192.png": ("image/png", make_png(192)),
    "/icon-512.png": ("image/png", make_png(512)),
}
# A new version number whenever any file changes, so devices pick up updates.
VERSION = hashlib.sha256(b"".join(v[1] for v in ASSETS.values()) + SERVICE_WORKER.encode()).hexdigest()[:12]
ASSETS["/sw.js"] = ("text/javascript; charset=utf-8", SERVICE_WORKER.replace("__VERSION__", VERSION).encode())

# =====================================================================
# PART 6 - DATABASE (SQLite)
# =====================================================================
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    auth_hash TEXT NOT NULL,          -- hash of the login key, never the password
    kdf_salt TEXT NOT NULL,
    kdf_iterations INTEGER NOT NULL,
    wrapped_key TEXT NOT NULL,        -- note key, encrypted on the device
    wrapped_iv TEXT NOT NULL,
    sync_seq INTEGER NOT NULL DEFAULT 0,   -- counts every change (sync metadata)
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS notes (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    note_id TEXT NOT NULL,
    iv TEXT NOT NULL,                 -- empty for deleted notes
    data TEXT NOT NULL,               -- encrypted title + text
    deleted INTEGER NOT NULL DEFAULT 0,    -- 1 = tombstone
    rev INTEGER NOT NULL,             -- value of sync_seq at last change
    change_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, note_id)
);
CREATE INDEX IF NOT EXISTS notes_by_rev ON notes (user_id, rev);
"""


def connect_db():
    db = sqlite3.connect(DATABASE_PATH, timeout=15, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


def init_db():
    folder = os.path.dirname(DATABASE_PATH)
    if folder:
        os.makedirs(folder, exist_ok=True)
    db = connect_db()
    db.execute("PRAGMA journal_mode = WAL")
    db.executescript(SCHEMA)
    # A random id for this database. Devices use it to notice if the server lost its data.
    db.execute("INSERT OR IGNORE INTO meta VALUES ('db_id', ?)", (secrets.token_hex(16),))
    db.close()


def get_db():
    if "db" not in g:
        g.db = connect_db()
    return g.db


def db_id():
    return get_db().execute("SELECT value FROM meta WHERE key='db_id'").fetchone()[0]


init_db()

# =====================================================================
# PART 7 - SECURITY HELPERS
# =====================================================================
app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = 3 * 1024 * 1024
if ON_RENDER:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

_hits = {}
_hits_lock = threading.Lock()


def too_many(key, limit, seconds):
    """Simple in-memory rate limiter (use exactly one gunicorn worker)."""
    now = time.monotonic()
    with _hits_lock:
        if len(_hits) > 10_000:
            for old in [k for k, q in _hits.items() if not q or q[-1] < now - 3600]:
                del _hits[old]
        q = _hits.setdefault(key, deque())
        while q and q[0] <= now - seconds:
            q.popleft()
        if len(q) >= limit:
            return True
        q.append(now)
        return False


class Refused(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status, self.message = status, message


@app.errorhandler(Refused)
def handle_refused(error):
    return jsonify(error=error.message), error.status


@app.errorhandler(Exception)
def handle_error(error):
    if isinstance(error, HTTPException):
        return jsonify(error=error.name), error.code
    app.logger.error("Unhandled %s on %s", type(error).__name__, request.path)  # no note data in logs
    return jsonify(error="Internal server error"), 500


@app.teardown_appcontext
def close_db(_error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


@app.before_request
def csrf_guard():
    """Other websites cannot add this custom header to a request without permission."""
    if request.path.startswith("/api/") and request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("Origin")
        if request.headers.get("X-SecretPad") != "1" or (origin and urlsplit(origin).netloc != request.host):
            raise Refused(403, "Request blocked (CSRF protection)")


@app.after_request
def security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
        "object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store" if request.path.startswith("/api/") else "no-cache"
    if PRODUCTION:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


def body_json():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise Refused(400, "Invalid request")
    return data


def text_field(data, name, pattern):
    value = data.get(name)
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise Refused(400, f"Invalid {name}")
    return value


USERNAME = r"[a-z0-9_.-]{3,32}"
B64_32 = r"[A-Za-z0-9+/]{43}="            # 32 bytes
B64_16 = r"[A-Za-z0-9+/]{22}=="           # 16 bytes
B64_12 = r"[A-Za-z0-9+/]{16}"             # 12 bytes
B64_48 = r"[A-Za-z0-9+/]{64}"             # 48 bytes (32-byte key + GCM tag)
NOTE_ID = r"[A-Za-z0-9_-]{16,64}"


def now_ms():
    return int(time.time() * 1000)


def current_session():
    token = request.cookies.get(SESSION_COOKIE, "")
    if not token:
        return None
    return get_db().execute(
        "SELECT s.*, u.username FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token_hash = ? AND s.expires_at > ?",
        (hashlib.sha256(token.encode()).hexdigest(), int(time.time()))).fetchone()


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        session = current_session()
        if session is None:
            raise Refused(401, "Please log in")
        if request.method not in ("GET", "HEAD"):
            sent = request.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(sent.encode(), session["csrf_token"].encode()):
                raise Refused(403, "Invalid CSRF token")
        g.session = session
        return view(*args, **kwargs)
    return wrapper


def start_session(user, status=200):
    db = get_db()
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    db.execute("DELETE FROM sessions WHERE expires_at <= ?", (int(time.time()),))
    db.execute("INSERT INTO sessions VALUES (?, ?, ?, ?)",
               (hashlib.sha256(token.encode()).hexdigest(), user["id"], csrf,
                int(time.time()) + SESSION_SECONDS))
    response = jsonify(username=user["username"], csrf=csrf, db_id=db_id(), salt=user["kdf_salt"],
                       iterations=user["kdf_iterations"], wrapped_key=user["wrapped_key"],
                       wrapped_iv=user["wrapped_iv"])
    response.set_cookie(SESSION_COOKIE, token, max_age=SESSION_SECONDS, httponly=True,
                        secure=PRODUCTION, samesite="Strict", path="/")
    return response, status


# =====================================================================
# PART 8 - ROUTES
# =====================================================================
def serve_asset():
    content_type, content = ASSETS[request.path]
    return Response(content, content_type=content_type)


for _path in ASSETS:
    app.add_url_rule(_path, endpoint="asset:" + _path, view_func=serve_asset)


@app.get("/healthz")
def health():
    get_db().execute("SELECT 1")
    return jsonify(ok=True)


@app.post("/api/auth/params")
def auth_params():
    """The salt is not secret. Unknown names get a stable fake one."""
    if too_many(("params", request.remote_addr), 60, 300):
        raise Refused(429, "Too many requests. Try again in a few minutes.")
    username = text_field(body_json(), "username", USERNAME)
    user = get_db().execute("SELECT kdf_salt, kdf_iterations FROM users WHERE username = ?",
                            (username,)).fetchone()
    if user:
        return jsonify(salt=user["kdf_salt"], iterations=user["kdf_iterations"])
    fake = hmac.new(SECRET_KEY.encode(), username.encode(), hashlib.sha256).digest()[:16]
    return jsonify(salt=base64.b64encode(fake).decode(), iterations=MIN_ITERATIONS)


@app.post("/api/auth/register")
def register():
    if not ALLOW_REGISTRATION:
        raise Refused(403, "Registration is turned off on this server")
    if too_many(("register", request.remote_addr), 10, 3600):
        raise Refused(429, "Too many registrations. Try again later.")
    data = body_json()
    username = text_field(data, "username", USERNAME)
    auth_key = text_field(data, "auth_key", B64_32)
    salt = text_field(data, "salt", B64_16)
    wrapped_key = text_field(data, "wrapped_key", B64_48)
    wrapped_iv = text_field(data, "wrapped_iv", B64_12)
    iterations = data.get("iterations")
    if type(iterations) is not int or not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise Refused(400, "Invalid iterations")
    db = get_db()
    try:
        db.execute("INSERT INTO users (username, auth_hash, kdf_salt, kdf_iterations, wrapped_key, "
                   "wrapped_iv, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                   (username, generate_password_hash(auth_key), salt, iterations, wrapped_key,
                    wrapped_iv, now_ms()))
    except sqlite3.IntegrityError:
        raise Refused(409, "That username is already taken")
    user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    return start_session(user, 201)


_DUMMY_HASH = generate_password_hash(secrets.token_hex(16))


@app.post("/api/auth/login")
def login():
    data = body_json()
    username = text_field(data, "username", USERNAME)
    auth_key = text_field(data, "auth_key", B64_32)
    if (too_many(("login-ip", request.remote_addr), 40, 300)
            or too_many(("login-user", username, request.remote_addr), 10, 900)
            or too_many(("login-name", username), 100, 3600)):
        raise Refused(429, "Too many login attempts. Try again later.")
    user = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    valid = check_password_hash(user["auth_hash"] if user else _DUMMY_HASH, auth_key)
    if not user or not valid:
        raise Refused(401, "Wrong username or password")
    with _hits_lock:                                  # success: forget earlier attempts
        _hits.pop(("login-user", username, request.remote_addr), None)
    return start_session(user)


@app.post("/api/auth/logout")
@login_required
def logout():
    get_db().execute("DELETE FROM sessions WHERE token_hash = ?", (g.session["token_hash"],))
    response = jsonify(ok=True)
    response.delete_cookie(SESSION_COOKIE, path="/", secure=PRODUCTION, httponly=True, samesite="Strict")
    return response


@app.get("/api/auth/me")
def me():
    session = current_session()
    if session is None:
        return jsonify(authenticated=False)
    return jsonify(authenticated=True, username=session["username"], csrf=session["csrf_token"])


# ---------- notes and synchronisation ----------
def note_json(row):
    return {"id": row["note_id"], "iv": row["iv"], "data": row["data"], "deleted": bool(row["deleted"]),
            "rev": row["rev"], "change_id": row["change_id"],
            "created_at": row["created_at"], "updated_at": row["updated_at"]}


def clean_change(item):
    """Check every field of one uploaded change."""
    if not isinstance(item, dict):
        raise Refused(400, "Invalid change")
    deleted, base_rev, sent = item.get("deleted", False), item.get("base_rev"), item.get("sent_ids", [])
    if type(deleted) is not bool or type(base_rev) is not int or not 0 <= base_rev < 2 ** 53:
        raise Refused(400, "Invalid change")
    if not isinstance(sent, list) or len(sent) > 20 or not all(isinstance(x, str) for x in sent):
        raise Refused(400, "Invalid sent_ids")
    change = {"id": text_field(item, "id", NOTE_ID), "change_id": text_field(item, "change_id", NOTE_ID),
              "base_rev": base_rev, "deleted": deleted, "sent_ids": sent, "iv": "", "data": ""}
    if not deleted:
        change["iv"] = text_field(item, "iv", B64_12)
        data = item.get("data")
        if (not isinstance(data, str) or not 24 <= len(data) <= MAX_DATA_CHARS
                or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", data)):
            raise Refused(400, "Invalid or too large note data")
        change["data"] = data
    return change


def apply_change(db, user_id, c):
    """Store one change, unless it would overwrite something the device has not seen.
    Must be called inside a transaction."""
    row = db.execute("SELECT * FROM notes WHERE user_id = ? AND note_id = ?",
                     (user_id, c["id"])).fetchone()
    if row is not None:
        same = (row["iv"], row["data"], bool(row["deleted"])) == (c["iv"], c["data"], c["deleted"])
        if row["change_id"] == c["change_id"] or same or (row["deleted"] and c["deleted"]):
            return {"id": c["id"], "status": "ok", "rev": row["rev"]}        # already applied
        up_to_date = row["rev"] == c["base_rev"] or row["change_id"] in c["sent_ids"]
        # A deleted note can never be brought back under the same id.
        if row["deleted"] or not up_to_date:
            return {"id": c["id"], "status": "conflict", "server": note_json(row)}
    else:
        count = db.execute("SELECT COUNT(*) FROM notes WHERE user_id = ?", (user_id,)).fetchone()[0]
        if count >= MAX_NOTES_PER_USER:
            return {"id": c["id"], "status": "rejected", "error": "Note limit reached"}
    db.execute("UPDATE users SET sync_seq = sync_seq + 1 WHERE id = ?", (user_id,))
    rev = db.execute("SELECT sync_seq FROM users WHERE id = ?", (user_id,)).fetchone()[0]
    stamp = now_ms()
    db.execute(
        "INSERT INTO notes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT (user_id, note_id) DO UPDATE SET iv = excluded.iv, data = excluded.data, "
        "deleted = excluded.deleted, rev = excluded.rev, change_id = excluded.change_id, "
        "updated_at = excluded.updated_at",
        (user_id, c["id"], c["iv"], c["data"], int(c["deleted"]), rev, c["change_id"], stamp, stamp))
    return {"id": c["id"], "status": "ok", "rev": rev}


def apply_changes(changes):
    db = get_db()
    db.execute("BEGIN IMMEDIATE")           # one writer at a time
    try:
        results = [apply_change(db, g.session["user_id"], c) for c in changes]
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise
    return results


def notes_since(since):
    """Changes (including tombstones) after revision `since`, in pages."""
    cursor = get_db().execute(
        "SELECT * FROM notes WHERE user_id = ? AND rev > ? ORDER BY rev LIMIT 101",
        (g.session["user_id"], since))
    notes, size, has_more = [], 0, False
    for row in cursor:
        if len(notes) >= 100 or size > 2_000_000:
            has_more = True
            break
        notes.append(note_json(row))
        size += len(row["data"])
    cursor.close()
    return {"notes": notes, "cursor": notes[-1]["rev"] if notes else since,
            "has_more": has_more, "db_id": db_id()}


def limit_user():
    if too_many(("api", g.session["user_id"]), 600, 60):
        raise Refused(429, "Slow down and try again shortly")


@app.post("/api/sync")
@login_required
def sync():
    limit_user()
    data = body_json()
    if data.get("username") != g.session["username"]:
        raise Refused(401, "A different account is signed in")
    since, changes = data.get("since", 0), data.get("changes", [])
    if type(since) is not int or not 0 <= since < 2 ** 53:
        raise Refused(400, "Invalid since")
    if not isinstance(changes, list) or len(changes) > MAX_CHANGES_PER_SYNC:
        raise Refused(400, "Invalid changes")
    results = apply_changes([clean_change(c) for c in changes])
    return jsonify(results=results, **notes_since(since))


@app.get("/api/notes")
@login_required
def download_notes():
    limit_user()
    since = request.args.get("since", "0")
    if not re.fullmatch(r"[0-9]{1,15}", since):
        raise Refused(400, "Invalid since")
    return jsonify(notes_since(int(since)))


def single_change(item):
    result = apply_changes([clean_change(item)])[0]
    status = {"ok": 200, "conflict": 409, "rejected": 400}[result["status"]]
    return jsonify(result), status


@app.post("/api/notes")
@login_required
def upload_note():
    limit_user()
    return single_change(body_json())


@app.delete("/api/notes/<note_id>")
@login_required
def delete_note(note_id):
    limit_user()
    return single_change({**body_json(), "id": note_id, "deleted": True})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))
ORT", 5000)), debug=False)

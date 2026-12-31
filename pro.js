/**
 * Espace praticien — hôte autonome pour v5-ui.js
 *
 * Le praticien utilise cet appareil : ses clés privées, sa licence et ses
 * badges vivent ici, dans un fichier chiffré par sa phrase secrète.
 * L'application patient ne stocke ni ne manipule aucune clé de praticien.
 */
(function () {
    'use strict';

    const V5 = window.V5Crypto;
    const RECORD_KEY = 'v5_pro_identity_record';
    const LOCKOUT_KEY = 'v5_pro_lockout';
    const ITERATIONS = 210000;
    const MIN_PASS_LEN = 12;
    const LOCKOUT_AFTER = 3;
    const LOCKOUT_MAX_MS = 30000;
    const LOCKOUT_STEP_MS = 2000;

    const state = {
        record: null,     // sel, IV et données chiffrées lus dans localStorage
        key: null,        // clé AES-GCM dérivée de la phrase secrète, en mémoire
        identity: null,
        license: null,
        meta: null,
        unlocked: false
    };

    let uiReady = false;

    const el = {
        gate: document.getElementById('proGate'),
        form: document.getElementById('proForm'),
        pass: document.getElementById('proPass'),
        confirm: document.getElementById('proPassConfirm'),
        confirmGroup: document.getElementById('proConfirmGroup'),
        error: document.getElementById('proError'),
        submit: document.getElementById('proSubmit'),
        message: document.getElementById('proGateMessage'),
        panel: document.getElementById('v5IdentityPanel'),
        lock: document.getElementById('btnProLock')
    };

    /* ------------------------------------------------------------------ */
    /* Stockage chiffré de l'identité                                     */
    /* ------------------------------------------------------------------ */

    function b64u(bytes) {
        let binary = '';
        const view = new Uint8Array(bytes);
        for (let i = 0; i < view.length; i++) binary += String.fromCharCode(view[i]);
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function fromB64u(text) {
        const padded = String(text).replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (String(text).length % 4)) % 4);
        const binary = atob(padded);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
        return bytes;
    }

    async function deriveKey(passphrase, salt, iterations) {
        const base = await crypto.subtle.importKey(
            'raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']
        );
        return crypto.subtle.deriveKey(
            { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
            base,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );
    }

    function readRecord() {
        try {
            const raw = window.localStorage.getItem(RECORD_KEY);
            if (!raw) return null;
            const parsed = JSON.parse(raw);
            if (!parsed || parsed.v !== 1 || typeof parsed.salt !== 'string'
                || typeof parsed.iv !== 'string' || typeof parsed.data !== 'string') return null;
            return parsed;
        } catch (_) {
            return null;
        }
    }

    /** Enregistre l'identité chiffrée. Renvoie false si l'écriture échoue. */
    async function persist() {
        if (!state.key || !state.record) return false;
        try {
            const payload = {
                identity: state.identity,
                license: state.license,
                meta: state.meta
            };
            const iv = crypto.getRandomValues(new Uint8Array(12));
            const cipher = await crypto.subtle.encrypt(
                { name: 'AES-GCM', iv },
                state.key,
                new TextEncoder().encode(JSON.stringify(payload))
            );
            const record = {
                v: 1,
                salt: state.record.salt,
                iterations: state.record.iterations,
                iv: b64u(iv),
                data: b64u(cipher)
            };
            window.localStorage.setItem(RECORD_KEY, JSON.stringify(record));
            state.record = record;
            return true;
        } catch (_) {
            return false;
        }
    }

    /* Frein aux essais de phrase de passe, comme le coffre patient. */
    function getLockout() {
        try {
            const raw = window.localStorage.getItem(LOCKOUT_KEY);
            const parsed = raw ? JSON.parse(raw) : null;
            if (parsed && typeof parsed === 'object') {
                return {
                    attempts: Number.isInteger(parsed.attempts) && parsed.attempts >= 0 ? parsed.attempts : 0,
                    blockedUntil: Number.isFinite(parsed.blockedUntil) ? parsed.blockedUntil : 0
                };
            }
        } catch (_) {}
        return { attempts: 0, blockedUntil: 0 };
    }

    function saveLockout(state) {
        try { window.localStorage.setItem(LOCKOUT_KEY, JSON.stringify(state)); } catch (_) {}
    }

    function recordFailedAttempt() {
        const state = getLockout();
        const attempts = state.attempts + 1;
        const blockedUntil = attempts >= LOCKOUT_AFTER
            ? Date.now() + Math.min(LOCKOUT_MAX_MS, LOCKOUT_STEP_MS * (2 ** (attempts - LOCKOUT_AFTER)))
            : state.blockedUntil;
        saveLockout({ attempts, blockedUntil });
    }

    function resetLockout() {
        try { window.localStorage.removeItem(LOCKOUT_KEY); } catch (_) {}
    }

    function setGateMessage(text, isError) {
        if (!el.message) return;
        if (!text) {
            el.message.classList.add('hidden');
            el.message.textContent = '';
            return;
        }
        el.message.textContent = text;
        el.message.className = isError
            ? 'text-xs mt-2 text-rose-600 dark:text-rose-400'
            : 'text-xs mt-2 text-emerald-700 dark:text-emerald-300';
    }

    function setGateError(text) {
        if (!el.error) return;
        if (!text) {
            el.error.classList.add('hidden');
            el.error.textContent = '';
            return;
        }
        el.error.textContent = text;
        el.error.classList.remove('hidden');
    }

    /** Renvoie 'created', 'ok', 'short' ou 'wrong'. */
    async function unlockWith(passphrase) {
        const existing = readRecord();

        if (!existing) {
            if (passphrase.length < MIN_PASS_LEN) {
                setGateError(`Phrase secrète trop courte (${MIN_PASS_LEN} caractères minimum).`);
                return 'short';
            }
            const salt = crypto.getRandomValues(new Uint8Array(16));
            state.key = await deriveKey(passphrase, salt, ITERATIONS);
            state.record = { v: 1, salt: b64u(salt), iterations: ITERATIONS, iv: '', data: '' };
            state.identity = null;
            state.license = null;
            state.meta = V5.emptyMeta();
            if (!await persist()) {
                setGateError('Enregistrement impossible : le stockage de ce navigateur est indisponible.');
                return 'short';
            }
            resetLockout();
            return 'created';
        }

        state.key = await deriveKey(passphrase, fromB64u(existing.salt), existing.iterations || ITERATIONS);
        try {
            const plain = await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: fromB64u(existing.iv) },
                state.key,
                fromB64u(existing.data)
            );
            const data = JSON.parse(new TextDecoder().decode(plain));
            state.record = existing;
            state.identity = data && data.identity && typeof data.identity === 'object' ? data.identity : null;
            state.license = data && data.license && typeof data.license === 'object' ? data.license : null;
            state.meta = V5.normalizeMeta(data && data.meta);
            resetLockout();
            return 'ok';
        } catch (_) {
            state.key = null;
            setGateError('Phrase secrète incorrecte.');
            return 'wrong';
        }
    }

    function showUnlocked() {
        state.unlocked = true;
        if (el.gate) el.gate.classList.add('hidden');
        if (el.panel) el.panel.classList.remove('hidden');
        if (el.lock) el.lock.classList.remove('hidden');

        advanceClock();
        if (!uiReady) {
            window.V5UI.init(host);
            uiReady = true;
        } else {
            window.V5UI.sync();
            window.V5UI.onUnlocked();
        }
        refreshLicenseStatus();
    }

    function lockPage() {
        state.unlocked = false;
        state.key = null;
        state.identity = null;
        state.license = null;
        state.meta = null;
        if (el.panel) el.panel.classList.add('hidden');
        if (el.lock) el.lock.classList.add('hidden');
        if (el.gate) el.gate.classList.remove('hidden');
        if (el.form) el.form.reset();
        document.querySelectorAll('#v5ExportBox, #v5RestoreBox').forEach(box => box.classList.add('hidden'));
        ['v5ExportPass', 'v5ExportConfirm', 'v5RestorePass'].forEach(id => {
            const input = document.getElementById(id);
            if (input) input.value = '';
        });
        setGateError('');
        setGateMessage('');
    }

    async function refreshLicenseStatus() {
        if (!state.license) {
            state.status = { state: 'none', reason: null, entry: null, daysLeft: null };
        } else {
            try {
                state.status = await V5.licenseStatus({
                    attestation: state.license,
                    meta: state.meta,
                    clinicianPubKey: state.identity ? state.identity.pubKey : null
                });
            } catch (_) {
                state.status = { state: 'invalid', reason: null, entry: null, daysLeft: null };
            }
        }
        if (uiReady && state.unlocked) window.V5UI.sync();
    }

    function advanceClock() {
        if (!state.meta) state.meta = V5.emptyMeta();
        V5.advanceClock(state.meta);
    }

    /* ------------------------------------------------------------------ */
    /* Hôte attendu par v5-ui.js                                          */
    /* ------------------------------------------------------------------ */

    const host = {
        isUnlocked: () => state.unlocked,
        getIdentity: () => state.identity,
        setIdentity: (value) => { state.identity = value; },
        getLicense: () => state.license,
        setLicense: (value) => { state.license = value; },
        getMeta: () => state.meta || V5.emptyMeta(),
        setMeta: (value) => { state.meta = value; },
        getLicenseStatus: () => state.status || {
            state: state.license ? 'invalid' : 'none',
            reason: null,
            entry: null,
            daysLeft: null
        },
        persist,
        getMedications: () => [],
        getPractitioners: () => [],
        refresh: () => { refreshLicenseStatus(); },
        recordDiagnostic: () => {},
        openModal: (modalEl) => {
            if (!modalEl) return;
            modalEl.classList.remove('hidden');
            modalEl.classList.add('flex');
            const first = modalEl.querySelector('button, textarea, input, a[href]');
            if (first) first.focus();
        },
        closeModal: (modalEl) => {
            if (!modalEl) return;
            modalEl.classList.add('hidden');
            modalEl.classList.remove('flex');
        }
    };

    /* ------------------------------------------------------------------ */
    /* Initialisation                                                     */
    /* ------------------------------------------------------------------ */

    const existing = readRecord();
    if (!existing && el.confirmGroup) el.confirmGroup.classList.remove('hidden');
    if (existing && el.submit) el.submit.textContent = 'Déverrouiller';
    if (!existing && el.submit) el.submit.textContent = 'Créer mon espace praticien';

    if (el.form) {
        el.form.onsubmit = async (e) => {
            e.preventDefault();
            setGateError('');
            const passphrase = el.pass ? el.pass.value : '';
            if (!readRecord()) {
                if (el.confirm && el.confirm.value !== passphrase) {
                    setGateError('Les deux phrases secrètes ne correspondent pas.');
                    return;
                }
            }
            if (!passphrase) {
                setGateError('Saisissez votre phrase secrète.');
                return;
            }
            const lockout = getLockout();
            if (Date.now() < lockout.blockedUntil) {
                const waitSecs = Math.ceil((lockout.blockedUntil - Date.now()) / 1000);
                setGateError(`Trop de tentatives. Réessayez dans ${waitSecs} s.`);
                return;
            }
            try {
                const result = await unlockWith(passphrase);
                if (result === 'ok' || result === 'created') {
                    if (el.pass) el.pass.value = '';
                    if (el.confirm) el.confirm.value = '';
                    showUnlocked();
                    return;
                }
                if (result === 'wrong') {
                    recordFailedAttempt();
                    const state = getLockout();
                    if (Date.now() < state.blockedUntil) {
                        const waitSecs = Math.ceil((state.blockedUntil - Date.now()) / 1000);
                        setGateError(`Phrase secrète incorrecte. Trop de tentatives : réessayez dans ${waitSecs} s.`);
                    }
                }
            } catch (_) {
                setGateError('Déverrouillage impossible sur cet appareil.');
            }
        };
    }

    if (el.lock) {
        el.lock.onclick = () => lockPage();
    }
})();

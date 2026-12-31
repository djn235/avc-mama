(() => {
'use strict';

/**
 * Security Engine: Client-Side Web Crypto API Architecture (AES-256-GCM + PBKDF2)
 */
class CryptoEngine {
    static buildVaultAad(version, salt) {
        return new TextEncoder().encode(JSON.stringify({
            version: Number(version) || 2,
            salt: Array.from(salt || [])
        }));
    }

    static async deriveKey(pin, salt) {
        const enc = new TextEncoder();
        const pinBuffer = enc.encode(pin);
        try {
            const baseKey = await window.crypto.subtle.importKey(
                'raw', pinBuffer, { name: 'PBKDF2' }, false, ['deriveKey']
            );
            return await window.crypto.subtle.deriveKey(
                {
                    name: 'PBKDF2',
                    salt: salt,
                    iterations: 600000,
                    hash: 'SHA-256'
                },
                baseKey,
                { name: 'AES-GCM', length: 256 },
                false,
                ['encrypt', 'decrypt']
            );
        } finally {
            pinBuffer.fill(0);
        }
    }

    static arrayBufferToBase64(buffer) {
        let binary = '';
        const bytes = new Uint8Array(buffer);
        for (let i = 0; i < bytes.byteLength; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return window.btoa(binary);
    }

    static base64ToUint8Array(base64) {
        const binary = window.atob(base64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes;
    }

    static async encryptData(dataObj, derivedKey, aadBytes = null) {
        const enc = new TextEncoder();
        const iv = window.crypto.getRandomValues(new Uint8Array(12));
        const encodedData = enc.encode(JSON.stringify(dataObj));
        const algorithm = aadBytes
            ? { name: 'AES-GCM', iv: iv, additionalData: aadBytes }
            : { name: 'AES-GCM', iv: iv };

        const ciphertextBuffer = await window.crypto.subtle.encrypt(
            algorithm,
            derivedKey,
            encodedData
        );

        return {
            iv: CryptoEngine.arrayBufferToBase64(iv),
            ciphertext: CryptoEngine.arrayBufferToBase64(ciphertextBuffer)
        };
    }

    static async decryptData(encryptedBundle, derivedKey, aadBytes = null) {
        if (!encryptedBundle || !encryptedBundle.iv || !encryptedBundle.ciphertext) {
            throw new Error('Données chiffrées invalides.');
        }
        const dec = new TextDecoder();
        const iv = typeof encryptedBundle.iv === 'string'
            ? CryptoEngine.base64ToUint8Array(encryptedBundle.iv)
            : new Uint8Array(encryptedBundle.iv);
        if (iv.byteLength !== 12) {
            throw new Error('Vecteur d’initialisation invalide.');
        }
        const ciphertext = typeof encryptedBundle.ciphertext === 'string'
            ? CryptoEngine.base64ToUint8Array(encryptedBundle.ciphertext)
            : new Uint8Array(encryptedBundle.ciphertext);
        if (ciphertext.byteLength === 0) {
            throw new Error('Données chiffrées vides.');
        }
        const algorithm = aadBytes
            ? { name: 'AES-GCM', iv: iv, additionalData: aadBytes }
            : { name: 'AES-GCM', iv: iv };

        let decryptedBuffer;
        try {
            decryptedBuffer = await window.crypto.subtle.decrypt(
                algorithm,
                derivedKey,
                ciphertext
            );
        } catch (_) {
            throw new Error('Code PIN invalide ou échec de déchiffrement');
        }

        return JSON.parse(dec.decode(decryptedBuffer));
    }
}

/**
 * SoundFX: Native Web Audio Synthesizer (Zero Dependencies, Fully Offline)
 */
class SoundFX {
    static ctx = null;

    static init() {
        if (!this.ctx && (window.AudioContext || window.webkitAudioContext)) {
            const AudioCtx = window.AudioContext || window.webkitAudioContext;
            this.ctx = new AudioCtx();
        }
    }

    static ensureActive() {
        if (!this.ctx) this.init();
        if (this.ctx && this.ctx.state === 'suspended') {
            this.ctx.resume().catch(() => recordDiagnostic('audio_resume_failed'));
        }
    }

    static playTone(freq, type = 'sine', duration = 0.15, delay = 0, gainVal = 0.1) {
        try {
            this.init();
            if (!this.ctx) { recordDiagnostic('audio_playback_failed'); return; }
            if (this.ctx.state === 'suspended') {
                this.ctx.resume().catch(() => recordDiagnostic('audio_resume_failed'));
            }
            const osc = this.ctx.createOscillator();
            const gain = this.ctx.createGain();
            osc.type = type;
            osc.frequency.setValueAtTime(freq, this.ctx.currentTime + delay);
            gain.gain.setValueAtTime(gainVal, this.ctx.currentTime + delay);
            gain.gain.exponentialRampToValueAtTime(0.0001, this.ctx.currentTime + delay + duration);
            osc.connect(gain);
            gain.connect(this.ctx.destination);
            osc.start(this.ctx.currentTime + delay);
            osc.stop(this.ctx.currentTime + delay + duration);
        } catch (_) { recordDiagnostic('audio_playback_failed'); }
    }

    static playTakeSuccess() {
        // Melodic rising harmonic chime: C5 (523Hz) -> E5 (659Hz) -> G5 (784Hz)
        this.playTone(523.25, 'sine', 0.12, 0, 0.12);
        this.playTone(659.25, 'sine', 0.12, 0.08, 0.14);
        this.playTone(783.99, 'sine', 0.22, 0.16, 0.16);
    }

    static playSnooze() {
        // Gentle reminder chime: A4 -> F4
        this.playTone(440, 'triangle', 0.14, 0, 0.1);
        this.playTone(349.23, 'triangle', 0.2, 0.11, 0.1);
    }

    static playAlert() {
        // High alert notification bell
        this.playTone(880, 'sine', 0.15, 0, 0.2);
        this.playTone(880, 'sine', 0.22, 0.18, 0.22);
    }

    static playUndo() {
        // Soft descending tone
        this.playTone(493.88, 'sine', 0.1, 0, 0.08);
        this.playTone(392.00, 'sine', 0.15, 0.08, 0.08);
    }
}

function storageGet(key) {
    try { return window.localStorage.getItem(key); } catch (_) { return null; }
}

function storageSet(key, value) {
    try { window.localStorage.setItem(key, value); return true; } catch (_) { return false; }
}

const DIAGNOSTICS_STORAGE_KEY = 'pilulier_diagnostics';
const DIAGNOSTIC_CODES = new Set([
    'storage_init_failed', 'notification_permission_failed', 'master_pin_change_failed',
    'vault_unlock_failed', 'backup_import_failed', 'vault_persist_failed', 'speech_reminder_failed',
    'offline_support_unavailable', 'audio_playback_failed', 'audio_resume_failed', 'vibration_failed'
]);
let inMemoryDiagnostics = [];

function recordDiagnostic(code) {
    const entry = {
        at: new Date().toISOString(),
        code: DIAGNOSTIC_CODES.has(code) ? code : 'unknown_operational_error',
        appVersion: '1.0.0'
    };
    let entries = inMemoryDiagnostics;
    try {
        const saved = JSON.parse(window.localStorage.getItem(DIAGNOSTICS_STORAGE_KEY) || '[]');
        if (Array.isArray(saved)) entries = saved.filter(item => item && typeof item.at === 'string' && typeof item.code === 'string');
    } catch (_) {}
    inMemoryDiagnostics = [...entries, entry].slice(-100);
    try { window.localStorage.setItem(DIAGNOSTICS_STORAGE_KEY, JSON.stringify(inMemoryDiagnostics)); } catch (_) {}
}

function vibrate(pattern) {
    if (!('vibrate' in navigator)) return;
    try {
        if (navigator.vibrate(pattern) === false) recordDiagnostic('vibration_failed');
    } catch (_) {
        recordDiagnostic('vibration_failed');
    }
}

function exportDiagnostics() {
    let entries = inMemoryDiagnostics;
    try {
        const saved = JSON.parse(window.localStorage.getItem(DIAGNOSTICS_STORAGE_KEY) || '[]');
        if (Array.isArray(saved)) entries = saved;
    } catch (_) {}
    const safeEntries = entries.slice(-100).map(item => ({
        at: typeof item?.at === 'string' && !Number.isNaN(Date.parse(item.at)) ? new Date(item.at).toISOString() : null,
        code: DIAGNOSTIC_CODES.has(item?.code) ? item.code : 'unknown_operational_error',
        appVersion: '1.0.0'
    }));
    const blob = new Blob([JSON.stringify({ exportedAt: new Date().toISOString(), diagnostics: safeEntries }, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `Diagnostics_Pilulier_Maman_${new Date().toISOString().split('T')[0]}.json`;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 60000);
}

const AUTO_LOCK_IDLE_MS = 5 * 60 * 1000;
const MAX_IMPORT_FILE_BYTES = 2 * 1024 * 1024;
const MAX_IMPORT_MEDICATIONS = 200;
const MAX_IMPORT_LOGS = 10000;
const MAX_TIMES_PER_MED = 24;
const MAX_TAPER_PHASES = 24;
const MAX_PERIOD_VALUE = 3650;
const MAX_PRN_DAILY_DOSES = 100;
const MAX_PRN_INTERVAL_HOURS = 168;
const UNLOCK_LOCKOUT_STORAGE_KEY = 'pilulier_unlock_lockout';
const ALLOWED_FREQUENCIES = new Set([
    'daily', 'once_daily', 'multi_daily', 'every_x_days',
    'weekly', 'weekdays', 'every_x_hours', 'monthly',
    'cyclic', 'tapering', 'prn', 'stat'
]);
const ALLOWED_SPECIALTIES = new Set([
    'Autres-Généraliste',
    'Cardiologue',
    'Neurologue',
    'Endocrinologue',
    'Pneumo-Allergo',
    'Gastrologue'
]);
const ALLOWED_BACKUP_KEYS = new Set([
    'app', 'version', 'exportedAt', 'medications', 'logs', 'archivedMedications', 'practitioners', 'patientProfile'
]);

/* Pastilles : formes et couleurs reconnues, choisies par le patient. */
const PILL_COLORS = Object.freeze({
    white: '#f8fafc',
    yellow: '#facc15',
    orange: '#fb923c',
    red: '#ef4444',
    blue: '#3b82f6',
    green: '#22c55e',
    pink: '#f472b6',
    brown: '#a16207',
    purple: '#a855f7'
});
const PILL_SHAPES = Object.freeze(['round', 'oval', 'capsule']);
const PILL_AUTO_ORDER = Object.keys(PILL_COLORS);

const EMPTY_PATIENT_PROFILE = Object.freeze({
    name: '', birthDate: '', bloodGroup: '', allergies: '',
    contactName: '', contactPhone: '', doctor: ''
});
const BLOOD_GROUPS = new Set(['', 'A+', 'A-', 'B+', 'B-', 'AB+', 'AB-', 'O+', 'O-']);

/** Fiche patient : texte libre borné, date valide, groupe sanguin connu. */
function sanitizePatientProfile(raw) {
    const source = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
    const text = (value, max) => typeof value === 'string' && !hasDisallowedControlChars(value)
        ? value.trim().slice(0, max)
        : '';
    return {
        name: text(source.name, 80),
        birthDate: isValidIsoDateStr(source.birthDate) ? (source.birthDate || '') : '',
        bloodGroup: BLOOD_GROUPS.has(source.bloodGroup) ? source.bloodGroup : '',
        allergies: text(source.allergies, 300),
        contactName: text(source.contactName, 80),
        contactPhone: text(source.contactPhone, 40),
        doctor: text(source.doctor, 120)
    };
}
const MAX_ARCHIVED_MEDICATIONS = 100;
const MAX_IMPORT_PRACTITIONERS = 50;
const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function hasDisallowedControlChars(value) {
    return typeof value === 'string' && /[\u0000-\u001F\u007F]/.test(value);
}

function getAuthLockoutState() {
    let attempts = AppState.failedUnlockAttempts || 0;
    let blockedUntil = AppState.unlockBlockedUntil || 0;
    try {
        const raw = storageGet(UNLOCK_LOCKOUT_STORAGE_KEY);
        if (raw) {
            const parsed = JSON.parse(raw);
            if (parsed && typeof parsed === 'object') {
                if (Number.isInteger(parsed.attempts) && parsed.attempts >= 0) {
                    attempts = Math.max(attempts, parsed.attempts);
                }
                if (Number.isFinite(parsed.blockedUntil) && parsed.blockedUntil >= 0) {
                    blockedUntil = Math.max(blockedUntil, parsed.blockedUntil);
                }
            }
        }
    } catch (_) {}
    AppState.failedUnlockAttempts = attempts;
    AppState.unlockBlockedUntil = blockedUntil;
    return { attempts, blockedUntil };
}

function recordFailedAuthAttempt() {
    const state = getAuthLockoutState();
    const attempts = state.attempts + 1;
    let blockedUntil = state.blockedUntil;
    if (attempts >= 3) {
        const backoffMs = Math.min(30000, 2000 * (2 ** (attempts - 3)));
        blockedUntil = Date.now() + backoffMs;
    }
    AppState.failedUnlockAttempts = attempts;
    AppState.unlockBlockedUntil = blockedUntil;
    storageSet(UNLOCK_LOCKOUT_STORAGE_KEY, JSON.stringify({ attempts, blockedUntil }));
}

function resetAuthLockoutState() {
    AppState.failedUnlockAttempts = 0;
    AppState.unlockBlockedUntil = 0;
    try { window.localStorage.removeItem(UNLOCK_LOCKOUT_STORAGE_KEY); } catch (_) {}
}

/**
 * Core Application State
 */
const AppState = {
    currentRole: 'patient', // 'patient' | 'helper' | 'practitioners'
    activeKey: null,
    salt: null,
    storageUnavailable: false,
    isUnlocked: false,
    selectedDate: new Date(),
    notificationsEnabled: storageGet('notifications_enabled') === 'true',
    alertedDoses: new Set(),
    pendingDoseActions: new Set(),
    medications: [],
    logs: [],
    // Entrées verrouillées retirées du circuit de prises, conservées avec leur motif d'archivage.
    archivedMedications: [],
    // Praticiens épinglés (TOFU) : identité vérifiée à partir du badge, jamais la clé privée.
    practitioners: [],
    // Session courte ouverte par un badge : les ajouts de la session sont verrouillés.
    medicationSession: null,
    // Clé de session éphémère lue dans le badge : autorise la signature en un geste.
    sessionSigningKey: null,
    // Fiche patient (identité déclarée), chiffrée avec le reste du coffre.
    patientProfile: { ...EMPTY_PATIENT_PROFILE },
    // Dossier médical étendu (signes vitaux, analyses, imagerie, examens) — chiffré dans le coffre.
    medicalRecords: [],
    // Badge reçu par lien (caméra du téléphone), appliqué après déverrouillage.
    pendingBadge: null,
    // V5 : métadonnées du coffre (horloge, liste de révocation).
    meta: null,
    persistedSnapshot: null,
    pendingTargetRole: null,
    targetEditId: null,
    // Entrée archivée que la prochaine création remplacera (lien conservé dans l'archive).
    replacementOf: null,
    lastActivityAt: Date.now(),
    failedUnlockAttempts: 0,
    unlockBlockedUntil: 0,
    vaultEpoch: 0,
    framedBlocked: false
};

window.AppState = AppState;

let visibleHistoryCount = 50;

// DOM Elements Cache
const el = {
    roleBadge: document.getElementById('roleBadge'),
    netStatus: document.getElementById('netStatus'),
    cryptoStatus: document.getElementById('cryptoStatus'),
    lockedVaultBanner: document.getElementById('lockedVaultBanner'),
    btnUnlockVault: document.getElementById('btnUnlockVault'),
    btnLockVault: document.getElementById('btnLockVault'),
    btnToggleNotifications: document.getElementById('btnToggleNotifications'),
    btnThemeToggle: document.getElementById('btnThemeToggle'),
    btnZoomToggle: document.getElementById('btnZoomToggle'),
    btnSwitchRole: document.getElementById('btnSwitchRole'),
    dateNavigation: document.getElementById('dateNavigation'),
    btnPrevDate: document.getElementById('btnPrevDate'),
    btnNextDate: document.getElementById('btnNextDate'),
    btnResetToday: document.getElementById('btnResetToday'),
    displaySelectedDate: document.getElementById('displaySelectedDate'),
    patientViewTitle: document.getElementById('patientViewTitle'),
    printPrescriptionHeader: document.getElementById('printPrescriptionHeader'),
    printPrescriptionDate: document.getElementById('printPrescriptionDate'),
    viewPatient: document.getElementById('viewPatient'),
    viewHelper: document.getElementById('viewHelper'),
    viewPractitioners: document.getElementById('viewPractitioners'),
    patientMedList: document.getElementById('patientMedList'),
    medManagerList: document.getElementById('medManagerList'),
    practitionerList: document.getElementById('practitionerList'),
    practitionerBadgeInput: document.getElementById('practitionerBadgeInput'),
    practitionerBadgeError: document.getElementById('practitionerBadgeError'),
    btnRegisterPractitioner: document.getElementById('btnRegisterPractitioner'),
    practitionerSessionBanner: document.getElementById('practitionerSessionBanner'),
    practitionerSessionText: document.getElementById('practitionerSessionText'),
    btnEndPractitionerSession: document.getElementById('btnEndPractitionerSession'),
    archivedMedsBox: document.getElementById('archivedMedsBox'),
    archivedMedList: document.getElementById('archivedMedList'),
    btnScanBadge: document.getElementById('btnScanBadge'),
    badgeScanHint: document.getElementById('badgeScanHint'),
    pendingSignatureList: document.getElementById('pendingSignatureList'),
    sessionClaimBox: document.getElementById('sessionClaimBox'),
    sessionClaimCode: document.getElementById('sessionClaimCode'),
    btnCopyClaimCode: document.getElementById('btnCopyClaimCode'),
    sessionClaimStatus: document.getElementById('sessionClaimStatus'),
    sessionApprovalInput: document.getElementById('sessionApprovalInput'),
    sessionApprovalError: document.getElementById('sessionApprovalError'),
    sessionApprovalStatus: document.getElementById('sessionApprovalStatus'),
    btnImportApproval: document.getElementById('btnImportApproval'),
    modalBadgeScanner: document.getElementById('modalBadgeScanner'),
    badgeScanVideo: document.getElementById('badgeScanVideo'),
    badgeScanStatus: document.getElementById('badgeScanStatus'),
    btnCancelBadgeScan: document.getElementById('btnCancelBadgeScan'),
    helperLogList: document.getElementById('helperLogList'),
    historyRange: document.getElementById('historyRange'),
    btnLoadMoreLogs: document.getElementById('btnLoadMoreLogs'),
    helperMissedList: document.getElementById('helperMissedList'),
    dailyProgress: document.getElementById('dailyProgress'),
    statAdherence: document.getElementById('statAdherence'),
    statTaken: document.getElementById('statTaken'),
    statSnoozed: document.getElementById('statSnoozed'),
    statMissed: document.getElementById('statMissed'),
    modalPin: document.getElementById('modalPin'),
    pinModalDescription: document.getElementById('pinModalDescription'),
    formPin: document.getElementById('formPin'),
    inputPin: document.getElementById('inputPin'),
    pinConfirmGroup: document.getElementById('pinConfirmGroup'),
    inputPinConfirm: document.getElementById('inputPinConfirm'),
    btnSubmitPinText: document.getElementById('btnSubmitPinText'),
    pinError: document.getElementById('pinError'),
    btnCancelPin: document.getElementById('btnCancelPin'),
    modalMedForm: document.getElementById('modalMedForm'),
    formMed: document.getElementById('formMed'),
    medFormTitle: document.getElementById('medFormTitle'),
    medId: document.getElementById('medId'),
    medName: document.getElementById('medName'),
    medDosage: document.getElementById('medDosage'),
    medTimesGroup: document.getElementById('medTimesGroup'),
    medTimes: document.getElementById('medTimes'),
    medSpecialty: document.getElementById('medSpecialty'),
    medPillColor: document.getElementById('medPillColor'),
    medPillShape: document.getElementById('medPillShape'),
    medPillPreview: document.getElementById('medPillPreview'),
    filterSpecialty: document.getElementById('filterSpecialty'),
    medInstructions: document.getElementById('medInstructions'),
    btnSignSession: document.getElementById('btnSignSession'),
    btnOpenPatientId: document.getElementById('btnOpenPatientId'),
    modalPatientId: document.getElementById('modalPatientId'),
    formPatientId: document.getElementById('formPatientId'),
    patientIdCanvas: document.getElementById('patientIdCanvas'),
    patientIdMessage: document.getElementById('patientIdMessage'),
    btnOpenAddMed: document.getElementById('btnOpenAddMed'),
    btnCancelMedForm: document.getElementById('btnCancelMedForm'),
    modalChangePin: document.getElementById('modalChangePin'),
    formChangePin: document.getElementById('formChangePin'),
    inputCurrentPin: document.getElementById('inputCurrentPin'),
    inputNewPin: document.getElementById('inputNewPin'),
    inputConfirmPin: document.getElementById('inputConfirmPin'),
    changePinError: document.getElementById('changePinError'),
    btnCancelChangePin: document.getElementById('btnCancelChangePin'),
    btnOpenChangePin: document.getElementById('btnOpenChangePin'),
    btnExportJson: document.getElementById('btnExportJson'),
    inputImportJson: document.getElementById('inputImportJson'),
    btnPrintPrescription: document.getElementById('btnPrintPrescription'),
    btnExportHistoryCsv: document.getElementById('btnExportHistoryCsv'),
    btnExportDiagnostics: document.getElementById('btnExportDiagnostics'),
    btnResetAllData: document.getElementById('btnResetAllData')
};

function isEmbeddedInFrame() {
    try {
        return window.top !== window.self;
    } catch (_) {
        return true;
    }
}

// Initialize Application
document.addEventListener('DOMContentLoaded', () => {
    // Loi 18-07, art. 7 et 32 : rien n'est collecté avant l'accord de la personne.
    // L'écran d'accord est affiché par consent.js et bloque l'application.
    if (window.PMConsent && !window.PMConsent.hasConsent()) {
        window.PMConsent.onAccept(() => {
            try { startApp(); } catch (error) { console.error(error); }
        });
        return;
    }
    startApp();
});

function startApp() {
    if (isEmbeddedInFrame()) {
        AppState.framedBlocked = true;
        if (el.lockedVaultBanner) {
            el.lockedVaultBanner.classList.remove('hidden');
            el.lockedVaultBanner.setAttribute('role', 'alert');
            const heading = el.lockedVaultBanner.querySelector('h2, h3');
            const message = el.lockedVaultBanner.querySelector('p');
            if (heading) heading.textContent = window.DwayaI18n.t('embedded_blocked');
            if (message) message.textContent = window.DwayaI18n.t('embedded_blocked_desc');
            if (el.btnUnlockVault) el.btnUnlockVault.disabled = true;
            if (el.cryptoStatus) el.cryptoStatus.disabled = true;
            if (el.btnSwitchRole) el.btnSwitchRole.disabled = true;
        }
        return;
    }
    try {
        initCryptoSalt();
    } catch (error) {
        recordDiagnostic('storage_init_failed');
        AppState.storageUnavailable = true;
        if (el.lockedVaultBanner) {
            el.lockedVaultBanner.classList.remove('hidden');
            el.lockedVaultBanner.setAttribute('role', 'alert');
            const heading = el.lockedVaultBanner.querySelector('h2, h3');
            const message = el.lockedVaultBanner.querySelector('p');
            if (heading) heading.textContent = window.DwayaI18n.t('storage_unavailable');
            if (message) message.textContent = window.DwayaI18n.t('storage_error', { error: error.message });
            if (el.btnUnlockVault) el.btnUnlockVault.disabled = true;
            if (el.cryptoStatus) el.cryptoStatus.disabled = true;
        }
    }
    setupThemeAndZoom();
    setupNotificationButton();
    setupNetworkListeners();
    setupEventListeners();
    setupDateNavigation();
    setupStorageSync();
    startIdleMonitor();
    initMedicationTimer();
    checkRevocations();

    // Wire up new feature modules
    setupNewFeatureModules();

    // Keep Web Audio context active across user interactions
    const unlockAudio = () => SoundFX.ensureActive();
    window.addEventListener('pointerdown', unlockAudio, { passive: true });
    window.addEventListener('keydown', unlockAudio, { passive: true });
}

function startIdleMonitor() {
    const touchActivity = () => {
        AppState.lastActivityAt = Date.now();
    };
    ['pointerdown', 'keydown', 'click', 'touchstart', 'scroll'].forEach(evt => {
        window.addEventListener(evt, touchActivity, { passive: true });
    });

    const enforceIdleLock = () => {
        if (AppState.isUnlocked && (Date.now() - AppState.lastActivityAt >= AUTO_LOCK_IDLE_MS)) {
            lockVault();
        }
    };

    window.setInterval(enforceIdleLock, 15000);
    window.addEventListener('focus', enforceIdleLock);
    document.addEventListener('visibilitychange', () => {
        if (!document.hidden) {
            enforceIdleLock();
        }
    });
    window.addEventListener('pagehide', () => {
        if (AppState.isUnlocked) {
            lockVault();
        }
    });
    window.addEventListener('pageshow', (event) => {
        if (event.persisted && AppState.isUnlocked) {
            lockVault();
        }
    });
}

function saltsMatch(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
        if (a[i] !== b[i]) return false;
    }
    return true;
}

function setupStorageSync() {
    window.addEventListener('storage', async (event) => {
        if (event.key === 'vault_record') {
            if (!AppState.isUnlocked || !AppState.activeKey) return;
            if (!event.newValue) {
                lockVault();
                return;
            }
            try {
                const record = JSON.parse(event.newValue);
                if (!record?.encryptedVault || !Array.isArray(record.salt) || !saltsMatch(record.salt, AppState.salt)) {
                    lockVault();
                    return;
                }
                const bundle = typeof record.encryptedVault === 'string'
                    ? JSON.parse(record.encryptedVault)
                    : record.encryptedVault;
                const aad = record.version >= 2 ? CryptoEngine.buildVaultAad(record.version, AppState.salt) : null;
                const decrypted = await CryptoEngine.decryptData(bundle, AppState.activeKey, aad);
                AppState.medications = Array.isArray(decrypted.medications) ? decrypted.medications : [];
                AppState.logs = Array.isArray(decrypted.logs) ? decrypted.logs : [];
                applyVaultExtras(decrypted);
                AppState.persistedSnapshot = cloneVaultData();
                renderAll();
                checkRevocations();
            } catch (_) {
                lockVault();
            }
        } else if ((event.key === 'vault_salt' || event.key === 'encrypted_vault') && !event.newValue && AppState.isUnlocked && !storageGet('vault_record')) {
            lockVault();
        }
    });
}

function setupThemeAndZoom() {
    // ui-prefs.js applique et enregistre les réglages sur toutes les pages.
    if (window.PMPrefs) {
        window.PMPrefs.sync();
        return;
    }

    // Secours si ui-prefs.js n'est pas chargé.
    if (storageGet('theme') === 'dark') {
        document.documentElement.classList.add('dark');
    }
    if (storageGet('font_zoom') === 'true') {
        document.documentElement.classList.add('font-zoom-active');
    }

    if (el.btnThemeToggle) {
        el.btnThemeToggle.onclick = () => {
            const isDark = document.documentElement.classList.toggle('dark');
            storageSet('theme', isDark ? 'dark' : 'light');
            el.btnThemeToggle.textContent = isDark ? '☀️' : '🌙';
        };
    }

    if (el.btnZoomToggle) {
        el.btnZoomToggle.onclick = () => {
            const isZoomed = document.documentElement.classList.toggle('font-zoom-active');
            storageSet('font_zoom', isZoomed ? 'true' : 'false');
        };
    }
}

function setupNotificationButton() {
    if (!el.btnToggleNotifications) return;
    updateNotificationButtonUI();

    el.btnToggleNotifications.onclick = async () => {
        if (!AppState.notificationsEnabled) {
            AppState.notificationsEnabled = true;
            if ('Notification' in window && Notification.permission === 'default') {
                try { await Notification.requestPermission(); } catch (_) { recordDiagnostic('notification_permission_failed'); }
            }
            if ('Notification' in window && Notification.permission !== 'granted') {
                alert("Les rappels sonores sont activés, mais les notifications système sont bloquées par le navigateur.");
            }
        } else {
            AppState.notificationsEnabled = false;
        }
        storageSet('notifications_enabled', AppState.notificationsEnabled ? 'true' : 'false');
        updateNotificationButtonUI();
        if (AppState.notificationsEnabled) {
            SoundFX.playAlert();
        }
    };
}

function updateNotificationButtonUI() {
    if (!el.btnToggleNotifications) return;
    if (AppState.notificationsEnabled) {
        el.btnToggleNotifications.textContent = '🔔';
        const systemStatus = 'Notification' in window && Notification.permission === 'granted'
            ? 'et notifications système'
            : 'sonores seulement';
        el.btnToggleNotifications.title = `Rappels actifs (${systemStatus}; cliquer pour désactiver)`;
        el.btnToggleNotifications.className = "p-2 rounded-lg bg-emerald-100 dark:bg-emerald-950 text-emerald-700 dark:text-emerald-300 hover:bg-emerald-200 text-sm transition cursor-pointer";
    } else {
        el.btnToggleNotifications.textContent = '🔕';
        el.btnToggleNotifications.title = "Rappels désactivés (cliquer pour activer)";
        el.btnToggleNotifications.className = "p-2 rounded-lg bg-slate-100 dark:bg-slate-700 hover:bg-slate-200 dark:hover:bg-slate-600 text-sm transition cursor-pointer opacity-70";
    }
}

function setupNewFeatureModules() {
    // Medical records toggle
    const btnToggleMedRec = document.getElementById('btnToggleMedRec');
    const medicalRecordsPanel = document.getElementById('medicalRecordsPanel');
    if (btnToggleMedRec && medicalRecordsPanel) {
        btnToggleMedRec.addEventListener('click', () => {
            const hidden = medicalRecordsPanel.classList.contains('hidden');
            medicalRecordsPanel.classList.toggle('hidden');
            btnToggleMedRec.textContent = hidden ? 'Masquer' : 'Afficher';
            if (hidden) {
                if (window.DwayaMedicalRecords) {
                    window.DwayaMedicalRecords.createVitalsForm('medicalRecordsVitalsForm');
                    if (window.renderMedicalRecords) window.renderMedicalRecords('medicalRecordsList');
                }
            }
        });
    }

    // Maps toggle
    const btnToggleMaps = document.getElementById('btnToggleMaps');
    const mapsPanel = document.getElementById('mapsPanel');
    if (btnToggleMaps && mapsPanel) {
        btnToggleMaps.addEventListener('click', () => {
            const hidden = mapsPanel.classList.contains('hidden');
            mapsPanel.classList.toggle('hidden');
            btnToggleMaps.textContent = hidden ? 'Masquer' : 'Afficher';
            if (hidden && window.DwayaMaps) {
                window.DwayaMaps.renderMapsUI('mapsContainer');
            }
        });
    }

    // Support toggle
    const btnToggleSupport = document.getElementById('btnToggleSupport');
    const supportPanel = document.getElementById('supportPanel');
    if (btnToggleSupport && supportPanel) {
        btnToggleSupport.addEventListener('click', () => {
            const hidden = supportPanel.classList.contains('hidden');
            supportPanel.classList.toggle('hidden');
            btnToggleSupport.textContent = hidden ? 'Masquer' : 'Afficher';
            if (hidden && window.DwayaSupport) {
                window.DwayaSupport.renderSupportBot('supportBotContainer');
                window.DwayaSupport.renderTickets('supportTicketsContainer');
            }
        });
    }

    // Medical records changed → persist vault
    window.addEventListener('dwaya:medicalrecordschanged', () => {
        if (window.AppState && window.AppState.isUnlocked) {
            if (window.AppState.medicalRecords) {
                // sync from module
                if (window.DwayaMedicalRecords && window.DwayaMedicalRecords.getRecords) {
                    window.AppState.medicalRecords = window.DwayaMedicalRecords.getRecords();
                }
            }
            persistVault();
        }
    });

    // Language change → update notification text etc.
    window.addEventListener('dwaya:langchange', () => {
        if (window.AppState && window.AppState.isUnlocked) {
            renderAll();
        }
    });

    // Notification permission toggle → use DwayaPushNotifications
    if (el.btnToggleNotifications) {
        // Override the click handler to use the module
        const originalHandler = el.btnToggleNotifications.onclick;
        el.btnToggleNotifications.onclick = async () => {
            if (!AppState.notificationsEnabled) {
                AppState.notificationsEnabled = true;
                if (window.DwayaPushNotifications) {
                    const granted = await window.DwayaPushNotifications.requestPermission();
                    if (!granted) {
                        // fall back to native
                        if ('Notification' in window && Notification.permission === 'default') {
                            try { await Notification.requestPermission(); } catch (_) { recordDiagnostic('notification_permission_failed'); }
                        }
                    }
                } else {
                    if ('Notification' in window && Notification.permission === 'default') {
                        try { await Notification.requestPermission(); } catch (_) { recordDiagnostic('notification_permission_failed'); }
                    }
                }
                if ('Notification' in window && Notification.permission !== 'granted') {
                    alert("Les rappels sonores sont activés, mais les notifications système sont bloquées par le navigateur.");
                }
            } else {
                AppState.notificationsEnabled = false;
                if (window.DwayaPushNotifications) {
                    window.DwayaPushNotifications.disable();
                }
            }
            storageSet('notifications_enabled', AppState.notificationsEnabled ? 'true' : 'false');
            // Sync module state
            if (window.DwayaPushNotifications && window.DwayaPushNotifications.isEnabled) {
                if (AppState.notificationsEnabled && !window.DwayaPushNotifications.isEnabled()) {
                    // module not enabled but app state is; request permission already done above
                }
            }
            updateNotificationButtonUI();
            if (AppState.notificationsEnabled) {
                SoundFX.playAlert();
            }
        };
    }
}

function setupDateNavigation() {
    updateDateDisplay();

    if (el.btnPrevDate) {
        el.btnPrevDate.onclick = () => {
            AppState.selectedDate.setDate(AppState.selectedDate.getDate() - 1);
            updateDateDisplay();
            renderAll();
        };
    }

    if (el.btnNextDate) {
        el.btnNextDate.onclick = () => {
            AppState.selectedDate.setDate(AppState.selectedDate.getDate() + 1);
            updateDateDisplay();
            renderAll();
        };
    }

    if (el.btnResetToday) {
        el.btnResetToday.onclick = () => {
            AppState.selectedDate = new Date();
            updateDateDisplay();
            renderAll();
        };
    }
}

function updateDateDisplay() {
    if (!el.displaySelectedDate) return;
    const now = new Date();
    const todayKey = window.ScheduleEngine ? window.ScheduleEngine.toDateKey(now) : now.toISOString().split('T')[0];
    const selectedKey = window.ScheduleEngine ? window.ScheduleEngine.toDateKey(AppState.selectedDate) : AppState.selectedDate.toISOString().split('T')[0];

    const yesterday = new Date(now);
    yesterday.setDate(now.getDate() - 1);
    const yesterdayKey = window.ScheduleEngine ? window.ScheduleEngine.toDateKey(yesterday) : yesterday.toISOString().split('T')[0];

    const tomorrow = new Date(now);
    tomorrow.setDate(now.getDate() + 1);
    const tomorrowKey = window.ScheduleEngine ? window.ScheduleEngine.toDateKey(tomorrow) : tomorrow.toISOString().split('T')[0];

    let label = '';
    const dateFormatted = AppState.selectedDate.toLocaleDateString('fr-FR', {
        weekday: 'short',
        day: 'numeric',
        month: 'short'
    });

    if (selectedKey === todayKey) {
        label = `Aujourd'hui (${dateFormatted})`;
        if (el.btnResetToday) el.btnResetToday.classList.add('hidden');
        if (el.patientViewTitle) el.patientViewTitle.textContent = "Prises d'aujourd'hui";
    } else if (selectedKey === yesterdayKey) {
        label = `Hier (${dateFormatted})`;
        if (el.btnResetToday) el.btnResetToday.classList.remove('hidden');
        if (el.patientViewTitle) el.patientViewTitle.textContent = `Prises d'hier (${dateFormatted})`;
    } else if (selectedKey === tomorrowKey) {
        label = `Demain (${dateFormatted})`;
        if (el.btnResetToday) el.btnResetToday.classList.remove('hidden');
        if (el.patientViewTitle) el.patientViewTitle.textContent = `Prises de demain (${dateFormatted})`;
    } else {
        label = AppState.selectedDate.toLocaleDateString('fr-FR', {
            weekday: 'long',
            day: 'numeric',
            month: 'long',
            year: 'numeric'
        });
        if (el.btnResetToday) el.btnResetToday.classList.remove('hidden');
        if (el.patientViewTitle) el.patientViewTitle.textContent = `Prises du ${dateFormatted}`;
    }

    el.displaySelectedDate.textContent = label;
}

function initMedicationTimer() {
    // Check reminders every 30 seconds
    setInterval(() => {
        checkDueMedications();
        if (AppState.isUnlocked && AppState.currentRole === 'patient') {
            const todayKey = window.ScheduleEngine ? window.ScheduleEngine.toDateKey(new Date()) : new Date().toISOString().split('T')[0];
            const selKey = window.ScheduleEngine ? window.ScheduleEngine.toDateKey(AppState.selectedDate) : AppState.selectedDate.toISOString().split('T')[0];
            if (todayKey === selKey) {
                renderPatientView();
            }
        }
    }, 30000);
}

function checkDueMedications() {
    if (!AppState.isUnlocked || !AppState.notificationsEnabled) return;
    const now = new Date();
    const todayKey = window.ScheduleEngine ? window.ScheduleEngine.toDateKey(now) : now.toISOString().split('T')[0];
    const currentMinutes = now.getHours() * 60 + now.getMinutes();

    AppState.medications.forEach(med => {
        const doses = window.ScheduleEngine ? window.ScheduleEngine.getDosesForDate(med, now, AppState.logs) : [];
        doses.forEach(dose => {
            if (dose.isPrn || dose.alreadyTaken || dose.status === 'snoozed' || dose.status === 'missed' || !dose.time) return;
            const [h, m] = String(dose.time).split(':').map(Number);
            if (!Number.isInteger(h) || !Number.isInteger(m)) return;
            const scheduledMinutes = h * 60 + m;
            // 30-minute grace window avoids missed alerts when browsers throttle background timers
            if (currentMinutes < scheduledMinutes || currentMinutes > scheduledMinutes + 30) return;

            const alertKey = `${dose.doseKey}_${todayKey}`;
            if (!AppState.alertedDoses.has(alertKey)) {
                AppState.alertedDoses.add(alertKey);
                SoundFX.playAlert();
                if (window.DwayaPushNotifications && window.DwayaPushNotifications.isEnabled()) {
                    window.DwayaPushNotifications.showNotification("💊 Rappel Pilulier Maman", `Une prise est prévue à ${dose.time}. Ouvrez l'application pour consulter le détail.`, {
                        tag: 'dwaya-med-' + (med.name || 'med')
                    });
                } else if ('Notification' in window && Notification.permission === 'granted') {
                    new Notification("💊 Rappel Pilulier Maman", {
                        body: `Une prise est prévue à ${dose.time}. Ouvrez l'application pour consulter le détail.`,
                        icon: "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>💊</text></svg>"
                    });
                }
            }
        });
    });
}

const modalReturnFocus = new WeakMap();

function getModalFocusableElements(modalEl) {
    if (!modalEl) return [];
    return Array.from(modalEl.querySelectorAll(
        'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
    )).filter(element => element.getClientRects().length > 0 && !element.closest('[hidden]'));
}

function openModal(modalEl) {
    if (!modalEl) return;
    modalReturnFocus.set(modalEl, document.activeElement);
    modalEl.classList.remove('hidden');
    modalEl.classList.add('flex');
    const firstControl = getModalFocusableElements(modalEl)[0];
    if (firstControl) firstControl.focus();
}

function closeModal(modalEl) {
    if (!modalEl) return;
    modalEl.classList.add('hidden');
    modalEl.classList.remove('flex');
    if (modalEl === el.modalPin) {
        if (el.inputPin) el.inputPin.value = '';
        if (el.inputPinConfirm) el.inputPinConfirm.value = '';
        if (el.pinError) el.pinError.classList.add('hidden');
    } else if (modalEl === el.modalChangePin) {
        if (el.formChangePin) el.formChangePin.reset();
        if (el.changePinError) el.changePinError.classList.add('hidden');
    } else if (modalEl === el.modalMedForm) {
        if (el.formMed) el.formMed.reset();
        if (el.medId) el.medId.value = '';
        AppState.targetEditId = null;
    }
    const returnFocus = modalReturnFocus.get(modalEl);
    modalReturnFocus.delete(modalEl);
    window.requestAnimationFrame(() => {
        if (returnFocus?.isConnected && !returnFocus.disabled) returnFocus.focus();
        else if (el.btnOpenAddMed?.isConnected) el.btnOpenAddMed.focus();
    });
}

function initCryptoSalt() {
    const recordText = storageGet('vault_record');
    const record = recordText ? JSON.parse(recordText) : null;
    let storedSalt = record?.salt ? JSON.stringify(record.salt) : storageGet('vault_salt');
    if (!storedSalt) {
        const saltArray = window.crypto.getRandomValues(new Uint8Array(16));
        storedSalt = JSON.stringify(Array.from(saltArray));
        if (!storageSet('vault_salt', storedSalt)) throw new Error('Le navigateur bloque l’accès au stockage local.');
    }
    const salt = JSON.parse(storedSalt);
    if (!Array.isArray(salt) || salt.length !== 16 || salt.some(value => !Number.isInteger(value) || value < 0 || value > 255)) {
        throw new Error('Les données de chiffrement enregistrées sont invalides.');
    }
    AppState.salt = new Uint8Array(salt);
}

function setupNetworkListeners() {
    const updateNet = () => {
        if (navigator.onLine) {
            el.netStatus.textContent = window.DwayaI18n.t('online');
            el.netStatus.className = "px-2 py-0.5 rounded-full bg-slate-100 dark:bg-slate-700 text-slate-600 dark:text-slate-300";
        } else {
            el.netStatus.textContent = window.DwayaI18n.t('offline');
            el.netStatus.className = "px-2 py-0.5 rounded-full bg-amber-100 dark:bg-amber-900 text-amber-800 dark:text-amber-200";
        }
    };
    window.addEventListener('online', updateNet);
    window.addEventListener('offline', updateNet);
    updateNet();
}

function getStoredVaultInfo() {
    const vaultRecordText = storageGet('vault_record');
    const vaultRecord = vaultRecordText ? JSON.parse(vaultRecordText) : null;
    const encryptedVault = vaultRecord?.encryptedVault || storageGet('encrypted_vault');
    return { vaultRecord, encryptedVault };
}

function validatePassphraseStrength(phrase) {
    if (typeof phrase !== 'string') {
        throw new Error('Pour créer le coffre, choisissez une phrase secrète d’au moins 12 caractères.');
    }
    const trimmed = phrase.trim();
    if (trimmed.length < 12) {
        throw new Error('Pour créer le coffre, choisissez une phrase secrète d’au moins 12 caractères.');
    }
    if (phrase.length > 128) {
        throw new Error('La phrase secrète ne doit pas dépasser 128 caractères.');
    }
    const uniqueChars = new Set(trimmed).size;
    let classes = 0;
    if (/[a-z]/.test(trimmed)) classes++;
    if (/[A-Z]/.test(trimmed)) classes++;
    if (/[0-9]/.test(trimmed)) classes++;
    if (/[^a-zA-Z0-9\s]/.test(trimmed)) classes++;

    const lower = trimmed.toLowerCase();
    const weakSubstrings = ['12345678', 'abcdefgh', 'azertyui', 'qwertyui', 'password', 'motdepasse'];
    const hasRepeatedRun = /(.)\1{4,}/.test(trimmed) || /^(.{1,4})\1+$/.test(trimmed);
    if (uniqueChars < 5 || hasRepeatedRun || weakSubstrings.some(w => lower.includes(w)) || (classes < 2 && !(trimmed.length >= 16 && uniqueChars >= 6))) {
        throw new Error('Phrase secrète trop simple : utilisez au moins 12 caractères avec des caractères variés (lettres, chiffres ou symboles).');
    }
}

function openPinModal(targetRole = AppState.currentRole) {
    if (AppState.framedBlocked || AppState.storageUnavailable || !AppState.salt) return;
    AppState.pendingTargetRole = targetRole;
    let hasVault = false;
    try {
        hasVault = Boolean(getStoredVaultInfo().encryptedVault);
    } catch (_) {
        hasVault = false;
    }

    if (el.inputPin) {
        el.inputPin.value = '';
        el.inputPin.setAttribute('autocomplete', hasVault ? 'current-password' : 'new-password');
    }
    if (el.inputPinConfirm) {
        el.inputPinConfirm.value = '';
    }
    if (el.pinConfirmGroup) {
        el.pinConfirmGroup.classList.toggle('hidden', hasVault);
    }
    if (el.pinModalDescription) {
        el.pinModalDescription.textContent = hasVault
            ? window.DwayaI18n.t('enter_pin_desc')
            : window.DwayaI18n.t('create_pin_desc');
    }
    if (el.btnSubmitPinText) {
        el.btnSubmitPinText.textContent = hasVault ? window.DwayaI18n.t('unlock') : window.DwayaI18n.t('create_vault');
    }
    if (el.pinError) el.pinError.classList.add('hidden');
    openModal(el.modalPin);
    if (el.inputPin) el.inputPin.focus();
}

function lockVault() {
    // Zero-knowledge security: purge memory, cancel spoken readouts, and wipe sensitive UI state on lock
    AppState.vaultEpoch++;
    AppState.activeKey = null;
    AppState.isUnlocked = false;
    AppState.pendingTargetRole = null;
    AppState.targetEditId = null;
    AppState.medications = [];
    AppState.logs = [];
    AppState.archivedMedications = [];
    AppState.practitioners = [];
    AppState.medicationSession = null;
    AppState.sessionSigningKey = null;
    AppState.pendingBadge = null;
    AppState.patientProfile = { ...EMPTY_PATIENT_PROFILE };
    try { closeBadgeScanner(); } catch (_) {}
    AppState.meta = null;
    AppState.persistedSnapshot = null;
    AppState.alertedDoses.clear();
    AppState.pendingDoseActions.clear();
    visibleHistoryCount = 50;

    if ('speechSynthesis' in window) {
        try { window.speechSynthesis.cancel(); } catch (_) {}
    }

    if (el.formMed) el.formMed.reset();
    if (el.medId) el.medId.value = '';
    if (el.formChangePin) el.formChangePin.reset();
    if (el.inputPin) el.inputPin.value = '';
    if (el.inputPinConfirm) el.inputPinConfirm.value = '';
    if (el.printPrescriptionDate) el.printPrescriptionDate.textContent = '';

    if (el.modalMedForm && !el.modalMedForm.classList.contains('hidden')) closeModal(el.modalMedForm);
    if (el.modalChangePin && !el.modalChangePin.classList.contains('hidden')) closeModal(el.modalChangePin);

    if (el.cryptoStatus) {
        el.cryptoStatus.textContent = window.DwayaI18n.t('locked') + ' ' + window.DwayaI18n.t('vault');
        el.cryptoStatus.setAttribute('aria-label', "État du coffre : Verrouillé. Cliquer pour déverrouiller.");
        el.cryptoStatus.className = "px-2 py-0.5 rounded-full bg-amber-100 dark:bg-amber-900 text-amber-800 dark:text-amber-200 text-xs font-medium cursor-pointer";
    }
    if (el.lockedVaultBanner) el.lockedVaultBanner.classList.remove('hidden');
    if (el.btnLockVault) el.btnLockVault.classList.add('hidden');
    switchRole('patient');
}

function setupEventListeners() {
    if (el.btnUnlockVault) {
        el.btnUnlockVault.onclick = () => openPinModal(AppState.currentRole);
    }

    if (el.btnLockVault) {
        el.btnLockVault.onclick = () => lockVault();
    }

    if (el.cryptoStatus) {
        el.cryptoStatus.title = "Cliquer pour verrouiller / déverrouiller";
        el.cryptoStatus.onclick = () => {
            if (AppState.storageUnavailable) return;
            if (AppState.isUnlocked) {
                lockVault();
            } else {
                openPinModal(AppState.currentRole);
            }
        };
    }

    // Keep keyboard focus inside the active modal and close only that modal on Escape.
    window.addEventListener('keydown', (e) => {
        const openModalEl = [el.modalPin, el.modalMedForm, el.modalChangePin, el.modalBadgeScanner]
            .find(modal => modal && !modal.classList.contains('hidden'));
        if (e.key === 'Tab' && openModalEl) {
            const focusable = getModalFocusableElements(openModalEl);
            if (!focusable.length) {
                e.preventDefault();
                openModalEl.focus();
                return;
            }
            const first = focusable[0];
            const last = focusable[focusable.length - 1];
            if (e.shiftKey && (document.activeElement === first || !openModalEl.contains(document.activeElement))) {
                e.preventDefault();
                last.focus();
            } else if (!e.shiftKey && (document.activeElement === last || !openModalEl.contains(document.activeElement))) {
                e.preventDefault();
                first.focus();
            }
        }
        if (e.key === 'Escape') {
            if (openModalEl) closeModal(openModalEl);
        }
    });

    // Close modals on backdrop click
    if (el.modalPin) {
        el.modalPin.addEventListener('click', (e) => {
            if (e.target === el.modalPin) closeModal(el.modalPin);
        });
    }
    if (el.modalMedForm) {
        el.modalMedForm.addEventListener('click', (e) => {
            if (e.target === el.modalMedForm) closeModal(el.modalMedForm);
        });
    }
    if (el.modalChangePin) {
        el.modalChangePin.addEventListener('click', (e) => {
            if (e.target === el.modalChangePin) closeModal(el.modalChangePin);
        });
    }

    // Change PIN Modal Triggers
    if (el.btnOpenChangePin) {
        el.btnOpenChangePin.onclick = () => {
            if (!AppState.isUnlocked) return;
            if (el.formChangePin) el.formChangePin.reset();
            if (el.changePinError) el.changePinError.classList.add('hidden');
            openModal(el.modalChangePin);
            if (el.inputCurrentPin) el.inputCurrentPin.focus();
        };
    }

    if (el.btnCancelChangePin) {
        el.btnCancelChangePin.onclick = () => {
            closeModal(el.modalChangePin);
            if (el.changePinError) el.changePinError.classList.add('hidden');
        };
    }

    [el.inputPin, el.inputPinConfirm].forEach(input => {
        if (input) {
            input.addEventListener('input', () => {
                if (el.pinError) el.pinError.classList.add('hidden');
            });
        }
    });
    [el.inputCurrentPin, el.inputNewPin, el.inputConfirmPin].forEach(input => {
        if (input) {
            input.addEventListener('input', () => {
                if (el.changePinError) el.changePinError.classList.add('hidden');
            });
        }
    });

    if (el.formChangePin) {
        el.formChangePin.onsubmit = async (e) => {
            e.preventDefault();
            const lockout = getAuthLockoutState();
            if (Date.now() < lockout.blockedUntil) {
                const waitSecs = Math.ceil((lockout.blockedUntil - Date.now()) / 1000);
                if (el.changePinError) {
                    el.changePinError.textContent = window.DwayaI18n.t('too_many_attempts', { waitSecs });
                    el.changePinError.classList.remove('hidden');
                }
                return;
            }
            const cur = el.inputCurrentPin.value;
            const next = el.inputNewPin.value;
            const conf = el.inputConfirmPin.value;
            try {
                await changeMasterPin(cur, next, conf);
                closeModal(el.modalChangePin);
                alert("Code PIN Master modifié avec succès !");
            } catch (err) {
                recordDiagnostic('master_pin_change_failed');
                if (el.changePinError) {
                    el.changePinError.textContent = err.message || "Erreur lors de la modification";
                    el.changePinError.classList.remove('hidden');
                }
            }
        };
    }

    // Backup, Export and Print Handlers
    if (el.btnExportJson) {
        el.btnExportJson.onclick = () => exportVaultJson();
    }
    if (el.btnExportDiagnostics) el.btnExportDiagnostics.onclick = () => exportDiagnostics();
    if (el.btnResetAllData) el.btnResetAllData.onclick = () => resetAllUserData();

    if (el.inputImportJson) {
        el.inputImportJson.onchange = (e) => {
            if (e.target.files && e.target.files[0]) {
                importVaultJson(e.target.files[0]);
                e.target.value = '';
            }
        };
    }

    if (el.btnPrintPrescription) {
        el.btnPrintPrescription.onclick = () => {
            if (!AppState.isUnlocked || !AppState.activeKey) return;
            if (el.printPrescriptionDate) {
                el.printPrescriptionDate.textContent = "Date : " + new Date().toLocaleDateString('fr-FR', {
                    weekday: 'long',
                    year: 'numeric',
                    month: 'long',
                    day: 'numeric'
                });
            }
            window.print();
        };
    }

    if (el.btnExportHistoryCsv) {
        el.btnExportHistoryCsv.onclick = () => exportHistoryCsv();
    }
    if (el.historyRange) el.historyRange.onchange = () => { if (!AppState.isUnlocked) return; visibleHistoryCount = 50; renderHelperView(); };
    if (el.btnLoadMoreLogs) el.btnLoadMoreLogs.onclick = () => { if (!AppState.isUnlocked) return; visibleHistoryCount += 50; renderHelperView(); };

    if (el.btnSwitchRole) {
        el.btnSwitchRole.onclick = () => {
            if (AppState.framedBlocked) return;
            const roles = ['patient', 'helper', 'practitioners'];
            const nextRole = roles[(roles.indexOf(AppState.currentRole) + 1) % roles.length];

            if (!AppState.isUnlocked) {
                openPinModal(nextRole);
            } else {
                switchRole(nextRole);
            }
        };
    }

    if (el.btnCancelPin) {
        el.btnCancelPin.onclick = () => {
            closeModal(el.modalPin);
        };
    }

    if (el.formPin) {
        el.formPin.onsubmit = async (e) => {
            e.preventDefault();
            if (AppState.framedBlocked) return;
            if (AppState.storageUnavailable || !AppState.salt) {
                if (el.pinError) {
                    el.pinError.textContent = window.DwayaI18n.t('storage_unavailable');
                    el.pinError.classList.remove('hidden');
                }
                return;
            }
            const lockout = getAuthLockoutState();
            if (Date.now() < lockout.blockedUntil) {
                const waitSecs = Math.ceil((lockout.blockedUntil - Date.now()) / 1000);
                if (el.pinError) {
                    el.pinError.textContent = window.DwayaI18n.t('too_many_attempts', { waitSecs });
                    el.pinError.classList.remove('hidden');
                }
                return;
            }

            const pin = el.inputPin ? el.inputPin.value : '';
            if (!pin || pin.trim().length === 0) {
                if (el.pinError) {
                    el.pinError.textContent = window.DwayaI18n.t('enter_pin');
                    el.pinError.classList.remove('hidden');
                }
                if (el.inputPin) el.inputPin.focus();
                return;
            }

            const submitBtn = document.getElementById('btnSubmitPin') || el.formPin.querySelector('button[type="submit"]');
            const btnText = el.btnSubmitPinText || document.getElementById('btnSubmitPinText');
            const spinner = document.getElementById('pinSpinner');
            let hasExistingVault = false;
            const unlockEpoch = AppState.vaultEpoch;
            if (submitBtn) submitBtn.disabled = true;
            if (btnText) btnText.textContent = window.DwayaI18n.t('decrypting');
            if (spinner) spinner.classList.remove('hidden');

            try {
                const { vaultRecord, encryptedVault } = getStoredVaultInfo();
                hasExistingVault = Boolean(encryptedVault);

                if (!encryptedVault) {
                    validatePassphraseStrength(pin);
                    const confirmPin = el.inputPinConfirm ? el.inputPinConfirm.value : '';
                    if (pin !== confirmPin) {
                        throw new Error('Les deux phrases secrètes ne correspondent pas.');
                    }
                }

                const key = await CryptoEngine.deriveKey(pin, AppState.salt);
                if (AppState.vaultEpoch !== unlockEpoch) return;

                if (encryptedVault) {
                    const parsedBundle = typeof encryptedVault === 'string' ? JSON.parse(encryptedVault) : encryptedVault;
                    const aad = vaultRecord?.version >= 2 ? CryptoEngine.buildVaultAad(vaultRecord.version, AppState.salt) : null;
                    const decrypted = await CryptoEngine.decryptData(parsedBundle, key, aad);
                    if (AppState.vaultEpoch !== unlockEpoch) return;
                    AppState.medications = Array.isArray(decrypted.medications) ? decrypted.medications : [];
                    AppState.logs = Array.isArray(decrypted.logs) ? decrypted.logs : [];
                    applyVaultExtras(decrypted);
                    AppState.persistedSnapshot = cloneVaultData();
                } else {
                    AppState.medications = [];
                    AppState.logs = [];
                    applyVaultExtras({});
                    if (!await persistVault(key)) throw new Error('Impossible d’enregistrer le nouveau coffre.');
                    if (AppState.vaultEpoch !== unlockEpoch) return;
                }

                resetAuthLockoutState();
                AppState.lastActivityAt = Date.now();
                AppState.activeKey = key;
                AppState.isUnlocked = true;
                await advanceV5Clock();
                // Contrôle des révocations au déverrouillage (au plus une fois par 30 jours).
                checkRevocations();
                if (el.cryptoStatus) {
                    el.cryptoStatus.textContent = window.DwayaI18n.t('unlocked') + ' ' + window.DwayaI18n.t('vault');
                    el.cryptoStatus.setAttribute('aria-label', "État du coffre : Déverrouillé. Cliquer pour verrouiller.");
                    el.cryptoStatus.className = "px-2 py-0.5 rounded-full bg-emerald-100 dark:bg-emerald-900 text-emerald-800 dark:text-emerald-200 text-xs font-medium cursor-pointer";
                }
                if (el.lockedVaultBanner) el.lockedVaultBanner.classList.add('hidden');
                if (el.btnLockVault) el.btnLockVault.classList.remove('hidden');
                closeModal(el.modalPin);

                if (AppState.pendingTargetRole) {
                    switchRole(AppState.pendingTargetRole);
                    AppState.pendingTargetRole = null;
                }
                renderAll();
                consumePendingBadge();
            } catch (err) {
                recordDiagnostic('vault_unlock_failed');
                if (hasExistingVault) {
                    recordFailedAuthAttempt();
                }
                if (el.pinError) {
                    el.pinError.textContent = err.message || 'Code secret invalide ou échec de déchiffrement';
                    el.pinError.classList.remove('hidden');
                }
            } finally {
                if (submitBtn) submitBtn.disabled = false;
                if (btnText) btnText.textContent = hasExistingVault ? 'Déverrouiller' : 'Créer le coffre';
                if (spinner) spinner.classList.add('hidden');
            }
        };
    }

    const medFreqSelect = document.getElementById('medFrequency');
    if (medFreqSelect) {
        medFreqSelect.addEventListener('change', (e) => {
            toggleConditionalFormFields(e.target.value);
        });
    }

    if (el.filterSpecialty) {
        el.filterSpecialty.onchange = () => { if (!AppState.isUnlocked) return; renderMedicationManager(); };
    }

    if (el.btnRegisterPractitioner) {
        el.btnRegisterPractitioner.onclick = () => { registerPractitionerFromBadge(); };
    }

    if (el.btnEndPractitionerSession) {
        el.btnEndPractitionerSession.onclick = () => { endPractitionerSession(); };
    }

    if (el.btnScanBadge) {
        el.btnScanBadge.onclick = () => { openBadgeScanner(); };
    }

    if (el.btnSignSession) {
        el.btnSignSession.onclick = async () => {
            el.btnSignSession.disabled = true;
            try { await signSessionEntries(); } finally { el.btnSignSession.disabled = false; }
        };
    }

    if (el.btnOpenPatientId) {
        el.btnOpenPatientId.onclick = () => {
            if (!AppState.isUnlocked) return;
            fillPatientIdForm();
            refreshPatientIdQr();
            openModal(el.modalPatientId);
        };
    }

    if (el.formPatientId) {
        el.formPatientId.onsubmit = async (e) => {
            e.preventDefault();
            await savePatientIdForm();
        };
    }

    const btnPatientIdClose = document.getElementById('btnPatientIdClose');
    if (btnPatientIdClose) {
        btnPatientIdClose.onclick = () => closeModal(el.modalPatientId);
    }

    const btnPatientIdPrint = document.getElementById('btnPatientIdPrint');
    if (btnPatientIdPrint) {
        btnPatientIdPrint.onclick = () => {
            document.body.classList.add('print-patient-id');
            const cleanup = () => document.body.classList.remove('print-patient-id');
            window.addEventListener('afterprint', cleanup, { once: true });
            try { window.print(); } finally { window.setTimeout(cleanup, 1500); }
        };
    }

    if (el.medPillColor) el.medPillColor.onchange = updatePillPreview;
    if (el.medPillShape) el.medPillShape.onchange = updatePillPreview;
    if (el.medName) el.medName.oninput = updatePillPreview;

    if (el.btnCancelBadgeScan) {
        el.btnCancelBadgeScan.onclick = () => { closeBadgeScanner(); };
    }

    if (el.btnImportApproval) {
        el.btnImportApproval.onclick = async () => {
            if (!AppState.isUnlocked) return;
            el.btnImportApproval.disabled = true;
            try {
                await importSessionApproval(el.sessionApprovalInput ? el.sessionApprovalInput.value : '');
            } finally {
                el.btnImportApproval.disabled = false;
            }
        };
    }

    if (el.btnCopyClaimCode) {
        el.btnCopyClaimCode.onclick = async () => {
            if (!el.sessionClaimCode || !el.sessionClaimCode.value) return;
            try {
                await navigator.clipboard.writeText(el.sessionClaimCode.value);
                setSessionClaimStatus('Code copié. Ouvrez-le sur l’appareil du praticien.');
            } catch (_) {
                el.sessionClaimCode.focus();
                el.sessionClaimCode.select();
                setSessionClaimStatus('Copie automatique impossible : le code est sélectionné, copiez-le manuellement.', true);
            }
        };
    }

    updateBadgeScanUi();
    readBadgeFromLocation();
}

async function changeMasterPin(currentPin, newPin, confirmPin) {
    if (!AppState.isUnlocked || !AppState.activeKey) {
        throw new Error("L'application doit être déverrouillée.");
    }
    if (!currentPin || currentPin.trim().length === 0) {
        throw new Error("Veuillez saisir la phrase secrète actuelle.");
    }
    validatePassphraseStrength(newPin);
    if (newPin !== confirmPin) {
        throw new Error("Les nouveaux codes PIN ne correspondent pas.");
    }
    if (newPin === currentPin) {
        throw new Error("La nouvelle phrase secrète doit être différente de l’actuelle.");
    }

    const startEpoch = AppState.vaultEpoch;

    // Verify current PIN against stored ciphertext
    const testKey = await CryptoEngine.deriveKey(currentPin, AppState.salt);
    const { vaultRecord, encryptedVault } = getStoredVaultInfo();
    if (!encryptedVault) {
        throw new Error("Coffre introuvable dans le stockage local.");
    }
    try {
        const bundle = typeof encryptedVault === 'string' ? JSON.parse(encryptedVault) : encryptedVault;
        const aad = vaultRecord?.version >= 2 ? CryptoEngine.buildVaultAad(vaultRecord.version, AppState.salt) : null;
        await CryptoEngine.decryptData(bundle, testKey, aad);
    } catch (_) {
        recordFailedAuthAttempt();
        throw new Error("Code PIN actuel incorrect.");
    }

    if (AppState.vaultEpoch !== startEpoch || !AppState.isUnlocked) {
        throw new Error("Le coffre a été verrouillé pendant l’opération.");
    }

    // Generate new salt and key, persist, and verify round-trip decryption before discarding old key
    const previousVaultRecord = storageGet('vault_record');
    const newSaltArray = window.crypto.getRandomValues(new Uint8Array(16));
    const newSalt = new Uint8Array(newSaltArray);
    const newKey = await CryptoEngine.deriveKey(newPin, newSalt);

    if (AppState.vaultEpoch !== startEpoch || !AppState.isUnlocked) {
        throw new Error("Le coffre a été verrouillé pendant l’opération.");
    }

    if (!await persistVault(newKey, newSalt)) {
        throw new Error('Le coffre n’a pas été enregistré. Le code PIN précédent reste actif.');
    }

    try {
        const savedRecordText = storageGet('vault_record');
        const savedRecord = savedRecordText ? JSON.parse(savedRecordText) : null;
        const savedAad = CryptoEngine.buildVaultAad(savedRecord?.version || 2, newSalt);
        await CryptoEngine.decryptData(savedRecord.encryptedVault, newKey, savedAad);
    } catch (_) {
        if (previousVaultRecord) storageSet('vault_record', previousVaultRecord);
        throw new Error('Échec de vérification après rechiffrement. Le code PIN précédent reste actif.');
    }

    resetAuthLockoutState();
    AppState.salt = newSalt;
    AppState.activeKey = newKey;
}

function exportVaultJson() {
    if (!AppState.isUnlocked) return;
    if (!window.confirm('Cette sauvegarde JSON contient vos médicaments, votre historique, vos entrées archivées et vos praticiens en texte lisible. Enregistrez-la uniquement dans un emplacement privé. Continuer ?')) return;
    const backupData = {
        app: "Pilulier Maman",
        version: "2.2",
        exportedAt: new Date().toISOString(),
        medications: AppState.medications,
        logs: AppState.logs,
        archivedMedications: AppState.archivedMedications.slice(0, MAX_ARCHIVED_MEDICATIONS),
        practitioners: AppState.practitioners,
        patientProfile: AppState.patientProfile
    };
    const jsonStr = JSON.stringify(backupData, null, 2);
    const blob = new Blob([jsonStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `Pilulier_Maman_Sauvegarde_${new Date().toISOString().split('T')[0]}.json`;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 60000);
}

function isValidIsoDateStr(value) {
    if (!value) return true;
    return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value) &&
        window.ScheduleEngine.toDateKey(window.ScheduleEngine.parseLocalDate(value)) === value;
}

function safeParseBackupJson(text) {
    return JSON.parse(text, (key, value) => {
        if (FORBIDDEN_JSON_KEYS.has(key)) {
            throw new Error('Clé interdite détectée dans la sauvegarde JSON.');
        }
        return value;
    });
}

function sanitizeImportedMedication(med) {
    if (!med || typeof med !== 'object' || Array.isArray(med)) return null;
    if (typeof med.id !== 'string' || !med.id.trim() || med.id.length > 80 || hasDisallowedControlChars(med.id)) return null;
    if (typeof med.name !== 'string' || !med.name.trim() || med.name.length > 120 || hasDisallowedControlChars(med.name)) return null;
    if (med.dosage !== undefined && (typeof med.dosage !== 'string' || med.dosage.length > 80 || hasDisallowedControlChars(med.dosage))) return null;
    if (med.specialty !== undefined && (typeof med.specialty !== 'string' || !ALLOWED_SPECIALTIES.has(med.specialty.trim()))) return null;
    if (med.instructions !== undefined && (typeof med.instructions !== 'string' || med.instructions.length > 500 || hasDisallowedControlChars(med.instructions))) return null;
    if (med.pillColor !== undefined && med.pillColor !== 'auto' && !Object.prototype.hasOwnProperty.call(PILL_COLORS, med.pillColor)) return null;
    if (med.pillShape !== undefined && med.pillShape !== 'auto' && !PILL_SHAPES.includes(med.pillShape)) return null;
    if (med.timing !== undefined && (!med.timing || typeof med.timing !== 'object' || Array.isArray(med.timing))) return null;
    if (med.schedule !== undefined && (!med.schedule || typeof med.schedule !== 'object' || Array.isArray(med.schedule))) return null;

    const timing = med.timing || {};
    const schedule = med.schedule || {};
    const bounds = timing.boundsPeriod;
    if (bounds !== undefined && (!bounds || typeof bounds !== 'object' || Array.isArray(bounds))) return null;
    const startDate = bounds?.start || schedule.startDate || '';
    const endDate = bounds?.end || schedule.endDate || '';
    if (!isValidIsoDateStr(startDate) || !isValidIsoDateStr(endDate) || (startDate && endDate && startDate > endDate)) return null;

    const frequency = med.frequency || schedule.pattern || 'daily';
    if (typeof frequency !== 'string' || !ALLOWED_FREQUENCIES.has(frequency)) return null;

    const rawPeriod = timing.period ?? schedule.intervalDays ?? schedule.intervalHours;
    if (rawPeriod !== undefined && (!Number.isFinite(Number(rawPeriod)) || Number(rawPeriod) <= 0 || Number(rawPeriod) > MAX_PERIOD_VALUE)) return null;

    const times = Array.isArray(timing.timeOfDay) && timing.timeOfDay.length > 0
        ? timing.timeOfDay
        : Array.isArray(med.times) && med.times.length > 0 ? med.times : [med.time || '08:00'];
    if (!Array.isArray(times) || times.length === 0 || times.length > MAX_TIMES_PER_MED) return null;

    const isPrn = frequency === 'prn' || Boolean(med.asNeeded);
    let cleanTimes;
    if (isPrn) {
        cleanTimes = ['Si besoin'];
    } else {
        const normalizedTimes = [];
        for (const time of times) {
            if (typeof time !== 'string') return null;
            const sanitized = sanitizeTimeInput(time);
            if (!sanitized || sanitized !== time) return null;
            normalizedTimes.push(sanitized);
        }
        cleanTimes = [...new Set(normalizedTimes)].sort();
    }
    if (frequency === 'every_x_hours' && cleanTimes.length !== 1) return null;

    const dayNames = new Set(['sun', 'sunday', 'mon', 'monday', 'tue', 'tuesday', 'wed', 'wednesday', 'thu', 'thursday', 'fri', 'friday', 'sat', 'saturday']);
    let sanitizedDays = [];
    if (frequency === 'weekly' || frequency === 'weekdays') {
        const days = Array.isArray(timing.dayOfWeek) && timing.dayOfWeek.length > 0
            ? timing.dayOfWeek
            : schedule.weekdays || [];
        if (!Array.isArray(days) || days.length === 0 || days.length > 7 || days.some(day =>
            typeof day === 'number' ? !Number.isInteger(day) || day < 0 || day > 6 : !dayNames.has(String(day).toLowerCase())
        )) return null;
        sanitizedDays = days.slice();
    }

    const maxDailyRaw = timing.maxDailyDoses ?? schedule.maxDailyDoses;
    const minIntervalRaw = timing.minIntervalHours ?? schedule.minIntervalHours;
    if (isPrn) {
        if (maxDailyRaw != null && (!Number.isInteger(Number(maxDailyRaw)) || Number(maxDailyRaw) < 1 || Number(maxDailyRaw) > MAX_PRN_DAILY_DOSES)) return null;
        if (minIntervalRaw != null && (!Number.isFinite(Number(minIntervalRaw)) || Number(minIntervalRaw) <= 0 || Number(minIntervalRaw) > MAX_PRN_INTERVAL_HOURS)) return null;
    }

    if (schedule.dayOfMonth != null && (!Number.isInteger(Number(schedule.dayOfMonth)) || Number(schedule.dayOfMonth) < 1 || Number(schedule.dayOfMonth) > 31)) return null;
    if (schedule.activeDays != null && (!Number.isInteger(Number(schedule.activeDays)) || Number(schedule.activeDays) < 1 || Number(schedule.activeDays) > 365)) return null;
    if (schedule.restDays != null && (!Number.isInteger(Number(schedule.restDays)) || Number(schedule.restDays) < 0 || Number(schedule.restDays) > 365)) return null;

    // Phases d'un traitement dégressif : dates valides, ordre chronologique, heures HH:MM.
    let cleanPhases;
    if (schedule.phases != null) {
        if (!Array.isArray(schedule.phases) || schedule.phases.length === 0 || schedule.phases.length > MAX_TAPER_PHASES) return null;
        cleanPhases = [];
        for (const phase of schedule.phases) {
            if (!phase || typeof phase !== 'object' || Array.isArray(phase)) return null;
            const phaseStart = phase.startDate;
            const phaseEnd = phase.endDate;
            if (!isValidIsoDateStr(phaseStart) || !isValidIsoDateStr(phaseEnd)) return null;
            if (!phaseStart || !phaseEnd || phaseStart > phaseEnd) return null;
            if (!Array.isArray(phase.times) || phase.times.length === 0 || phase.times.length > MAX_TIMES_PER_MED) return null;
            const phaseTimes = [];
            for (const phaseTime of phase.times) {
                if (typeof phaseTime !== 'string') return null;
                const cleanTime = sanitizeTimeInput(phaseTime);
                if (!cleanTime) return null;
                phaseTimes.push(cleanTime);
            }
            if (phase.label != null && (typeof phase.label !== 'string' || phase.label.length > 60 || hasDisallowedControlChars(phase.label))) return null;
            cleanPhases.push({
                startDate: phaseStart,
                endDate: phaseEnd,
                times: [...new Set(phaseTimes)].sort(),
                label: phase.label ? phase.label.trim().slice(0, 60) : null
            });
        }
    }

    const periodUnit = ['d', 'wk', 'h'].includes(timing.periodUnit) ? timing.periodUnit : (frequency === 'every_x_hours' ? 'h' : frequency === 'weekly' ? 'wk' : 'd');

    const cleaned = {
        id: med.id.trim(),
        name: med.name.trim().slice(0, 120),
        dosage: (med.dosage || '').trim().slice(0, 80),
        pillColor: med.pillColor || 'auto',
        pillShape: med.pillShape || 'auto',
        specialty: (med.specialty ? med.specialty.trim() : 'Autres-Généraliste'),
        instructions: (med.instructions || '').trim().slice(0, 500),
        frequency,
        asNeeded: isPrn,
        times: cleanTimes,
        time: cleanTimes[0] || '08:00',
        timing: {
            boundsPeriod: {
                start: startDate || null,
                end: endDate || null
            },
            frequency: isPrn ? 0 : 1,
            period: rawPeriod !== undefined ? Number(rawPeriod) : 1,
            periodUnit,
            dayOfWeek: sanitizedDays,
            timeOfDay: cleanTimes,
            maxDailyDoses: isPrn && maxDailyRaw != null ? Number(maxDailyRaw) : null,
            minIntervalHours: isPrn && minIntervalRaw != null ? Number(minIntervalRaw) : null
        }
    };

    if (med.schedule) {
        cleaned.schedule = {
            pattern: frequency,
            startDate: startDate || undefined,
            endDate: endDate || undefined,
            dayOfMonth: schedule.dayOfMonth != null ? Number(schedule.dayOfMonth) : undefined,
            activeDays: schedule.activeDays != null ? Number(schedule.activeDays) : undefined,
            restDays: schedule.restDays != null ? Number(schedule.restDays) : undefined,
            phases: cleanPhases
        };
    }

    // Entrée verrouillée d'un praticien : la sauvegarde garde le verrou et son auteur.
    // La mention « signé » n'est conservée qu'avec la preuve d'approbation, revérifiée à l'import.
    if (med.locked) {
        const attribution = sanitizeAttribution(med.attribution);
        if (!attribution) return null;
        cleaned.locked = true;
        cleaned.source = 'practitioner_session';
        cleaned.assurance = attribution.assurance;
        cleaned.attribution = attribution;
    }
    if (typeof med.replacesId === 'string' && med.replacesId.trim()) {
        cleaned.replacesId = med.replacesId.trim().slice(0, 80);
    }

    return cleaned;
}

function sanitizeImportedLog(log) {
    if (!log || typeof log !== 'object' || Array.isArray(log)) return null;
    if (typeof log.id !== 'string' || !log.id.trim() || log.id.length > 80 || hasDisallowedControlChars(log.id)) return null;
    if (typeof log.medId !== 'string' || !log.medId.trim() || log.medId.length > 80 || hasDisallowedControlChars(log.medId)) return null;
    if (!['taken', 'missed', 'snoozed', 'signed'].includes(log.action)) return null;
    if (typeof log.timestamp !== 'string' || !Number.isFinite(Date.parse(log.timestamp))) return null;
    if (log.dateKey !== undefined && log.dateKey !== null && !isValidIsoDateStr(log.dateKey)) return null;
    if (log.medName !== undefined && (typeof log.medName !== 'string' || log.medName.length > 120 || hasDisallowedControlChars(log.medName))) return null;
    const isValidTimeSlot = (slot) => slot === 'Si besoin' || sanitizeTimeInput(slot) === slot;
    if (log.timeSlot !== undefined && log.timeSlot !== null && (typeof log.timeSlot !== 'string' || log.timeSlot.length > 40 || !isValidTimeSlot(log.timeSlot))) return null;
    if (log.time !== undefined && log.time !== null && (typeof log.time !== 'string' || log.time.length > 40 || !isValidTimeSlot(log.time))) return null;
    if (log.doseKey !== undefined && log.doseKey !== null && (typeof log.doseKey !== 'string' || log.doseKey.length > 120 || hasDisallowedControlChars(log.doseKey))) return null;

    return {
        id: log.id.trim(),
        medId: log.medId.trim(),
        doseKey: log.doseKey || null,
        medName: (log.medName || 'Médicament').trim().slice(0, 120) || 'Médicament',
        timeSlot: log.timeSlot ?? log.time ?? null,
        time: log.time ?? log.timeSlot ?? null,
        action: log.action,
        dateKey: log.dateKey || window.ScheduleEngine.toDateKey(new Date(log.timestamp)),
        timestamp: new Date(log.timestamp).toISOString()
    };
}

/**
 * Revérifie les approbations jointes à une sauvegarde. Une entrée qui ne peut
 * plus être prouvée reste verrouillée et attribuée, mais repasse « non signée ».
 */
async function revalidateImportedSignatures(entries) {
    const approvals = new Map();
    entries.forEach(entry => {
        const att = entry && entry.attribution;
        if (!att || !att.approval) return;
        const id = att.approvalId || 'sans-id';
        if (!approvals.has(id)) approvals.set(id, att.approval);
    });

    const now = V5Crypto.effectiveNow(AppState.meta);
    const verified = new Map();
    for (const [id, approval] of approvals) {
        try {
            const verdict = await V5Crypto.verifySessionApproval(approval, {
                now,
                revocation: AppState.meta && AppState.meta.revocation
            });
            verified.set(id, verdict.ok ? approval : null);
        } catch (_) {
            verified.set(id, null);
        }
    }

    for (const entry of entries) {
        const att = entry && entry.attribution;
        if (!att || att.assurance !== 'signed') continue;
        const approval = verified.get(att.approvalId || 'sans-id');
        let keep = false;
        if (approval) {
            const item = approval.claim.items.find(i => i.id === entry.id);
            if (item && item.h === await signedEntryHash(entry)) keep = true;
        }
        if (!keep) {
            att.assurance = 'witnessed_scan';
            att.signedAt = null;
            att.approvalId = null;
            att.approval = null;
            entry.assurance = 'witnessed_scan';
        }
    }
}

async function importVaultJson(file) {
    if (!AppState.isUnlocked || !file) return;
    try {
        if (file.name && !file.name.toLowerCase().endsWith('.json')) {
            alert('Format de fichier invalide : sélectionnez un fichier .json.');
            return;
        }
        if (file.size > MAX_IMPORT_FILE_BYTES) {
            alert(`Fichier trop volumineux (max ${Math.round(MAX_IMPORT_FILE_BYTES / (1024 * 1024))} Mo).`);
            return;
        }
        const text = await file.text();
        const data = safeParseBackupJson(text);
        if (!data || typeof data !== 'object' || Array.isArray(data) || !Array.isArray(data.medications)) {
            alert("Format invalide : données de médicaments introuvables.");
            return;
        }
        const topKeys = Object.keys(data);
        if (topKeys.some(key => !ALLOWED_BACKUP_KEYS.has(key))) {
            alert('Format invalide : propriétés inattendues dans la sauvegarde JSON.');
            return;
        }
        if (data.app !== undefined && data.app !== 'Pilulier Maman') {
            alert('Format invalide : cette sauvegarde ne provient pas de Pilulier Maman.');
            return;
        }
        const rawLogs = Array.isArray(data.logs) ? data.logs : [];
        if (data.logs !== undefined && !Array.isArray(data.logs)) {
            alert("Format invalide : l'historique des prises doit être une liste.");
            return;
        }
        const rawArchived = Array.isArray(data.archivedMedications) ? data.archivedMedications : [];
        if (data.archivedMedications !== undefined && !Array.isArray(data.archivedMedications)) {
            alert("Format invalide : les entrées archivées doivent être une liste.");
            return;
        }
        const rawPractitioners = Array.isArray(data.practitioners) ? data.practitioners : [];
        if (data.practitioners !== undefined && !Array.isArray(data.practitioners)) {
            alert('Format invalide : la liste des praticiens doit être une liste.');
            return;
        }
        if (data.patientProfile !== undefined && (!data.patientProfile || typeof data.patientProfile !== 'object' || Array.isArray(data.patientProfile))) {
            alert('Format invalide : la fiche patient doit être un objet.');
            return;
        }
        if (data.medications.length > MAX_IMPORT_MEDICATIONS || rawLogs.length > MAX_IMPORT_LOGS
            || rawArchived.length > MAX_ARCHIVED_MEDICATIONS || rawPractitioners.length > MAX_IMPORT_PRACTITIONERS) {
            alert(`Sauvegarde trop volumineuse (max ${MAX_IMPORT_MEDICATIONS} médicaments, ${MAX_IMPORT_LOGS} entrées d'historique, ${MAX_ARCHIVED_MEDICATIONS} archives et ${MAX_IMPORT_PRACTITIONERS} praticiens).`);
            return;
        }

        const sanitizedMedications = data.medications.map(sanitizeImportedMedication);
        const sanitizedLogs = rawLogs.map(sanitizeImportedLog);
        const sanitizedArchived = rawArchived.map(sanitizeImportedArchived);
        const sanitizedPractitioners = sanitizePractitioners(rawPractitioners);
        const hasUniqueMedIds = new Set(sanitizedMedications.filter(Boolean).map(med => med.id)).size === data.medications.length;
        const hasUniqueLogIds = new Set(sanitizedLogs.filter(Boolean).map(log => log.id)).size === rawLogs.length;
        const hasUniqueArchivedIds = new Set(sanitizedArchived.filter(Boolean).map(med => med.id)).size === rawArchived.length;

        if (sanitizedMedications.some(m => !m) || sanitizedLogs.some(l => !l) || sanitizedArchived.some(m => !m)
            || !hasUniqueMedIds || !hasUniqueLogIds || !hasUniqueArchivedIds
            || sanitizedPractitioners.length !== rawPractitioners.length) {
            alert('Format de sauvegarde invalide ou incomplet. Aucune donnée n’a été importée.');
            return;
        }

        // Une mention « signé » doit rester prouvable : chaque approbation jointe est revérifiée.
        await revalidateImportedSignatures(sanitizedMedications.concat(sanitizedArchived));

        const merge = window.confirm(`Sauvegarde trouvée (${sanitizedMedications.length} médicament(s), ${sanitizedArchived.length} archive(s)).\n\nCliquez sur OK pour fusionner avec vos données actuelles, ou sur Annuler pour les remplacer.`);
        let nextMedications = cloneVaultData().medications;
        let nextLogs = cloneVaultData().logs;
        let nextArchived = cloneVaultData().archivedMedications;
        let nextPractitioners = cloneVaultData().practitioners;
        let nextProfile = cloneVaultData().patientProfile;
        const incomingProfile = sanitizePatientProfile(data.patientProfile);
        const hasIncomingProfile = Object.values(incomingProfile).some(Boolean);
        if (hasIncomingProfile) {
            nextProfile = merge
                ? Object.fromEntries(Object.keys(EMPTY_PATIENT_PROFILE).map(key =>
                    [key, incomingProfile[key] || nextProfile[key] || '']))
                : incomingProfile;
        }
        if (merge) {
            sanitizedMedications.forEach(newM => {
                const idx = nextMedications.findIndex(m => m.id === newM.id);
                if (idx !== -1) nextMedications[idx] = newM;
                else nextMedications.push(newM);
            });
            sanitizedLogs.forEach(newL => {
                if (!nextLogs.some(l => l.id === newL.id)) nextLogs.push(newL);
            });
            sanitizedArchived.forEach(newA => {
                if (!nextArchived.some(a => a.id === newA.id)) nextArchived.push(newA);
            });
            sanitizedPractitioners.forEach(newP => {
                const idx = nextPractitioners.findIndex(p => p.fingerprint === newP.fingerprint);
                // L'épinglage est TOFU : une autre clé pour la même empreinte ne remplace jamais la locale.
                if (idx === -1) nextPractitioners.push(newP);
                else if (nextPractitioners[idx].pubKey === newP.pubKey
                    && Date.parse(newP.lastSeenAt) > Date.parse(nextPractitioners[idx].lastSeenAt)) {
                    nextPractitioners[idx] = newP;
                }
            });
        } else {
            nextMedications = sanitizedMedications;
            nextLogs = sanitizedLogs;
            nextArchived = sanitizedArchived;
            nextPractitioners = sanitizedPractitioners;
        }
        if (nextMedications.length > MAX_IMPORT_MEDICATIONS || nextLogs.length > MAX_IMPORT_LOGS
            || nextArchived.length > MAX_ARCHIVED_MEDICATIONS || nextPractitioners.length > MAX_IMPORT_PRACTITIONERS) {
            alert('La fusion dépasse la capacité maximale autorisée.');
            return;
        }

        // Une restauration ne peut ni retirer ni réécrire une entrée verrouillée :
        // les versions verrouillées du coffre reprennent toujours la main.
        const lockedNow = AppState.medications.filter(m => m.locked);
        lockedNow.forEach(current => {
            const idx = nextMedications.findIndex(m => m.id === current.id);
            if (idx === -1) nextMedications.push(current);
            else nextMedications[idx] = current;
        });
        if (nextMedications.length > MAX_IMPORT_MEDICATIONS) {
            alert('La fusion dépasse la capacité maximale autorisée.');
            return;
        }

        AppState.medications = nextMedications;
        AppState.logs = nextLogs;
        AppState.archivedMedications = nextArchived.slice(0, MAX_ARCHIVED_MEDICATIONS);
        AppState.practitioners = nextPractitioners;
        AppState.patientProfile = sanitizePatientProfile(nextProfile);
        if (!await persistVault()) return;
        renderAll();
        alert("Sauvegarde importée avec succès !");
    } catch (err) {
        recordDiagnostic('backup_import_failed');
        alert("Erreur lors de l'importation : " + err.message);
    }
}

function sanitizeCsvCell(value) {
    let str = String(value ?? '');
    // Neutralize formula injection triggers even with leading whitespace: =, +, -, @, tabs, CR
    if (/^\s*[=+\-@\t\r]/.test(str)) {
        str = "'" + str;
    }
    return `"${str.replace(/"/g, '""')}"`;
}

function exportHistoryCsv() {
    if (!AppState.isUnlocked) return;
    if (!AppState.logs || AppState.logs.length === 0) {
        alert("Aucun historique disponible pour l'exportation.");
        return;
    }
    if (!window.confirm('Cet export CSV contient votre historique de prises en texte lisible. Enregistrez-le uniquement dans un emplacement privé. Continuer ?')) return;
    const header = "Date,Heure,Medicament,Heure_Prevue,Action,Ajoute_par,Signe\n";
    const rows = AppState.logs.map(log => {
        const d = new Date(log.timestamp);
        const dateFallback = window.ScheduleEngine ? window.ScheduleEngine.toDateKey(d) : d.toISOString().split('T')[0];
        const dateStr = sanitizeCsvCell(log.dateKey || dateFallback);
        const timeStr = sanitizeCsvCell(d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }));
        const medName = sanitizeCsvCell(log.medName);
        const timeSlot = sanitizeCsvCell(log.timeSlot || log.time || '');
        const action = sanitizeCsvCell(log.action || '');

        // Auteur et état de signature, retrouvés depuis le médicament ou son archive.
        const med = AppState.medications.find(m => m.id === log.medId)
            || AppState.archivedMedications.find(m => m.id === log.medId);
        const author = sanitizeCsvCell(med && med.attribution ? med.attribution.holder : '');
        let signedText = '';
        if (med && med.locked) {
            const signed = med.assurance === 'signed' || (med.attribution && med.attribution.assurance === 'signed');
            const stamp = signed && med.attribution && med.attribution.signedAt ? med.attribution.signedAt : null;
            signedText = signed
                ? 'Oui' + (stamp && Number.isFinite(Date.parse(stamp)) ? ' le ' + new Date(stamp).toLocaleDateString('fr-FR') : '')
                : 'Non';
        }
        return `${dateStr},${timeStr},${medName},${timeSlot},${action},${author},${sanitizeCsvCell(signedText)}`;
    }).join("\n");

    const fileDate = window.ScheduleEngine ? window.ScheduleEngine.toDateKey(new Date()) : new Date().toISOString().split('T')[0];
    const blob = new Blob([header + rows], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `Historique_Pilulier_Maman_${fileDate}.csv`;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 60000);
}

async function resetAllUserData() {
    if (!AppState.isUnlocked) {
        alert("Veuillez d'abord déverrouiller l'application.");
        return;
    }
    const confirm1 = window.confirm("ATTENTION : Cette action va effacer définitivement l'ensemble de vos médicaments, historiques et coffre chiffré de cet appareil.\n\nÊtes-vous absolument certain de vouloir tout réinitialiser ?");
    if (!confirm1) return;
    const promptVal = window.prompt("Pour confirmer la suppression définitive de toutes les données, veuillez saisir 'SUPPRIMER' en majuscules :");
    if (promptVal !== 'SUPPRIMER') {
        alert("Réinitialisation annulée : mot de confirmation incorrect.");
        return;
    }
    try {
        localStorage.removeItem('vault_record');
        localStorage.removeItem('pilulier_diagnostics');
        localStorage.removeItem('encrypted_vault');
        localStorage.removeItem('vault_salt');
        // La remise à zéro efface aussi l'accord : il sera redemandé au prochain lancement.
        if (window.PMConsent) window.PMConsent.withdraw();
        resetAuthLockoutState();
        AppState.medications = [];
        AppState.logs = [];
        AppState.archivedMedications = [];
        AppState.practitioners = [];
        AppState.medicationSession = null;
        AppState.activeKey = null;
        AppState.persistedSnapshot = null;
        lockVault();
        initCryptoSalt();
        alert("Toutes les données locales ont été effacées avec succès.");
        renderAll();
    } catch (err) {
        alert("Erreur lors de la réinitialisation : " + err.message);
    }
}

async function persistVault(keyInstance = AppState.activeKey, saltInstance = AppState.salt) {
    if (!keyInstance) return false;
    const payload = {
        medications: AppState.medications,
        logs: AppState.logs,
        archivedMedications: AppState.archivedMedications,
        practitioners: AppState.practitioners,
        patientProfile: AppState.patientProfile,
        medicalRecords: AppState.medicalRecords,
        meta: AppState.meta
    };
    try {
        const version = 2;
        const aad = CryptoEngine.buildVaultAad(version, saltInstance);
        const encryptedVault = await CryptoEngine.encryptData(payload, keyInstance, aad);
        const record = {
            version,
            salt: Array.from(saltInstance),
            encryptedVault
        };
        localStorage.setItem('vault_record', JSON.stringify(record));
        try {
            localStorage.removeItem('encrypted_vault');
            localStorage.removeItem('vault_salt');
        } catch (_) {}
        AppState.persistedSnapshot = cloneVaultData(payload);
        return true;
    } catch (error) {
        recordDiagnostic('vault_persist_failed');
        if (AppState.persistedSnapshot) {
            AppState.medications = AppState.persistedSnapshot.medications;
            AppState.logs = AppState.persistedSnapshot.logs;
            if (AppState.isUnlocked) renderAll();
        }
        console.error('Unable to persist encrypted vault:', error);
        alert('Les modifications n’ont pas été enregistrées. Vérifiez le stockage disponible et réessayez.');
        return false;
    }
}

function cloneVaultData(data = {
    medications: AppState.medications,
    logs: AppState.logs,
    archivedMedications: AppState.archivedMedications,
    practitioners: AppState.practitioners,
    patientProfile: AppState.patientProfile,
    medicalRecords: AppState.medicalRecords,
    meta: AppState.meta
}) {
    return JSON.parse(JSON.stringify(data));
}

/* ------------------------------------------------------------------ */
/* V5 : métadonnées du coffre                                           */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* Praticiens et entrées verrouillées                                  */
/* ------------------------------------------------------------------ */

/** Durée d'une session ouverte par un badge : au-delà, les ajouts redeviennent patient. */
const PRACTITIONER_SESSION_MS = 20 * 60 * 1000;
const ROLE_LABELS = { doctor: 'Médecin', pharmacist: 'Pharmacien' };

/* ------------------------------------------------------------------ */
/* Pastilles : repère visuel pour reconnaître le médicament             */
/* ------------------------------------------------------------------ */

/** Choisit une couleur stable à partir du nom quand le patient n'a rien choisi. */
function pillColorKey(med) {
    if (med && Object.prototype.hasOwnProperty.call(PILL_COLORS, med.pillColor)) return med.pillColor;
    const name = String(med && med.name || '');
    let hash = 0;
    for (let i = 0; i < name.length; i++) hash = (hash * 31 + name.charCodeAt(i)) >>> 0;
    return PILL_AUTO_ORDER[hash % PILL_AUTO_ORDER.length];
}

function pillShapeKey(med) {
    return med && PILL_SHAPES.includes(med.pillShape) ? med.pillShape : 'round';
}

/** Petit SVG de pastille, sans texte : le nom reste lisible à côté. */
function pillIcon(med, size) {
    const dimension = size === 'lg' ? 34 : 24;
    const color = PILL_COLORS[pillColorKey(med)];
    const shape = pillShapeKey(med);
    const span = document.createElement('span');
    span.className = 'pill-icon' + (size === 'lg' ? ' pill-icon-lg' : '');
    span.setAttribute('aria-hidden', 'true');

    let drawing;
    if (shape === 'capsule') {
        drawing = `<rect x="3" y="9" width="18" height="6" rx="3" fill="${color}" stroke="#334155" stroke-width="1"/>
            <path d="M12 9v6" stroke="#334155" stroke-width="1"/>
            <path d="M4.5 12h6" stroke="#ffffff" stroke-opacity="0.7" stroke-width="1"/>`;
    } else if (shape === 'oval') {
        drawing = `<ellipse cx="12" cy="12" rx="9" ry="5.5" fill="${color}" stroke="#334155" stroke-width="1"/>
            <path d="M4 12h16" stroke="#ffffff" stroke-opacity="0.55" stroke-width="1"/>`;
    } else {
        drawing = `<circle cx="12" cy="12" r="8" fill="${color}" stroke="#334155" stroke-width="1"/>
            <path d="M6.5 12h11" stroke="#334155" stroke-opacity="0.55" stroke-width="1"/>`;
    }
    span.innerHTML = `<svg viewBox="0 0 24 24" width="${dimension}" height="${dimension}" aria-hidden="true">${drawing}</svg>`;
    return span;
}

/** Aperçu dans le formulaire, mis à jour à chaque changement de couleur/forme. */
function updatePillPreview() {
    if (!el.medPillPreview) return;
    el.medPillPreview.textContent = '';
    el.medPillPreview.appendChild(pillIcon({
        name: el.medName ? el.medName.value : '',
        pillColor: el.medPillColor ? el.medPillColor.value : 'auto',
        pillShape: el.medPillShape ? el.medPillShape.value : 'auto'
    }, 'lg'));
}

/* ------------------------------------------------------------------ */
/* Fiche patient et QR d'identité                                      */
/* ------------------------------------------------------------------ */

const PATIENT_ID_PREFIX = 'PMID.';

function patientProfilePayload(profile) {
    const data = {
        v: 1,
        typ: 'v5-patient-id',
        ...profile,
        updatedAt: new Date().toISOString()
    };
    return PATIENT_ID_PREFIX + V5Crypto.b64uFromBytes(new TextEncoder().encode(JSON.stringify(data)));
}

function drawSimpleQr(canvas, text, level) {
    if (!canvas || typeof window.qrcode !== 'function') return false;
    const qr = window.qrcode(0, level || 'M');
    qr.addData(text);
    qr.make();
    const count = qr.getModuleCount();
    const margin = 4;
    const scale = Math.max(2, Math.floor(420 / (count + margin * 2)));
    const size = (count + margin * 2) * scale;
    canvas.width = size;
    canvas.height = size;
    canvas.style.width = '100%';
    canvas.style.maxWidth = '240px';
    canvas.style.height = 'auto';
    const ctx = canvas.getContext('2d');
    if (!ctx) return false;
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, size, size);
    ctx.fillStyle = '#000000';
    for (let row = 0; row < count; row++) {
        for (let col = 0; col < count; col++) {
            if (qr.isDark(row, col)) {
                ctx.fillRect((col + margin) * scale, (row + margin) * scale, scale, scale);
            }
        }
    }
    return true;
}

function fillPatientIdForm() {
    const profile = AppState.patientProfile || EMPTY_PATIENT_PROFILE;
    const setValue = (id, value) => {
        const input = document.getElementById(id);
        if (input) input.value = value || '';
    };
    setValue('patientIdName', profile.name);
    setValue('patientIdBirth', profile.birthDate);
    setValue('patientIdBlood', profile.bloodGroup);
    setValue('patientIdAllergies', profile.allergies);
    setValue('patientIdContactName', profile.contactName);
    setValue('patientIdContactPhone', profile.contactPhone);
    setValue('patientIdDoctor', profile.doctor);
}

function refreshPatientIdQr() {
    const profile = AppState.patientProfile || EMPTY_PATIENT_PROFILE;
    if (el.patientIdMessage) {
        el.patientIdMessage.textContent = Object.values(profile).some(Boolean)
            ? 'Le QR contient votre nom, votre date de naissance, vos allergies et un contact d’urgence.'
            : 'Remplissez la fiche, puis enregistrez pour créer le QR.';
        el.patientIdMessage.className = 'text-[11px] text-slate-500 dark:text-slate-400 mt-2';
    }
    if (!el.patientIdCanvas) return;
    if (!Object.values(profile).some(Boolean)) {
        const ctx = el.patientIdCanvas.getContext('2d');
        if (ctx) ctx.clearRect(0, 0, el.patientIdCanvas.width, el.patientIdCanvas.height);
        return;
    }
    drawSimpleQr(el.patientIdCanvas, patientProfilePayload(profile), 'L');
}

async function savePatientIdForm() {
    if (!AppState.isUnlocked) return;
    const read = (id, max) => {
        const input = document.getElementById(id);
        return input ? input.value.trim().slice(0, max) : '';
    };
    const profile = sanitizePatientProfile({
        name: read('patientIdName', 80),
        birthDate: read('patientIdBirth', 10),
        bloodGroup: read('patientIdBlood', 3),
        allergies: read('patientIdAllergies', 300),
        contactName: read('patientIdContactName', 80),
        contactPhone: read('patientIdContactPhone', 40),
        doctor: read('patientIdDoctor', 120)
    });
    AppState.patientProfile = profile;
    if (!await persistVault()) return;
    fillPatientIdForm();
    refreshPatientIdQr();
    if (el.patientIdMessage) {
        el.patientIdMessage.textContent = window.DwayaI18n.t('patient_saved');
        el.patientIdMessage.className = 'text-[11px] text-emerald-700 dark:text-emerald-300 mt-2';
    }
}


function normalizeIsoOrNull(value) {
    return Number.isFinite(Date.parse(value)) ? new Date(value).toISOString() : null;
}

/** Nettoie la liste des praticiens épinglés lue depuis le coffre. */
function sanitizePractitioners(raw) {
    if (!Array.isArray(raw)) return [];
    return raw
        .filter(p => p && typeof p === 'object' && !Array.isArray(p))
        .map(p => ({
            fingerprint: typeof p.fingerprint === 'string' ? p.fingerprint.slice(0, 40) : '',
            pubKey: typeof p.pubKey === 'string' ? p.pubKey.slice(0, 400) : '',
            holder: typeof p.holder === 'string' ? p.holder.slice(0, 120) : '',
            role: p.role === 'pharmacist' ? 'pharmacist' : 'doctor',
            specialty: typeof p.specialty === 'string' ? p.specialty.slice(0, 60) : '',
            regNo: typeof p.regNo === 'string' ? p.regNo.slice(0, 40) : '',
            licenseSerial: typeof p.licenseSerial === 'string' ? p.licenseSerial.slice(0, 40) : '',
            licenseExpiresAt: normalizeIsoOrNull(p.licenseExpiresAt),
            attestation: V5Crypto.validateAttestationShape(p.attestation) === null ? p.attestation : null,
            firstSeenAt: normalizeIsoOrNull(p.firstSeenAt),
            lastSeenAt: normalizeIsoOrNull(p.lastSeenAt)
        }))
        .filter(p => p.fingerprint && p.pubKey);
}

/**
 * Champs d'attribution d'une entrée verrouillée, avec la preuve de signature.
 * La mention « signed » exige l'approbation complète ; elle est revérifiée à l'import.
 */
function sanitizeAttribution(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
    const fingerprint = typeof raw.fingerprint === 'string' ? raw.fingerprint.trim().slice(0, 40) : '';
    const approval = raw.approval && V5Crypto.validateSessionApproval(raw.approval) === null ? raw.approval : null;
    const signed = raw.assurance === 'signed' && Boolean(approval);
    if (!fingerprint && !approval) return null;
    return {
        fingerprint,
        holder: String(raw.holder || '').slice(0, 120),
        role: raw.role === 'pharmacist' ? 'pharmacist' : 'doctor',
        specialty: String(raw.specialty || '').slice(0, 60),
        licenseSerial: String(raw.licenseSerial || '').slice(0, 40),
        addedAt: normalizeIsoOrNull(raw.addedAt),
        assurance: signed ? 'signed' : 'witnessed_scan',
        signedAt: signed ? normalizeIsoOrNull(raw.signedAt) : null,
        approvalId: signed && typeof raw.approvalId === 'string' ? raw.approvalId.slice(0, 40) : null,
        approval
    };
}

/** Nettoie les entrées archivées : elles gardent leur attribution, leur motif et le lien de remplacement. */
function sanitizeMedicalRecords(raw) {
    if (!Array.isArray(raw)) return [];
    return raw
        .filter(rec => rec && typeof rec === 'object' && !Array.isArray(rec))
        .filter(rec => typeof rec.id === 'string' && rec.id.trim())
        .slice(0, 5000)
        .map(rec => ({
            id: String(rec.id).trim().slice(0, 80),
            type: typeof rec.type === 'string' ? rec.type.trim().slice(0, 40) : 'vitals',
            date: normalizeIsoOrNull(rec.date) || new Date().toISOString(),
            data: (rec.data && typeof rec.data === 'object' && !Array.isArray(rec.data)) ? rec.data : {}
        }));
}

function sanitizeArchivedMedications(raw) {
    if (!Array.isArray(raw)) return [];
    return raw
        .filter(med => med && typeof med === 'object' && !Array.isArray(med))
        .filter(med => typeof med.id === 'string' && med.id.trim() && typeof med.name === 'string')
        .slice(0, MAX_ARCHIVED_MEDICATIONS)
        .map(med => {
            const attribution = sanitizeAttribution(med.attribution);
            return {
                ...med,
                id: med.id.trim().slice(0, 80),
                name: med.name.trim().slice(0, 120),
                locked: Boolean(med.locked),
                archiveReason: typeof med.archiveReason === 'string' ? med.archiveReason.slice(0, 200) : '',
                archivedAt: normalizeIsoOrNull(med.archivedAt),
                archivedBy: 'patient',
                assurance: attribution ? attribution.assurance : undefined,
                replacedById: typeof med.replacedById === 'string' ? med.replacedById.slice(0, 80) : null,
                attribution
            };
        });
}

/** Entrée archivée lue depuis une sauvegarde JSON : validation stricte comme un médicament. */
function sanitizeImportedArchived(med) {
    const clean = sanitizeImportedMedication(med);
    if (!clean) return null;
    return {
        ...clean,
        locked: Boolean(med.locked),
        archiveReason: typeof med.archiveReason === 'string' ? med.archiveReason.slice(0, 200) : '',
        archivedAt: normalizeIsoOrNull(med.archivedAt),
        archivedBy: 'patient',
        replacedById: typeof med.replacedById === 'string' ? med.replacedById.trim().slice(0, 80) : null
    };
}

/** Session praticien en cours, ou null si absente ou expirée. */
function getActivePractitionerSession() {
    const session = AppState.medicationSession;
    if (!session) return null;
    if (!Number.isFinite(session.expiresAt) || session.expiresAt <= Date.now()) {
        AppState.medicationSession = null;
        AppState.sessionSigningKey = null;
        return null;
    }
    return session;
}

function setPractitionerBadgeError(message) {
    const box = el.practitionerBadgeError;
    if (!box) return;
    if (!message) {
        box.textContent = '';
        box.classList.add('hidden');
        return;
    }
    box.textContent = message;
    box.classList.remove('hidden');
}

function fingerprintShort(fingerprint) {
    if (typeof fingerprint !== 'string' || fingerprint.length < 8) return '—';
    try {
        const bytes = V5Crypto.bytesFromB64u(fingerprint);
        const hex = Array.from(bytes.slice(0, 8)).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
        return (hex.match(/.{1,4}/g) || []).join(' ');
    } catch (_) {
        return fingerprint.slice(0, 16);
    }
}

/**
 * Enregistre un praticien à partir du code de son badge (PM5B.).
 * Vérification hors ligne : signature racine, empreinte, échéance, révocation connue.
 * L'empreinte est épinglée (TOFU) ; une autre clé pour la même empreinte est refusée.
 * Ouvre une session courte pendant laquelle les ajouts sont verrouillés.
 */
async function registerPractitionerFromBadge() {
    if (!AppState.isUnlocked) return;
    setPractitionerBadgeError('');

    const raw = el.practitionerBadgeInput ? el.practitionerBadgeInput.value : '';
    const payload = extractBadgePayload(raw);
    const sessionBadge = V5Crypto.decodeSessionBadge(payload);
    const attestation = sessionBadge ? sessionBadge.attestation : V5Crypto.decodeBadge(payload);
    if (!attestation) {
        setPractitionerBadgeError('Code illisible : scannez le QR du badge (il commence par PM5S. ou PM5B.).');
        return;
    }

    const verdict = await V5Crypto.verifyAttestation(attestation, { now: V5Crypto.effectiveNow(AppState.meta) });
    if (!verdict.ok) {
        setPractitionerBadgeError('Badge refusé : ' + V5Crypto.verifyReasonLabel(verdict.reason) + '.');
        return;
    }

    if (sessionBadge) {
        const delegationVerdict = await V5Crypto.verifySessionDelegation(
            sessionBadge.delegation,
            attestation,
            { now: V5Crypto.effectiveNow(AppState.meta) }
        );
        if (!delegationVerdict.ok) {
            setPractitionerBadgeError('Badge refusé : ' + V5Crypto.verifyReasonLabel(delegationVerdict.reason) + '.');
            return;
        }
    }

    const revoked = V5Crypto.isRevoked(AppState.meta && AppState.meta.revocation, attestation.fingerprint);
    if (revoked) {
        setPractitionerBadgeError('Badge refusé : praticien révoqué (' + V5Crypto.reasonLabel(revoked.reason) + ').');
        return;
    }

    const existing = AppState.practitioners.find(p => p.fingerprint === attestation.fingerprint);
    if (existing && existing.pubKey !== attestation.pubKey) {
        setPractitionerBadgeError('Refusé : cette empreinte est déjà enregistrée avec une autre clé.');
        return;
    }

    const stamp = new Date().toISOString();
    const record = {
        fingerprint: attestation.fingerprint,
        pubKey: attestation.pubKey,
        holder: attestation.holder,
        role: attestation.role,
        specialty: typeof attestation.specialty === 'string' ? attestation.specialty : '',
        regNo: typeof attestation.regNo === 'string' ? attestation.regNo : '',
        licenseSerial: attestation.serial,
        licenseExpiresAt: attestation.expiresAt,
        attestation,
        firstSeenAt: existing ? existing.firstSeenAt : stamp,
        lastSeenAt: stamp
    };

    if (existing) {
        Object.assign(existing, record);
    } else {
        if (AppState.practitioners.length >= MAX_IMPORT_PRACTITIONERS) {
            setPractitionerBadgeError(`Liste pleine (${MAX_IMPORT_PRACTITIONERS} praticiens). Oubliez un praticien avant d’en ajouter un autre.`);
            return;
        }
        AppState.practitioners.push(record);
    }

    const delegationExpiry = sessionBadge ? Date.parse(sessionBadge.delegation.expiresAt) : 0;
    const effectiveNowAtScan = V5Crypto.effectiveNow(AppState.meta);
    const remainingDelegationMs = sessionBadge && Number.isFinite(delegationExpiry)
        ? delegationExpiry - effectiveNowAtScan
        : 0;
    const sessionExpiry = Date.now() + PRACTITIONER_SESSION_MS;
    AppState.medicationSession = {
        fingerprint: record.fingerprint,
        holder: record.holder,
        role: record.role,
        specialty: record.specialty,
        licenseSerial: record.licenseSerial,
        expiresAt: sessionBadge && Number.isFinite(delegationExpiry)
            ? Math.min(sessionExpiry, delegationExpiry)
            : sessionExpiry
    };

    // La clé de session ne quitte jamais la mémoire : elle expirera avec le badge.
    AppState.sessionSigningKey = sessionBadge ? {
        fingerprint: sessionBadge.delegation.fingerprint,
        privateJwk: sessionBadge.sessionKey,
        delegation: sessionBadge.delegation,
        expiresAt: delegationExpiry,
        // Durée restante mesurée sur une horloge monotone : un recul de
        // l’horloge système ne prolonge pas la session de signature.
        expiresAtMono: sessionMonotonicNow() + Math.max(0, remainingDelegationMs)
    } : null;

    if (el.practitionerBadgeInput) el.practitionerBadgeInput.value = '';
    if (!await persistVault()) return;
    renderAll();
    alert(`Praticien vérifié : ${record.holder} (${ROLE_LABELS[record.role] || 'praticien'}).\n\n` +
        (sessionBadge
            ? 'Session de signature ouverte pour 15 minutes : ajoutez les médicaments, puis signez-les en un geste.'
            : `Session ouverte ${Math.round(PRACTITIONER_SESSION_MS / 60000)} minutes. Ce badge imprimé ne permet pas de signer : présentez le badge à l’écran pour signer en un geste.`));
}

function endPractitionerSession() {
    AppState.medicationSession = null;
    AppState.sessionSigningKey = null;
    renderAll();
}

/** Horloge monotone : continue d’avancer même si l’horloge système recule. */
function sessionMonotonicNow() {
    return (typeof performance !== 'undefined' && typeof performance.now === 'function')
        ? performance.now()
        : Date.now();
}

/** Vérifie que la clé de session est encore valable pour ce praticien. */
function activeSessionSigningKey(fingerprint) {
    const key = AppState.sessionSigningKey;
    if (!key || key.fingerprint !== fingerprint) return null;
    if (!Number.isFinite(key.expiresAt) || !Number.isFinite(key.expiresAtMono) ||
        key.expiresAt <= V5Crypto.effectiveNow(AppState.meta) ||
        key.expiresAtMono <= sessionMonotonicNow()) {
        AppState.sessionSigningKey = null;
        return null;
    }
    return key;
}

/* ------------------------------------------------------------------ */
/* Signature des entrées d'une session praticien                      */
/* ------------------------------------------------------------------ */

const MAX_SESSION_CODE_LEN = 200000;

function setSessionApprovalError(message) {
    const box = el.sessionApprovalError;
    if (!box) return;
    if (!message) {
        box.textContent = '';
        box.classList.add('hidden');
        return;
    }
    box.textContent = message;
    box.classList.remove('hidden');
}

function setSessionClaimStatus(message, isError) {
    const box = el.sessionClaimStatus;
    if (!box) return;
    if (!message) {
        box.textContent = '';
        box.classList.add('hidden');
        return;
    }
    box.textContent = message;
    box.className = isError
        ? 'text-xs text-rose-600 dark:text-rose-400 mt-1'
        : 'text-xs text-emerald-700 dark:text-emerald-300 mt-1';
    box.classList.remove('hidden');
}

/** Champs couverts par la signature : tout changement les invalide. */
function signedEntrySnapshot(med) {
    return {
        id: med.id,
        name: med.name,
        dosage: med.dosage || '',
        specialty: med.specialty || '',
        instructions: med.instructions || '',
        frequency: med.frequency || '',
        asNeeded: Boolean(med.asNeeded),
        times: Array.isArray(med.times) ? med.times : [],
        time: med.time || '',
        timing: med.timing || {},
        schedule: med.schedule || {}
    };
}

async function signedEntryHash(med) {
    const bytes = new TextEncoder().encode(V5Crypto.canonicalJson(signedEntrySnapshot(med)));
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return V5Crypto.b64uFromBytes(new Uint8Array(digest).slice(0, 12));
}

/** Entrées verrouillées d'un praticien qui attendent encore sa signature. */
function pendingSignatureEntries(fingerprint) {
    return AppState.medications.filter(med =>
        med.locked &&
        med.assurance !== 'signed' &&
        med.attribution &&
        med.attribution.fingerprint === fingerprint
    );
}

/** Construit une demande de signature (PM5C.) pour un praticien épinglé. */
async function buildSessionClaim(fingerprint) {
    const practitioner = AppState.practitioners.find(p => p.fingerprint === fingerprint);
    if (!practitioner) return null;
    const entries = pendingSignatureEntries(fingerprint);
    if (entries.length === 0) return null;

    const items = [];
    for (const med of entries) {
        const times = Array.isArray(med.times) && med.times.length > 0
            ? med.times.join(' / ')
            : (med.asNeeded || med.frequency === 'prn' ? 'Si besoin' : (med.time || ''));
        items.push({
            id: med.id,
            name: med.name,
            dosage: med.dosage || '',
            times,
            h: await signedEntryHash(med)
        });
    }

    return {
        v: 1,
        typ: 'v5-session-claim',
        fingerprint,
        createdAt: new Date(V5Crypto.effectiveNow(AppState.meta)).toISOString(),
        items
    };
}

/** Affiche le code à faire signer par le praticien sur son propre appareil. */
async function requestEntrySignature(fingerprint) {
    if (!AppState.isUnlocked) return;
    setSessionApprovalError('');
    const claim = await buildSessionClaim(fingerprint);
    if (!claim) {
        setSessionClaimStatus('Aucune entrée en attente pour ce praticien.', true);
        return;
    }
    const code = V5Crypto.encodeSessionClaim(claim);
    if (el.sessionClaimBox) el.sessionClaimBox.classList.remove('hidden');
    if (el.sessionClaimCode) {
        el.sessionClaimCode.value = code;
        el.sessionClaimCode.focus();
        el.sessionClaimCode.select();
    }
    setSessionClaimStatus(`Code prêt : ${claim.items.length} entrée(s). Faites-le signer par le praticien, puis collez le code PM5A. ci-dessous.`);
}

/**
 * Importe l'approbation signée (PM5A.) et marque les entrées correspondantes
 * comme signées. Chaque entrée doit exister et correspondre à son empreinte.
 */
async function importSessionApproval(rawText) {
    if (!AppState.isUnlocked) return false;
    setSessionApprovalError('');

    const raw = typeof rawText === 'string' ? rawText.trim() : '';
    const code = raw.startsWith('{') ? (() => {
        try {
            const parsed = JSON.parse(raw);
            return parsed && typeof parsed.code === 'string' ? parsed.code.trim() : raw;
        } catch (_) {
            return raw;
        }
    })() : raw;

    if (!code) {
        setSessionApprovalError('Collez le code d’approbation reçu du praticien (il commence par PM5A.).');
        return false;
    }
    if (code.length > MAX_SESSION_CODE_LEN) {
        setSessionApprovalError('Code trop volumineux : ce n’est pas une approbation.');
        return false;
    }

    const approval = V5Crypto.decodeSessionCode(code, V5Crypto.SESSION_APPROVAL_PREFIX);
    if (!approval) {
        setSessionApprovalError('Approbation illisible : le code est incomplet ou modifié.');
        return false;
    }

    const verdict = await V5Crypto.verifySessionApproval(approval, {
        now: V5Crypto.effectiveNow(AppState.meta),
        revocation: AppState.meta && AppState.meta.revocation
    });
    if (!verdict.ok) {
        setSessionApprovalError('Approbation refusée : ' + V5Crypto.verifyReasonLabel(verdict.reason) + '.');
        return false;
    }

    const clinician = approval.clinician;
    const practitioner = AppState.practitioners.find(p => p.fingerprint === clinician.fingerprint);
    if (!practitioner) {
        setSessionApprovalError('Refusé : ce praticien n’est pas enregistré sur cet appareil.');
        return false;
    }
    if (practitioner.pubKey !== clinician.pubKey) {
        setSessionApprovalError('Refusé : cette empreinte est déjà enregistrée avec une autre clé.');
        return false;
    }

    const targets = [];
    for (const item of approval.claim.items) {
        const med = AppState.medications.find(m => m.id === item.id);
        if (!med || !med.attribution || med.attribution.fingerprint !== clinician.fingerprint) {
            setSessionApprovalError('Refusé : une entrée de la demande n’existe plus sur cet appareil.');
            return false;
        }
        const hash = await signedEntryHash(med);
        if (hash !== item.h) {
            setSessionApprovalError(`Refusé : « ${med.name} » a changé depuis la demande de signature.`);
            return false;
        }
        targets.push(med);
    }

    const codeDigest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(code));
    const approvalId = V5Crypto.b64uFromBytes(new Uint8Array(codeDigest).slice(0, 12));

    let applied = 0;
    let proofStored = false;
    const newlySigned = [];
    targets.forEach(med => {
        if (med.assurance === 'signed') return;
        newlySigned.push(med);
        med.assurance = 'signed';
        med.attribution.assurance = 'signed';
        med.attribution.signedAt = approval.issuedAt;
        if (approvalId) med.attribution.approvalId = approvalId;
        // La preuve complète est gardée une seule fois pour la sauvegarde JSON :
        // elle permet de revérifier la signature après une restauration.
        if (!proofStored) {
            med.attribution.approval = approval;
            proofStored = true;
        }
        applied++;
    });

    if (applied === 0) {
        setSessionApprovalError('Ces entrées sont déjà signées.');
        return false;
    }

    // Une ligne d'historique par entrée signée : un lecteur voit quand la preuve est arrivée.
    const signedAt = new Date().toISOString();
    const signedDateKey = window.ScheduleEngine ? window.ScheduleEngine.toDateKey(new Date()) : signedAt.split('T')[0];
    if (AppState.logs.length + newlySigned.length > MAX_IMPORT_LOGS) {
        AppState.logs = AppState.logs.slice(-Math.max(0, MAX_IMPORT_LOGS - newlySigned.length));
    }
    newlySigned.forEach(med => {
        AppState.logs.push({
            id: crypto.randomUUID(),
            medId: med.id,
            doseKey: null,
            medName: med.name,
            timeSlot: null,
            time: null,
            action: 'signed',
            dateKey: signedDateKey,
            timestamp: signedAt
        });
    });

    practitioner.lastSeenAt = new Date().toISOString();
    if (!await persistVault()) return false;
    if (el.sessionApprovalInput) el.sessionApprovalInput.value = '';
    if (el.sessionClaimBox) el.sessionClaimBox.classList.add('hidden');
    setSessionClaimStatus('');
    renderAll();

    if (el.sessionApprovalStatus) {
        el.sessionApprovalStatus.textContent = window.DwayaI18n.t('signatures_verified', { applied, holder: clinician.holder });
        el.sessionApprovalStatus.classList.remove('hidden');
    }
    return true;
}

/** Signature en un geste : la clé éphémère du badge signe les ajouts en attente. */
async function signSessionEntries() {
    if (!AppState.isUnlocked) return;
    setSessionApprovalError('');
    const session = getActivePractitionerSession();
    if (!session) {
        setSessionClaimStatus('Session terminée : scannez le badge pour rouvrir une session.', true);
        return;
    }
    const signingKey = activeSessionSigningKey(session.fingerprint);
    if (!signingKey) {
        setSessionClaimStatus('Autorisation expirée : scannez à nouveau le badge du praticien pour signer.', true);
        return;
    }
    const claim = await buildSessionClaim(session.fingerprint);
    if (!claim) {
        setSessionClaimStatus('Aucune entrée n’attend de signature.', true);
        return;
    }
    const practitioner = AppState.practitioners.find(p => p.fingerprint === session.fingerprint);
    const license = practitioner && practitioner.attestation;
    if (!practitioner || !license) {
        setSessionClaimStatus('Licence du praticien absente : scannez le badge à nouveau.', true);
        return;
    }

    const issuedNow = V5Crypto.effectiveNow(AppState.meta);
    V5Crypto.advanceClock(AppState.meta, issuedNow);

    const approval = {
        v: 1,
        typ: 'v5-session-approval',
        claim,
        clinician: {
            holder: license.holder,
            role: license.role,
            specialty: license.specialty || '',
            regNo: license.regNo || '',
            pubKey: practitioner.pubKey,
            fingerprint: practitioner.fingerprint,
            licenseSerial: license.serial,
            attestation: license
        },
        issuedAt: new Date(issuedNow).toISOString(),
        delegation: signingKey.delegation
    };

    try {
        const key = await V5Crypto.importPrivateKey(signingKey.privateJwk);
        const signed = await V5Crypto.signObject(approval, key);
        const ok = await importSessionApproval(V5Crypto.encodeSessionApproval(signed));
        if (ok) {
            setSessionClaimStatus(`Signé : ${claim.items.length} entrée(s) par ${license.holder}.`);
        }
    } catch (_) {
        recordDiagnostic('v5_session_sign_failed');
        setSessionClaimStatus('Signature impossible sur cet appareil.', true);
    }
}

/** Liste des praticiens avec le nombre d'entrées en attente de signature. */
function renderPendingSignatures() {
    if (!el.pendingSignatureList) return;
    el.pendingSignatureList.textContent = '';

    if (!AppState.isUnlocked) {
        const msg = document.createElement('p');
        msg.className = 'text-slate-400 text-sm';
        msg.textContent = 'Déverrouillez l’application pour signer les ajouts.';
        el.pendingSignatureList.appendChild(msg);
        return;
    }

    let total = 0;
    AppState.practitioners.forEach(practitioner => {
        const count = pendingSignatureEntries(practitioner.fingerprint).length;
        if (count === 0) return;
        total += count;

        const row = document.createElement('div');
        row.className = 'flex flex-wrap items-center justify-between gap-2 p-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800';

        const text = document.createElement('span');
        text.className = 'text-xs font-semibold';
        text.textContent = `${practitioner.holder} — ${count} entrée(s) en attente de signature`;
        row.appendChild(text);

        const btn = document.createElement('button');
        btn.type = 'button';
        const canSignNow = Boolean(activeSessionSigningKey(practitioner.fingerprint));
        btn.className = canSignNow
            ? 'px-2.5 py-1 rounded text-[11px] font-semibold bg-emerald-600 text-white hover:bg-emerald-700 cursor-pointer'
            : 'px-2.5 py-1 rounded text-[11px] font-semibold bg-amber-100 dark:bg-amber-900 text-amber-800 dark:text-amber-200 hover:bg-amber-200 dark:hover:bg-amber-800 cursor-pointer';
        btn.textContent = canSignNow ? '✍️ Signer maintenant' : 'Demander la signature';
        btn.onclick = canSignNow
            ? async () => { btn.disabled = true; try { await signSessionEntries(); } finally { btn.disabled = false; } }
            : () => requestEntrySignature(practitioner.fingerprint);
        row.appendChild(btn);

        el.pendingSignatureList.appendChild(row);
    });

    if (total === 0) {
        const msg = document.createElement('p');
        msg.className = 'text-slate-400 text-sm';
        msg.textContent = 'Aucune entrée n’attend de signature.';
        el.pendingSignatureList.appendChild(msg);
    }
}

/* ------------------------------------------------------------------ */
/* Scan du badge par la caméra                                        */
/* ------------------------------------------------------------------ */

let badgeScanner = null; // { stream, detector, timer }
const PENDING_BADGE_KEY = 'pending_badge_code';

/** Accepte le code brut (PM5B.) ou le lien de badge (#badge=PM5B.). */
function extractBadgePayload(text) {
    if (typeof text !== 'string') return '';
    const trimmed = text.trim();
    const marker = 'badge=';
    const index = trimmed.indexOf(marker);
    if (index === -1) return trimmed;
    let value = trimmed.slice(index + marker.length);
    const amp = value.indexOf('&');
    if (amp !== -1) value = value.slice(0, amp);
    try {
        return decodeURIComponent(value);
    } catch (_) {
        return value;
    }
}

function isBadgeCameraSupported() {
    return typeof window.BarcodeDetector === 'function' &&
        !!(navigator.mediaDevices && typeof navigator.mediaDevices.getUserMedia === 'function');
}

function updateBadgeScanUi() {
    const supported = isBadgeCameraSupported();
    if (el.btnScanBadge) el.btnScanBadge.classList.toggle('hidden', !supported);
    if (el.badgeScanHint) el.badgeScanHint.classList.toggle('hidden', supported);
}

function setBadgeScanStatus(text) {
    if (el.badgeScanStatus) el.badgeScanStatus.textContent = text;
}

function closeBadgeScanner() {
    if (badgeScanner) {
        if (badgeScanner.timer) window.clearTimeout(badgeScanner.timer);
        try {
            badgeScanner.stream.getTracks().forEach(track => track.stop());
        } catch (_) {}
        badgeScanner = null;
    }
    if (el.badgeScanVideo) {
        try { el.badgeScanVideo.pause(); } catch (_) {}
        el.badgeScanVideo.srcObject = null;
    }
    if (el.modalBadgeScanner) closeModal(el.modalBadgeScanner);
}

async function openBadgeScanner() {
    if (!AppState.isUnlocked || !isBadgeCameraSupported() || !el.modalBadgeScanner) return;
    setPractitionerBadgeError('');
    openModal(el.modalBadgeScanner);
    setBadgeScanStatus('Ouverture de la caméra…');

    try {
        const formats = await window.BarcodeDetector.getSupportedFormats();
        if (!Array.isArray(formats) || !formats.includes('qr_code')) throw new Error('qr_unsupported');
        const stream = await navigator.mediaDevices.getUserMedia({
            video: { facingMode: { ideal: 'environment' } },
            audio: false
        });
        const detector = new window.BarcodeDetector({ formats: ['qr_code'] });
        badgeScanner = { stream, detector, timer: 0 };
        el.badgeScanVideo.srcObject = stream;
        await el.badgeScanVideo.play().catch(() => {});
        setBadgeScanStatus('Placez le QR du badge dans le cadre.');
        scanBadgeFrame();
    } catch (err) {
        closeBadgeScanner();
        recordDiagnostic('v5_badge_camera_unavailable');
        setPractitionerBadgeError('Caméra indisponible sur cet appareil. Collez le code du badge ou scannez-le avec l’appareil photo du téléphone.');
    }
}

async function scanBadgeFrame() {
    if (!badgeScanner) return;
    const video = el.badgeScanVideo;
    if (!video || video.readyState < 2) {
        badgeScanner.timer = window.setTimeout(scanBadgeFrame, 250);
        return;
    }

    try {
        const codes = await badgeScanner.detector.detect(video);
        const found = Array.isArray(codes)
            ? codes.find(code => code && typeof code.rawValue === 'string' && code.rawValue)
            : null;
        if (found) {
            const value = found.rawValue;
            closeBadgeScanner();
            if (el.practitionerBadgeInput) el.practitionerBadgeInput.value = value;
            await registerPractitionerFromBadge();
            return;
        }
    } catch (_) {
        // Image illisible : on réessaie sur l'image suivante.
    }
    if (badgeScanner) badgeScanner.timer = window.setTimeout(scanBadgeFrame, 250);
}

/** Lit un badge reçu par lien (#badge=…), puis nettoie l'URL. */
function readBadgeFromLocation() {
    const hash = typeof window.location.hash === 'string' ? window.location.hash : '';
    if (!hash.includes('badge=')) return;
    const value = extractBadgePayload(hash);
    if (!value) return;

    AppState.pendingBadge = value;
    try { sessionStorage.setItem(PENDING_BADGE_KEY, value); } catch (_) {}
    try {
        history.replaceState(null, '', window.location.pathname + window.location.search);
    } catch (_) {}
}

/** Applique un badge reçu par lien une fois le coffre déverrouillé. */
async function consumePendingBadge() {
    if (!AppState.isUnlocked) return;
    let value = AppState.pendingBadge;
    if (!value) {
        try { value = sessionStorage.getItem(PENDING_BADGE_KEY); } catch (_) { value = null; }
    }
    if (!value) return;

    AppState.pendingBadge = null;
    try { sessionStorage.removeItem(PENDING_BADGE_KEY); } catch (_) {}
    if (el.practitionerBadgeInput) el.practitionerBadgeInput.value = value;
    await registerPractitionerFromBadge();
    switchRole('practitioners');
}

/** Archive une entrée verrouillée au lieu de la supprimer, avec un motif obligatoire. */
async function archiveMedication(medId) {
    if (!AppState.isUnlocked) return;
    const med = AppState.medications.find(m => m.id === medId);
    if (!med) return;

    if (AppState.archivedMedications.length >= MAX_ARCHIVED_MEDICATIONS) {
        alert(`Archive pleine (${MAX_ARCHIVED_MEDICATIONS} entrées). Aucune donnée n’a été modifiée.`);
        return;
    }

    const reason = window.prompt(`Archiver « ${med.name} » ?\n\nIndiquez le motif (obligatoire, conservé avec l’entrée).`, '');
    if (reason === null) return;
    const motif = reason.trim().slice(0, 200);
    if (motif.length < 3) {
        alert('Motif trop court : précisez au moins quelques mots.');
        return;
    }

    AppState.medications = AppState.medications.filter(m => m.id !== medId);
    AppState.archivedMedications.unshift({
        ...med,
        archivedAt: new Date().toISOString(),
        archivedBy: 'patient',
        archiveReason: motif
    });

    if (!await persistVault()) return;
    renderAll();
}

/** Charge les données V5 depuis un coffre déchiffré (tolère un coffre antérieur à V5). */
function applyVaultExtras(decrypted) {
    const data = decrypted && typeof decrypted === 'object' ? decrypted : {};
    // Une identité praticien d'une version transitoire reste dans un ancien coffre :
    // elle n'est ni lue ni utilisée ici, et disparaît à la prochaine écriture.
    AppState.archivedMedications = sanitizeArchivedMedications(data.archivedMedications);
    AppState.medicalRecords = sanitizeMedicalRecords(data.medicalRecords);
    if (window.syncMedicalRecordsFromVault) window.syncMedicalRecordsFromVault(AppState.medicalRecords);
    AppState.practitioners = sanitizePractitioners(data.practitioners);
    AppState.patientProfile = sanitizePatientProfile(data.patientProfile);
    AppState.medicationSession = null;
    AppState.sessionSigningKey = null;
    AppState.meta = V5Crypto.normalizeMeta(data.meta);
}

/**
 * Anti-recul d'horloge : le point temporel le plus avancé observé est mémorisé
 * dans le coffre. Écrit au maximum une fois par heure pour épargner le stockage.
 */
async function advanceV5Clock() {
    if (!AppState.meta) AppState.meta = V5Crypto.emptyMeta();
    const previous = Number.isFinite(Date.parse(AppState.meta.lastSeenAt)) ? Date.parse(AppState.meta.lastSeenAt) : 0;
    const next = V5Crypto.advanceClock(AppState.meta);
    if (next - previous >= 60 * 60 * 1000) {
        await persistVault();
    }
}

const REVOCATION_MIN_INTERVAL_MS = 30 * 24 * 60 * 60 * 1000;
const REVOCATION_RETRY_INTERVAL_MS = 24 * 60 * 60 * 1000;
let revocationInFlight = false;

/**
 * Met à jour la liste de révocation (GET anonyme d'un fichier statique).
 * Un contrôle réussi vaut 30 jours ; un échec retente au plus une fois par 24 h.
 * La vérification hors ligne reste valable sans réseau.
 */
async function checkRevocations(manual = false) {
    if (!AppState.isUnlocked) return;
    if (!AppState.meta) AppState.meta = V5Crypto.emptyMeta();
    const meta = AppState.meta;
    const lastCheck = Date.parse(meta.lastRevocationCheck) || 0;
    const lastAttempt = Date.parse(meta.lastRevocationAttempt) || 0;
    const now = Date.now();

    if (!manual && lastCheck && now - lastCheck < REVOCATION_MIN_INTERVAL_MS) return;
    if (!manual && !lastCheck && lastAttempt && now - lastAttempt < REVOCATION_RETRY_INTERVAL_MS) return;
    if (!navigator.onLine || revocationInFlight) return;
    revocationInFlight = true;

    try {
        const response = await fetch(V5Crypto.REVOCATION_URL, { cache: 'no-store', credentials: 'omit' });
        if (!response.ok) throw new Error('http_' + response.status);
        const list = await response.json();
        const previousSerial = meta.revocation && Number.isInteger(meta.revocation.serial) ? meta.revocation.serial : 0;
        const result = await V5Crypto.verifyRevocationList(list, previousSerial);
        if (!result.ok && result.reason !== 'stale') throw new Error(result.reason);

        const stamp = new Date().toISOString();
        AppState.meta = result.ok
            ? { ...meta, revocation: list, lastRevocationCheck: stamp, lastRevocationAttempt: stamp }
            : { ...meta, lastRevocationCheck: stamp, lastRevocationAttempt: stamp };
        await persistVault();
    } catch (_) {
        // Échec ouvert : le cache existant reste utilisé.
        recordDiagnostic('v5_revocation_unavailable');
        AppState.meta = { ...meta, lastRevocationAttempt: new Date().toISOString() };
        await persistVault();
    } finally {
        revocationInFlight = false;
    }
}

/**
 * Bascule entre les vues : patient, aidant, praticiens.
 * Ce n'est plus un changement de rôle : aucune vue n'accorde de privilège,
 * et une entrée ajoutée par un praticien sera verrouillée par sa signature.
 */
function switchRole(targetRole) {
    const safeRole = AppState.isUnlocked ? targetRole : 'patient';
    AppState.currentRole = safeRole;
    if (el.viewPatient) el.viewPatient.classList.add('hidden');
    if (el.viewHelper) el.viewHelper.classList.add('hidden');
    if (el.viewPractitioners) el.viewPractitioners.classList.add('hidden');

    if (safeRole === 'helper') {
        if (el.roleBadge) el.roleBadge.textContent = "Aidant";
        if (el.viewHelper) el.viewHelper.classList.remove('hidden');
    } else if (safeRole === 'practitioners') {
        if (el.roleBadge) el.roleBadge.textContent = "Praticiens";
        if (el.viewPractitioners) el.viewPractitioners.classList.remove('hidden');
    } else {
        if (el.roleBadge) el.roleBadge.textContent = "Patient";
        if (el.viewPatient) el.viewPatient.classList.remove('hidden');
    }
    renderAll();
}

function renderAll() {
    updateDateDisplay();
    renderPatientView();
    renderHelperView();
    renderMedicationManager();
    renderPractitionerView();
    renderPractitionerSession();
    renderPendingSignatures();
    renderArchivedMedications();
}

function renderPatientView() {
    if (!el.patientMedList) return;
    el.patientMedList.textContent = '';
    if (!AppState.isUnlocked) {
        const msg = document.createElement('p');
        msg.className = "text-slate-500 text-center py-6 text-sm";
        msg.textContent = window.DwayaI18n.t('msg_no_meds');
        el.patientMedList.appendChild(msg);
        el.dailyProgress.textContent = "0/0 pris";
        return;
    }

    const targetDate = AppState.selectedDate || new Date();
    const now = new Date();
    const isToday = window.ScheduleEngine 
        ? window.ScheduleEngine.toDateKey(targetDate) === window.ScheduleEngine.toDateKey(now)
        : targetDate.toDateString() === now.toDateString();

    const isFuture = targetDate > now && !isToday;
    const currentMinutes = now.getHours() * 60 + now.getMinutes();

    let scheduledTotal = 0;
    let scheduledTaken = 0;

    AppState.medications.forEach(med => {
        const doses = window.ScheduleEngine ? window.ScheduleEngine.getDosesForDate(med, targetDate, AppState.logs) : [];

        doses.forEach(dose => {
            if (!dose.isPrn) {
                scheduledTotal++;
                if (dose.alreadyTaken) scheduledTaken++;
            }

            const isTaken = !dose.isPrn && dose.alreadyTaken;
            const isMissed = !dose.isPrn && dose.status === 'missed';
            const isSnoozed = !dose.isPrn && dose.status === 'snoozed';

            // Calculate overdue (> 30 min after scheduled slot on today)
            let isOverdue = false;
            if (isToday && !dose.isPrn && !isTaken && !isMissed && !isSnoozed && dose.time) {
                const [h, m] = dose.time.split(':').map(Number);
                if (!isNaN(h) && !isNaN(m)) {
                    isOverdue = (currentMinutes - (h * 60 + m)) >= 30;
                }
            }

            const card = document.createElement('div');
            card.className = `med-card p-4 rounded-xl border transition-all duration-300 flex flex-col md:flex-row items-start md:items-center justify-between gap-3 ${
                isTaken
                    ? 'border-emerald-400 bg-emerald-50 dark:bg-emerald-950/40 dark:border-emerald-600 shadow-sm'
                    : isMissed
                    ? 'border-rose-300 bg-rose-50/50 dark:bg-rose-950/20 dark:border-rose-800'
                    : isSnoozed
                    ? 'border-amber-300 bg-amber-50/60 dark:bg-amber-950/20 dark:border-amber-700'
                    : isOverdue
                    ? 'border-amber-400 bg-amber-50 dark:bg-amber-950/40 dark:border-amber-600 animate-pulse'
                    : 'border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900'
            }`;

            const left = document.createElement('div');
            const titleContainer = document.createElement('div');
            titleContainer.className = "flex items-center space-x-2 flex-wrap";

            const title = document.createElement('h3');
            title.className = "med-title font-bold text-lg text-slate-900 dark:text-slate-100";
            title.textContent = med.name;

            const specialtyBadge = document.createElement('span');
            specialtyBadge.className = "px-2 py-0.5 rounded text-[10px] font-bold bg-blue-100 dark:bg-blue-900 text-blue-800 dark:text-blue-200";
            specialtyBadge.textContent = med.specialty || 'Généraliste';

            titleContainer.appendChild(pillIcon(med));
            titleContainer.appendChild(title);
            titleContainer.appendChild(specialtyBadge);

            if (dose.phaseLabel) {
                const phaseBadge = document.createElement('span');
                phaseBadge.className = "px-2 py-0.5 rounded text-[10px] font-bold bg-amber-100 dark:bg-amber-900 text-amber-800 dark:text-amber-200";
                phaseBadge.textContent = dose.phaseLabel;
                titleContainer.appendChild(phaseBadge);
            }

            if (isTaken) {
                const checkBadge = document.createElement('span');
                checkBadge.className = "text-emerald-600 dark:text-emerald-400 font-extrabold text-sm";
                checkBadge.textContent = window.DwayaI18n.t('taken');
                titleContainer.appendChild(checkBadge);
            } else if (isSnoozed) {
                const snoozeBadge = document.createElement('span');
                snoozeBadge.className = "px-2 py-0.5 rounded text-[10px] font-bold bg-amber-200 dark:bg-amber-900 text-amber-800 dark:text-amber-200";
                snoozeBadge.textContent = window.DwayaI18n.t('snoozed');
                titleContainer.appendChild(snoozeBadge);
            } else if (isOverdue) {
                const warningBadge = document.createElement('span');
                warningBadge.className = "px-2 py-0.5 rounded text-[10px] bg-amber-200 dark:bg-amber-900 text-amber-800 dark:text-amber-200 font-bold uppercase";
                warningBadge.textContent = "⚠️ En retard";
                titleContainer.appendChild(warningBadge);
            }

            const details = document.createElement('p');
            details.className = "text-xs text-slate-500 dark:text-slate-400 mt-1";
            const timingNote = dose.isPrn
                ? `Si besoin (${dose.takenCount24h || 0} pris ces 24 h${dose.maxDailyDoses ? ` / max ${dose.maxDailyDoses}` : ''})`
                : `🕒 Prise prévue à ${dose.time}`;
            details.textContent = `${med.dosage} — ${timingNote}${med.instructions ? ` (${med.instructions})` : ''}`;

            left.appendChild(titleContainer);
            left.appendChild(details);

            // Auteur et signature visibles à l'écran et sur le suivi imprimé.
            if (med.locked && med.attribution) {
                const signed = med.assurance === 'signed' || med.attribution.assurance === 'signed';
                const stampSource = signed && med.attribution.signedAt ? med.attribution.signedAt : med.attribution.addedAt;
                const stampText = stampSource && Number.isFinite(Date.parse(stampSource))
                    ? new Date(stampSource).toLocaleDateString('fr-FR')
                    : 'date inconnue';
                const origin = document.createElement('p');
                origin.className = 'med-origin text-[11px] text-slate-500 dark:text-slate-400 mt-1';
                origin.textContent = signed
                    ? `✍️ Signé par ${med.attribution.holder || 'un praticien'} le ${stampText}`
                    : `Ajouté par ${med.attribution.holder || 'un praticien'} le ${stampText} — non signé par le praticien.`;
                left.appendChild(origin);
            }

            const actionsDiv = document.createElement('div');
            actionsDiv.className = "flex items-center space-x-2 w-full md:w-auto justify-end flex-wrap gap-2";

            if ('speechSynthesis' in window && !isTaken && !isMissed && !isSnoozed && !isFuture) {
                const btnSpeak = document.createElement('button');
                btnSpeak.type = 'button';
                btnSpeak.className = "p-2.5 rounded-xl text-xs bg-blue-50 hover:bg-blue-100 dark:bg-blue-950/40 dark:hover:bg-blue-900 text-blue-600 dark:text-blue-300 transition cursor-pointer flex items-center justify-center";
                btnSpeak.title = "Écouter le rappel vocal";
                btnSpeak.innerHTML = "<span>🔊</span>";
                btnSpeak.onclick = () => {
                    try {
                        window.speechSynthesis.cancel();
                        const timingDesc = dose.isPrn ? "à prendre si besoin" : `prévu à ${dose.time}`;
                        const text = `Rappel : ${med.name}, ${med.dosage}. ${timingDesc}. ${med.instructions ? `Consigne : ${med.instructions}.` : ''}`;
                        const utterance = new SpeechSynthesisUtterance(text);
                        utterance.lang = 'fr-FR';
                        utterance.rate = 0.88;
                        window.speechSynthesis.speak(utterance);
                    } catch (_) { recordDiagnostic('speech_reminder_failed'); }
                };
                actionsDiv.appendChild(btnSpeak);
            }

            if (isFuture || !isToday) {
                // Future preview badge
                const previewBadge = document.createElement('span');
                previewBadge.className = "px-3 py-1.5 rounded-xl text-xs font-semibold bg-slate-100 dark:bg-slate-700 text-slate-500 dark:text-slate-400";
                previewBadge.textContent = isFuture ? `Prévu à ${dose.time}` : 'Historique consulté — actions désactivées';
                actionsDiv.appendChild(previewBadge);
            } else {
                const btnTake = document.createElement('button');
                if (isTaken) {
                    btnTake.className = "px-5 py-2.5 rounded-2xl text-xs font-extrabold bg-emerald-600 hover:bg-emerald-700 text-white shadow-md flex items-center space-x-1 cursor-pointer";
                    btnTake.innerHTML = "<span>✓ PRIS (ANNULER)</span>";
                    btnTake.onclick = async () => {
                        SoundFX.playUndo();
                        if ('vibrate' in navigator) {
                            vibrate(80);
                        }
                        await removeDoseLog(dose.doseKey, med.id, dose.time);
                    };
                    actionsDiv.appendChild(btnTake);
                } else if (dose.isPrn) {
                    const maxReached = dose.maxDailyDoses && dose.takenCount24h >= dose.maxDailyDoses;
                    let cooldownMins = 0;
                    if (dose.minIntervalHours && dose.lastTakenAt) {
                        const elapsedMs = Date.now() - new Date(dose.lastTakenAt).getTime();
                        const minIntervalMs = dose.minIntervalHours * 3600000;
                        if (elapsedMs < minIntervalMs) {
                            cooldownMins = Math.ceil((minIntervalMs - elapsedMs) / 60000);
                        }
                    }

                    if (maxReached) {
                        btnTake.disabled = true;
                        btnTake.className = "px-4 py-2.5 rounded-2xl text-xs font-bold bg-slate-200 dark:bg-slate-700 text-slate-500 cursor-not-allowed";
                        btnTake.textContent = `Max atteint (${dose.takenCount24h}/${dose.maxDailyDoses})`;
                    } else if (cooldownMins > 0) {
                        btnTake.disabled = true;
                        btnTake.className = "px-4 py-2.5 rounded-2xl text-xs font-bold bg-amber-200 dark:bg-amber-900 text-amber-800 dark:text-amber-200 cursor-not-allowed";
                        btnTake.textContent = `Attendre ${cooldownMins} min`;
                    } else {
                        btnTake.className = "px-5 py-2.5 rounded-2xl text-sm font-extrabold shadow-md transition transform active:scale-95 bg-emerald-600 hover:bg-emerald-700 text-white cursor-pointer flex items-center space-x-1";
                        btnTake.innerHTML = "<span>💊 PRENDRE</span>";
                        btnTake.onclick = async () => {
                            SoundFX.playTakeSuccess();
                            if ('vibrate' in navigator) {
                                vibrate(80);
                            }
                            await logSpecificDose(med, dose.doseKey, 'taken', 'Si besoin');
                        };
                    }
                    actionsDiv.appendChild(btnTake);

                    if (dose.takenCountToday > 0) {
                        const btnUndoPrn = document.createElement('button');
                        btnUndoPrn.className = "px-3 py-2 rounded-xl text-xs font-semibold bg-slate-200 dark:bg-slate-700 hover:bg-rose-100 dark:hover:bg-rose-900/40 text-slate-700 dark:text-slate-300 cursor-pointer";
                        btnUndoPrn.textContent = "Annuler prise";
                        btnUndoPrn.onclick = async () => {
                            SoundFX.playUndo();
                            const prnLogs = AppState.logs.filter(l => l.medId === med.id && l.doseKey === dose.doseKey && l.action === 'taken');
                            if (prnLogs.length > 0) {
                                const last = prnLogs[prnLogs.length - 1];
                                AppState.logs = AppState.logs.filter(l => l.id !== last.id);
                                if (!await persistVault()) return;
                                renderAll();
                            }
                        };
                        actionsDiv.appendChild(btnUndoPrn);
                    }
                } else {
                    btnTake.className = "px-5 py-2.5 rounded-2xl text-sm font-extrabold shadow-md transition transform active:scale-95 bg-emerald-600 hover:bg-emerald-700 text-white cursor-pointer flex items-center space-x-1";
                    btnTake.innerHTML = "<span>💊 PRENDRE</span>";
                    btnTake.onclick = async () => {
                        SoundFX.playTakeSuccess();
                        if ('vibrate' in navigator) {
                            vibrate(80);
                        }
                        await logSpecificDose(med, dose.doseKey, 'taken', dose.time);
                    };

                    const btnSnooze = document.createElement('button');
                    btnSnooze.className = `px-3 py-2.5 rounded-xl text-xs font-semibold transition cursor-pointer ${
                        isSnoozed
                            ? 'bg-amber-500 text-white font-bold'
                            : 'bg-amber-100 dark:bg-amber-900/40 hover:bg-amber-200 text-amber-800 dark:text-amber-200'
                    }`;
                    btnSnooze.textContent = isSnoozed ? "Repoussé (Annuler)" : "⏰ Repousser";
                    btnSnooze.onclick = async () => {
                        if ('vibrate' in navigator) {
                            vibrate(50);
                        }
                        if (isSnoozed) {
                            SoundFX.playUndo();
                            await removeDoseLog(dose.doseKey, med.id, dose.time);
                        } else {
                            SoundFX.playSnooze();
                            await logSpecificDose(med, dose.doseKey, 'snoozed', dose.time);
                        }
                    };

                    const btnIgn = document.createElement('button');
                    btnIgn.className = `px-3 py-2.5 rounded-xl text-xs font-semibold transition cursor-pointer ${
                        isMissed
                            ? 'bg-rose-600 text-white font-bold'
                            : 'bg-slate-200 dark:bg-slate-700 hover:bg-rose-100 dark:hover:bg-rose-900/40 text-slate-700 dark:text-slate-300'
                    }`;
                    btnIgn.textContent = isMissed ? "Ignoré (Annuler)" : "Ignorer";
                    btnIgn.onclick = async () => {
                        if ('vibrate' in navigator) {
                            vibrate(50);
                        }
                        if (isMissed) {
                            SoundFX.playUndo();
                            await removeDoseLog(dose.doseKey, med.id, dose.time);
                        } else {
                            await logSpecificDose(med, dose.doseKey, 'missed', dose.time);
                        }
                    };

                    actionsDiv.appendChild(btnSnooze);
                    actionsDiv.appendChild(btnIgn);
                    actionsDiv.appendChild(btnTake);
                }
            }

            card.appendChild(left);
            card.appendChild(actionsDiv);
            el.patientMedList.appendChild(card);
        });
    });

    if (scheduledTotal === 0 && AppState.medications.length === 0) {
        const noMed = document.createElement('p');
        noMed.className = "text-slate-400 text-center py-6 text-sm";
        noMed.textContent = window.DwayaI18n.t('msg_no_meds');
        el.patientMedList.appendChild(noMed);
    } else if (scheduledTotal === 0 && AppState.medications.length > 0) {
        const noDose = document.createElement('p');
        noDose.className = "text-slate-400 text-center py-6 text-sm";
        noDose.textContent = window.DwayaI18n.t('no_doses_today');
        el.patientMedList.appendChild(noDose);
    }

    el.dailyProgress.textContent = `${scheduledTaken}/${scheduledTotal} pris`;
}

async function logSpecificDose(med, doseKey, actionType, scheduledTime = null) {
    if (!AppState.isUnlocked || !AppState.activeKey) return false;
    const actionLock = `${med.id}:${doseKey}`;
    if (AppState.pendingDoseActions.has(actionLock)) return false;
    AppState.pendingDoseActions.add(actionLock);
    try {
    const isPrnDose = doseKey.endsWith('_prn');

    if (!isPrnDose) {
        AppState.logs = AppState.logs.filter(log => log.doseKey !== doseKey);
    }

    const now = new Date();
    const dateKey = window.ScheduleEngine ? window.ScheduleEngine.toDateKey(AppState.selectedDate || now) : now.toISOString().split('T')[0];

    const logEntry = {
        id: crypto.randomUUID(),
        medId: med.id,
        doseKey,
        medName: med.name,
        timeSlot: scheduledTime || null,
        time: scheduledTime || null,
        action: actionType,
        dateKey,
        timestamp: now.toISOString()
    };

    AppState.logs.push(logEntry);
    if (AppState.logs.length > MAX_IMPORT_LOGS) {
        AppState.logs = AppState.logs.slice(-MAX_IMPORT_LOGS);
    }
    if (!await persistVault()) return false;
    renderAll();
    return true;
    } finally {
        AppState.pendingDoseActions.delete(actionLock);
    }
}

async function removeDoseLog(doseKey, medId = null, timeSlot = null) {
    if (!AppState.isUnlocked || !AppState.activeKey) return false;
    const actionLock = `${medId || ''}:${doseKey}`;
    if (AppState.pendingDoseActions.has(actionLock)) return false;
    AppState.pendingDoseActions.add(actionLock);
    try {
    const dateKey = window.ScheduleEngine ? window.ScheduleEngine.toDateKey(AppState.selectedDate || new Date()) : '';
    AppState.logs = AppState.logs.filter(log => {
        // Seules les actions de prise se retirent : les lignes de signature restent.
        if (log.action === 'signed') return true;
        if (log.doseKey === doseKey) return false;
        const logDateKey = log.dateKey || (log.timestamp && window.ScheduleEngine ? window.ScheduleEngine.toDateKey(new Date(log.timestamp)) : '');
        if (medId && log.medId === medId && logDateKey === dateKey) {
            if (timeSlot && (log.timeSlot === timeSlot || log.time === timeSlot)) return false;
        }
        return true;
    });
    if (!await persistVault()) return false;
    renderAll();
    return true;
    } finally {
        AppState.pendingDoseActions.delete(actionLock);
    }
}

function renderHelperView() {
    if (el.helperLogList) el.helperLogList.textContent = '';
    if (el.helperMissedList) el.helperMissedList.textContent = '';

    if (!AppState.isUnlocked) {
        if (el.statAdherence) el.statAdherence.textContent = '--%';
        if (el.statTaken) el.statTaken.textContent = '0';
        if (el.statSnoozed) el.statSnoozed.textContent = '0';
        if (el.statMissed) el.statMissed.textContent = '0';
        if (el.btnLoadMoreLogs) el.btnLoadMoreLogs.classList.add('hidden');
        return;
    }

    const targetDate = AppState.selectedDate || new Date();
    const targetDateStr = window.ScheduleEngine ? window.ScheduleEngine.toDateKey(targetDate) : targetDate.toISOString().split('T')[0];

    let totalScheduled = 0;
    let takenScheduled = 0;

    AppState.medications.forEach(med => {
        const doses = window.ScheduleEngine ? window.ScheduleEngine.getDosesForDate(med, targetDate, AppState.logs) : [];
        doses.forEach(dose => {
            if (!dose.isPrn) {
                totalScheduled++;
                if (dose.alreadyTaken) takenScheduled++;
            }
        });
    });

    const getLogDateKey = (log) => {
        if (log.dateKey) return log.dateKey;
        if (!log.timestamp) return '';
        return window.ScheduleEngine ? window.ScheduleEngine.toDateKey(new Date(log.timestamp)) : log.timestamp.split('T')[0];
    };
    const targetDayLogs = AppState.logs.filter(l => getLogDateKey(l) === targetDateStr);
    const takenLogs = targetDayLogs.filter(l => l.action === 'taken');
    const snoozedLogs = targetDayLogs.filter(l => l.action === 'snoozed');
    const missedLogs = targetDayLogs.filter(l => l.action === 'missed');

    // Adherence is scheduled taken vs scheduled total
    const rate = totalScheduled > 0 ? Math.round((takenScheduled / totalScheduled) * 100) : 100;

    if (el.statAdherence) el.statAdherence.textContent = `${rate}%`;
    if (el.statTaken) el.statTaken.textContent = takenLogs.length;
    if (el.statSnoozed) el.statSnoozed.textContent = snoozedLogs.length;
    if (el.statMissed) el.statMissed.textContent = missedLogs.length;

    const dayIssues = targetDayLogs.filter(l => l.action === 'missed' || l.action === 'snoozed');

    if (el.helperMissedList) {
        if (dayIssues.length === 0) {
            const okMsg = document.createElement('p');
            okMsg.className = "text-slate-500 dark:text-slate-400 text-xs";
            okMsg.textContent = window.DwayaI18n.t('no_anomalies');
            el.helperMissedList.appendChild(okMsg);
        } else {
            dayIssues.forEach(issue => {
                const badge = document.createElement('div');
                badge.className = "p-2 rounded bg-white dark:bg-slate-900 border border-rose-200 dark:border-rose-900 flex justify-between items-center";

                const text = document.createElement('span');
                text.className = "font-medium text-rose-700 dark:text-rose-300";
                const slotInfo = issue.timeSlot ? ` (${issue.timeSlot})` : '';
                text.textContent = `• ${issue.medName}${slotInfo} — ${issue.action === 'snoozed' ? 'Repoussé' : 'Manqué'}`;

                const time = document.createElement('span');
                time.className = "text-slate-400 font-mono text-[10px]";
                time.textContent = new Date(issue.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

                badge.appendChild(text);
                badge.appendChild(time);
                el.helperMissedList.appendChild(badge);
            });
        }
    }

    if (!el.helperLogList) return;

    if (AppState.logs.length === 0) {
        const empty = document.createElement('p');
        empty.className = "text-slate-400 text-center py-4 text-xs";
        empty.textContent = "Aucun historique de prise disponible.";
        el.helperLogList.appendChild(empty);
        el.btnLoadMoreLogs?.classList.add('hidden');
        return;
    }

    const range = el.historyRange?.value || '30';
    const cutoff = range === 'all' ? null : new Date(Date.now() - Number(range) * 86400000);
    const filteredLogs = AppState.logs.slice().reverse().filter(log => {
        if (!cutoff) return true;
        const dateKey = getLogDateKey(log);
        const logDate = new Date(`${dateKey}T00:00:00`);
        return !Number.isNaN(logDate.getTime()) && logDate >= cutoff;
    });
    if (filteredLogs.length === 0) {
        const empty = document.createElement('p');
        empty.className = "text-slate-400 text-center py-4 text-xs";
        empty.textContent = window.DwayaI18n.t('no_actions');
        el.helperLogList.appendChild(empty);
        el.btnLoadMoreLogs?.classList.add('hidden');
        return;
    }
    filteredLogs.slice(0, visibleHistoryCount).forEach(log => {
        const item = document.createElement('div');
        item.className = "p-2 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 flex justify-between items-center text-xs";

        const label = document.createElement('span');
        label.className = "font-medium text-slate-700 dark:text-slate-200";
        let actionText = 'Pris';
        if (log.action === 'snoozed') actionText = 'Repoussé';
        if (log.action === 'missed') actionText = 'Ignoré/Manqué';
        if (log.action === 'signed') actionText = '✍️ Signé';

        const slotText = log.timeSlot ? ` [${log.timeSlot}]` : '';
        label.textContent = `${log.medName}${slotText} - ${actionText}`;

        const time = document.createElement('span');
        time.className = "text-slate-400 dark:text-slate-500 font-mono";
        const logDate = log.dateKey || (log.timestamp ? log.timestamp.split('T')[0] : '');
        time.textContent = `${logDate} ${new Date(log.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`;

        item.appendChild(label);
        item.appendChild(time);
        el.helperLogList.appendChild(item);
    });
    if (el.btnLoadMoreLogs) {
        el.btnLoadMoreLogs.classList.toggle('hidden', filteredLogs.length <= visibleHistoryCount);
        el.btnLoadMoreLogs.textContent = `Afficher plus (${filteredLogs.length - visibleHistoryCount} restants)`;
    }
}

const FRENCH_DAY_ABBR = {
    0: 'Dim', 1: 'Lun', 2: 'Mar', 3: 'Mer', 4: 'Jeu', 5: 'Ven', 6: 'Sam',
    sun: 'Dim', mon: 'Lun', tue: 'Mar', wed: 'Mer', thu: 'Jeu', fri: 'Ven', sat: 'Sam'
};

function formatDaysFrench(daysArray = []) {
    if (!Array.isArray(daysArray) || daysArray.length === 0) return 'Tous les jours';
    return daysArray.map(d => FRENCH_DAY_ABBR[d] || d).join(', ');
}

/**
 * Vue « Praticiens » : professionnels dont le badge a été vérifié sur cet appareil.
 * La liste est épinglée par empreinte ; retirer une entrée ne supprime aucun
 * médicament déjà verrouillé.
 */
function renderPractitionerView() {
    if (!el.practitionerList) return;
    el.practitionerList.textContent = '';

    const msg = document.createElement('p');
    msg.className = 'text-slate-400 text-center py-4 text-sm';

    if (!AppState.isUnlocked) {
        msg.textContent = window.DwayaI18n.t('no_practitioners');
        el.practitionerList.appendChild(msg);
        return;
    }

    if (AppState.practitioners.length === 0) {
        msg.textContent = window.DwayaI18n.t('no_practitioners');
        el.practitionerList.appendChild(msg);
        return;
    }

    AppState.practitioners.forEach(practitioner => {
        const card = document.createElement('div');
        card.className = 'p-3 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800';

        const head = document.createElement('div');
        head.className = 'flex items-center gap-2 flex-wrap';
        const name = document.createElement('h4');
        name.className = 'font-bold text-sm';
        name.textContent = practitioner.holder || 'Praticien';
        const role = document.createElement('span');
        role.className = 'px-2 py-0.5 rounded text-[10px] font-bold bg-blue-100 dark:bg-blue-900 text-blue-800 dark:text-blue-200';
        role.textContent = ROLE_LABELS[practitioner.role] || 'Praticien';
        head.appendChild(name);
        head.appendChild(role);
        if (practitioner.specialty) {
            const spec = document.createElement('span');
            spec.className = 'text-[11px] text-slate-500 dark:text-slate-400';
            spec.textContent = practitioner.specialty;
            head.appendChild(spec);
        }
        card.appendChild(head);

        const details = document.createElement('p');
        details.className = 'text-[11px] text-slate-500 dark:text-slate-400 mt-1 break-words';
        const expiry = practitioner.licenseExpiresAt
            ? new Date(practitioner.licenseExpiresAt).toLocaleDateString('fr-FR')
            : 'inconnue';
        details.textContent = `Clé ${fingerprintShort(practitioner.fingerprint)} · Licence ${expiry}` +
            (practitioner.regNo ? ` · ${practitioner.regNo}` : '');
        card.appendChild(details);

        const actions = document.createElement('div');
        actions.className = 'flex justify-end mt-2';
        const forget = document.createElement('button');
        forget.type = 'button';
        forget.className = 'px-2.5 py-1 rounded text-[11px] font-semibold bg-slate-100 dark:bg-slate-700 hover:bg-slate-200 dark:hover:bg-slate-600 cursor-pointer';
        forget.textContent = 'Oublier';
        forget.onclick = () => forgetPractitioner(practitioner.fingerprint);
        actions.appendChild(forget);
        card.appendChild(actions);

        el.practitionerList.appendChild(card);
    });
}

/** Retire l'épinglage d'un praticien ; ses entrées verrouillées restent en place. */
async function forgetPractitioner(fingerprint) {
    if (!AppState.isUnlocked) return;
    const practitioner = AppState.practitioners.find(p => p.fingerprint === fingerprint);
    if (!practitioner) return;
    const pending = pendingSignatureEntries(fingerprint).length;
    const warning = pending > 0
        ? `\n\n⚠️ ${pending} entrée(s) de ce praticien n’ont pas encore de signature.\n` +
          'Après « Oublier », vous ne pourrez plus demander leur signature : elles resteront « non signé ».'
        : '';
    if (!window.confirm(`Oublier ${practitioner.holder} ?\n\nLes médicaments qu’il a ajoutés restent verrouillés et attribués.${warning}`)) return;
    AppState.practitioners = AppState.practitioners.filter(p => p.fingerprint !== fingerprint);
    if (AppState.medicationSession && AppState.medicationSession.fingerprint === fingerprint) {
        AppState.medicationSession = null;
    }
    if (!await persistVault()) return;
    renderAll();
}

/** Bandeau de session praticien dans la vue patient. */
function renderPractitionerSession() {
    const banner = el.practitionerSessionBanner;
    if (!banner) return;

    const session = getActivePractitionerSession();
    if (!session) {
        banner.classList.add('hidden');
        if (el.practitionerSessionText) el.practitionerSessionText.textContent = '';
        if (el.btnSignSession) el.btnSignSession.classList.add('hidden');
        return;
    }

    const signingKey = activeSessionSigningKey(session.fingerprint);
    const pending = pendingSignatureEntries(session.fingerprint).length;

    if (el.practitionerSessionText) {
        const role = ROLE_LABELS[session.role] || 'Praticien';
        el.practitionerSessionText.textContent = `Session praticien : ${session.holder} (${role}` +
            `${session.specialty ? ' — ' + session.specialty : ''}). ` +
            (signingKey
                ? (pending > 0
                    ? `${pending} entrée(s) prête(s) à signer en un geste.`
                    : 'Ajoutez les médicaments, puis signez-les en un geste.')
                : 'Badge imprimé : les ajouts restent verrouillés et attribués. Présentez le badge à l’écran pour signer en un geste.');
    }
    if (el.btnSignSession) {
        el.btnSignSession.classList.toggle('hidden', !signingKey || pending === 0);
    }
    banner.classList.remove('hidden');
}

/** Liste repliée des entrées archivées, avec leur motif et leur auteur. */
function renderArchivedMedications() {
    if (!el.archivedMedList || !el.archivedMedsBox) return;
    el.archivedMedList.textContent = '';

    const items = AppState.isUnlocked ? AppState.archivedMedications : [];
    if (items.length === 0) {
        el.archivedMedsBox.classList.add('hidden');
        return;
    }
    el.archivedMedsBox.classList.remove('hidden');

    items.forEach(med => {
        const row = document.createElement('div');
        row.className = 'p-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900';

        const title = document.createElement('p');
        title.className = 'font-semibold text-slate-700 dark:text-slate-200';
        title.textContent = `${med.name}${med.dosage ? ` (${med.dosage})` : ''}`;
        row.appendChild(title);

        const meta = document.createElement('p');
        meta.className = 'text-[11px] text-slate-500 dark:text-slate-400';
        const stamp = med.archivedAt ? new Date(med.archivedAt).toLocaleDateString('fr-FR') : 'date inconnue';
        meta.textContent = `Archivé le ${stamp} · Motif : ${med.archiveReason || 'non précisé'}`;
        row.appendChild(meta);

        if (med.locked && med.attribution) {
            const origin = document.createElement('p');
            const signed = med.assurance === 'signed' || med.attribution.assurance === 'signed';
            origin.className = signed
                ? 'text-[11px] text-emerald-700 dark:text-emerald-300'
                : 'text-[11px] text-amber-700 dark:text-amber-300';
            origin.textContent = signed
                ? `✍️ Signé par ${med.attribution.holder || 'un praticien'} — signature vérifiée.`
                : `Ajouté par ${med.attribution.holder || 'un praticien'} — non signé par le praticien.`;
            row.appendChild(origin);
        }

        // Remplacement : lien vers la nouvelle entrée, ou action pour la créer.
        const replacement = med.replacedById
            ? AppState.medications.find(m => m.id === med.replacedById)
            : null;
        const footer = document.createElement('div');
        footer.className = 'flex flex-wrap items-center justify-end gap-2 mt-1';

        if (med.replacedById) {
            const note = document.createElement('p');
            note.className = 'text-[11px] text-slate-500 dark:text-slate-400 mr-auto';
            note.textContent = replacement
                ? `Remplacée par « ${replacement.name} »`
                : 'Remplacée par une entrée supprimée depuis.';
            footer.appendChild(note);
        } else {
            const btnReplace = document.createElement('button');
            btnReplace.type = 'button';
            btnReplace.className = 'px-2.5 py-1 rounded text-[11px] font-semibold bg-slate-100 dark:bg-slate-700 hover:bg-slate-200 dark:hover:bg-slate-600 cursor-pointer';
            btnReplace.textContent = 'Remplacer';
            btnReplace.onclick = () => openReplacementForm(med);
            footer.appendChild(btnReplace);
        }
        row.appendChild(footer);

        el.archivedMedList.appendChild(row);
    });
}

/** Liste des médicaments du coffre, éditable par le patient (entrées non verrouillées). */
function renderMedicationManager() {
    if (!el.medManagerList) return;
    el.medManagerList.textContent = '';

    if (!AppState.isUnlocked) {
        const msg = document.createElement('p');
        msg.className = "text-slate-400 text-center py-4 text-sm";
        msg.textContent = window.DwayaI18n.t('vault_locked');
        el.medManagerList.appendChild(msg);
        return;
    }

    const selectedFilter = el.filterSpecialty?.value || 'ALL';

    const filteredMeds = AppState.medications.filter(med => {
        if (selectedFilter === 'ALL') return true;
        return (med.specialty || 'Autres-Généraliste') === selectedFilter;
    });

    if (filteredMeds.length === 0) {
        const msg = document.createElement('p');
        msg.className = "text-slate-400 text-center py-4 text-sm";
        msg.textContent = window.DwayaI18n.t('no_meds_specialty');
        el.medManagerList.appendChild(msg);
        return;
    }

    filteredMeds.forEach(med => {
        const card = document.createElement('div');
        card.className = "med-card p-3 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 shadow-sm flex flex-col md:flex-row justify-between items-start md:items-center gap-2";

        const info = document.createElement('div');

        const titleRow = document.createElement('div');
        titleRow.className = "flex items-center space-x-2 flex-wrap";

        const title = document.createElement('h4');
        title.className = "med-title font-bold text-slate-800 dark:text-slate-200";
        title.textContent = `${med.name} (${med.dosage})`;

        const specialtyBadge = document.createElement('span');
        specialtyBadge.className = "px-2 py-0.5 rounded text-[10px] font-bold bg-blue-100 dark:bg-blue-900 text-blue-800 dark:text-blue-200";
        specialtyBadge.textContent = med.specialty || 'Autres-Généraliste';

        titleRow.appendChild(pillIcon(med));
        titleRow.appendChild(title);
        titleRow.appendChild(specialtyBadge);

        if (med.locked) {
            const lockBadge = document.createElement('span');
            lockBadge.className = "px-2 py-0.5 rounded text-[10px] font-bold bg-amber-100 dark:bg-amber-900 text-amber-800 dark:text-amber-200";
            lockBadge.textContent = '🔒 ' + ((med.attribution && med.attribution.holder) || 'Praticien');
            titleRow.appendChild(lockBadge);
        }

        const sub = document.createElement('p');
        sub.className = "text-xs text-slate-500 dark:text-slate-400 mt-1";
        const displayTimes = Array.isArray(med.times) && med.times.length > 0
            ? med.times.join(', ')
            : (med.time || 'Non spécifié');

        let freqLabel = 'Quotidien';
        if (med.frequency === 'every_x_days') freqLabel = `Tous les ${med.timing?.period || 2} jours`;
        else if (med.frequency === 'weekly') freqLabel = `Hebdomadaire (${formatDaysFrench(med.timing?.dayOfWeek)})`;
        else if (med.frequency === 'every_x_hours') freqLabel = `Toutes les ${med.timing?.period || 8}h`;
        else if (med.frequency === 'prn' || med.asNeeded) freqLabel = `Si besoin (Max: ${med.timing?.maxDailyDoses || '∞'}/24 h)`;
        else if (med.frequency === 'stat') freqLabel = 'Dose unique (STAT)';
        else if (med.frequency === 'monthly') freqLabel = `Mensuel (le ${med.schedule?.dayOfMonth || '?'} du mois)`;
        else if (med.frequency === 'cyclic') freqLabel = `Cyclique (${med.schedule?.activeDays ?? 21} jours actifs / ${med.schedule?.restDays ?? 7} jours de repos)`;
        else if (med.frequency === 'tapering') freqLabel = `Dégressif (${Array.isArray(med.schedule?.phases) ? med.schedule.phases.length : 0} phases)`;

        sub.textContent = `${freqLabel} | Heures: ${displayTimes}${med.instructions ? ` | ${med.instructions}` : ''}`;

        info.appendChild(titleRow);
        info.appendChild(sub);

        if (med.locked) {
            const origin = document.createElement('p');
            const signed = med.assurance === 'signed' || (med.attribution && med.attribution.assurance === 'signed');
            origin.className = signed
                ? "text-[11px] text-emerald-700 dark:text-emerald-300 mt-1"
                : "text-[11px] text-amber-700 dark:text-amber-300 mt-1";
            const stampSource = signed && med.attribution && med.attribution.issuedAt
                ? med.attribution.issuedAt
                : med.attribution && med.attribution.addedAt;
            const addedAt = stampSource ? new Date(stampSource).toLocaleDateString('fr-FR') : 'date inconnue';
            origin.textContent = signed
                ? `✍️ Signé par ${(med.attribution && med.attribution.holder) || 'un praticien'} le ${addedAt} — signature vérifiée sur cet appareil.`
                : `Ajouté par ${(med.attribution && med.attribution.holder) || 'un praticien'} le ${addedAt} — non signé par le praticien.`;
            info.appendChild(origin);
        }

        const actions = document.createElement('div');
        actions.className = "flex space-x-2 self-end md:self-center";

        if (med.locked) {
            const btnArchive = document.createElement('button');
            btnArchive.className = "px-2.5 py-1 bg-amber-100 dark:bg-amber-900 text-amber-800 dark:text-amber-200 rounded text-xs font-semibold hover:bg-amber-200 dark:hover:bg-amber-800 cursor-pointer";
            btnArchive.textContent = "Archiver";
            btnArchive.onclick = () => archiveMedication(med.id);
            actions.appendChild(btnArchive);
        } else {
            const btnEdit = document.createElement('button');
            btnEdit.className = "px-2.5 py-1 bg-slate-100 dark:bg-slate-700 hover:bg-slate-200 dark:hover:bg-slate-600 text-slate-700 dark:text-slate-200 rounded text-xs font-semibold cursor-pointer transition";
            btnEdit.textContent = "Modifier";
            btnEdit.onclick = () => openEditMedModal(med);

            const btnDelete = document.createElement('button');
            btnDelete.className = "px-2.5 py-1 bg-rose-500 text-white rounded text-xs font-semibold hover:bg-rose-600 cursor-pointer";
            btnDelete.textContent = "Supprimer";
            btnDelete.onclick = () => deleteMedication(med.id);

            actions.appendChild(btnEdit);
            actions.appendChild(btnDelete);
        }
        card.appendChild(info);
        card.appendChild(actions);
        el.medManagerList.appendChild(card);
    });
}

if (el.btnOpenAddMed) {
    el.btnOpenAddMed.onclick = () => {
        if (!AppState.isUnlocked) return;
        AppState.targetEditId = null;
        AppState.replacementOf = null;
        if (el.medFormTitle) el.medFormTitle.textContent = "Ajouter un médicament";
        if (el.formMed) el.formMed.reset();
        const medTimesInput = document.getElementById('medTimes');
        if (medTimesInput) medTimesInput.value = '08:00';
        if (el.medPillColor) el.medPillColor.value = 'auto';
        if (el.medPillShape) el.medPillShape.value = 'auto';
        updatePillPreview();
        clearPhaseRows();
        toggleConditionalFormFields('daily');
        openModal(el.modalMedForm);
    };
}

if (el.btnCancelMedForm) {
    el.btnCancelMedForm.onclick = () => {
        AppState.replacementOf = null;
        closeModal(el.modalMedForm);
    };
}

/* Traitement dégressif : une ligne par phase (début, fin, heures, libellé). */
const PHASE_FIELD_DEFS = [
    { key: 'startDate', label: 'Début', type: 'date' },
    { key: 'endDate', label: 'Fin', type: 'date' },
    { key: 'times', label: 'Heures (ex: 08:00, 20:00)', type: 'text' },
    { key: 'label', label: 'Libellé (ex: Semaine 1)', type: 'text' }
];

function createPhaseRow(phase = {}) {
    const row = document.createElement('div');
    row.className = 'med-phase-row p-2 rounded-lg border border-slate-200 dark:border-slate-600 bg-slate-50 dark:bg-slate-900';

    PHASE_FIELD_DEFS.forEach(def => {
        const cell = document.createElement('div');
        const label = document.createElement('label');
        label.className = 'block text-[11px] font-semibold mb-1';
        label.textContent = def.label;
        const input = document.createElement('input');
        input.type = def.type;
        input.className = 'med-phase-input w-full px-2 py-1.5 rounded-lg border border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-800 text-slate-800 dark:text-slate-100 text-xs focus:ring-2 focus:ring-emerald-500';
        input.dataset.phaseField = def.key;
        if (def.key === 'times') {
            input.value = Array.isArray(phase.times) ? phase.times.join(', ') : '';
            input.placeholder = 'ex: 08:00, 20:00';
            input.maxLength = 200;
        } else if (def.key === 'label') {
            input.value = typeof phase.label === 'string' ? phase.label : '';
            input.maxLength = 60;
        } else {
            input.value = typeof phase[def.key] === 'string' ? phase[def.key] : '';
        }
        cell.appendChild(label);
        cell.appendChild(input);
        row.appendChild(cell);
    });

    const btnRemove = document.createElement('button');
    btnRemove.type = 'button';
    btnRemove.className = 'px-2 py-1.5 rounded-lg border border-slate-300 dark:border-slate-600 text-xs font-semibold cursor-pointer';
    btnRemove.textContent = '✕';
    btnRemove.setAttribute('aria-label', 'Supprimer cette phase');
    btnRemove.onclick = () => row.remove();
    row.appendChild(btnRemove);

    return row;
}

function addPhaseRow(phase = {}) {
    const list = document.getElementById('medPhasesList');
    if (!list) return;
    if (list.children.length >= MAX_TAPER_PHASES) {
        alert(`Un traitement dégressif accepte au maximum ${MAX_TAPER_PHASES} phases.`);
        return;
    }
    list.appendChild(createPhaseRow(phase));
}

function clearPhaseRows() {
    const list = document.getElementById('medPhasesList');
    if (list) list.textContent = '';
}

/** Lit les phases du formulaire. Retourne { phases } ou { error }. */
function getFormPhases() {
    const rows = Array.from(document.querySelectorAll('#medPhasesList .med-phase-row'));
    const phases = [];

    for (const row of rows) {
        const read = (key) => (row.querySelector(`[data-phase-field="${key}"]`)?.value || '').trim();
        const startDate = read('startDate');
        const endDate = read('endDate');
        const rawTimes = read('times');
        const label = read('label').slice(0, 60);

        if (!startDate && !endDate && !rawTimes) continue; // ligne vide ignorée
        if (!startDate || !endDate || !isValidIsoDateStr(startDate) || !isValidIsoDateStr(endDate)) {
            return { error: 'Chaque phase doit avoir une date de début et une date de fin valides.' };
        }
        if (startDate > endDate) {
            return { error: 'Dans une phase, la date de début doit être antérieure ou égale à la date de fin.' };
        }

        const items = rawTimes.split(',').map(s => s.trim()).filter(Boolean);
        if (items.length === 0 || items.length > MAX_TIMES_PER_MED) {
            return { error: `Chaque phase doit contenir entre 1 et ${MAX_TIMES_PER_MED} heures de prise.` };
        }
        const times = [];
        for (const item of items) {
            const clean = sanitizeTimeInput(item);
            if (!clean) return { error: `Heure invalide dans une phase : « ${item} ». Format attendu HH:MM.` };
            times.push(clean);
        }

        phases.push({
            startDate,
            endDate,
            times: [...new Set(times)].sort(),
            label: label || null
        });
    }

    if (phases.length === 0) return { error: 'Ajoutez au moins une phase pour un traitement dégressif.' };
    const sorted = phases.slice().sort((a, b) => (a.startDate < b.startDate ? -1 : a.startDate > b.startDate ? 1 : 0));
    return { phases: sorted };
}

const btnAddPhase = document.getElementById('btnAddPhase');
if (btnAddPhase) {
    btnAddPhase.onclick = () => addPhaseRow();
}

function toggleConditionalFormFields(frequency) {
    const weeklyGroup = document.getElementById('weeklyDaysGroup');
    const prnGroup = document.getElementById('prnLimitsGroup');
    const timesGroup = document.getElementById('medTimesGroup');
    const periodGroup = document.getElementById('medPeriodGroup');
    const periodUnitGroup = document.getElementById('medPeriodUnitGroup');
    const periodUnitSelect = document.getElementById('medPeriodUnit');
    const monthlyGroup = document.getElementById('monthlyGroup');
    const cyclicGroup = document.getElementById('cyclicGroup');
    const taperingGroup = document.getElementById('taperingGroup');

    if (periodUnitSelect) {
        const fixedUnits = { every_x_hours: 'h', weekly: 'wk', every_x_days: 'd', monthly: 'd', cyclic: 'd', tapering: 'd' };
        if (fixedUnits[frequency]) {
            periodUnitSelect.value = fixedUnits[frequency];
            periodUnitSelect.disabled = true;
        } else {
            periodUnitSelect.disabled = false;
        }
    }

    const timeLabel = document.querySelector('label[for="medTimes"]');
    const timeInput = document.getElementById('medTimes');
    if (timeLabel && timeInput) {
        if (frequency === 'every_x_hours') {
            timeLabel.textContent = 'Heure de départ (intervalle continu)';
            timeInput.placeholder = 'ex: 08:00';
        } else {
            timeLabel.textContent = 'Heure(s) de prise (séparées par une virgule)';
            timeInput.placeholder = 'ex: 08:00 ou 08:00, 20:00';
        }
    }

    if (weeklyGroup) {
        if (frequency === 'weekly') {
            weeklyGroup.classList.remove('hidden');
        } else {
            weeklyGroup.classList.add('hidden');
        }
    }

    if (prnGroup) {
        if (frequency === 'prn') {
            prnGroup.classList.remove('hidden');
        } else {
            prnGroup.classList.add('hidden');
        }
    }

    if (timesGroup) {
        // Un traitement dégressif décrit ses heures dans chaque phase.
        if (frequency === 'prn' || frequency === 'tapering') {
            timesGroup.classList.add('hidden');
        } else {
            timesGroup.classList.remove('hidden');
        }
    }

    if (periodGroup && periodUnitGroup) {
        if (frequency === 'daily' || frequency === 'prn' || frequency === 'stat'
            || frequency === 'monthly' || frequency === 'cyclic' || frequency === 'tapering') {
            periodGroup.classList.add('hidden');
            periodUnitGroup.classList.add('hidden');
        } else {
            periodGroup.classList.remove('hidden');
            periodUnitGroup.classList.remove('hidden');
        }
    }

    if (monthlyGroup) {
        if (frequency === 'monthly') {
            monthlyGroup.classList.remove('hidden');
        } else {
            monthlyGroup.classList.add('hidden');
        }
    }

    if (cyclicGroup) {
        if (frequency === 'cyclic') {
            cyclicGroup.classList.remove('hidden');
        } else {
            cyclicGroup.classList.add('hidden');
        }
    }

    if (taperingGroup) {
        if (frequency === 'tapering') {
            taperingGroup.classList.remove('hidden');
        } else {
            taperingGroup.classList.add('hidden');
        }
    }
}

function openEditMedModal(med) {
    if (!AppState.isUnlocked || !AppState.activeKey) return;
    if (med && med.locked) {
        alert('Ce médicament a été ajouté par un professionnel de santé : il ne peut pas être modifié.\n\nUtilisez « Archiver » et indiquez le motif si le traitement doit s’arrêter.');
        return;
    }
    AppState.targetEditId = med.id;
    AppState.replacementOf = null;
    if (el.medFormTitle) el.medFormTitle.textContent = "Modifier le médicament";
    populateMedForm(med);
    openModal(el.modalMedForm);
}

/**
 * Prépare une nouvelle entrée qui remplace une entrée archivée.
 * Le lien est conservé des deux côtés : la nouvelle entrée doit être resignée.
 */
function openReplacementForm(archived) {
    if (!AppState.isUnlocked || !AppState.activeKey || !archived) return;
    if (archived.replacedById) return;
    if (AppState.medications.length >= MAX_IMPORT_MEDICATIONS) {
        alert(`Nombre maximum de médicaments atteint (${MAX_IMPORT_MEDICATIONS}).`);
        return;
    }
    AppState.targetEditId = null;
    AppState.replacementOf = archived.id;
    if (el.formMed) el.formMed.reset();
    if (el.medFormTitle) el.medFormTitle.textContent = `Remplacer « ${archived.name} »`;
    populateMedForm(archived);
    openModal(el.modalMedForm);
}

/** Remplit le formulaire avec une entrée existante, sans décider s'il s'agit d'un ajout. */
function populateMedForm(med) {
    if (el.medName) el.medName.value = med.name || '';
    if (el.medDosage) el.medDosage.value = med.dosage || '';
    if (el.medPillColor) el.medPillColor.value = Object.prototype.hasOwnProperty.call(PILL_COLORS, med.pillColor) ? med.pillColor : 'auto';
    if (el.medPillShape) el.medPillShape.value = PILL_SHAPES.includes(med.pillShape) ? med.pillShape : 'auto';
    updatePillPreview();
    
    const times = (med.timing && Array.isArray(med.timing.timeOfDay) && med.timing.timeOfDay.length > 0)
        ? med.timing.timeOfDay
        : (Array.isArray(med.times) ? med.times : [med.time || '08:00']);
    const medTimesInput = document.getElementById('medTimes');
    if (medTimesInput) {
        medTimesInput.value = times.join(', ');
    }

    if (el.medSpecialty) el.medSpecialty.value = med.specialty || 'Autres-Généraliste';
    if (el.medInstructions) el.medInstructions.value = med.instructions || '';

    const freqVal = med.frequency || (med.asNeeded ? 'prn' : 'daily');
    const medFreqEl = document.getElementById('medFrequency');
    if (medFreqEl) {
        medFreqEl.value = freqVal;
    }

    const medPeriodEl = document.getElementById('medPeriod');
    if (medPeriodEl) medPeriodEl.value = med.timing?.period || 1;

    const medPeriodUnitEl = document.getElementById('medPeriodUnit');
    if (medPeriodUnitEl) medPeriodUnitEl.value = med.timing?.periodUnit || 'd';
    toggleConditionalFormFields(freqVal);

    const medStartDateEl = document.getElementById('medStartDate');
    if (medStartDateEl) medStartDateEl.value = med.timing?.boundsPeriod?.start || '';

    const medEndDateEl = document.getElementById('medEndDate');
    if (medEndDateEl) medEndDateEl.value = med.timing?.boundsPeriod?.end || '';

    const medMaxDailyEl = document.getElementById('medMaxDailyDoses');
    if (medMaxDailyEl) medMaxDailyEl.value = med.timing?.maxDailyDoses || '';

    const medMinIntervalEl = document.getElementById('medMinIntervalHours');
    if (medMinIntervalEl) medMinIntervalEl.value = med.timing?.minIntervalHours || '';

    const medDayOfMonthEl = document.getElementById('medDayOfMonth');
    if (medDayOfMonthEl) medDayOfMonthEl.value = med.schedule?.dayOfMonth ?? '';

    const medActiveDaysEl = document.getElementById('medActiveDays');
    if (medActiveDaysEl) medActiveDaysEl.value = med.schedule?.activeDays ?? 21;

    const medRestDaysEl = document.getElementById('medRestDays');
    if (medRestDaysEl) medRestDaysEl.value = med.schedule?.restDays ?? 7;

    clearPhaseRows();
    const phases = Array.isArray(med.schedule?.phases) ? med.schedule.phases : [];
    phases.forEach(phase => addPhaseRow(phase && typeof phase === 'object' ? phase : {}));

    const activeDays = med.timing?.dayOfWeek || [];
    const DAY_INDEX_TO_NAME = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];
    const activeNames = activeDays.map(d => typeof d === 'number' ? DAY_INDEX_TO_NAME[d] : String(d).toLowerCase());
    document.querySelectorAll('input[name="medDayOfWeek"]').forEach(cb => {
        cb.checked = activeNames.includes(cb.value.toLowerCase());
    });
}

async function deleteMedication(medId) {
    if (!AppState.isUnlocked) return;
    const med = AppState.medications.find(m => m.id === medId);
    if (med && med.locked) {
        // Une entrée de praticien ne se supprime pas : elle s'archive avec un motif.
        await archiveMedication(medId);
        return;
    }
    const name = med ? med.name : 'ce médicament';
    if (!window.confirm(`Êtes-vous sûr de vouloir supprimer définitivement "${name}" ?`)) return;
    AppState.medications = AppState.medications.filter(m => m.id !== medId);
    if (!await persistVault()) return;
    renderAll();
}

function sanitizeTimeInput(timeStr) {
    if (!timeStr) return null;
    const cleanStr = timeStr.trim();
    const parts = cleanStr.split(':');
    if (parts.length !== 2 || !/^\d{1,2}$/.test(parts[0]) || !/^\d{1,2}$/.test(parts[1])) return null;
    let h = parseInt(parts[0], 10);
    let m = parseInt(parts[1], 10);
    if (isNaN(h) || isNaN(m) || h < 0 || h > 23 || m < 0 || m > 59) return null;
    return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}`;
}

function getFormTimesArray(frequency) {
    if (frequency === 'prn') {
        return ['Si besoin'];
    }
    const raw = document.getElementById('medTimes')?.value || '';
    const rawItems = raw.split(',').map(s => s.trim()).filter(Boolean);
    const validTimes = [];
    for (const item of rawItems) {
        const clean = sanitizeTimeInput(item);
        if (clean) validTimes.push(clean);
    }
    if (validTimes.length === 0 || validTimes.length !== rawItems.length) return null;
    const uniqueSorted = [...new Set(validTimes)].sort();
    return uniqueSorted.length <= MAX_TIMES_PER_MED ? uniqueSorted : null;
}

function buildMedicationFromForm(existingId = null, options = {}) {
    const frequency = document.getElementById('medFrequency')?.value || 'daily';
    const asNeeded = frequency === 'prn';
    const usesScheduleObject = frequency === 'monthly' || frequency === 'cyclic' || frequency === 'tapering';
    const rawPeriod = Number(document.getElementById('medPeriod')?.value || 1);
    const period = Number.isInteger(rawPeriod) && rawPeriod >= 1 && rawPeriod <= MAX_PERIOD_VALUE ? rawPeriod : 1;

    const periodUnit = frequency === 'every_x_hours'
        ? 'h'
        : frequency === 'weekly'
        ? 'wk'
        : frequency === 'every_x_days'
        ? 'd'
        : (frequency === 'monthly' || frequency === 'cyclic' || frequency === 'tapering')
        ? 'd'
        : (document.getElementById('medPeriodUnit')?.value || 'd');

    const dayOfWeek = Array.from(document.querySelectorAll('input[name="medDayOfWeek"]:checked'))
        .map(cb => cb.value);

    const formTimes = getFormTimesArray(frequency);
    const phaseTimes = Array.isArray(options.phases) && options.phases[0] ? options.phases[0].times : null;
    // Dégressif : les heures viennent de la première phase, pas du champ masqué.
    const timeOfDay = frequency === 'tapering'
        ? (phaseTimes || ['08:00'])
        : (formTimes || phaseTimes || ['08:00']);

    const todayStr = window.ScheduleEngine ? window.ScheduleEngine.toDateKey(new Date()) : new Date().toISOString().split('T')[0];
    const startDate = document.getElementById('medStartDate')?.value || todayStr;
    const endDate = document.getElementById('medEndDate')?.value || null;

    const rawSpecialty = (document.getElementById('medSpecialty')?.value || '').trim();
    const specialty = ALLOWED_SPECIALTIES.has(rawSpecialty) ? rawSpecialty : 'Autres-Généraliste';

    const maxDailyVal = document.getElementById('medMaxDailyDoses')?.value.trim();
    const minIntervalVal = document.getElementById('medMinIntervalHours')?.value.trim();

    return {
        id: existingId || crypto.randomUUID(),
        name: (document.getElementById('medName')?.value.trim() || 'Médicament').slice(0, 120),
        dosage: (document.getElementById('medDosage')?.value.trim() || '').slice(0, 80),
        pillColor: Object.prototype.hasOwnProperty.call(PILL_COLORS, document.getElementById('medPillColor')?.value)
            ? document.getElementById('medPillColor').value : 'auto',
        pillShape: PILL_SHAPES.includes(document.getElementById('medPillShape')?.value)
            ? document.getElementById('medPillShape').value : 'auto',
        specialty,
        instructions: (document.getElementById('medInstructions')?.value.trim() || '').slice(0, 500),
        frequency,
        asNeeded,
        times: timeOfDay,
        time: timeOfDay[0] || '08:00',
        timing: {
            boundsPeriod: {
                start: startDate,
                end: endDate || null
            },
            frequency: asNeeded ? 0 : 1,
            // Mensuel, cyclique et dégressif portent leurs paramètres dans `schedule`.
            period: usesScheduleObject ? 1 : period,
            periodUnit,
            dayOfWeek,
            timeOfDay,
            maxDailyDoses: asNeeded && maxDailyVal ? Number(maxDailyVal) : null,
            minIntervalHours: asNeeded && minIntervalVal ? Number(minIntervalVal) : null
        },
        schedule: buildScheduleObject()
    };

    function buildScheduleObject() {
        const base = { pattern: frequency };
        if (startDate) base.startDate = startDate;
        if (endDate) base.endDate = endDate;
        if (frequency === 'monthly') {
            base.dayOfMonth = Number(document.getElementById('medDayOfMonth')?.value || 0) || null;
        }
        if (frequency === 'cyclic') {
            base.activeDays = Math.max(1, Number(document.getElementById('medActiveDays')?.value || 21));
            base.restDays = Math.max(0, Number(document.getElementById('medRestDays')?.value || 7));
        }
        if (frequency === 'tapering') {
            base.phases = Array.isArray(options.phases) ? options.phases : [];
        }
        return base;
    }
}

if (el.formMed) {
    el.formMed.onsubmit = async (e) => {
        e.preventDefault();
        if (!AppState.isUnlocked) return;

        if (!AppState.targetEditId && AppState.medications.length >= MAX_IMPORT_MEDICATIONS) {
            alert(`Nombre maximum de médicaments atteint (${MAX_IMPORT_MEDICATIONS}).`);
            return;
        }

        const rawName = el.medName?.value ?? '';
        const trimmedName = rawName.trim();
        if (!trimmedName || trimmedName.length > 120 || hasDisallowedControlChars(rawName)) {
            alert("Veuillez saisir un nom de médicament valide (1 à 120 caractères, sans caractère de contrôle).");
            el.medName?.focus();
            return;
        }

        const rawDosage = el.medDosage?.value ?? '';
        const trimmedDosage = rawDosage.trim();
        if (!trimmedDosage || trimmedDosage.length > 80 || hasDisallowedControlChars(rawDosage)) {
            alert("Veuillez saisir un dosage valide (1 à 80 caractères, sans caractère de contrôle).");
            el.medDosage?.focus();
            return;
        }

        const rawInstructions = el.medInstructions?.value ?? '';
        if (rawInstructions.length > 500 || hasDisallowedControlChars(rawInstructions)) {
            alert("Les instructions doivent contenir au maximum 500 caractères sans caractère de contrôle.");
            el.medInstructions?.focus();
            return;
        }

        const rawSpecialty = (el.medSpecialty?.value || '').trim();
        if (!ALLOWED_SPECIALTIES.has(rawSpecialty)) {
            alert("Veuillez sélectionner une spécialité valide.");
            el.medSpecialty?.focus();
            return;
        }

        const startVal = document.getElementById('medStartDate')?.value || '';
        const endVal = document.getElementById('medEndDate')?.value || '';
        if (!isValidIsoDateStr(startVal) || !isValidIsoDateStr(endVal)) {
            alert("Erreur : Format de date invalide.");
            return;
        }
        if (startVal && endVal && startVal > endVal) {
            alert("Erreur : La date de début ne peut pas être postérieure à la date de fin.");
            return;
        }

        const frequency = document.getElementById('medFrequency')?.value || 'daily';
        if (!ALLOWED_FREQUENCIES.has(frequency)) {
            alert("Fréquence de prise invalide.");
            return;
        }

        const times = getFormTimesArray(frequency);
        if (frequency !== 'prn' && frequency !== 'tapering' && !times) {
            alert(`Veuillez saisir entre 1 et ${MAX_TIMES_PER_MED} heure(s) valides au format HH:MM (ex. 08:00), entre 00:00 et 23:59.`);
            el.medTimes?.focus();
            return;
        }

        if (frequency === 'every_x_days' || frequency === 'weekly' || frequency === 'every_x_hours') {
            const periodEl = document.getElementById('medPeriod');
            const periodRaw = periodEl?.value?.trim() || '';
            const periodNum = Number(periodRaw);
            const maxAllowed = frequency === 'every_x_hours' ? MAX_PRN_INTERVAL_HOURS : MAX_PERIOD_VALUE;
            if (!periodRaw || !Number.isInteger(periodNum) || periodNum < 1 || periodNum > maxAllowed) {
                alert(`L’intervalle doit être un nombre entier entre 1 et ${maxAllowed}.`);
                periodEl?.focus();
                return;
            }
        }

        if (frequency === 'weekly' && !document.querySelector('input[name="medDayOfWeek"]:checked')) {
            alert('Sélectionnez au moins un jour pour cette fréquence hebdomadaire.');
            document.getElementById('weeklyDaysGroup')?.scrollIntoView({ block: 'center' });
            return;
        }
        if (frequency === 'every_x_hours' && times.length !== 1) {
            alert('Une prise toutes les X heures utilise une seule heure de départ.');
            el.medTimes?.focus();
            return;
        }

        if (frequency === 'monthly') {
            const dayEl = document.getElementById('medDayOfMonth');
            const dayRaw = (dayEl?.value || '').trim();
            const dayNum = Number(dayRaw);
            if (!dayRaw || !Number.isInteger(dayNum) || dayNum < 1 || dayNum > 31) {
                alert('Indiquez un jour du mois entre 1 et 31.');
                dayEl?.focus();
                return;
            }
        }

        if (frequency === 'cyclic') {
            const activeEl = document.getElementById('medActiveDays');
            const restEl = document.getElementById('medRestDays');
            const activeNum = Number((activeEl?.value || '').trim());
            const restNum = Number((restEl?.value || '').trim() || 0);
            if (!Number.isInteger(activeNum) || activeNum < 1 || activeNum > 365) {
                alert('Le nombre de jours actifs doit être un entier entre 1 et 365.');
                activeEl?.focus();
                return;
            }
            if (!Number.isInteger(restNum) || restNum < 0 || restNum > 365) {
                alert('Le nombre de jours de repos doit être un entier entre 0 et 365.');
                restEl?.focus();
                return;
            }
        }

        let phaseData = null;
        if (frequency === 'tapering') {
            const phaseResult = getFormPhases();
            if (phaseResult.error) {
                alert(phaseResult.error);
                return;
            }
            phaseData = phaseResult.phases;
        }

        if (frequency === 'prn') {
            const maxDailyEl = document.getElementById('medMaxDailyDoses');
            const maxDailyRaw = maxDailyEl?.value?.trim() || '';
            if (maxDailyRaw) {
                const maxDailyNum = Number(maxDailyRaw);
                if (!Number.isInteger(maxDailyNum) || maxDailyNum < 1 || maxDailyNum > MAX_PRN_DAILY_DOSES) {
                    alert(`Le maximum de prises / 24h doit être un entier entre 1 et ${MAX_PRN_DAILY_DOSES}.`);
                    maxDailyEl?.focus();
                    return;
                }
            }
            const minIntervalEl = document.getElementById('medMinIntervalHours');
            const minIntervalRaw = minIntervalEl?.value?.trim() || '';
            if (minIntervalRaw) {
                const minIntervalNum = Number(minIntervalRaw);
                if (!Number.isFinite(minIntervalNum) || minIntervalNum <= 0 || minIntervalNum > MAX_PRN_INTERVAL_HOURS) {
                    alert(`L’intervalle minimum doit être compris entre 0,5 et ${MAX_PRN_INTERVAL_HOURS} heures.`);
                    minIntervalEl?.focus();
                    return;
                }
            }
        }

        const newMed = buildMedicationFromForm(AppState.targetEditId, { phases: phaseData });
        const session = getActivePractitionerSession();

        if (AppState.targetEditId) {
            const idx = AppState.medications.findIndex(m => m.id === AppState.targetEditId);
            if (idx !== -1) {
                if (AppState.medications[idx].locked) {
                    alert('Ce médicament a été ajouté par un professionnel de santé : il ne peut pas être modifié.');
                    closeModal(el.modalMedForm);
                    return;
                }
                newMed.source = 'patient';
                AppState.medications[idx] = newMed;
            }
        } else if (session) {
            // Ajout pendant une session de praticien : entrée verrouillée et attribuée.
            newMed.source = 'practitioner_session';
            newMed.assurance = 'witnessed_scan';
            newMed.locked = true;
            newMed.attribution = {
                fingerprint: session.fingerprint,
                holder: session.holder,
                role: session.role,
                specialty: session.specialty,
                licenseSerial: session.licenseSerial,
                addedAt: new Date().toISOString(),
                assurance: 'witnessed_scan'
            };
            AppState.medications.push(newMed);
        } else {
            newMed.source = 'patient';
            AppState.medications.push(newMed);
        }

        // Remplacement d'une entrée archivée : le lien est noté des deux côtés.
        const replacementId = AppState.targetEditId ? null : AppState.replacementOf;
        if (replacementId) {
            const archived = AppState.archivedMedications.find(a => a.id === replacementId);
            if (archived && !archived.replacedById) {
                archived.replacedById = newMed.id;
                archived.replacedAt = new Date().toISOString();
                newMed.replacesId = archived.id;
            }
        }
        AppState.replacementOf = null;

        if (!await persistVault()) return;
        closeModal(el.modalMedForm);
        renderAll();
    };
}

window.recordDiagnostic = recordDiagnostic;
})();

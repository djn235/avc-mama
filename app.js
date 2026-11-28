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
        const dec = new TextDecoder();
        const iv = typeof encryptedBundle.iv === 'string'
            ? CryptoEngine.base64ToUint8Array(encryptedBundle.iv)
            : new Uint8Array(encryptedBundle.iv);
        const ciphertext = typeof encryptedBundle.ciphertext === 'string'
            ? CryptoEngine.base64ToUint8Array(encryptedBundle.ciphertext)
            : new Uint8Array(encryptedBundle.ciphertext);
        const algorithm = aadBytes
            ? { name: 'AES-GCM', iv: iv, additionalData: aadBytes }
            : { name: 'AES-GCM', iv: iv };

        const decryptedBuffer = await window.crypto.subtle.decrypt(
            algorithm,
            derivedKey,
            ciphertext
        );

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
            this.ctx.resume().catch(() => {});
        }
    }

    static playTone(freq, type = 'sine', duration = 0.15, delay = 0, gainVal = 0.1) {
        try {
            this.init();
            if (!this.ctx) return;
            if (this.ctx.state === 'suspended') {
                this.ctx.resume();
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
        } catch (_) {}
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
    'offline_support_unavailable'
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
const ALLOWED_FREQUENCIES = new Set([
    'daily', 'once_daily', 'multi_daily', 'every_x_days',
    'weekly', 'weekdays', 'every_x_hours', 'monthly',
    'cyclic', 'tapering', 'prn', 'stat'
]);

/**
 * Core Application State
 */
const AppState = {
    currentRole: 'patient', // 'patient' | 'helper' | 'doctor'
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
    persistedSnapshot: null,
    pendingTargetRole: null,
    targetEditId: null,
    lastActivityAt: Date.now(),
    failedUnlockAttempts: 0,
    unlockBlockedUntil: 0
};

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
    viewDoctor: document.getElementById('viewDoctor'),
    patientMedList: document.getElementById('patientMedList'),
    doctorMedList: document.getElementById('doctorMedList'),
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
    filterSpecialty: document.getElementById('filterSpecialty'),
    medInstructions: document.getElementById('medInstructions'),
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

// Initialize Application
document.addEventListener('DOMContentLoaded', () => {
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
            if (heading) heading.textContent = 'Stockage indisponible ou endommagé';
            if (message) message.textContent = `${error.message} Ne videz pas les données du navigateur : cela pourrait supprimer le coffre. Une sauvegarde devra être restaurée après récupération de l’accès au stockage.`;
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

    // Keep Web Audio context active across user interactions
    const unlockAudio = () => SoundFX.ensureActive();
    window.addEventListener('pointerdown', unlockAudio, { passive: true });
    window.addEventListener('keydown', unlockAudio, { passive: true });
});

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
    document.addEventListener('visibilitychange', () => {
        if (!document.hidden) {
            enforceIdleLock();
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
                AppState.persistedSnapshot = cloneVaultData();
                renderAll();
            } catch (_) {
                lockVault();
            }
        } else if ((event.key === 'vault_salt' || event.key === 'encrypted_vault') && !event.newValue && AppState.isUnlocked && !storageGet('vault_record')) {
            lockVault();
        }
    });
}

function setupThemeAndZoom() {
    if (storageGet('theme') === 'dark') {
        document.documentElement.classList.add('dark');
        if (el.btnThemeToggle) el.btnThemeToggle.textContent = '☀️';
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
                if ('Notification' in window && Notification.permission === 'granted') {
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
            el.netStatus.textContent = "En ligne";
            el.netStatus.className = "px-2 py-0.5 rounded-full bg-slate-100 dark:bg-slate-700 text-slate-600 dark:text-slate-300";
        } else {
            el.netStatus.textContent = "Hors ligne";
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
    if (typeof phrase !== 'string' || phrase.trim().length === 0 || phrase.length < 12) {
        throw new Error('Pour créer le coffre, choisissez une phrase secrète d’au moins 12 caractères.');
    }
    if (phrase.length > 128) {
        throw new Error('La phrase secrète ne doit pas dépasser 128 caractères.');
    }
    const uniqueChars = new Set(phrase).size;
    let classes = 0;
    if (/[a-z]/.test(phrase)) classes++;
    if (/[A-Z]/.test(phrase)) classes++;
    if (/[0-9]/.test(phrase)) classes++;
    if (/[^a-zA-Z0-9]/.test(phrase)) classes++;

    const lower = phrase.toLowerCase();
    const weakSubstrings = ['12345678', 'abcdefgh', 'azertyui', 'qwertyui', 'password', 'motdepasse'];
    if (uniqueChars < 5 || weakSubstrings.some(w => lower.includes(w)) || (classes < 2 && !(phrase.length >= 16 && uniqueChars >= 6))) {
        throw new Error('Phrase secrète trop simple : utilisez au moins 12 caractères avec des caractères variés (lettres, chiffres ou symboles).');
    }
}

function openPinModal(targetRole = AppState.currentRole) {
    if (AppState.storageUnavailable || !AppState.salt) return;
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
            ? 'Saisissez votre phrase secrète pour déverrouiller votre coffre chiffré.'
            : 'Créez une phrase secrète d’au moins 12 caractères variés et confirmez-la. Sans cette phrase secrète, le coffre ne peut pas être récupéré ; gardez une sauvegarde sûre.';
    }
    if (el.btnSubmitPinText) {
        el.btnSubmitPinText.textContent = hasVault ? 'Déverrouiller' : 'Créer le coffre';
    }
    if (el.pinError) el.pinError.classList.add('hidden');
    openModal(el.modalPin);
    if (el.inputPin) el.inputPin.focus();
}

function lockVault() {
    // Zero-knowledge security: purge memory and open sensitive dialogs on lock
    AppState.activeKey = null;
    AppState.isUnlocked = false;
    AppState.pendingTargetRole = null;
    AppState.targetEditId = null;
    AppState.medications = [];
    AppState.logs = [];
    AppState.persistedSnapshot = null;
    AppState.alertedDoses.clear();
    AppState.pendingDoseActions.clear();

    if (el.modalMedForm && !el.modalMedForm.classList.contains('hidden')) closeModal(el.modalMedForm);
    if (el.modalChangePin && !el.modalChangePin.classList.contains('hidden')) closeModal(el.modalChangePin);

    if (el.cryptoStatus) {
        el.cryptoStatus.textContent = "🔒 Verrouillé";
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
        const openModalEl = [el.modalPin, el.modalMedForm, el.modalChangePin]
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

    if (el.formChangePin) {
        el.formChangePin.onsubmit = async (e) => {
            e.preventDefault();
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
    if (el.historyRange) el.historyRange.onchange = () => { visibleHistoryCount = 50; renderHelperView(); };
    if (el.btnLoadMoreLogs) el.btnLoadMoreLogs.onclick = () => { visibleHistoryCount += 50; renderHelperView(); };

    if (el.btnSwitchRole) {
        el.btnSwitchRole.onclick = () => {
            const roles = ['patient', 'helper', 'doctor'];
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
            if (AppState.storageUnavailable || !AppState.salt) {
                if (el.pinError) {
                    el.pinError.textContent = 'Stockage local indisponible ou endommagé. Le coffre n’a pas été modifié.';
                    el.pinError.classList.remove('hidden');
                }
                return;
            }
            if (Date.now() < AppState.unlockBlockedUntil) {
                const waitSecs = Math.ceil((AppState.unlockBlockedUntil - Date.now()) / 1000);
                if (el.pinError) {
                    el.pinError.textContent = `Trop de tentatives. Réessayez dans ${waitSecs} s.`;
                    el.pinError.classList.remove('hidden');
                }
                return;
            }

            const pin = el.inputPin ? el.inputPin.value : '';
            if (!pin || pin.trim().length === 0) return;

            const submitBtn = document.getElementById('btnSubmitPin') || el.formPin.querySelector('button[type="submit"]');
            const btnText = el.btnSubmitPinText || document.getElementById('btnSubmitPinText');
            const spinner = document.getElementById('pinSpinner');
            let hasExistingVault = false;
            if (submitBtn) submitBtn.disabled = true;
            if (btnText) btnText.textContent = 'Déchiffrement...';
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

                if (encryptedVault) {
                    const parsedBundle = typeof encryptedVault === 'string' ? JSON.parse(encryptedVault) : encryptedVault;
                    const aad = vaultRecord?.version >= 2 ? CryptoEngine.buildVaultAad(vaultRecord.version, AppState.salt) : null;
                    const decrypted = await CryptoEngine.decryptData(parsedBundle, key, aad);
                    AppState.medications = Array.isArray(decrypted.medications) ? decrypted.medications : [];
                    AppState.logs = Array.isArray(decrypted.logs) ? decrypted.logs : [];
                    AppState.persistedSnapshot = cloneVaultData();
                } else {
                    AppState.medications = [];
                    AppState.logs = [];
                    if (!await persistVault(key)) throw new Error('Impossible d’enregistrer le nouveau coffre.');
                }

                AppState.failedUnlockAttempts = 0;
                AppState.unlockBlockedUntil = 0;
                AppState.lastActivityAt = Date.now();
                AppState.activeKey = key;
                AppState.isUnlocked = true;
                if (el.cryptoStatus) {
                    el.cryptoStatus.textContent = "🔓 Déverrouillé";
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
            } catch (err) {
                recordDiagnostic('vault_unlock_failed');
                if (hasExistingVault) {
                    AppState.failedUnlockAttempts++;
                    if (AppState.failedUnlockAttempts >= 3) {
                        const backoffMs = Math.min(30000, 2000 * (2 ** (AppState.failedUnlockAttempts - 3)));
                        AppState.unlockBlockedUntil = Date.now() + backoffMs;
                    }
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
        el.filterSpecialty.onchange = () => renderDoctorView();
    }
}

async function changeMasterPin(currentPin, newPin, confirmPin) {
    if (!AppState.isUnlocked || !AppState.activeKey) {
        throw new Error("L'application doit être déverrouillée.");
    }
    validatePassphraseStrength(newPin);
    if (newPin !== confirmPin) {
        throw new Error("Les nouveaux codes PIN ne correspondent pas.");
    }

    // Verify current PIN
    const testKey = await CryptoEngine.deriveKey(currentPin, AppState.salt);
    const { vaultRecord, encryptedVault } = getStoredVaultInfo();
    if (encryptedVault) {
        try {
            const bundle = typeof encryptedVault === 'string' ? JSON.parse(encryptedVault) : encryptedVault;
            const aad = vaultRecord?.version >= 2 ? CryptoEngine.buildVaultAad(vaultRecord.version, AppState.salt) : null;
            await CryptoEngine.decryptData(bundle, testKey, aad);
        } catch (_) {
            throw new Error("Code PIN actuel incorrect.");
        }
    }

    // Generate new salt and key
    const newSaltArray = window.crypto.getRandomValues(new Uint8Array(16));
    const newSalt = new Uint8Array(newSaltArray);
    const newKey = await CryptoEngine.deriveKey(newPin, newSalt);

    if (!await persistVault(newKey, newSalt)) {
        throw new Error('Le coffre n’a pas été enregistré. Le code PIN précédent reste actif.');
    }
    AppState.salt = newSalt;
    AppState.activeKey = newKey;
}

function exportVaultJson() {
    if (!AppState.isUnlocked) return;
    if (!window.confirm('Cette sauvegarde JSON contient vos médicaments et votre historique en texte lisible. Enregistrez-la uniquement dans un emplacement privé. Continuer ?')) return;
    const backupData = {
        app: "Pilulier Maman",
        version: "2.1",
        exportedAt: new Date().toISOString(),
        medications: AppState.medications,
        logs: AppState.logs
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

function sanitizeImportedMedication(med) {
    if (!med || typeof med !== 'object' || Array.isArray(med)) return null;
    if (typeof med.id !== 'string' || !med.id || med.id.length > 80) return null;
    if (typeof med.name !== 'string' || !med.name.trim() || med.name.length > 120) return null;
    if (med.dosage !== undefined && (typeof med.dosage !== 'string' || med.dosage.length > 80)) return null;
    if (med.specialty !== undefined && (typeof med.specialty !== 'string' || med.specialty.length > 80)) return null;
    if (med.instructions !== undefined && (typeof med.instructions !== 'string' || med.instructions.length > 500)) return null;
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
    if (rawPeriod !== undefined && (!Number.isFinite(Number(rawPeriod)) || Number(rawPeriod) <= 0 || Number(rawPeriod) > 3650)) return null;

    const times = Array.isArray(timing.timeOfDay) && timing.timeOfDay.length > 0
        ? timing.timeOfDay
        : Array.isArray(med.times) && med.times.length > 0 ? med.times : [med.time || '08:00'];
    if (!Array.isArray(times) || times.length === 0 || times.length > MAX_TIMES_PER_MED) return null;

    const isPrn = frequency === 'prn' || Boolean(med.asNeeded);
    if (!isPrn && times.some(time => typeof time !== 'string' || sanitizeTimeInput(time) !== time)) return null;
    if (frequency === 'every_x_hours' && times.length !== 1) return null;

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
        if (maxDailyRaw != null && (!Number.isInteger(Number(maxDailyRaw)) || Number(maxDailyRaw) < 1 || Number(maxDailyRaw) > 100)) return null;
        if (minIntervalRaw != null && (!Number.isFinite(Number(minIntervalRaw)) || Number(minIntervalRaw) <= 0 || Number(minIntervalRaw) > 168)) return null;
    }

    if (schedule.dayOfMonth != null && (!Number.isInteger(Number(schedule.dayOfMonth)) || Number(schedule.dayOfMonth) < 1 || Number(schedule.dayOfMonth) > 31)) return null;
    if (schedule.activeDays != null && (!Number.isInteger(Number(schedule.activeDays)) || Number(schedule.activeDays) < 1 || Number(schedule.activeDays) > 365)) return null;
    if (schedule.restDays != null && (!Number.isInteger(Number(schedule.restDays)) || Number(schedule.restDays) < 0 || Number(schedule.restDays) > 365)) return null;

    const cleanTimes = times.slice();
    const periodUnit = ['d', 'wk', 'h'].includes(timing.periodUnit) ? timing.periodUnit : (frequency === 'every_x_hours' ? 'h' : frequency === 'weekly' ? 'wk' : 'd');

    const cleaned = {
        id: med.id,
        name: med.name.trim().slice(0, 120),
        dosage: (med.dosage || '').trim().slice(0, 80),
        specialty: (med.specialty || 'Autres-Généraliste').trim().slice(0, 80),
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
            restDays: schedule.restDays != null ? Number(schedule.restDays) : undefined
        };
    }

    return cleaned;
}

function sanitizeImportedLog(log) {
    if (!log || typeof log !== 'object' || Array.isArray(log)) return null;
    if (typeof log.id !== 'string' || !log.id || log.id.length > 80) return null;
    if (typeof log.medId !== 'string' || log.medId.length > 80) return null;
    if (!['taken', 'missed', 'snoozed'].includes(log.action)) return null;
    if (typeof log.timestamp !== 'string' || !Number.isFinite(Date.parse(log.timestamp))) return null;
    if (log.dateKey !== undefined && log.dateKey !== null && !isValidIsoDateStr(log.dateKey)) return null;
    if (log.medName !== undefined && (typeof log.medName !== 'string' || log.medName.length > 120)) return null;
    if (log.timeSlot !== undefined && log.timeSlot !== null && (typeof log.timeSlot !== 'string' || log.timeSlot.length > 40)) return null;
    if (log.time !== undefined && log.time !== null && (typeof log.time !== 'string' || log.time.length > 40)) return null;
    if (log.doseKey !== undefined && log.doseKey !== null && (typeof log.doseKey !== 'string' || log.doseKey.length > 120)) return null;

    return {
        id: log.id,
        medId: log.medId,
        doseKey: log.doseKey || null,
        medName: (log.medName || 'Médicament').slice(0, 120),
        timeSlot: log.timeSlot ?? log.time ?? null,
        time: log.time ?? log.timeSlot ?? null,
        action: log.action,
        dateKey: log.dateKey || window.ScheduleEngine.toDateKey(new Date(log.timestamp)),
        timestamp: new Date(log.timestamp).toISOString()
    };
}

async function importVaultJson(file) {
    if (!AppState.isUnlocked || !file) return;
    try {
        if (file.size > MAX_IMPORT_FILE_BYTES) {
            alert(`Fichier trop volumineux (max ${Math.round(MAX_IMPORT_FILE_BYTES / (1024 * 1024))} Mo).`);
            return;
        }
        const text = await file.text();
        const data = JSON.parse(text);
        if (!data || typeof data !== 'object' || Array.isArray(data) || !Array.isArray(data.medications)) {
            alert("Format invalide : données de médicaments introuvables.");
            return;
        }
        const rawLogs = Array.isArray(data.logs) ? data.logs : [];
        if (data.medications.length > MAX_IMPORT_MEDICATIONS || rawLogs.length > MAX_IMPORT_LOGS) {
            alert(`Sauvegarde trop volumineuse (max ${MAX_IMPORT_MEDICATIONS} médicaments et ${MAX_IMPORT_LOGS} entrées d'historique).`);
            return;
        }

        const sanitizedMedications = data.medications.map(sanitizeImportedMedication);
        const sanitizedLogs = rawLogs.map(sanitizeImportedLog);
        const hasUniqueIds = new Set(sanitizedMedications.filter(Boolean).map(med => med.id)).size === data.medications.length;

        if (sanitizedMedications.some(m => !m) || sanitizedLogs.some(l => !l) || !hasUniqueIds) {
            alert('Format de sauvegarde invalide ou incomplet. Aucune donnée n’a été importée.');
            return;
        }
        const merge = window.confirm(`Sauvegarde trouvée (${sanitizedMedications.length} médicament(s)).\n\nCliquez sur OK pour fusionner avec vos données actuelles, ou sur Annuler pour les remplacer.`);
        let nextMedications = cloneVaultData().medications;
        let nextLogs = cloneVaultData().logs;
        if (merge) {
            sanitizedMedications.forEach(newM => {
                const idx = nextMedications.findIndex(m => m.id === newM.id);
                if (idx !== -1) nextMedications[idx] = newM;
                else nextMedications.push(newM);
            });
            sanitizedLogs.forEach(newL => {
                if (!nextLogs.some(l => l.id === newL.id)) nextLogs.push(newL);
            });
        } else {
            nextMedications = sanitizedMedications;
            nextLogs = sanitizedLogs;
        }
        if (nextMedications.length > MAX_IMPORT_MEDICATIONS || nextLogs.length > MAX_IMPORT_LOGS) {
            alert('La fusion dépasse la capacité maximale autorisée.');
            return;
        }
        AppState.medications = nextMedications;
        AppState.logs = nextLogs;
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
    const header = "Date,Heure,Medicament,Heure_Prevue,Action\n";
    const rows = AppState.logs.map(log => {
        const d = new Date(log.timestamp);
        const dateFallback = window.ScheduleEngine ? window.ScheduleEngine.toDateKey(d) : d.toISOString().split('T')[0];
        const dateStr = sanitizeCsvCell(log.dateKey || dateFallback);
        const timeStr = sanitizeCsvCell(d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }));
        const medName = sanitizeCsvCell(log.medName);
        const timeSlot = sanitizeCsvCell(log.timeSlot || log.time || '');
        const action = sanitizeCsvCell(log.action || '');
        return `${dateStr},${timeStr},${medName},${timeSlot},${action}`;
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
    const confirm1 = window.confirm("ATTENTION : Cette action va effacer définitivement l'ensemble de vos ordonnances, historiques et coffre chiffré de cet appareil.\n\nÊtes-vous absolument certain de vouloir tout réinitialiser ?");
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
        AppState.medications = [];
        AppState.logs = [];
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
        logs: AppState.logs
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

function cloneVaultData(data = { medications: AppState.medications, logs: AppState.logs }) {
    return JSON.parse(JSON.stringify(data));
}

function switchRole(targetRole) {
    AppState.currentRole = targetRole;
    if (el.viewPatient) el.viewPatient.classList.add('hidden');
    if (el.viewHelper) el.viewHelper.classList.add('hidden');
    if (el.viewDoctor) el.viewDoctor.classList.add('hidden');

    if (targetRole === 'patient') {
        if (el.roleBadge) el.roleBadge.textContent = "Mode Patient";
        if (el.viewPatient) el.viewPatient.classList.remove('hidden');
    } else if (targetRole === 'helper') {
        if (el.roleBadge) el.roleBadge.textContent = "Mode Aidant";
        if (el.viewHelper) el.viewHelper.classList.remove('hidden');
    } else if (targetRole === 'doctor') {
        if (el.roleBadge) el.roleBadge.textContent = "Mode Médecin";
        if (el.viewDoctor) el.viewDoctor.classList.remove('hidden');
    }
    renderAll();
}

function renderAll() {
    updateDateDisplay();
    renderPatientView();
    renderHelperView();
    renderDoctorView();
}

function renderPatientView() {
    if (!el.patientMedList) return;
    el.patientMedList.textContent = '';
    if (!AppState.isUnlocked) {
        const msg = document.createElement('p');
        msg.className = "text-slate-500 text-center py-6 text-sm";
        msg.textContent = "Déverrouillez l'application pour charger les médicaments.";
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
                checkBadge.textContent = "✓ Validé";
                titleContainer.appendChild(checkBadge);
            } else if (isSnoozed) {
                const snoozeBadge = document.createElement('span');
                snoozeBadge.className = "px-2 py-0.5 rounded text-[10px] font-bold bg-amber-200 dark:bg-amber-900 text-amber-800 dark:text-amber-200";
                snoozeBadge.textContent = "⏰ Repoussé";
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
                            try { navigator.vibrate(80); } catch (_) {}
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
                                try { navigator.vibrate(80); } catch (_) {}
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
                            try { navigator.vibrate(80); } catch (_) {}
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
                            try { navigator.vibrate(50); } catch (_) {}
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
                            try { navigator.vibrate(50); } catch (_) {}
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
        noMed.textContent = "Aucun médicament configuré dans l'ordonnance.";
        el.patientMedList.appendChild(noMed);
    } else if (scheduledTotal === 0 && AppState.medications.length > 0) {
        const noDose = document.createElement('p');
        noDose.className = "text-slate-400 text-center py-6 text-sm";
        noDose.textContent = "Aucune prise programmée pour cette date.";
        el.patientMedList.appendChild(noDose);
    }

    el.dailyProgress.textContent = `${scheduledTaken}/${scheduledTotal} pris`;
}

async function logSpecificDose(med, doseKey, actionType, scheduledTime = null) {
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
    if (!await persistVault()) return false;
    renderAll();
    return true;
    } finally {
        AppState.pendingDoseActions.delete(actionLock);
    }
}

async function removeDoseLog(doseKey, medId = null, timeSlot = null) {
    const actionLock = `${medId || ''}:${doseKey}`;
    if (AppState.pendingDoseActions.has(actionLock)) return false;
    AppState.pendingDoseActions.add(actionLock);
    try {
    const dateKey = window.ScheduleEngine ? window.ScheduleEngine.toDateKey(AppState.selectedDate || new Date()) : '';
    AppState.logs = AppState.logs.filter(log => {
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
            okMsg.textContent = "Aucune anomalie signalée pour cette date.";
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
        empty.textContent = "Aucune action dans cette période.";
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

function renderDoctorView() {
    if (!el.doctorMedList) return;
    el.doctorMedList.textContent = '';

    if (!AppState.isUnlocked) {
        const msg = document.createElement('p');
        msg.className = "text-slate-400 text-center py-4 text-sm";
        msg.textContent = "Coffre verrouillé. Déverrouillez pour modifier les ordonnances.";
        el.doctorMedList.appendChild(msg);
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
        msg.textContent = "Aucun médicament trouvé pour cette spécialité.";
        el.doctorMedList.appendChild(msg);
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

        titleRow.appendChild(title);
        titleRow.appendChild(specialtyBadge);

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

        sub.textContent = `${freqLabel} | Heures: ${displayTimes}${med.instructions ? ` | ${med.instructions}` : ''}`;

        info.appendChild(titleRow);
        info.appendChild(sub);

        const actions = document.createElement('div');
        actions.className = "flex space-x-2 self-end md:self-center";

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
        card.appendChild(info);
        card.appendChild(actions);
        el.doctorMedList.appendChild(card);
    });
}

if (el.btnOpenAddMed) {
    el.btnOpenAddMed.onclick = () => {
        if (!AppState.isUnlocked) return;
        AppState.targetEditId = null;
        if (el.medFormTitle) el.medFormTitle.textContent = "Ajouter un médicament";
        if (el.formMed) el.formMed.reset();
        const medTimesInput = document.getElementById('medTimes');
        if (medTimesInput) medTimesInput.value = '08:00';
        toggleConditionalFormFields('daily');
        openModal(el.modalMedForm);
    };
}

if (el.btnCancelMedForm) {
    el.btnCancelMedForm.onclick = () => {
        closeModal(el.modalMedForm);
    };
}

function toggleConditionalFormFields(frequency) {
    const weeklyGroup = document.getElementById('weeklyDaysGroup');
    const prnGroup = document.getElementById('prnLimitsGroup');
    const timesGroup = document.getElementById('medTimesGroup');
    const periodGroup = document.getElementById('medPeriodGroup');
    const periodUnitGroup = document.getElementById('medPeriodUnitGroup');
    const periodUnitSelect = document.getElementById('medPeriodUnit');

    if (periodUnitSelect) {
        const fixedUnits = { every_x_hours: 'h', weekly: 'wk', every_x_days: 'd' };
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
        if (frequency === 'prn') {
            timesGroup.classList.add('hidden');
        } else {
            timesGroup.classList.remove('hidden');
        }
    }

    if (periodGroup && periodUnitGroup) {
        if (frequency === 'daily' || frequency === 'prn' || frequency === 'stat') {
            periodGroup.classList.add('hidden');
            periodUnitGroup.classList.add('hidden');
        } else {
            periodGroup.classList.remove('hidden');
            periodUnitGroup.classList.remove('hidden');
        }
    }
}

function openEditMedModal(med) {
    AppState.targetEditId = med.id;
    if (el.medFormTitle) el.medFormTitle.textContent = "Modifier le médicament";
    if (el.medName) el.medName.value = med.name || '';
    if (el.medDosage) el.medDosage.value = med.dosage || '';
    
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

    const activeDays = med.timing?.dayOfWeek || [];
    const DAY_INDEX_TO_NAME = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];
    const activeNames = activeDays.map(d => typeof d === 'number' ? DAY_INDEX_TO_NAME[d] : String(d).toLowerCase());
    document.querySelectorAll('input[name="medDayOfWeek"]').forEach(cb => {
        cb.checked = activeNames.includes(cb.value.toLowerCase());
    });

    openModal(el.modalMedForm);
}

async function deleteMedication(medId) {
    if (!AppState.isUnlocked) return;
    const med = AppState.medications.find(m => m.id === medId);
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
    return validTimes.length > 0 && validTimes.length === rawItems.length ? [...new Set(validTimes)] : null;
}

function buildMedicationFromForm(existingId = null) {
    const frequency = document.getElementById('medFrequency')?.value || 'daily';
    const asNeeded = frequency === 'prn';
    const rawPeriod = Number(document.getElementById('medPeriod')?.value || 1);
    const period = Number.isFinite(rawPeriod) && rawPeriod > 0 ? rawPeriod : 1;

    const periodUnit = frequency === 'every_x_hours'
        ? 'h'
        : frequency === 'weekly'
        ? 'wk'
        : frequency === 'every_x_days'
        ? 'd'
        : (document.getElementById('medPeriodUnit')?.value || 'd');

    const dayOfWeek = Array.from(document.querySelectorAll('input[name="medDayOfWeek"]:checked'))
        .map(cb => cb.value);

    const timeOfDay = getFormTimesArray(frequency);

    const todayStr = window.ScheduleEngine ? window.ScheduleEngine.toDateKey(new Date()) : new Date().toISOString().split('T')[0];
    const startDate = document.getElementById('medStartDate')?.value || todayStr;
    const endDate = document.getElementById('medEndDate')?.value || null;

    const maxDailyVal = document.getElementById('medMaxDailyDoses')?.value;
    const minIntervalVal = document.getElementById('medMinIntervalHours')?.value;

    return {
        id: existingId || crypto.randomUUID(),
        name: (document.getElementById('medName')?.value.trim() || 'Médicament').slice(0, 120),
        dosage: (document.getElementById('medDosage')?.value.trim() || '').slice(0, 80),
        specialty: (document.getElementById('medSpecialty')?.value.trim() || 'Autres-Généraliste').slice(0, 80),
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
            period,
            periodUnit,
            dayOfWeek,
            timeOfDay,
            maxDailyDoses: asNeeded && maxDailyVal ? Number(maxDailyVal) : null,
            minIntervalHours: asNeeded && minIntervalVal ? Number(minIntervalVal) : null
        }
    };
}

if (el.formMed) {
    el.formMed.onsubmit = async (e) => {
        e.preventDefault();
        if (!AppState.isUnlocked) return;

        const startVal = document.getElementById('medStartDate')?.value;
        const endVal = document.getElementById('medEndDate')?.value;
        if (startVal && endVal && startVal > endVal) {
            alert("Erreur : La date de début ne peut pas être postérieure à la date de fin.");
            return;
        }

        const frequency = document.getElementById('medFrequency')?.value || 'daily';
        if (frequency !== 'prn' && !getFormTimesArray(frequency)) {
            alert("Veuillez saisir chaque heure au format HH:MM (ex. 08:00 ou 8:00), entre 00:00 et 23:59.");
            el.medTimes?.focus();
            return;
        }
        if (frequency === 'weekly' && !document.querySelector('input[name="medDayOfWeek"]:checked')) {
            alert('Sélectionnez au moins un jour pour cette fréquence hebdomadaire.');
            document.getElementById('weeklyDaysGroup')?.scrollIntoView({ block: 'center' });
            return;
        }
        if (frequency === 'every_x_hours' && getFormTimesArray(frequency).length !== 1) {
            alert('Une prise toutes les X heures utilise une seule heure de départ.');
            el.medTimes?.focus();
            return;
        }

        const newMed = buildMedicationFromForm(AppState.targetEditId);

        if (AppState.targetEditId) {
            const idx = AppState.medications.findIndex(m => m.id === AppState.targetEditId);
            if (idx !== -1) {
                AppState.medications[idx] = newMed;
            }
        } else {
            AppState.medications.push(newMed);
        }

        if (!await persistVault()) return;
        closeModal(el.modalMedForm);
        renderAll();
    };
}

window.recordDiagnostic = recordDiagnostic;
})();

/**
 * Dwaya — écran d'information et de consentement (loi 18-07, art. 7 et 32).
 *
 * Affiché au premier lancement de l'application patient, avant toute
 * collecte de donnée de santé. Tant que la personne n'a pas accepté,
 * `app.js` ne démarre pas et aucun médicament n'est enregistré.
 *
 * Le choix est conservé sur l'appareil seulement :
 *   pilulier_consent_v1 = {"version":1,"acceptedAt":"…"}
 *
 * Aucun envoi réseau.
 */
(function (global) {
    'use strict';

    const STORAGE_KEY = 'pilulier_consent_v1';
    const VERSION = 1;

    let acceptedAt = null;
    let gate = null;
    let acceptListeners = [];
    let lastFocus = null;

    function read() {
        try {
            const raw = global.localStorage.getItem(STORAGE_KEY);
            if (!raw) return null;
            const parsed = JSON.parse(raw);
            if (!parsed || parsed.version !== VERSION) return null;
            return typeof parsed.acceptedAt === 'string' ? parsed.acceptedAt : null;
        } catch (_) {
            return null;
        }
    }

    function hasConsent() {
        return Boolean(acceptedAt);
    }

    function onAccept(callback) {
        if (typeof callback !== 'function') return;
        if (acceptedAt) callback();
        else acceptListeners.push(callback);
    }

    function accept() {
        // L'écran doit rester visible si l'écriture échoue (mode privé).
        try {
            global.localStorage.setItem(STORAGE_KEY, JSON.stringify({
                version: VERSION,
                acceptedAt: new Date().toISOString()
            }));
        } catch (_) { /* l'accord vaut pour cette session seulement */ }
        acceptedAt = new Date().toISOString();
        hideGate();
        const listeners = acceptListeners.slice();
        acceptListeners = [];
        listeners.forEach((fn) => {
            try { fn(); } catch (error) { console.error(error); }
        });
        return acceptedAt;
    }

    function withdraw() {
        try { global.localStorage.removeItem(STORAGE_KEY); } catch (_) {}
        acceptedAt = null;
    }

    function hideGate() {
        if (!gate) return;
        gate.setAttribute('hidden', '');
        document.body.classList.remove('consent-open');
        global.removeEventListener('keydown', trapFocus);
        if (lastFocus && typeof lastFocus.focus === 'function') lastFocus.focus();
        lastFocus = null;
        const main = document.getElementById('mainContent');
        if (main) main.focus();
    }

    function showGate() {
        if (!gate) return;
        gate.removeAttribute('hidden');
        document.body.classList.add('consent-open');
        global.addEventListener('keydown', trapFocus);
        const title = gate.querySelector('[data-consent-title]');
        if (title) {
            title.setAttribute('tabindex', '-1');
            title.focus();
        }
    }

    // Le dialogue est modal : la tabulation ne sort pas de l'écran d'accord.
    function trapFocus(event) {
        if (!gate || gate.hasAttribute('hidden') || event.key !== 'Tab') return;
        const focusable = gate.querySelectorAll('button, a[href]');
        if (!focusable.length) return;
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (event.shiftKey && document.activeElement === first) {
            event.preventDefault();
            last.focus();
        } else if (!event.shiftKey && document.activeElement === last) {
            event.preventDefault();
            first.focus();
        }
    }

    function refuse() {
        const note = gate && gate.querySelector('[data-consent-refusal]');
        if (note) {
            note.removeAttribute('hidden');
            note.focus();
        }
        const acceptButton = gate && gate.querySelector('[data-consent-accept]');
        if (acceptButton) acceptButton.focus();
    }

    if (typeof document !== 'undefined') {
        acceptedAt = read();
        // Masque l'écran avant le premier rendu pour éviter un clignotement.
        if (acceptedAt) document.documentElement.classList.add('consent-accepted');

        document.addEventListener('DOMContentLoaded', () => {
            gate = document.getElementById('consentGate');
            if (!gate) return;
            gate.querySelectorAll('[data-consent-accept]').forEach((button) => {
                button.addEventListener('click', accept);
            });
            gate.querySelectorAll('[data-consent-refuse]').forEach((button) => {
                button.addEventListener('click', refuse);
            });
            if (acceptedAt) {
                hideGate();
            } else {
                lastFocus = document.activeElement;
                showGate();
            }
            if (global.PMPrefs && global.PMPrefs.sync) global.PMPrefs.sync();
        });
    }

    global.PMConsent = {
        STORAGE_KEY,
        VERSION,
        hasConsent,
        onAccept,
        accept,
        withdraw
    };
})(typeof window !== 'undefined' ? window : globalThis);

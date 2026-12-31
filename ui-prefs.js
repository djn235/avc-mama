/**
 * Dwaya — préférences d'affichage partagées.
 *
 * Applique le thème sombre et la taille du texte sur toutes les pages
 * (patient, praticien, accueil, console vendeur).
 *
 * Réglages enregistrés dans le stockage local du navigateur :
 *   theme      = "dark" | "light"
 *   font_zoom  = "true" | "false"
 *
 * Sans réglage enregistré, le thème suit celui du système.
 */
(function () {
    'use strict';

    const THEME_KEY = 'theme';
    const ZOOM_KEY = 'font_zoom';
    const root = document.documentElement;
    const media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

    function read(key) {
        try { return window.localStorage.getItem(key); } catch (_) { return null; }
    }

    function write(key, value) {
        try { window.localStorage.setItem(key, value); } catch (_) { /* mode privé */ }
    }

    function storedTheme() {
        const value = read(THEME_KEY);
        return value === 'dark' || value === 'light' ? value : null;
    }

    function systemTheme() {
        return media && media.matches ? 'dark' : 'light';
    }

    function currentTheme() {
        return storedTheme() || systemTheme();
    }

    function applyTheme(theme) {
        const dark = theme === 'dark';
        root.classList.toggle('dark', dark);
        const meta = document.querySelector('meta[name="theme-color"]');
        if (meta) meta.setAttribute('content', dark ? '#0f172a' : '#059669');
        syncButtons();
    }

    function zoomOn() {
        return read(ZOOM_KEY) === 'true';
    }

    function applyZoom(on) {
        root.classList.toggle('font-zoom-active', on);
        syncButtons();
    }

    function setTheme(theme) {
        write(THEME_KEY, theme);
        applyTheme(theme);
    }

    function toggleTheme() {
        setTheme(currentTheme() === 'dark' ? 'light' : 'dark');
    }

    function setZoom(on) {
        write(ZOOM_KEY, on ? 'true' : 'false');
        applyZoom(on);
    }

    function toggleZoom() {
        setZoom(!zoomOn());
    }

    function syncButtons() {
        const dark = currentTheme() === 'dark';
        const zoomed = zoomOn();

        document.querySelectorAll('[data-pref="theme"]').forEach((button) => {
            button.setAttribute('aria-pressed', dark ? 'true' : 'false');
            button.setAttribute('aria-label', dark ? 'Passer au thème clair' : 'Passer au thème sombre');
            button.setAttribute('title', dark ? 'Passer au thème clair' : 'Passer au thème sombre');
            if (button.hasAttribute('data-pref-glyph')) {
                button.textContent = dark ? '☀️' : '🌙';
            }
        });

        document.querySelectorAll('[data-pref="zoom"]').forEach((button) => {
            button.setAttribute('aria-pressed', zoomed ? 'true' : 'false');
            const label = zoomed ? 'Revenir à la taille de texte normale' : 'Agrandir le texte';
            button.setAttribute('aria-label', label);
            button.setAttribute('title', label);
        });
    }

    function bindButtons() {
        document.querySelectorAll('[data-pref="theme"]').forEach((button) => {
            if (button.dataset.prefBound === 'true') return;
            button.dataset.prefBound = 'true';
            button.addEventListener('click', toggleTheme);
        });
        document.querySelectorAll('[data-pref="zoom"]').forEach((button) => {
            if (button.dataset.prefBound === 'true') return;
            button.dataset.prefBound = 'true';
            button.addEventListener('click', toggleZoom);
        });
        syncButtons();
    }

    // Applique le thème avant le premier rendu pour éviter un flash clair.
    applyTheme(currentTheme());
    applyZoom(zoomOn());

    if (media) {
        const onSystemChange = (event) => {
            if (!storedTheme()) applyTheme(event.matches ? 'dark' : 'light');
        };
        if (media.addEventListener) media.addEventListener('change', onSystemChange);
        else if (media.addListener) media.addListener(onSystemChange);
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', bindButtons);
    } else {
        bindButtons();
    }

    window.PMPrefs = {
        currentTheme,
        toggleTheme,
        setTheme,
        zoomOn,
        toggleZoom,
        setZoom,
        sync: syncButtons
    };
})();

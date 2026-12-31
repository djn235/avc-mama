/**
 * Dwaya — Push Notifications
 *
 * Medication reminder notifications using the Web Notification API.
 * Supports scheduled reminders and permission management.
 */
(function () {
  'use strict';

  const STORAGE_KEY = 'pushNotificationsEnabled';

  let enabled = false;
  let scheduledTimers = [];

  function isSupported() {
    return 'Notification' in window && 'serviceWorker' in navigator;
  }

  function loadState() {
    try {
      enabled = window.localStorage.getItem(STORAGE_KEY) === 'true';
    } catch (_) {}
  }

  function saveState() {
    try {
      window.localStorage.setItem(STORAGE_KEY, enabled ? 'true' : 'false');
    } catch (_) {}
  }

  async function requestPermission() {
    if (!isSupported()) return false;
    try {
      const perm = await Notification.requestPermission();
      if (perm === 'granted') {
        enabled = true;
        saveState();
        return true;
      }
      enabled = false;
      saveState();
      return false;
    } catch (_) {
      return false;
    }
  }

  function disable() {
    enabled = false;
    saveState();
    clearScheduled();
  }

  function clearScheduled() {
    scheduledTimers.forEach(function (t) { clearTimeout(t); });
    scheduledTimers = [];
  }

  function showNotification(title, body, options) {
    if (!enabled || !isSupported()) return;
    if (Notification.permission !== 'granted') return;

    const opts = Object.assign({
      body: body || '',
      icon: 'icon.svg',
      badge: 'icon.svg',
      tag: 'dwaya-reminder',
      renotify: true,
      vibrate: [200, 100, 200]
    }, options || {});

    // Try service worker notification first
    if (navigator.serviceWorker && navigator.serviceWorker.controller) {
      navigator.serviceWorker.ready.then(function (reg) {
        reg.showNotification(title, opts);
      }).catch(function () {
        new Notification(title, opts);
      });
    } else {
      new Notification(title, opts);
    }
  }

  function scheduleReminder(medName, timeStr, delayMs) {
    if (!enabled) return;
    const timer = setTimeout(function () {
      showNotification(
        'Rappel de prise',
        'Il est temps de prendre : ' + medName,
        { tag: 'dwaya-med-' + medName }
      );
    }, delayMs);
    scheduledTimers.push(timer);
  }

  function scheduleDailyReminders(medications) {
    clearScheduled();
    if (!enabled || !medications) return;

    const now = new Date();
    medications.forEach(function (med) {
      if (!med.times) return;
      const times = Array.isArray(med.times) ? med.times : [med.times];
      times.forEach(function (t) {
        const parts = t.split(':');
        if (parts.length < 2) return;
        const h = parseInt(parts[0], 10);
        const m = parseInt(parts[1], 10);
        if (isNaN(h) || isNaN(m)) return;

        const target = new Date(now);
        target.setHours(h, m, 0, 0);
        if (target <= now) {
          target.setDate(target.getDate() + 1);
        }
        const delay = target.getTime() - now.getTime();
        scheduleReminder(med.name || 'Médicament', t, delay);
      });
    });
  }

  function isEnabled() {
    return enabled;
  }

  loadState();

  window.DwayaPushNotifications = {
    isSupported: isSupported,
    requestPermission: requestPermission,
    disable: disable,
    showNotification: showNotification,
    scheduleReminder: scheduleReminder,
    scheduleDailyReminders: scheduleDailyReminders,
    isEnabled: isEnabled
  };
})();

/**
 * Dwaya — Expanded Medical Records
 *
 * Tracks vital signs, lab results, imaging exams, and physical exam history.
 * Data is stored in the encrypted vault alongside other patient data.
 */
(function () {
  'use strict';

  // Record types (vault-backed, no direct localStorage)
  const RECORD_TYPES = {
    VITALS: 'vitals',
    LAB: 'lab',
    IMAGING: 'imaging',
    PHYSICAL_EXAM: 'physical_exam',
    MEASUREMENT: 'measurement'
  };

  // Vital signs fields
  const VITAL_FIELDS = [
    { key: 'bloodPressureSys', label: 'Tension systolique (mmHg)', type: 'number' },
    { key: 'bloodPressureDia', label: 'Tension diastolique (mmHg)', type: 'number' },
    { key: 'heartRate', label: 'Fréquence cardiaque (bpm)', type: 'number' },
    { key: 'temperature', label: 'Température (°C)', type: 'number' },
    { key: 'weight', label: 'Poids (kg)', type: 'number' },
    { key: 'height', label: 'Taille (cm)', type: 'number' },
    { key: 'bloodGlucose', label: 'Glycémie (g/L)', type: 'number' },
    { key: 'oxygenSat', label: 'Saturation O2 (%)', type: 'number' }
  ];

  let records = [];

  function loadRecords() {
    // Records are loaded from the encrypted vault by app.js via syncRecords().
    // Fallback: try localStorage for backward compatibility, then migrate.
    try {
      const saved = window.localStorage.getItem('medicalRecords');
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) records = parsed;
        // Migrate: clear localStorage after loading into memory (vault will persist)
        try { window.localStorage.removeItem('medicalRecords'); } catch (_) {}
      }
    } catch (_) {}
  }

  function saveRecords() {
    // Persist to vault via app.js if available
    if (window.AppState) {
      window.AppState.medicalRecords = records.slice();
    }
    // Notify app.js to persist the vault
    try {
      window.dispatchEvent(new CustomEvent('dwaya:medicalrecordschanged'));
    } catch (_) {}
  }

  function addRecord(type, data) {
    const record = {
      id: 'mr_' + Date.now() + '_' + Math.random().toString(36).substr(2, 6),
      type: type,
      date: new Date().toISOString(),
      data: data || {}
    };
    records.push(record);
    saveRecords();
    return record;
  }

  function getRecords(type) {
    if (type) return records.filter(function (r) { return r.type === type; });
    return records.slice();
  }

  function deleteRecord(id) {
    records = records.filter(function (r) { return r.id !== id; });
    saveRecords();
  }

  function renderMedicalRecords(containerId) {
    const container = document.getElementById(containerId);
    if (!container) return;
    container.innerHTML = '';

    if (records.length === 0) {
      container.innerHTML = '<p class="text-slate-400 text-center py-4 text-sm">Aucun enregistrement médical.</p>';
      return;
    }

    // Group by type
    const groups = {};
    records.forEach(function (r) {
      if (!groups[r.type]) groups[r.type] = [];
      groups[r.type].push(r);
    });

    const typeLabels = {
      vitals: 'Signes vitaux',
      lab: 'Résultats d\'analyses',
      imaging: 'Examens d\'imagerie',
      physical_exam: 'Examen physique',
      measurement: 'Mesures'
    };

    Object.keys(groups).forEach(function (type) {
      const section = document.createElement('div');
      section.className = 'mb-4';
      const title = document.createElement('h3');
      title.className = 'font-bold text-sm mb-2 text-slate-700 dark:text-slate-200';
      title.textContent = typeLabels[type] || type;
      section.appendChild(title);

      groups[type].forEach(function (rec) {
        const card = document.createElement('div');
        card.className = 'p-3 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 mb-2 text-xs';
        const date = new Date(rec.date).toLocaleDateString('fr-FR');
        let html = '<div class="flex justify-between items-center mb-1"><span class="font-semibold">' + date + '</span>';
        html += '<button class="text-rose-500 hover:text-rose-700" data-delete-mr="' + rec.id + '">🗑️</button></div>';
        // Render data fields
        Object.keys(rec.data).forEach(function (key) {
          const val = rec.data[key];
          if (val !== null && val !== undefined && val !== '') {
            html += '<div class="flex justify-between"><span class="text-slate-500">' + key + '</span><span class="font-medium">' + val + '</span></div>';
          }
        });
        if (rec.data.notes) {
          html += '<div class="mt-1 text-slate-600 dark:text-slate-300">' + rec.data.notes + '</div>';
        }
        card.innerHTML = html;
        section.appendChild(card);
      });

      container.appendChild(section);
    });

    // Attach delete handlers
    container.querySelectorAll('[data-delete-mr]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        deleteRecord(btn.getAttribute('data-delete-mr'));
        renderMedicalRecords(containerId);
      });
    });
  }

  function createVitalsForm(containerId) {
    const container = document.getElementById(containerId);
    if (!container) return;
    container.innerHTML = '';

    const form = document.createElement('form');
    form.className = 'space-y-3';

    VITAL_FIELDS.forEach(function (field) {
      const div = document.createElement('div');
      div.innerHTML = '<label class="block text-xs font-semibold mb-1">' + field.label + '</label>' +
        '<input type="' + field.type + '" step="any" data-vital="' + field.key + '" class="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-600 bg-slate-50 dark:bg-slate-900 text-sm focus:ring-2 focus:ring-emerald-500">';
      form.appendChild(div);
    });

    const notesDiv = document.createElement('div');
    notesDiv.innerHTML = '<label class="block text-xs font-semibold mb-1">Notes</label>' +
      '<textarea data-vital="notes" rows="2" class="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-600 bg-slate-50 dark:bg-slate-900 text-sm focus:ring-2 focus:ring-emerald-500"></textarea>';
    form.appendChild(notesDiv);

    const btn = document.createElement('button');
    btn.type = 'submit';
    btn.className = 'w-full py-2 bg-emerald-600 text-white rounded-lg text-sm font-semibold hover:bg-emerald-700';
    btn.textContent = 'Enregistrer';
    form.appendChild(btn);

    form.addEventListener('submit', function (e) {
      e.preventDefault();
      const data = {};
      form.querySelectorAll('[data-vital]').forEach(function (input) {
        const key = input.getAttribute('data-vital');
        data[key] = input.value.trim();
      });
      addRecord(RECORD_TYPES.VITALS, data);
      form.reset();
      if (window.renderMedicalRecords) window.renderMedicalRecords('medicalRecordsList');
    });

    container.appendChild(form);
  }

  function syncRecords(recs) {
    if (Array.isArray(recs)) {
      records = recs.slice();
    }
  }

  // Load on init
  loadRecords();

  window.DwayaMedicalRecords = {
    addRecord: addRecord,
    getRecords: getRecords,
    deleteRecord: deleteRecord,
    renderMedicalRecords: renderMedicalRecords,
    createVitalsForm: createVitalsForm,
    RECORD_TYPES: RECORD_TYPES,
    VITAL_FIELDS: VITAL_FIELDS,
    syncRecords: syncRecords
  };

  // Expose render function globally for app.js integration
  window.renderMedicalRecords = renderMedicalRecords;

  // Expose sync function from vault
  window.syncMedicalRecordsFromVault = syncRecords;
})();

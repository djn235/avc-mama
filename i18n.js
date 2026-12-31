/**
 * Dwaya — Internationalization (i18n)
 *
 * Supports French (default), Arabic, and English.
 * Usage: t('key') returns the translated string.
 * Usage: setLanguage('ar') switches the active language.
 */
(function () {
  'use strict';

  const SUPPORTED_LANGS = ['fr', 'ar', 'en'];
  const DEFAULT_LANG = 'fr';
  const STORAGE_KEY = 'dwaya_lang';

  const TRANSLATIONS = {
    fr: {
      nav_patient: 'Patient',
      nav_helper: 'Aidant',
      nav_practitioners: 'Praticiens',
      nav_pro: 'Espace praticien',
      nav_home: 'Accueil',
      btn_add: 'Ajouter',
      btn_save: 'Enregistrer',
      btn_cancel: 'Annuler',
      btn_close: 'Fermer',
      btn_unlock: 'Déverrouiller',
      btn_lock: 'Verrouiller',
      label_patient: 'Patient',
      label_helper: 'Aidant',
      label_meds: 'Mes médicaments',
      label_doses: 'Prises de la journée',
      label_taken: 'Pris',
      label_missed: 'Manqués',
      label_snoozed: 'Repoussés',
      label_adherence: 'Observance',
      msg_no_meds: 'Aucun médicament configuré.',
      msg_locked: 'Coffre-fort verrouillé',
      msg_unlock_hint: 'Veuillez déverrouiller le coffre avec le PIN master.',
      medical_records: 'Dossier médical',
      vitals: 'Signes vitaux',
      lab_results: 'Résultats d\'analyses',
      imaging: 'Examens d\'imagerie',
      physical_exam: 'Examen physique',
      measurements: 'Mesures',
      support: 'Support',
      support_bot: 'Assistant',
      support_tickets: 'Tickets de support',
      support_new_ticket: 'Nouveau ticket',
      maps: 'Carte',
      pharmacies: 'Pharmacies',
      clinics: 'Cliniques',
      find_nearby: 'Trouver à proximité',
      notifications: 'Notifications',
      push_enabled: 'Notifications activées',
      push_disabled: 'Notifications désactivées',
      language: 'Langue',
      lang_fr: 'Français',
      lang_ar: 'العربية',
      lang_en: 'English',
      child_profile: 'Profil enfant',
      vaccination: 'Vaccination',
      calendar: 'Calendrier',
      appointments: 'Rendez-vous',
      add_doctor: 'Ajouter un médecin',
      add_exam: 'Ajouter un examen',
      growth: 'Croissance',
      milestones: 'Jalons',
      online: 'En ligne',
      offline: 'Hors ligne',
      enter_pin_desc: 'Saisissez votre phrase secrète pour déverrouiller votre coffre chiffré.',
      create_pin_desc: 'Créez une phrase secrète d\'au moins 12 caractères variés et confirmez-la. Sans cette phrase secrète, le coffre ne peut pas être récupéré ; gardez une sauvegarde sûre.',
      unlock: 'Déverrouiller',
      create_vault: 'Créer le coffre',
      vault: 'Coffre',
      taken: 'Pris',
      snoozed: 'Repoussé',
      no_doses_today: 'Aucune prise programmée pour cette date.',
      no_anomalies: 'Aucune anomalie signalée pour cette date.',
      no_actions: 'Aucune action dans cette période.',
      no_practitioners: 'Aucun praticien enregistré pour l\'instant.',
      vault_locked: 'Coffre verrouillé. Déverrouillez pour gérer vos médicaments.',
      no_meds_specialty: 'Aucun médicament trouvé pour cette spécialité.',
      patient_saved: 'Fiche enregistrée dans le coffre chiffré.',
      signatures_verified: 'Signatures vérifiées : {applied} entrée(s) signée(s) par {holder}.',
      decrypting: 'Déchiffrement...',
      embedded_blocked: 'Affichage intégré bloqué par sécurité',
      embedded_blocked_desc: 'Pour protéger vos données de santé contre le détournement de clic, ouvrez Pilulier Maman directement dans son propre onglet.',
      storage_error: '{error} Ne videz pas les données du navigateur : cela pourrait supprimer le coffre. Une sauvegarde devra être restaurée après récupération de l\'accès au stockage.',
      too_many_attempts: 'Trop de tentatives. Réessayez dans {waitSecs} s.',
      enter_pin: 'Veuillez saisir votre phrase secrète.',
      storage_unavailable: 'Stockage local indisponible ou endommagé. Le coffre n\'a pas été modifié.',
      no_meds_today: 'Aucun médicament configuré.'
    },
    ar: {
      nav_patient: 'المريض',
      nav_helper: 'المساعد',
      nav_practitioners: 'الممارسون',
      nav_pro: 'فضاء الممارس',
      nav_home: 'الرئيسية',
      btn_add: 'إضافة',
      btn_save: 'حفظ',
      btn_cancel: 'إلغاء',
      btn_close: 'إغلاق',
      btn_unlock: 'فتح',
      btn_lock: 'قفل',
      label_patient: 'المريض',
      label_helper: 'المساعد',
      label_meds: 'أدويتي',
      label_doses: 'جرعات اليوم',
      label_taken: 'تم تناولها',
      label_missed: 'فائتة',
      label_snoozed: 'مؤجلة',
      label_adherence: 'الالتزام',
      msg_no_meds: 'لا توجد أدوية مهيأة.',
      msg_locked: 'الخزنة مقفلة',
      msg_unlock_hint: 'يرجى فتح الخزنة bằng رمز PIN الرئيسي.',
      medical_records: 'السجل الطبي',
      vitals: 'العلامات الحيوية',
      lab_results: 'نتائج التحاليل',
      imaging: 'الفحوصات بالتصوير',
      physical_exam: 'الفحص البدني',
      measurements: 'القياسات',
      support: 'الدعم',
      support_bot: 'المساعد',
      support_tickets: 'تذاكر الدعم',
      support_new_ticket: 'تذكرة جديدة',
      maps: 'الخريطة',
      pharmacies: 'الصيدليات',
      clinics: 'العيادات',
      find_nearby: 'البحث في الجوار',
      notifications: 'الإشعارات',
      push_enabled: 'الإشعارات مفعلة',
      push_disabled: 'الإشعارات معطلة',
      language: 'اللغة',
      lang_fr: 'Français',
      lang_ar: 'العربية',
      lang_en: 'English',
      child_profile: 'ملف الطفل',
      vaccination: 'التطعيم',
      calendar: 'التقويم',
      appointments: 'المواعيد',
      add_doctor: 'إضافة طبيب',
      add_exam: 'إضافة فحص',
      growth: 'النمو',
      milestones: 'المراحل',
      online: 'أونلاين',
      offline: 'غير متصل',
      enter_pin_desc: 'أدخل عبارة المرور السرية لفك قفل خزانتك المشفرة.',
      create_pin_desc: 'أنشئ عبارة مرور تتكون من least 12 حرفًا مختلفًا وتأكد منها.',
      unlock: 'فك القفل',
      create_vault: 'إنشاء الخزنة',
      vault: 'خزنة',
      taken: 'تناولت',
      snoozed: 'مؤجلة',
      no_doses_today: 'لا توجد جرعات مجدولة لهذا التاريخ.',
      no_anomalies: 'لا توجد تشوهات يبلغ عنها لهذا التاريخ.',
      no_actions: 'لا إجراءات في هذه الفترة.',
      no_practitioners: 'لا ممارسين مسجلين حتى الآن.',
      vault_locked: 'خزنة مقفلة. جهز أدويتك.',
      no_meds_specialty: 'لا أدوية محددة لهذه التخصص.',
      patient_saved: 'سجل محفوظ في الخزنة المشفرة.',
      signatures_verified: 'التوقيعات التحققت: {applied} entrée(s) signée(s) par {holder}.',
      decrypting: 'فك التشفير...',
      embedded_blocked: 'Affichage intégré bloqué par sécurité',
      embedded_blocked_desc: 'Pour protéger vos données de santé contre le détournement de clic, ouvrez Pilulier Maman directement dans son propre onglet.',
      storage_error: '{error} Ne videz pas les données du navigateur : cela pourrait supprimer le coffre. Une sauvegarde devra être restaurée après récupération de l\'accès au stockage.',
      too_many_attempts: 'Trop de tentatives. Réessayez dans {waitSecs} s.',
      enter_pin: 'Veuillez saisir votre phrase secrète.',
      storage_unavailable: 'Stockage local indisponible ou endommagé. Le coffre n\'a pas été modifié.',
      no_meds_today: 'Aucun médicament configuré.'
    },
    en: {
      nav_patient: 'Patient',
      nav_helper: 'Helper',
      nav_practitioners: 'Practitioners',
      nav_pro: 'Practitioner space',
      nav_home: 'Home',
      btn_add: 'Add',
      btn_save: 'Save',
      btn_cancel: 'Cancel',
      btn_close: 'Close',
      btn_unlock: 'Unlock',
      btn_lock: 'Lock',
      label_patient: 'Patient',
      label_helper: 'Helper',
      label_meds: 'My medications',
      label_doses: 'Today\'s doses',
      label_taken: 'Taken',
      label_missed: 'Missed',
      label_snoozed: 'Snoozed',
      label_adherence: 'Adherence',
      msg_no_meds: 'No medications configured.',
      msg_locked: 'Vault locked',
      msg_unlock_hint: 'Please unlock the vault with your master PIN.',
      medical_records: 'Medical records',
      vitals: 'Vital signs',
      lab_results: 'Lab results',
      imaging: 'Imaging exams',
      physical_exam: 'Physical exam',
      measurements: 'Measurements',
      support: 'Support',
      support_bot: 'Assistant',
      support_tickets: 'Support tickets',
      support_new_ticket: 'New ticket',
      maps: 'Map',
      pharmacies: 'Pharmacies',
      clinics: 'Clinics',
      find_nearby: 'Find nearby',
      notifications: 'Notifications',
      push_enabled: 'Notifications enabled',
      push_disabled: 'Notifications disabled',
      language: 'Language',
      lang_fr: 'Français',
      lang_ar: 'العربية',
      lang_en: 'English',
      child_profile: 'Child profile',
      vaccination: 'Vaccination',
      calendar: 'Calendar',
      appointments: 'Appointments',
      add_doctor: 'Add doctor',
      add_exam: 'Add exam',
      growth: 'Growth',
      milestones: 'Milestones',
      online: 'Online',
      offline: 'Offline',
      enter_pin_desc: 'Enter your secret phrase to unlock your encrypted vault.',
      create_pin_desc: 'Create a secret phrase of at least 12 varied characters and confirm it. Without this phrase, the vault cannot be recovered; keep a safe backup.',
      unlock: 'Unlock',
      create_vault: 'Create vault',
      vault: 'Vault',
      taken: 'Taken',
      snoozed: 'Snoozed',
      no_doses_today: 'No doses scheduled for this date.',
      no_anomalies: 'No anomalies reported for this date.',
      no_actions: 'No actions in this period.',
      no_practitioners: 'No practitioners registered yet.',
      vault_locked: 'Vault locked. Unlock to manage your medications.',
      no_meds_specialty: 'No medications found for this specialty.',
      patient_saved: 'Record saved in the encrypted vault.',
      signatures_verified: 'Signatures verified: {applied} entry(ies) signed by {holder}.',
      decrypting: 'Decrypting...',
      embedded_blocked: 'Embedded display blocked for security',
      embedded_blocked_desc: 'To protect your health data from clickjacking, open Dwaya directly in its own tab.',
      storage_error: '{error} Do not clear browser data: it could remove the vault. A backup will need to be restored after storage access is recovered.',
      too_many_attempts: 'Too many attempts. Try again in {waitSecs} s.',
      enter_pin: 'Please enter your secret phrase.',
      storage_unavailable: 'Local storage unavailable or damaged. The vault was not modified.',
      no_meds_today: 'No medications configured.'
    }
  };

  let currentLang = DEFAULT_LANG;

  function loadLanguage() {
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved && SUPPORTED_LANGS.indexOf(saved) !== -1) {
        currentLang = saved;
      }
    } catch (_) {}
    applyDirection();
  }

  function setLanguage(lang) {
    if (SUPPORTED_LANGS.indexOf(lang) === -1) return;
    currentLang = lang;
    try { window.localStorage.setItem(STORAGE_KEY, lang); } catch (_) {}
    applyDirection();
    // Dispatch event for UI re-render
    window.dispatchEvent(new CustomEvent('dwaya:langchange', { detail: { lang: lang } }));
  }

  function t(key) {
    const dict = TRANSLATIONS[currentLang] || TRANSLATIONS[DEFAULT_LANG];
    return (dict && dict[key]) || (TRANSLATIONS[DEFAULT_LANG] && TRANSLATIONS[DEFAULT_LANG][key]) || key;
  }

  function applyDirection() {
    const html = document.documentElement;
    if (currentLang === 'ar') {
      html.setAttribute('dir', 'rtl');
      html.setAttribute('lang', 'ar');
    } else {
      html.setAttribute('dir', 'ltr');
      html.setAttribute('lang', currentLang);
    }
  }

  function getCurrentLanguage() {
    return currentLang;
  }

  function getSupportedLanguages() {
    return SUPPORTED_LANGS.slice();
  }

  // Load on init
  loadLanguage();

  window.DwayaI18n = {
    t: t,
    setLanguage: setLanguage,
    getCurrentLanguage: getCurrentLanguage,
    getSupportedLanguages: getSupportedLanguages
  };
})();

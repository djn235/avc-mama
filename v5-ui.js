/**
 * V5 — Interface « Identité praticien »
 *
 * Panneau de gestion : création de la paire de clés du praticien, demande de
 * licence, import et vérification d'une attestation, affichage et impression
 * du badge QR, contrôle des révocations.
 *
 * Aucune logique cryptographique ici : tout passe par window.V5Crypto.
 * Aucune donnée ne quitte l'appareil ; le seul appel réseau possible est un GET
 * anonyme vers le fichier statique de révocation.
 */
(function (global) {
    'use strict';

    const V5 = global.V5Crypto;

    const REVOCATION_MIN_INTERVAL_MS = 30 * 24 * 60 * 60 * 1000;
    const REVOCATION_RETRY_INTERVAL_MS = 24 * 60 * 60 * 1000;
    const CLOCK_PERSIST_THRESHOLD_MS = 60 * 60 * 1000;

    let host = null;
    let busy = false;
    let revocationInFlight = false;

    const ui = {};

    /**
     * Brouillon de la demande de licence, conservé le temps de la session :
     * render() reconstruit le panneau à chaque rendu global.
     */
    const requestDraft = {
        holder: '',
        role: 'doctor',
        specialty: '',
        regNo: '',
        months: '12',
        tier: 'pro',
        serial: '',
        transaction: '',
        invoice: ''
    };

    const FIELD_CLASS = 'w-full px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-600 ' +
        'bg-white dark:bg-slate-800 text-slate-800 dark:text-slate-100 text-xs ' +
        'focus:ring-2 focus:ring-emerald-500';

    function $(id) {
        return document.getElementById(id);
    }

    function makeButton(label, className, onClick) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = className;
        btn.textContent = label;
        btn.onclick = onClick;
        return btn;
    }

    function setMessage(text, isError) {
        if (!ui.identityMessage) return;
        if (!text) {
            ui.identityMessage.classList.add('hidden');
            ui.identityMessage.textContent = '';
            return;
        }
        ui.identityMessage.textContent = text;
        ui.identityMessage.className = isError
            ? 'text-xs text-rose-600 dark:text-rose-400'
            : 'text-xs text-emerald-700 dark:text-emerald-300';
    }

    function setBusy(value) {
        busy = value;
        if (ui.identityBody) {
            ui.identityBody.querySelectorAll('button').forEach(btn => { btn.disabled = value; });
        }
    }

    /**
     * Affiche l'empreinte en hexadécimal lisible (16 octets → 8 groupes de 4).
     * La valeur stockée et comparée reste le base64url, seule la présentation change.
     */
    function fingerprintLabel(fingerprint) {
        if (typeof fingerprint !== 'string' || fingerprint.length < 8) return '—';
        try {
            const bytes = V5.bytesFromB64u(fingerprint);
            const hex = Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
            return (hex.match(/.{1,4}/g) || []).join(' ');
        } catch (_) {
            return fingerprint.slice(0, 20);
        }
    }

    function formatDate(iso) {
        if (!Number.isFinite(Date.parse(iso))) return '—';
        try {
            return new Date(iso).toLocaleDateString('fr-DZ', { year: 'numeric', month: 'long', day: 'numeric' });
        } catch (_) {
            return iso.slice(0, 10);
        }
    }

    /* ------------------------------------------------------------------ */
    /* Rendus                                                             */
    /* ------------------------------------------------------------------ */

    function renderStatusPill(state) {
        if (!ui.statusPill) return;
        const styles = {
            none: ['Non configurée', 'bg-slate-100 dark:bg-slate-700 text-slate-600 dark:text-slate-300'],
            active: ['✓ Vérifié', 'bg-emerald-100 dark:bg-emerald-900 text-emerald-800 dark:text-emerald-200'],
            grace: ['⚠ À renouveler', 'bg-amber-100 dark:bg-amber-900 text-amber-800 dark:text-amber-200'],
            expired: ['⚠ Expiré', 'bg-amber-100 dark:bg-amber-900 text-amber-800 dark:text-amber-200'],
            revoked: ['⛔ Révoqué', 'bg-rose-100 dark:bg-rose-900 text-rose-800 dark:text-rose-200'],
            invalid: ['✖ Non vérifié', 'bg-rose-100 dark:bg-rose-900 text-rose-800 dark:text-rose-200']
        };
        const [label, className] = styles[state] || styles.invalid;
        ui.statusPill.textContent = label;
        ui.statusPill.className = 'px-2 py-0.5 rounded-full text-xs font-semibold ' + className;
    }

    function infoRow(label, value, mono) {
        const row = document.createElement('div');
        row.className = 'flex flex-wrap items-baseline gap-x-2';
        const dt = document.createElement('span');
        dt.className = 'text-xs text-slate-500 dark:text-slate-400';
        dt.textContent = label;
        const dd = document.createElement('span');
        dd.className = 'text-sm font-semibold' + (mono ? ' font-mono text-xs break-all' : '');
        dd.textContent = value;
        row.appendChild(dt);
        row.appendChild(dd);
        return row;
    }

    function render() {
        if (!host || !ui.identityBody) return;
        const identity = host.getIdentity();
        const license = host.getLicense();

        ui.identityBody.textContent = '';

        if (!identity) {
            renderStatusPill('none');
            const p = document.createElement('p');
            p.className = 'text-sm text-slate-600 dark:text-slate-300';
            p.textContent = 'Créez vos clés de signature pour recevoir une licence et présenter votre badge vérifiable.';
            ui.identityBody.appendChild(p);

            ui.identityBody.appendChild(makeButton(
                '🔑 Créer mes clés de praticien',
                'px-3 py-2 rounded-lg bg-emerald-600 text-white text-sm font-semibold hover:bg-emerald-700 cursor-pointer',
                createIdentity
            ));
            ui.identityBody.appendChild(makeButton(
                '📥 Restaurer une identité',
                'px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-700 hover:bg-slate-200 dark:hover:bg-slate-600 text-sm font-semibold cursor-pointer',
                () => showRestoreForm(true)
            ));
            return;
        }

        const licenseInfo = host.getLicenseStatus();

        if (!license) {
            renderStatusPill('none');
        } else {
            renderStatusPill(licenseInfo.state);
        }

        const fields = document.createElement('div');
        fields.className = 'space-y-1';
        if (license) {
            fields.appendChild(infoRow('Titulaire', license.holder));
            if (license.specialty) fields.appendChild(infoRow('Spécialité', license.specialty));
            if (license.regNo) fields.appendChild(infoRow('N° d’inscription', license.regNo));
            fields.appendChild(infoRow('N° de série', license.serial, true));
            fields.appendChild(infoRow('Valide jusqu’au', formatDate(license.expiresAt)));
        }
        fields.appendChild(infoRow('Empreinte de clé', fingerprintLabel(identity.fingerprint), true));
        ui.identityBody.appendChild(fields);

        if (licenseInfo.state === 'revoked') {
            ui.identityBody.appendChild(buildNotice(
                '⛔ Licence révoquée — ' + V5.reasonLabel(licenseInfo.reason) + '. Contactez votre fournisseur.',
                'bg-rose-50 dark:bg-rose-950/40 border-rose-200 dark:border-rose-800 text-rose-800 dark:text-rose-200'
            ));
        } else if (licenseInfo.state === 'grace') {
            ui.identityBody.appendChild(buildNotice(
                '⚠ Licence expirée. Lecture seule pendant ' + V5.GRACE_DAYS + ' jours de grâce : contactez votre fournisseur pour la renouveler.',
                'bg-amber-50 dark:bg-amber-950/40 border-amber-200 dark:border-amber-800 text-amber-800 dark:text-amber-200'
            ));
        } else if (licenseInfo.state === 'expired') {
            ui.identityBody.appendChild(buildNotice(
                '⚠ Licence expirée. Les nouvelles ordonnances signées sont bloquées ; les données restent consultables et exportables.',
                'bg-amber-50 dark:bg-amber-950/40 border-amber-200 dark:border-amber-800 text-amber-800 dark:text-amber-200'
            ));
        } else if (licenseInfo.state === 'invalid') {
            ui.identityBody.appendChild(buildNotice(
                '✖ Licence non vérifiée : ' + V5.verifyReasonLabel(licenseInfo.reason) + '.',
                'bg-rose-50 dark:bg-rose-950/40 border-rose-200 dark:border-rose-800 text-rose-800 dark:text-rose-200'
            ));
        } else if (licenseInfo.state === 'active' && typeof licenseInfo.daysLeft === 'number' && licenseInfo.daysLeft <= 30) {
            ui.identityBody.appendChild(buildNotice(
                'Licence valide encore ' + licenseInfo.daysLeft + ' jour(s). Pensez à la renouveler.',
                'bg-amber-50 dark:bg-amber-950/40 border-amber-200 dark:border-amber-800 text-amber-800 dark:text-amber-200'
            ));
        }

        const actions = document.createElement('div');
        actions.className = 'flex flex-wrap gap-2 pt-1';

        if (license) {
            actions.appendChild(makeButton(
                '🪪 Afficher le badge',
                'px-3 py-2 rounded-lg bg-emerald-600 text-white text-sm font-semibold hover:bg-emerald-700 cursor-pointer',
                openBadge
            ));
        }
        actions.appendChild(makeButton(
            '💾 Exporter mon identité (chiffré)',
            'px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-700 hover:bg-slate-200 dark:hover:bg-slate-600 text-sm font-semibold cursor-pointer',
            exportIdentity
        ));
        actions.appendChild(makeButton(
            '📥 Restaurer une identité',
            'px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-700 hover:bg-slate-200 dark:hover:bg-slate-600 text-sm font-semibold cursor-pointer',
            () => showRestoreForm(true)
        ));
        actions.appendChild(makeButton(
            license ? '📄 Remplacer la licence' : '📄 Importer une licence',
            'px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-700 hover:bg-slate-200 dark:hover:bg-slate-600 text-sm font-semibold cursor-pointer',
            () => showLicenseImport(true)
        ));
        if (licenseInfo.state === 'active') {
            actions.appendChild(makeButton(
                '🔏 Approuver une session',
                'px-3 py-2 rounded-lg bg-emerald-600 text-white text-sm font-semibold hover:bg-emerald-700 cursor-pointer',
                openApprovalModal
            ));
        }
        actions.appendChild(makeButton(
            '🔄 Vérifier les révocations',
            'px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-700 hover:bg-slate-200 dark:hover:bg-slate-600 text-sm font-semibold cursor-pointer',
            () => refreshRevocations(true)
        ));
        ui.identityBody.appendChild(actions);

        if (!license) ui.identityBody.appendChild(renderRequestForm());

        const check = host.getMeta().lastRevocationCheck;
        const p = document.createElement('p');
        p.className = 'text-[11px] text-slate-400 dark:text-slate-500';
        p.textContent = check
            ? 'Dernier contrôle des révocations : ' + formatDate(check) + '.'
            : 'Révocations jamais contrôlées (contrôle automatique tous les 30 jours si connecté).';
        ui.identityBody.appendChild(p);
    }

    /**
     * Export de secours de l'identité praticien.
     * Le fichier est chiffré sous une phrase de passe dédiée (PBKDF2 + AES-GCM) :
     * la clé privée n'est jamais écrite en clair sur le disque.
     */
    function exportIdentity() {
        const identity = host.getIdentity();
        if (!identity) return;
        const confirmed = window.confirm(
            'Le fichier de secours contient votre clé privée, chiffrée par une phrase de passe que vous choisissez. ' +
            'Sans cette phrase, personne ne peut l’ouvrir — pas même vous. Continuer ?'
        );
        if (!confirmed) return;
        showExportForm(true);
    }

    async function downloadIdentityExport() {
        const identity = host.getIdentity();
        if (!identity) return;
        const passphrase = ui.exportPass ? ui.exportPass.value : '';
        const confirmation = ui.exportConfirm ? ui.exportConfirm.value : '';
        setExportError('');

        if (passphrase.length < 12) {
            setExportError('Phrase de passe trop courte : 12 caractères minimum.');
            return;
        }
        if (passphrase !== confirmation) {
            setExportError('Les deux phrases de passe ne correspondent pas.');
            return;
        }

        const payload = {
            app: 'Dwaya',
            version: '5',
            typ: 'v5-clinician-export',
            exportedAt: new Date().toISOString(),
            clinician: {
                privateJwk: identity.privateJwk,
                pubKey: identity.pubKey,
                fingerprint: identity.fingerprint,
                createdAt: identity.createdAt || null
            },
            license: host.getLicense() || null
        };

        try {
            const record = await V5.encryptIdentityExport(payload, passphrase);
            const blob = new Blob([JSON.stringify(record, null, 2)], { type: 'application/json' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `Dwaya_Identite_chiffree_${new Date().toISOString().split('T')[0]}.json`;
            a.click();
            window.setTimeout(() => URL.revokeObjectURL(url), 60000);
            if (ui.exportPass) ui.exportPass.value = '';
            if (ui.exportConfirm) ui.exportConfirm.value = '';
            showExportForm(false);
            setMessage('Fichier chiffré téléchargé. Gardez-le hors ligne avec sa phrase de passe.');
        } catch (_) {
            host.recordDiagnostic('v5_identity_export_failed');
            setExportError('Chiffrement impossible sur cet appareil.');
        }
    }

    function setExportError(text) {
        if (!ui.exportError) return;
        if (!text) {
            ui.exportError.classList.add('hidden');
            ui.exportError.textContent = '';
            return;
        }
        ui.exportError.textContent = text;
        ui.exportError.classList.remove('hidden');
    }

    function setRestoreError(text) {
        if (!ui.restoreError) return;
        if (!text) {
            ui.restoreError.classList.add('hidden');
            ui.restoreError.textContent = '';
            return;
        }
        ui.restoreError.textContent = text;
        ui.restoreError.classList.remove('hidden');
    }

    function showExportForm(show) {
        if (!ui.exportBox) return;
        ui.exportBox.classList.toggle('hidden', !show);
        if (show && ui.exportPass) ui.exportPass.focus();
    }

    function showRestoreForm(show) {
        if (!ui.restoreBox) return;
        ui.restoreBox.classList.toggle('hidden', !show);
        setRestoreError('');
    }

    /** Restaure une identité depuis un fichier de secours chiffré. */
    async function restoreIdentity() {
        setRestoreError('');
        const file = ui.restoreFile && ui.restoreFile.files ? ui.restoreFile.files[0] : null;
        const passphrase = ui.restorePass ? ui.restorePass.value : '';
        if (!file) {
            setRestoreError('Choisissez un fichier de secours .json.');
            return;
        }
        if (file.size > 1024 * 1024) {
            setRestoreError('Fichier trop volumineux pour un fichier de secours.');
            return;
        }
        if (!passphrase) {
            setRestoreError('Saisissez la phrase de passe du fichier.');
            return;
        }

        let record;
        try {
            record = JSON.parse(await file.text());
        } catch (_) {
            setRestoreError('Fichier illisible : ce n’est pas un fichier de secours.');
            return;
        }
        if (V5.validateIdentityExportRecord(record) !== null) {
            setRestoreError('Ce fichier n’est pas un export d’identité chiffré de Dwaya.');
            return;
        }

        const payload = await V5.decryptIdentityExport(record, passphrase);
        if (!payload || payload.typ !== 'v5-clinician-export' || !payload.clinician || typeof payload.clinician !== 'object') {
            setRestoreError('Ouverture impossible : phrase de passe incorrecte ou fichier modifié.');
            return;
        }

        const clinician = payload.clinician;
        const jwk = clinician.privateJwk;
        if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256'
            || typeof jwk.x !== 'string' || typeof jwk.y !== 'string' || typeof jwk.d !== 'string') {
            setRestoreError('Clé privée absente ou invalide dans ce fichier.');
            return;
        }
        if (typeof clinician.pubKey !== 'string' || typeof clinician.fingerprint !== 'string') {
            setRestoreError('Clé publique absente dans ce fichier.');
            return;
        }
        let recomputed;
        try {
            recomputed = await V5.fingerprintOfSpki(clinician.pubKey);
        } catch (_) {
            setRestoreError('Clé publique illisible dans ce fichier.');
            return;
        }
        if (recomputed !== clinician.fingerprint) {
            setRestoreError('Empreinte incohérente : le fichier a été modifié.');
            return;
        }

        // La licence jointe n'est reprise que si elle est signée pour cette clé.
        let license = null;
        if (payload.license && V5.validateAttestationShape(payload.license) === null) {
            const verdict = await V5.verifyAttestation(payload.license, {
                now: Date.parse(payload.license.issuedAt),
                expectedPubKey: clinician.pubKey
            });
            if (verdict.ok) license = payload.license;
        }

        const existing = host.getIdentity();
        if (existing && existing.fingerprint !== clinician.fingerprint) {
            if (!window.confirm('Cette appareil contient déjà une identité de praticien. La remplacer ?')) return;
        }

        host.setIdentity({
            privateJwk: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, d: jwk.d },
            pubKey: clinician.pubKey,
            fingerprint: clinician.fingerprint,
            createdAt: clinician.createdAt || new Date().toISOString()
        });
        host.setLicense(license);
        if (!await host.persist()) {
            setRestoreError('Enregistrement impossible sur cet appareil.');
            return;
        }
        if (ui.restoreFile) ui.restoreFile.value = '';
        if (ui.restorePass) ui.restorePass.value = '';
        showRestoreForm(false);
        setMessage(license
            ? 'Identité et licence restaurées.'
            : 'Identité restaurée. La licence manque ou ne correspond pas : importez-en une.');
        host.refresh();
    }

    function buildNotice(text, className) {
        const div = document.createElement('div');
        div.className = 'text-xs p-2.5 rounded-lg border ' + className;
        div.textContent = text;
        return div;
    }

    function showLicenseImport(show) {
        if (!ui.licenseImport) return;
        ui.licenseImport.classList.toggle('hidden', !show);
        if (show && ui.licenseInput) {
            ui.licenseInput.value = '';
            ui.licenseInput.focus();
        }
        if (ui.licenseError) ui.licenseError.classList.add('hidden');
    }

    /* ------------------------------------------------------------------ */
    /* Actions                                                            */
    /* ------------------------------------------------------------------ */

    async function createIdentity() {
        if (busy) return;
        setBusy(true);
        setMessage('');
        try {
            const keypair = await V5.generateClinicianKeypair();
            host.setIdentity({
                privateJwk: keypair.privateJwk,
                pubKey: keypair.pubKey,
                fingerprint: keypair.fingerprint,
                createdAt: new Date().toISOString()
            });
            const saved = await host.persist();
            if (!saved) {
                host.setIdentity(null);
                setMessage('Impossible d’enregistrer les clés dans le coffre.', true);
                return;
            }
            setMessage('Clés créées. Copiez la demande de licence et transmettez-la à votre fournisseur.');
            render();
        } catch (err) {
            host.recordDiagnostic('v5_identity_failed');
            setMessage('Création des clés impossible sur cet appareil.', true);
        } finally {
            setBusy(false);
        }
    }

    /**
     * Formulaire joint à la demande : le fournisseur s'en sert pour préremplir
     * sa console. Ces champs ne sont pas signés — ils sont indicatifs jusqu'à
     * l'émission de la licence.
     */
    function fieldWrap(labelText, control) {
        const wrap = document.createElement('div');
        const label = document.createElement('label');
        label.className = 'block text-[11px] font-semibold mb-0.5';
        label.htmlFor = control.id;
        label.textContent = labelText;
        wrap.appendChild(label);
        wrap.appendChild(control);
        return wrap;
    }

    function requestInput(key, options) {
        const input = document.createElement('input');
        input.type = options.type || 'text';
        input.id = 'v5Req' + key.charAt(0).toUpperCase() + key.slice(1);
        input.className = FIELD_CLASS;
        input.value = requestDraft[key];
        if (options.placeholder) input.placeholder = options.placeholder;
        if (options.maxLength) input.maxLength = options.maxLength;
        if (options.min) input.min = options.min;
        if (options.max) input.max = options.max;
        input.addEventListener('input', () => { requestDraft[key] = input.value; });
        return input;
    }

    function requestRoleSelect() {
        const select = document.createElement('select');
        select.id = 'v5ReqRole';
        select.className = FIELD_CLASS;
        for (const [value, label] of [['doctor', 'Médecin'], ['pharmacist', 'Pharmacien']]) {
            const option = document.createElement('option');
            option.value = value;
            option.textContent = label;
            option.selected = requestDraft.role === value;
            select.appendChild(option);
        }
        select.addEventListener('change', () => { requestDraft.role = select.value; });
        return select;
    }

    function renderRequestForm() {
        const box = document.createElement('div');
        box.className = 'mt-2 p-3 rounded-xl border border-slate-200 dark:border-slate-700 ' +
            'bg-slate-50 dark:bg-slate-900 space-y-2';

        const title = document.createElement('p');
        title.className = 'text-xs font-semibold';
        title.textContent = 'Demande de licence';
        box.appendChild(title);

        const hint = document.createElement('p');
        hint.className = 'text-[11px] text-slate-500 dark:text-slate-400';
        hint.textContent = 'Ces informations accompagnent la demande et préremplissent la console de votre ' +
            'fournisseur. Le n° de série est attribué par le fournisseur s’il n’est pas déjà connu.';
        box.appendChild(hint);

        const grid = document.createElement('div');
        grid.className = 'grid grid-cols-1 sm:grid-cols-2 gap-2';
        grid.appendChild(fieldWrap('Titulaire',
            requestInput('holder', { placeholder: 'Dr. Amine Benali', maxLength: 120 })));
        grid.appendChild(fieldWrap('Rôle', requestRoleSelect()));
        grid.appendChild(fieldWrap('Spécialité (facultatif)',
            requestInput('specialty', { placeholder: 'Cardiologue', maxLength: 60 })));
        grid.appendChild(fieldWrap('N° d’inscription (facultatif)',
            requestInput('regNo', { placeholder: '16/12345', maxLength: 40 })));
        grid.appendChild(fieldWrap('Durée (mois)',
            requestInput('months', { type: 'number', min: 1, max: 60 })));
        grid.appendChild(fieldWrap('Palier',
            requestInput('tier', { placeholder: 'pro', maxLength: 20 })));
        grid.appendChild(fieldWrap('N° de série (si déjà fourni)',
            requestInput('serial', { placeholder: 'PM-2026-000001', maxLength: 40 })));
        grid.appendChild(fieldWrap('N° de transaction (facultatif)',
            requestInput('transaction', { placeholder: 'TX-…', maxLength: 60 })));
        grid.appendChild(fieldWrap('N° de facture (facultatif)',
            requestInput('invoice', { placeholder: 'FA-…', maxLength: 60 })));
        box.appendChild(grid);

        box.appendChild(makeButton(
            '📋 Copier la demande de licence',
            'px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-700 hover:bg-slate-200 ' +
            'dark:hover:bg-slate-600 text-sm font-semibold cursor-pointer',
            copyLicenseRequest
        ));
        return box;
    }

    async function copyLicenseRequest() {
        const identity = host.getIdentity();
        if (!identity) return;

        const holder = requestDraft.holder.trim();
        if (!holder) {
            setMessage('Indiquez le titulaire de la licence avant de copier la demande.', true);
            return;
        }
        const months = Number(requestDraft.months);
        if (!Number.isInteger(months) || months < 1 || months > 60) {
            setMessage('La durée doit être un entier entre 1 et 60 mois.', true);
            return;
        }

        const details = {
            holder: holder.slice(0, 120),
            role: requestDraft.role,
            months,
            tier: (requestDraft.tier.trim() || 'pro').slice(0, 20)
        };
        for (const [key, maxLength] of [
            ['specialty', 60], ['regNo', 40], ['serial', 40], ['transaction', 60], ['invoice', 60]
        ]) {
            const value = requestDraft[key].trim();
            if (value) details[key] = value.slice(0, maxLength);
        }

        const payload = {
            app: 'Dwaya',
            v: 5,
            typ: 'v5-license-request',
            pubKey: identity.pubKey,
            fingerprint: identity.fingerprint,
            requestedAt: new Date().toISOString(),
            ...details
        };
        const text = 'PM5Q.' + V5.b64uFromBytes(new TextEncoder().encode(V5.canonicalJson(payload)));
        try {
            await navigator.clipboard.writeText(text);
            setMessage('Demande copiée. Envoyez-la à votre fournisseur (WhatsApp, e-mail…).');
        } catch (_) {
            window.prompt('Copiez cette demande de licence :', text);
        }
    }

    async function importLicense() {
        if (busy) return;
        const raw = ui.licenseInput ? ui.licenseInput.value : '';
        const attestation = V5.parseAttestationJson(raw);
        if (!attestation) {
            showLicenseError('JSON illisible. Collez le contenu complet de la licence.');
            return;
        }
        const identity = host.getIdentity();
        if (!identity) {
            showLicenseError('Créez d’abord vos clés de praticien.');
            return;
        }

        setBusy(true);
        try {
            const now = V5.effectiveNow(host.getMeta());
            const result = await V5.verifyAttestation(attestation, {
                now,
                expectedPubKey: identity.pubKey
            });
            if (!result.ok && result.reason !== 'expired') {
                showLicenseError('Licence refusée : ' + V5.verifyReasonLabel(result.reason) + '.');
                host.recordDiagnostic('v5_license_rejected');
                return;
            }
            host.setLicense(attestation);
            const saved = await host.persist();
            if (!saved) {
                host.setLicense(null);
                showLicenseError('Impossible d’enregistrer la licence.');
                return;
            }
            showLicenseImport(false);
            setMessage('Licence enregistrée et vérifiée hors ligne.');
            host.refresh();
        } finally {
            setBusy(false);
        }
    }

    function showLicenseError(text) {
        if (!ui.licenseError) return;
        ui.licenseError.textContent = text;
        ui.licenseError.classList.remove('hidden');
    }

    async function refreshRevocations(manual) {
        const meta = host.getMeta();
        const lastCheck = Date.parse(meta.lastRevocationCheck) || 0;
        const lastAttempt = Date.parse(meta.lastRevocationAttempt) || 0;
        const now = Date.now();

        // Un contrôle réussi vaut 30 jours. Un échec ne compte pas comme un contrôle :
        // on retente au démarrage suivant, au plus une fois par 24 h.
        if (!manual && lastCheck && now - lastCheck < REVOCATION_MIN_INTERVAL_MS) return;
        if (!manual && !lastCheck && lastAttempt && now - lastAttempt < REVOCATION_RETRY_INTERVAL_MS) return;
        if (!navigator.onLine) {
            if (manual) setMessage('Hors ligne : contrôle des révocations impossible pour le moment.', true);
            return;
        }
        if (revocationInFlight) return;
        revocationInFlight = true;

        try {
            const response = await fetch(V5.REVOCATION_URL, { cache: 'no-store', credentials: 'omit' });
            if (!response.ok) throw new Error('http_' + response.status);
            const list = await response.json();
            const previousSerial = meta.revocation && Number.isInteger(meta.revocation.serial) ? meta.revocation.serial : 0;
            const result = await V5.verifyRevocationList(list, previousSerial);
            if (!result.ok && result.reason !== 'stale') throw new Error(result.reason);

            const stamp = new Date().toISOString();
            if (result.ok) {
                host.setMeta({ ...meta, revocation: list, lastRevocationCheck: stamp, lastRevocationAttempt: stamp });
                await host.persist();
                if (manual) setMessage('Liste de révocation à jour (version ' + list.serial + ').');
            } else {
                // Version déjà connue : le cache courant reste valable.
                host.setMeta({ ...meta, lastRevocationCheck: stamp, lastRevocationAttempt: stamp });
                await host.persist();
                if (manual) setMessage('Liste déjà à jour.');
            }
            host.refresh();
        } catch (_) {
            // Échec ouvert : on conserve le cache existant et on retente plus tard.
            host.recordDiagnostic('v5_revocation_unavailable');
            const fresh = host.getMeta();
            host.setMeta({ ...fresh, lastRevocationAttempt: new Date().toISOString() });
            await host.persist();
            if (manual) setMessage('Contrôle impossible pour le moment. La vérification hors ligne reste valable.', true);
        } finally {
            revocationInFlight = false;
        }
    }

    /* ------------------------------------------------------------------ */
    /* Badge                                                              */
    /* ------------------------------------------------------------------ */

    function drawQr(canvas, text, level) {
        const qr = global.qrcode(0, level || 'M');
        qr.addData(text);
        qr.make();

        const count = qr.getModuleCount();
        const margin = 4;
        const scale = Math.max(2, Math.floor(480 / (count + margin * 2)));
        const size = (count + margin * 2) * scale;

        canvas.width = size;
        canvas.height = size;
        canvas.style.width = '100%';
        canvas.style.maxWidth = '260px';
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

    /**
     * Le QR du badge porte un lien quand l'application est servie en http(s) :
     * l'appareil photo natif d'iOS et d'Android reconnaît le lien et ouvre
     * l'application, ce qui évite d'embarquer un décodeur QR dans la page.
     * En `file://` (développement), le code brut reste utilisé.
     *
     * Le badge affiché contient une clé de session éphémère (15 minutes) :
     * le patient peut signer les entrées avec un seul scan. Un badge imprimé
     * ne contient que l'identité (PM5B.) et n'autorise aucune signature.
     */
    async function badgeQrPayload(license, identity) {
        let encoded;
        try {
            encoded = await V5.createSessionBadge(license, identity.privateJwk);
        } catch (_) {
            encoded = V5.encodeBadge(license);
        }
        try {
            if (global.location && /^https?:$/.test(global.location.protocol)) {
                return global.location.origin + global.location.pathname + '#badge=' + encoded;
            }
        } catch (_) {}
        return encoded;
    }

    async function openBadge() {
        const license = host.getLicense();
        const identity = host.getIdentity();
        if (!license || !ui.badgeCanvas) return;
        const status = host.getLicenseStatus();

        if (ui.badgeFields) {
            ui.badgeFields.textContent = '';
            ui.badgeFields.appendChild(infoRow('Titulaire', license.holder));
            if (license.specialty) ui.badgeFields.appendChild(infoRow('Spécialité', license.specialty));
            if (license.regNo) ui.badgeFields.appendChild(infoRow('N° d’inscription', license.regNo));
            ui.badgeFields.appendChild(infoRow('Valide jusqu’au', formatDate(license.expiresAt)));
            ui.badgeFields.appendChild(infoRow('N° de série', license.serial, true));
        }

        if (ui.badgeVerified) {
            const verified = status.state === 'active';
            ui.badgeVerified.textContent = verified
                ? '✓ Licence vérifiée hors ligne'
                : status.state === 'revoked'
                    ? '⛔ Licence révoquée'
                    : '⚠ Vérification partielle (' + V5.verifyReasonLabel(status.reason || 'expired') + ')';
            ui.badgeVerified.className = verified
                ? 'text-xs font-semibold text-emerald-700 dark:text-emerald-300'
                : 'text-xs font-semibold text-amber-700 dark:text-amber-300';
        }

        let payload;
        try {
            payload = await badgeQrPayload(license, identity);
        } catch (_) {
            setMessage('Rendu du QR impossible sur cet appareil.', true);
            return;
        }
        if (!drawQr(ui.badgeCanvas, payload, 'L')) {
            setMessage('Rendu du QR impossible sur cet appareil.', true);
            return;
        }
        if (ui.badgeHint) {
            ui.badgeHint.textContent = identity
                ? 'Scan unique : le patient ouvre une session de signature valable 15 minutes. Ne montrez ce QR qu’à la personne concernée.'
                : 'Scannez pour vérifier l’identité et la licence sans connexion.';
        }
        host.openModal(ui.modalBadge);
    }

    /* ------------------------------------------------------------------ */
    /* Approbation d'une session (côté praticien)                         */
    /* ------------------------------------------------------------------ */

    let loadedClaim = null;
    let lastApprovalCode = '';

    function setApprovalError(text) {
        if (!ui.approvalError) return;
        if (!text) {
            ui.approvalError.classList.add('hidden');
            ui.approvalError.textContent = '';
            return;
        }
        ui.approvalError.textContent = text;
        ui.approvalError.classList.remove('hidden');
    }

    function openApprovalModal() {
        if (!ui.modalApproval) return;
        loadedClaim = null;
        lastApprovalCode = '';
        setApprovalError('');
        if (ui.approvalClaimInput) ui.approvalClaimInput.value = '';
        if (ui.approvalClaimList) ui.approvalClaimList.textContent = '';
        if (ui.approvalResult) ui.approvalResult.classList.add('hidden');
        if (ui.approvalCode) ui.approvalCode.value = '';
        if (ui.btnSignApproval) ui.btnSignApproval.disabled = true;
        host.openModal(ui.modalApproval);
    }

    /** Lit la demande (PM5C.) et affiche ce que le praticien s'apprête à signer. */
    function loadClaim() {
        setApprovalError('');
        loadedClaim = null;
        if (ui.btnSignApproval) ui.btnSignApproval.disabled = true;
        if (ui.approvalClaimList) ui.approvalClaimList.textContent = '';
        if (ui.approvalResult) ui.approvalResult.classList.add('hidden');

        const identity = host.getIdentity();
        if (!identity) {
            setApprovalError('Créez vos clés de praticien avant d’approuver une session.');
            return;
        }

        const claim = V5.decodeSessionCode(ui.approvalClaimInput ? ui.approvalClaimInput.value : '', V5.SESSION_CLAIM_PREFIX);
        if (!claim) {
            setApprovalError('Demande illisible : collez le code complet (il commence par PM5C.).');
            return;
        }
        const shapeError = V5.validateSessionClaim(claim);
        if (shapeError) {
            setApprovalError('Demande refusée : ' + V5.verifyReasonLabel(shapeError) + '.');
            return;
        }
        if (claim.fingerprint !== identity.fingerprint) {
            setApprovalError('Cette demande concerne un autre praticien : seuls ses ajouts peuvent être signés par lui.');
            return;
        }
        if (Date.parse(claim.createdAt) > Date.now() + 10 * 60 * 1000) {
            setApprovalError('Demande datée dans le futur : vérifiez l’horloge de l’appareil.');
            return;
        }

        loadedClaim = claim;
        if (ui.approvalClaimList) {
            const intro = document.createElement('p');
            intro.className = 'font-semibold text-slate-700 dark:text-slate-200';
            intro.textContent = `Demande du ${formatDate(claim.createdAt)} — ${claim.items.length} entrée(s) :`;
            ui.approvalClaimList.appendChild(intro);
            claim.items.forEach(item => {
                const row = document.createElement('p');
                row.className = 'text-slate-600 dark:text-slate-300';
                row.textContent = `• ${item.name}${item.dosage ? ' (' + item.dosage + ')' : ''}` +
                    (item.times ? ' — ' + item.times : '');
                ui.approvalClaimList.appendChild(row);
            });
        }
        if (ui.btnSignApproval) ui.btnSignApproval.disabled = false;
    }

    async function signApproval() {
        setApprovalError('');
        if (!loadedClaim) {
            setApprovalError('Affichez d’abord la demande.');
            return;
        }
        const identity = host.getIdentity();
        const license = host.getLicense();
        if (!identity || !license) {
            setApprovalError('Clés ou licence absentes sur cet appareil.');
            return;
        }
        if (host.getLicenseStatus().state !== 'active') {
            setApprovalError('Licence non valide : la signature est bloquée.');
            return;
        }

        const approval = {
            v: 1,
            typ: 'v5-session-approval',
            claim: loadedClaim,
            clinician: {
                holder: license.holder,
                role: license.role,
                specialty: license.specialty || '',
                regNo: license.regNo || '',
                pubKey: identity.pubKey,
                fingerprint: identity.fingerprint,
                licenseSerial: license.serial,
                attestation: license
            },
            issuedAt: new Date().toISOString()
        };

        if (ui.btnSignApproval) ui.btnSignApproval.disabled = true;
        try {
            const key = await V5.importPrivateKey(identity.privateJwk);
            const signed = await V5.signObject(approval, key);
            lastApprovalCode = V5.encodeSessionApproval(signed);
            if (ui.approvalCode) ui.approvalCode.value = lastApprovalCode;
            if (ui.approvalResult) ui.approvalResult.classList.remove('hidden');
            setMessage('Approbation signée. Collez le code sur l’appareil du patient.');
        } catch (err) {
            host.recordDiagnostic('v5_approval_sign_failed');
            setApprovalError('Signature impossible sur cet appareil.');
        } finally {
            if (ui.btnSignApproval) ui.btnSignApproval.disabled = false;
        }
    }

    async function copyApprovalCode() {
        if (!lastApprovalCode) return;
        try {
            await navigator.clipboard.writeText(lastApprovalCode);
            setMessage('Code copié. Collez-le sur l’appareil du patient.');
        } catch (_) {
            if (ui.approvalCode) {
                ui.approvalCode.focus();
                ui.approvalCode.select();
                setMessage('Copie automatique impossible : le code est sélectionné, copiez-le manuellement.', true);
            }
        }
    }

    function bind() {
        if (ui.licenseSubmit) ui.licenseSubmit.onclick = importLicense;
        if (ui.btnCancelApproval) ui.btnCancelApproval.onclick = () => host.closeModal(ui.modalApproval);
        if (ui.btnLoadClaim) ui.btnLoadClaim.onclick = loadClaim;
        if (ui.btnSignApproval) ui.btnSignApproval.onclick = signApproval;
        if (ui.btnCopyApprovalCode) ui.btnCopyApprovalCode.onclick = copyApprovalCode;
        if (ui.modalApproval) {
            ui.modalApproval.addEventListener('click', (e) => {
                if (e.target === ui.modalApproval) host.closeModal(ui.modalApproval);
            });
        }
        if (ui.licenseCancel) ui.licenseCancel.onclick = () => showLicenseImport(false);
        if (ui.exportSubmit) ui.exportSubmit.onclick = downloadIdentityExport;
        if (ui.exportCancel) ui.exportCancel.onclick = () => showExportForm(false);
        if (ui.restoreSubmit) ui.restoreSubmit.onclick = restoreIdentity;
        if (ui.restoreCancel) ui.restoreCancel.onclick = () => showRestoreForm(false);
        if (ui.btnBadgeClose) ui.btnBadgeClose.onclick = () => host.closeModal(ui.modalBadge);
        if (ui.btnBadgePrint) {
            ui.btnBadgePrint.onclick = () => {
                // Un badge imprimé ne doit jamais contenir de clé de session :
                // il ne porte que l'identité et la licence (PM5B.).
                const license = host.getLicense();
                if (license && ui.badgeCanvas) {
                    drawQr(ui.badgeCanvas, V5.encodeBadge(license), 'M');
                    if (ui.badgeHint) ui.badgeHint.textContent = 'Badge imprimé : identité et licence seulement, aucune autorisation de signature.';
                }
                document.body.classList.add('print-badge');
                const cleanup = () => document.body.classList.remove('print-badge');
                window.addEventListener('afterprint', cleanup, { once: true });
                try {
                    window.print();
                } finally {
                    window.setTimeout(cleanup, 1500);
                    // Rétablit un badge vivant (nouvelle clé de session) après l'impression.
                    window.setTimeout(() => { if (license) openBadge(); }, 1600);
                }
            };
        }
        if (ui.modalBadge) {
            ui.modalBadge.addEventListener('click', (e) => {
                if (e.target === ui.modalBadge) host.closeModal(ui.modalBadge);
            });
        }
    }

    function cacheElements() {
        ui.panel = $('v5IdentityPanel');
        ui.statusPill = $('v5StatusPill');
        ui.identityBody = $('v5IdentityBody');
        ui.identityMessage = $('v5IdentityMessage');
        ui.licenseImport = $('v5LicenseImport');
        ui.licenseInput = $('v5LicenseInput');
        ui.licenseError = $('v5LicenseError');
        ui.licenseSubmit = $('v5LicenseSubmit');
        ui.licenseCancel = $('v5LicenseCancel');
        ui.modalBadge = $('modalBadge');
        ui.badgeCanvas = $('badgeCanvas');
        ui.badgeFields = $('badgeFields');
        ui.badgeVerified = $('badgeVerified');
        ui.badgeHint = $('badgeHint');
        ui.btnBadgeClose = $('btnBadgeClose');
        ui.btnBadgePrint = $('btnBadgePrint');
        ui.modalApproval = $('modalApproval');
        ui.approvalClaimInput = $('approvalClaimInput');
        ui.approvalClaimList = $('approvalClaimList');
        ui.approvalError = $('approvalError');
        ui.approvalResult = $('approvalResult');
        ui.approvalCode = $('approvalCode');
        ui.btnLoadClaim = $('btnLoadClaim');
        ui.btnCancelApproval = $('btnCancelApproval');
        ui.btnSignApproval = $('btnSignApproval');
        ui.btnCopyApprovalCode = $('btnCopyApprovalCode');
        ui.exportBox = $('v5ExportBox');
        ui.exportPass = $('v5ExportPass');
        ui.exportConfirm = $('v5ExportConfirm');
        ui.exportError = $('v5ExportError');
        ui.exportSubmit = $('v5ExportSubmit');
        ui.exportCancel = $('v5ExportCancel');
        ui.restoreBox = $('v5RestoreBox');
        ui.restoreFile = $('v5RestoreFile');
        ui.restorePass = $('v5RestorePass');
        ui.restoreError = $('v5RestoreError');
        ui.restoreSubmit = $('v5RestoreSubmit');
        ui.restoreCancel = $('v5RestoreCancel');
    }

    function init(hostApi) {
        host = hostApi;
        cacheElements();
        if (!ui.panel) return;
        bind();
        render();
        if (host.isUnlocked()) {
            refreshRevocations(false);
        }
    }

    /**
     * Reflète l'état courant. Appelé par app.js à chaque rendu global et après
     * chaque déverrouillage. Ignore les appels quand le coffre est verrouillé.
     */
    function sync() {
        if (!ui.panel) return;
        if (!host.isUnlocked()) {
            setMessage('');
            showLicenseImport(false);
            if (ui.statusPill) {
                ui.statusPill.textContent = 'Non configurée';
                ui.statusPill.className = 'px-2 py-0.5 rounded-full text-xs font-semibold bg-slate-100 dark:bg-slate-700 text-slate-600 dark:text-slate-300';
            }
            if (ui.identityBody) {
                ui.identityBody.textContent = '';
                const p = document.createElement('p');
                p.className = 'text-sm text-slate-500 dark:text-slate-400';
                p.textContent = 'Déverrouillez le coffre pour gérer votre identité de praticien.';
                ui.identityBody.appendChild(p);
            }
            return;
        }
        render();
    }

    /** Contrôle des révocations au premier déverrouillage de la session. */
    function onUnlocked() {
        if (!ui.panel) return;
        render();
        refreshRevocations(false);
    }

    global.V5UI = { init, sync, onUnlocked, CLOCK_PERSIST_THRESHOLD_MS };
})(typeof window !== 'undefined' ? window : globalThis);

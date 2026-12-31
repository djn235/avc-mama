/**
 * V5 — Noyau cryptographique et de licence (Dwaya)
 *
 * Primitives partagées, sans accès au DOM :
 *   - JSON canonique (identique octet pour octet à tools/v5-issue.cjs)
 *   - base64url
 *   - ECDSA P-256 : génération de paire, signature, vérification
 *   - attestation de licence : encodage/décodage/validation/vérification
 *   - liste de révocation : vérification de signature et de version
 *   - horloge à haute eau (anti-recul d'horloge)
 *
 * Aucune donnée n'est envoyée à un service distant. Aucune clé privée
 * vendeur n'existe dans ce fichier.
 */
(function (global) {
    'use strict';

    /**
     * Clés publiques racine vendeur. Rotation par `kid` : ajouter une entrée,
     * ne jamais en retirer une dont des licences en cours dépendent.
     * Générées par : node tools/v5-issue.cjs keygen
     */
    const ROOT_KEYS = [
        {
            kid: 'root-2026',
            notBefore: '2026-01-01T00:00:00.000Z',
            notAfter: '2036-01-01T00:00:00.000Z',
            spki: 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE_XNuGZO1G5c22ipjlYKxqjQyoOft-3lreXApx7lER6r9YePSnwfHP6F-RrWof79ZkAg_ce6427GS_pYtZti6wg'
        }
    ];

    const BADGE_PREFIX = 'PM5B.';
    const REVOCATION_URL = './v5/revoked.json';

    /** Champs autorisés d'une attestation, hors signature. Tout autre champ est rejeté. */
    const ATTESTATION_FIELDS = Object.freeze([
        'v', 'typ', 'serial', 'kid', 'holder', 'role', 'specialty',
        'regNo', 'pubKey', 'fingerprint', 'tier', 'issuedAt', 'expiresAt'
    ]);

    const ROLES = new Set(['doctor', 'pharmacist']);
    const MAX_FIELD_LEN = {
        serial: 40, kid: 40, holder: 120, specialty: 60, regNo: 40,
        pubKey: 400, fingerprint: 40, tier: 20, issuedAt: 40, expiresAt: 40
    };
    /** Champs signés qui peuvent être vides : le vendeur ne les renseigne pas toujours. */
    const OPTIONAL_FIELDS = new Set(['specialty', 'regNo']);

    /* ------------------------------------------------------------------ */
    /* Encodages                                                          */
    /* ------------------------------------------------------------------ */

    function b64uFromBytes(bytes) {
        let binary = '';
        const view = new Uint8Array(bytes);
        for (let i = 0; i < view.length; i++) binary += String.fromCharCode(view[i]);
        return global.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function bytesFromB64u(str) {
        if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str)) {
            throw new Error('Encodage base64url invalide.');
        }
        const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
        const binary = global.atob(padded);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
        return bytes;
    }

    /** JSON canonique : clés d'objet triées, aucun espace. Doit rester identique à tools/v5-issue.cjs. */
    function stableValue(value) {
        if (value === null || typeof value !== 'object') return JSON.stringify(value);
        if (Array.isArray(value)) return '[' + value.map(stableValue).join(',') + ']';
        const keys = Object.keys(value).sort();
        return '{' + keys.map(k => JSON.stringify(k) + ':' + stableValue(value[k])).join(',') + '}';
    }

    function canonicalJson(obj) {
        return stableValue(obj);
    }

    function canonicalBytes(obj) {
        return new TextEncoder().encode(canonicalJson(obj));
    }

    function withoutSignature(obj) {
        const clone = {};
        for (const key of Object.keys(obj)) {
            if (key !== 'sig') clone[key] = obj[key];
        }
        return clone;
    }

    /* ------------------------------------------------------------------ */
    /* ECDSA P-256                                                        */
    /* ------------------------------------------------------------------ */

    const EC_PARAMS = { name: 'ECDSA', namedCurve: 'P-256' };
    const SIGN_PARAMS = { name: 'ECDSA', hash: 'SHA-256' };

    /**
     * Génère la paire de clés du praticien.
     * La clé privée est renvoyée en JWK : elle n'est stockée que dans le coffre chiffré.
     */
    async function generateClinicianKeypair() {
        const pair = await global.crypto.subtle.generateKey(EC_PARAMS, true, ['sign', 'verify']);
        const privateJwk = await global.crypto.subtle.exportKey('jwk', pair.privateKey);
        const spki = await global.crypto.subtle.exportKey('spki', pair.publicKey);
        const spkiB64u = b64uFromBytes(spki);
        return {
            privateJwk,
            pubKey: spkiB64u,
            fingerprint: await fingerprintOfSpki(spkiB64u)
        };
    }

    async function fingerprintOfSpki(spkiB64u) {
        const digest = await global.crypto.subtle.digest('SHA-256', bytesFromB64u(spkiB64u));
        return b64uFromBytes(new Uint8Array(digest).slice(0, 16));
    }

    async function importPrivateKey(privateJwk) {
        const { d, x, y, kty, crv } = privateJwk || {};
        if (kty !== 'EC' || crv !== 'P-256' || !d || !x || !y) {
            throw new Error('Clé privée praticien absente ou invalide.');
        }
        return global.crypto.subtle.importKey(
            'jwk',
            { kty, crv, x, y, d, ext: true },
            EC_PARAMS,
            false,
            ['sign']
        );
    }

    async function importPublicSpki(spkiB64u) {
        return global.crypto.subtle.importKey('spki', bytesFromB64u(spkiB64u), EC_PARAMS, false, ['verify']);
    }

    /** Signe un objet et renvoie l'objet avec son champ `sig` ajouté. */
    async function signObject(obj, signingKey) {
        const sigBuffer = await global.crypto.subtle.sign(SIGN_PARAMS, signingKey, canonicalBytes(obj));
        return { ...obj, sig: b64uFromBytes(sigBuffer) };
    }

    /** Vérifie la signature d'un objet signé ({ …champs, sig }) contre un SPKI base64url. */
    async function verifyObjectSignature(signedObj, spkiB64u) {
        try {
            if (!signedObj || typeof signedObj.sig !== 'string') return false;
            const key = await importPublicSpki(spkiB64u);
            return await global.crypto.subtle.verify(
                SIGN_PARAMS,
                key,
                bytesFromB64u(signedObj.sig),
                canonicalBytes(withoutSignature(signedObj))
            );
        } catch (_) {
            return false;
        }
    }

    /* ------------------------------------------------------------------ */
    /* Attestation de licence                                             */
    /* ------------------------------------------------------------------ */

    function isPlainObject(value) {
        return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
    }

    /** Contrôle de forme strict : champs exacts, types, longueurs, rôles, dates. */
    function validateAttestationShape(att) {
        if (!isPlainObject(att)) return 'not_object';

        const allowed = new Set(ATTESTATION_FIELDS.concat('sig'));
        for (const key of Object.keys(att)) {
            if (!allowed.has(key)) return 'unknown_field';
        }
        for (const field of ATTESTATION_FIELDS) {
            if (att[field] === undefined) return 'missing_field';
        }

        if (att.v !== 1) return 'bad_version';
        if (att.typ !== 'v5-license') return 'bad_type';

        for (const [field, maxLen] of Object.entries(MAX_FIELD_LEN)) {
            const value = att[field];
            if (typeof value !== 'string' || value.length > maxLen) return 'bad_field';
            if (value.length === 0 && !OPTIONAL_FIELDS.has(field)) return 'bad_field';
        }
        if (!ROLES.has(att.role)) return 'bad_role';
        if (containsControlChars(att.holder) || containsControlChars(att.specialty) || containsControlChars(att.regNo)) {
            return 'bad_field';
        }
        if (!Number.isFinite(Date.parse(att.issuedAt)) || !Number.isFinite(Date.parse(att.expiresAt))) {
            return 'bad_dates';
        }
        if (Date.parse(att.expiresAt) <= Date.parse(att.issuedAt)) return 'bad_dates';
        if (typeof att.sig !== 'string' || att.sig.length < 60 || att.sig.length > 120) return 'bad_signature';
        return null;
    }

    /* ------------------------------------------------------------------ */
    /* Approbation d'une session praticien (signature d'entrées)          */
    /* ------------------------------------------------------------------ */

    /**
     * Deux codes, deux sens :
     *  PM5C.  demande de signature, construite par l'appareil du patient ;
     *  PM5A.  approbation signée, renvoyée par l'appareil du praticien.
     */
    const SESSION_CLAIM_PREFIX = 'PM5C.';
    const SESSION_APPROVAL_PREFIX = 'PM5A.';
    const MAX_CLAIM_ITEMS = 100;
    /** Fenêtre maximale entre la demande et la signature : 30 jours. */
    const APPROVAL_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;

    const CLAIM_FIELDS = Object.freeze(['v', 'typ', 'fingerprint', 'createdAt', 'items']);
    const CLAIM_ITEM_FIELDS = Object.freeze(['id', 'name', 'dosage', 'times', 'h']);
    const CLINICIAN_REF_FIELDS = Object.freeze([
        'holder', 'role', 'specialty', 'regNo', 'pubKey', 'fingerprint',
        'licenseSerial', 'attestation'
    ]);

    function validateClaimItem(item) {
        if (!isPlainObject(item)) return 'bad_claim';
        for (const key of Object.keys(item)) {
            if (!CLAIM_ITEM_FIELDS.includes(key)) return 'unknown_field';
        }
        for (const field of CLAIM_ITEM_FIELDS) {
            if (item[field] === undefined) return 'missing_field';
        }
        if (typeof item.id !== 'string' || item.id.length === 0 || item.id.length > 80 ||
            containsControlChars(item.id)) return 'bad_field';
        if (typeof item.name !== 'string' || item.name.length === 0 || item.name.length > 120 ||
            containsControlChars(item.name)) return 'bad_field';
        if (typeof item.dosage !== 'string' || item.dosage.length > 80 || containsControlChars(item.dosage)) {
            return 'bad_field';
        }
        if (typeof item.times !== 'string' || item.times.length > 200 || containsControlChars(item.times)) {
            return 'bad_field';
        }
        if (typeof item.h !== 'string' || item.h.length < 8 || item.h.length > 64) return 'bad_field';
        return null;
    }

    /** Contrôle de forme d'une demande de signature (l'appareil du praticien la lit). */
    function validateSessionClaim(claim) {
        if (!isPlainObject(claim)) return 'not_object';
        for (const key of Object.keys(claim)) {
            if (!CLAIM_FIELDS.includes(key)) return 'unknown_field';
        }
        for (const field of CLAIM_FIELDS) {
            if (claim[field] === undefined) return 'missing_field';
        }
        if (claim.v !== 1) return 'bad_version';
        if (claim.typ !== 'v5-session-claim') return 'bad_claim';
        if (typeof claim.fingerprint !== 'string' || claim.fingerprint.length === 0 ||
            claim.fingerprint.length > MAX_FIELD_LEN.fingerprint) return 'bad_field';
        if (typeof claim.createdAt !== 'string' || !Number.isFinite(Date.parse(claim.createdAt))) return 'bad_dates';
        if (!Array.isArray(claim.items) || claim.items.length === 0 || claim.items.length > MAX_CLAIM_ITEMS) {
            return 'bad_claim';
        }
        for (const item of claim.items) {
            const error = validateClaimItem(item);
            if (error) return error;
        }
        return null;
    }

    function validateClinicianRef(clin) {
        if (!isPlainObject(clin)) return 'bad_approval';
        for (const key of Object.keys(clin)) {
            if (!CLINICIAN_REF_FIELDS.includes(key)) return 'unknown_field';
        }
        for (const field of CLINICIAN_REF_FIELDS) {
            if (clin[field] === undefined) return 'missing_field';
        }
        if (typeof clin.holder !== 'string' || clin.holder.length === 0 ||
            clin.holder.length > MAX_FIELD_LEN.holder || containsControlChars(clin.holder)) return 'bad_field';
        if (!ROLES.has(clin.role)) return 'bad_role';
        for (const field of ['specialty', 'regNo', 'licenseSerial']) {
            const limit = MAX_FIELD_LEN[field === 'licenseSerial' ? 'serial' : field];
            if (typeof clin[field] !== 'string' || clin[field].length > limit || containsControlChars(clin[field])) {
                return 'bad_field';
            }
        }
        if (typeof clin.pubKey !== 'string' || clin.pubKey.length === 0 ||
            clin.pubKey.length > MAX_FIELD_LEN.pubKey) return 'bad_field';
        if (typeof clin.fingerprint !== 'string' || clin.fingerprint.length === 0 ||
            clin.fingerprint.length > MAX_FIELD_LEN.fingerprint) return 'bad_field';
        if (validateAttestationShape(clin.attestation) !== null) return 'bad_approval';
        return null;
    }

    /** Contrôle de forme d'une approbation signée. */
    function validateSessionApproval(approval) {
        if (!isPlainObject(approval)) return 'not_object';
        const allowed = new Set(['v', 'typ', 'claim', 'clinician', 'issuedAt', 'sig', 'delegation']);
        for (const key of Object.keys(approval)) {
            if (!allowed.has(key)) return 'unknown_field';
        }
        for (const field of ['v', 'typ', 'claim', 'clinician', 'issuedAt', 'sig']) {
            if (approval[field] === undefined) return 'missing_field';
        }
        if (approval.delegation !== undefined) {
            const delegationError = validateSessionDelegation(approval.delegation);
            if (delegationError) return delegationError;
            if (approval.delegation.fingerprint !== approval.clinician.fingerprint ||
                approval.delegation.pubKey !== approval.clinician.pubKey) {
                return 'fingerprint_mismatch';
            }
        }
        if (approval.v !== 1) return 'bad_version';
        if (approval.typ !== 'v5-session-approval') return 'bad_approval';
        if (typeof approval.issuedAt !== 'string' || !Number.isFinite(Date.parse(approval.issuedAt))) return 'bad_dates';

        const claimError = validateSessionClaim(approval.claim);
        if (claimError) return claimError;
        const clinicianError = validateClinicianRef(approval.clinician);
        if (clinicianError) return clinicianError;
        if (approval.clinician.fingerprint !== approval.claim.fingerprint) return 'fingerprint_mismatch';

        if (typeof approval.sig !== 'string' || approval.sig.length < 60 || approval.sig.length > 120) {
            return 'bad_signature';
        }
        return null;
    }

    /**
     * Vérifie une approbation signée hors ligne.
     * 1. la licence embarquée est signée par la racine vendeur et non expirée ;
     * 2. la clé de signature est celle de la licence et de la demande ;
     * 3. la signature du praticien couvre la demande entière ;
     * 4. les dates sont cohérentes ;
     * 5. le praticien n'est pas révoqué.
     * @param {object} approval approbation reçue
     * @param {{ now?: number, revocation?: object, expectedFingerprint?: string }} options
     * @returns {Promise<{ok: boolean, reason: string|null, approval: object|null}>}
     */
    async function verifySessionApproval(approval, options = {}) {
        const now = Number.isFinite(options.now) ? options.now : Date.now();
        const shapeError = validateSessionApproval(approval);
        if (shapeError) return { ok: false, reason: shapeError, approval: null };

        const clin = approval.clinician;
        if (options.expectedFingerprint && options.expectedFingerprint !== clin.fingerprint) {
            return { ok: false, reason: 'other_practitioner', approval: null };
        }

        const issuedAt = Date.parse(approval.issuedAt);
        if (!Number.isFinite(issuedAt)) {
            return { ok: false, reason: 'bad_approval', approval: null };
        }
        // La licence est contrôlée à la date de signature, pas au moment du collage :
        // une approbation signée pendant sa validité reste vérifiable après l'échéance.
        const license = await verifyAttestation(clin.attestation, { now: issuedAt, expectedPubKey: clin.pubKey });
        if (!license.ok) {
            return { ok: false, reason: license.reason === 'expired' ? 'license_expired' : license.reason, approval: null };
        }
        if (clin.attestation.fingerprint !== clin.fingerprint) {
            return { ok: false, reason: 'fingerprint_mismatch', approval: null };
        }

        let signingPubKey = clin.pubKey;
        if (approval.delegation) {
            const delegation = approval.delegation;
            const delegationVerdict = await verifySessionDelegation(delegation, clin.attestation, { now: issuedAt });
            if (!delegationVerdict.ok) {
                return { ok: false, reason: delegationVerdict.reason, approval: null };
            }
            if (delegation.fingerprint !== clin.fingerprint || delegation.pubKey !== clin.pubKey) {
                return { ok: false, reason: 'fingerprint_mismatch', approval: null };
            }
            if (issuedAt < Date.parse(delegation.notBefore) - 10 * 60 * 1000 ||
                issuedAt > Date.parse(delegation.expiresAt)) {
                return { ok: false, reason: 'delegation_expired', approval: null };
            }
            signingPubKey = delegation.sessionPubKey;
        }

        const signatureOk = await verifyObjectSignature(approval, signingPubKey);
        if (!signatureOk) return { ok: false, reason: 'bad_signature', approval: null };

        const claimedAt = Date.parse(approval.claim.createdAt);
        if (issuedAt > now + 10 * 60 * 1000) {
            return { ok: false, reason: 'approval_future', approval: null };
        }
        if (issuedAt < claimedAt - 10 * 60 * 1000) {
            return { ok: false, reason: 'approval_before_claim', approval: null };
        }
        if (issuedAt - claimedAt > APPROVAL_WINDOW_MS) {
            return { ok: false, reason: 'approval_too_late', approval: null };
        }

        if (isRevoked(options.revocation, clin.fingerprint)) {
            return { ok: false, reason: 'revoked', approval: null };
        }

        return { ok: true, reason: null, approval };
    }

    function encodeSessionClaim(claim) {
        return SESSION_CLAIM_PREFIX + b64uFromBytes(new TextEncoder().encode(canonicalJson(claim)));
    }

    /* ------------------------------------------------------------------ */
    /* Badge de session : signature en un seul scan                       */
    /* ------------------------------------------------------------------ */

    /**
     * Le badge affiché sur l'appareil du praticien contient une clé de session
     * éphémère, valable SESSION_BADGE_MS. Le praticien signe une délégation avec
     * sa clé longue durée ; le patient vérifie cette délégation avant d'accepter
     * la moindre signature. La clé privée de session ne vit que dans le QR
     * affiché, jamais sur le disque.
     */
    const SESSION_BADGE_PREFIX = 'PM5S.';
    const SESSION_BADGE_MS = 15 * 60 * 1000;

    const DELEGATION_FIELDS = Object.freeze([
        'v', 'typ', 'fingerprint', 'holder', 'role', 'specialty', 'regNo',
        'licenseSerial', 'pubKey', 'sessionPubKey', 'notBefore', 'expiresAt'
    ]);

    function validateSessionDelegation(delegation) {
        if (!isPlainObject(delegation)) return 'bad_delegation';
        const allowed = new Set(DELEGATION_FIELDS.concat('sig'));
        for (const key of Object.keys(delegation)) {
            if (!allowed.has(key)) return 'unknown_field';
        }
        for (const field of DELEGATION_FIELDS.concat('sig')) {
            if (delegation[field] === undefined) return 'missing_field';
        }
        if (delegation.v !== 1 || delegation.typ !== 'v5-session-delegation') return 'bad_delegation';
        for (const field of ['fingerprint', 'pubKey', 'sessionPubKey', 'sig']) {
            if (typeof delegation[field] !== 'string' || delegation[field].length === 0 ||
                delegation[field].length > 400) return 'bad_field';
        }
        if (typeof delegation.holder !== 'string' || delegation.holder.length === 0 ||
            delegation.holder.length > MAX_FIELD_LEN.holder || containsControlChars(delegation.holder)) return 'bad_field';
        if (!ROLES.has(delegation.role)) return 'bad_role';
        for (const field of ['specialty', 'regNo']) {
            if (typeof delegation[field] !== 'string' ||
                delegation[field].length > MAX_FIELD_LEN[field] || containsControlChars(delegation[field])) return 'bad_field';
        }
        if (typeof delegation.licenseSerial !== 'string' || delegation.licenseSerial.length === 0 ||
            delegation.licenseSerial.length > MAX_FIELD_LEN.serial) return 'bad_field';
        const from = Date.parse(delegation.notBefore);
        const to = Date.parse(delegation.expiresAt);
        if (!Number.isFinite(from) || !Number.isFinite(to)) return 'bad_dates';
        if (to <= from || to - from > SESSION_BADGE_MS + 10 * 60 * 1000) return 'bad_dates';
        if (typeof delegation.sig !== 'string' || delegation.sig.length < 60 || delegation.sig.length > 120) {
            return 'bad_signature';
        }
        return null;
    }

    /** Contrôle la délégation contre la licence et l'horloge. */
    async function verifySessionDelegation(delegation, attestation, options = {}) {
        const now = Number.isFinite(options.now) ? options.now : Date.now();
        const shapeError = validateSessionDelegation(delegation);
        if (shapeError) return { ok: false, reason: shapeError };
        if (!attestation || validateAttestationShape(attestation) !== null) {
            return { ok: false, reason: 'bad_approval' };
        }
        if (delegation.fingerprint !== attestation.fingerprint ||
            delegation.pubKey !== attestation.pubKey ||
            delegation.licenseSerial !== attestation.serial) {
            return { ok: false, reason: 'fingerprint_mismatch' };
        }

        const from = Date.parse(delegation.notBefore);
        const to = Date.parse(delegation.expiresAt);
        const license = await verifyAttestation(attestation, { now: from, expectedPubKey: delegation.pubKey });
        if (!license.ok) {
            return { ok: false, reason: license.reason === 'expired' ? 'license_expired' : license.reason };
        }
        if (!await verifyObjectSignature(delegation, attestation.pubKey)) {
            return { ok: false, reason: 'bad_signature' };
        }
        if (now + 10 * 60 * 1000 < from) return { ok: false, reason: 'delegation_future' };
        if (now > to) return { ok: false, reason: 'delegation_expired' };
        return { ok: true, reason: null };
    }

    /** Construit le badge de session (identité + délégation de 15 minutes). */
    async function createSessionBadge(attestation, privateJwk) {
        if (validateAttestationShape(attestation) !== null) throw new Error('bad_attestation');
        const pair = await global.crypto.subtle.generateKey(EC_PARAMS, true, ['sign', 'verify']);
        const sessionKey = await global.crypto.subtle.exportKey('jwk', pair.privateKey);
        const sessionPubKey = b64uFromBytes(await global.crypto.subtle.exportKey('spki', pair.publicKey));
        const from = Date.now();
        const delegation = await signObject({
            v: 1,
            typ: 'v5-session-delegation',
            fingerprint: attestation.fingerprint,
            holder: attestation.holder,
            role: attestation.role,
            specialty: attestation.specialty || '',
            regNo: attestation.regNo || '',
            licenseSerial: attestation.serial,
            pubKey: attestation.pubKey,
            sessionPubKey,
            notBefore: new Date(from).toISOString(),
            expiresAt: new Date(from + SESSION_BADGE_MS).toISOString()
        }, await importPrivateKey(privateJwk));

        return SESSION_BADGE_PREFIX + b64uFromBytes(new TextEncoder().encode(canonicalJson({
            v: 1,
            typ: 'v5-session-badge',
            attestation,
            delegation,
            sessionKey
        })));
    }

    /** Décode un badge de session PM5S. ; renvoie null si le format est incorrect. */
    function decodeSessionBadge(text) {
        if (typeof text !== 'string') return null;
        const cleaned = text.trim().replace(/\s+/g, '');
        if (!cleaned.startsWith(SESSION_BADGE_PREFIX)) return null;
        try {
            const json = new TextDecoder().decode(bytesFromB64u(cleaned.slice(SESSION_BADGE_PREFIX.length)));
            const parsed = JSON.parse(json);
            if (!isPlainObject(parsed) || parsed.typ !== 'v5-session-badge' || parsed.v !== 1) return null;
            if (!isPlainObject(parsed.attestation) || !isPlainObject(parsed.delegation) ||
                !isPlainObject(parsed.sessionKey)) return null;
            return parsed;
        } catch (_) {
            return null;
        }
    }

    function encodeSessionApproval(approval) {
        return SESSION_APPROVAL_PREFIX + b64uFromBytes(new TextEncoder().encode(canonicalJson(approval)));
    }

    /** Décode un code `PM5C.` ou `PM5A.` ; tolère les espaces du copier-coller. */
    function decodeSessionCode(text, prefix) {
        if (typeof text !== 'string') return null;
        const cleaned = text.trim().replace(/\s+/g, '');
        const expected = prefix || (cleaned.startsWith(SESSION_APPROVAL_PREFIX) ? SESSION_APPROVAL_PREFIX : SESSION_CLAIM_PREFIX);
        if (!cleaned.startsWith(expected)) return null;
        try {
            const json = new TextDecoder().decode(bytesFromB64u(cleaned.slice(expected.length)));
            const parsed = JSON.parse(json, (key, value) => {
                if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
                    throw new Error('forbidden_key');
                }
                return value;
            });
            return isPlainObject(parsed) ? parsed : null;
        } catch (_) {
            return null;
        }
    }

    /* ------------------------------------------------------------------ */
    /* Export chiffré de l'identité praticien                             */
    /* ------------------------------------------------------------------ */

    const IDENTITY_EXPORT_ITERATIONS = 600000;

    async function deriveExportKey(passphrase, salt, iterations) {
        const base = await global.crypto.subtle.importKey(
            'raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']
        );
        return global.crypto.subtle.deriveKey(
            { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
            base,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );
    }

    /**
     * Chiffre un export d'identité sous une phrase de passe dédiée.
     * Aucune clé privée n'est écrite en clair sur le disque.
     */
    async function encryptIdentityExport(payload, passphrase) {
        if (typeof passphrase !== 'string' || passphrase.length < 12) {
            throw new Error('passphrase_too_short');
        }
        const salt = global.crypto.getRandomValues(new Uint8Array(16));
        const iv = global.crypto.getRandomValues(new Uint8Array(12));
        const key = await deriveExportKey(passphrase, salt, IDENTITY_EXPORT_ITERATIONS);
        const cipher = await global.crypto.subtle.encrypt(
            { name: 'AES-GCM', iv },
            key,
            new TextEncoder().encode(canonicalJson(payload))
        );
        return {
            app: 'Dwaya',
            v: 1,
            typ: 'v5-clinician-export-encrypted',
            kdf: 'PBKDF2-SHA256',
            iterations: IDENTITY_EXPORT_ITERATIONS,
            enc: 'AES-GCM',
            salt: b64uFromBytes(salt),
            iv: b64uFromBytes(iv),
            data: b64uFromBytes(cipher)
        };
    }

    function validateIdentityExportRecord(record) {
        if (!isPlainObject(record)) return 'not_object';
        if (record.typ !== 'v5-clinician-export-encrypted') return 'bad_type';
        if (record.v !== 1) return 'bad_version';
        if (record.kdf !== 'PBKDF2-SHA256' || record.enc !== 'AES-GCM') return 'bad_field';
        if (!Number.isInteger(record.iterations) || record.iterations < 100000 || record.iterations > 5000000) {
            return 'bad_field';
        }
        for (const field of ['salt', 'iv', 'data']) {
            if (typeof record[field] !== 'string' || record[field].length === 0) return 'bad_field';
        }
        if (record.data.length > 200000 || record.salt.length > 80 || record.iv.length > 40) return 'bad_field';
        return null;
    }

    /** Déchiffre un export ; renvoie null si la phrase est fausse ou le fichier abîmé. */
    async function decryptIdentityExport(record, passphrase) {
        if (validateIdentityExportRecord(record) !== null) return null;
        if (typeof passphrase !== 'string' || passphrase.length === 0) return null;
        try {
            const key = await deriveExportKey(passphrase, bytesFromB64u(record.salt), record.iterations);
            const plain = await global.crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: bytesFromB64u(record.iv) },
                key,
                bytesFromB64u(record.data)
            );
            const parsed = JSON.parse(new TextDecoder().decode(plain), (keyName, value) => {
                if (keyName === '__proto__' || keyName === 'constructor' || keyName === 'prototype') {
                    throw new Error('forbidden_key');
                }
                return value;
            });
            return isPlainObject(parsed) ? parsed : null;
        } catch (_) {
            return null;
        }
    }

    function containsControlChars(value) {
        return /[\u0000-\u001f\u007f\u2028\u2029]/.test(String(value));
    }

    function findRootKey(kid) {
        return ROOT_KEYS.find(entry => entry.kid === kid) || null;
    }

    /**
     * Vérification complète hors ligne.
     * @param {object} att attestation reçue
     * @param {{ now?: number, expectedPubKey?: string }} options
     *        now            : horloge effective (voir effectiveNow)
     *        expectedPubKey : si fourni, exige que l'attestation porte cette clé
     *                         (utilisation « cette licence est-elle la mienne ? »)
     * @returns {Promise<{ok: boolean, reason: string|null, attestation: object|null}>}
     */
    async function verifyAttestation(att, options = {}) {
        const now = Number.isFinite(options.now) ? options.now : Date.now();

        const shapeError = validateAttestationShape(att);
        if (shapeError) return { ok: false, reason: shapeError, attestation: null };

        const rootKey = findRootKey(att.kid);
        if (!rootKey) return { ok: false, reason: 'unknown_root', attestation: null };
        if (now < Date.parse(rootKey.notBefore) || now > Date.parse(rootKey.notAfter)) {
            return { ok: false, reason: 'root_out_of_window', attestation: null };
        }

        const signatureOk = await verifyObjectSignature(att, rootKey.spki);
        if (!signatureOk) return { ok: false, reason: 'bad_signature', attestation: null };

        const recomputed = await fingerprintOfSpki(att.pubKey);
        if (recomputed !== att.fingerprint) return { ok: false, reason: 'fingerprint_mismatch', attestation: null };

        if (options.expectedPubKey && options.expectedPubKey !== att.pubKey) {
            return { ok: false, reason: 'other_key', attestation: null };
        }

        if (now > Date.parse(att.expiresAt)) {
            return { ok: false, reason: 'expired', attestation: att };
        }

        return { ok: true, reason: null, attestation: att };
    }

    /** Encode une attestation pour le QR du badge. */
    function encodeBadge(att) {
        return BADGE_PREFIX + b64uFromBytes(new TextEncoder().encode(canonicalJson(att)));
    }

    /** Décode une chaîne de badge (tolère espaces et retours à la ligne du scan). */
    function decodeBadge(text) {
        if (typeof text !== 'string') return null;
        const cleaned = text.trim().replace(/\s+/g, '');
        if (!cleaned.startsWith(BADGE_PREFIX)) return null;
        try {
            const json = new TextDecoder().decode(bytesFromB64u(cleaned.slice(BADGE_PREFIX.length)));
            const parsed = JSON.parse(json);
            return isPlainObject(parsed) ? parsed : null;
        } catch (_) {
            return null;
        }
    }

    /** Parse un JSON de licence collé ou lu depuis un fichier, avec garde anti-pollution. */
    function parseAttestationJson(text) {
        if (typeof text !== 'string' || text.length === 0 || text.length > 8192) return null;
        try {
            const parsed = JSON.parse(text, (key, value) => {
                if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
                    throw new Error('forbidden_key');
                }
                return value;
            });
            return isPlainObject(parsed) ? parsed : null;
        } catch (_) {
            return null;
        }
    }

    /* ------------------------------------------------------------------ */
    /* Liste de révocation                                                */
    /* ------------------------------------------------------------------ */

    const REVOCATION_REASONS = new Set(['unpaid', 'struck_off', 'compromised', 'replaced']);

    function validateRevocationList(list) {
        if (!isPlainObject(list)) return 'not_object';
        if (list.v !== 1 || list.typ !== 'v5-revocation') return 'bad_type';
        if (typeof list.kid !== 'string' || typeof list.sig !== 'string') return 'bad_field';
        if (!Number.isInteger(list.serial) || list.serial < 1) return 'bad_serial';
        if (!Number.isFinite(Date.parse(list.generatedAt))) return 'bad_dates';
        if (!Array.isArray(list.entries) || list.entries.length > 100000) return 'bad_entries';

        for (const entry of list.entries) {
            if (!isPlainObject(entry)) return 'bad_entries';
            if (typeof entry.fp !== 'string' || entry.fp.length > 40) return 'bad_entries';
            if (typeof entry.serial !== 'string' || entry.serial.length > 40) return 'bad_entries';
            if (!Number.isFinite(Date.parse(entry.revokedAt))) return 'bad_entries';
            if (!REVOCATION_REASONS.has(entry.reason)) return 'bad_entries';
        }
        return null;
    }

    /**
     * Vérifie une liste de révocation. `previousSerial` empêche un rejeu
     * d'une liste plus ancienne d'annuler une révocation récente.
     */
    async function verifyRevocationList(list, previousSerial = 0) {
        const shapeError = validateRevocationList(list);
        if (shapeError) return { ok: false, reason: shapeError, list: null };

        const rootKey = findRootKey(list.kid);
        if (!rootKey) return { ok: false, reason: 'unknown_root', list: null };

        const signatureOk = await verifyObjectSignature(list, rootKey.spki);
        if (!signatureOk) return { ok: false, reason: 'bad_signature', list: null };

        if (Number.isInteger(previousSerial) && list.serial <= previousSerial) {
            return { ok: false, reason: 'stale', list: null };
        }
        return { ok: true, reason: null, list };
    }

    function isRevoked(revocation, fingerprint) {
        if (!revocation || !Array.isArray(revocation.entries) || !fingerprint) return null;
        return revocation.entries.find(entry => entry.fp === fingerprint) || null;
    }

    /* ------------------------------------------------------------------ */
    /* Horloge à haute eau                                                */
    /* ------------------------------------------------------------------ */

    /**
     * Avance le repère temporel du coffre. Renvoie la nouvelle valeur.
     * Appelé à chaque déverrouillage ; le résultat est persisté dans le coffre.
     */
    function advanceClock(meta, now = Date.now()) {
        const previous = meta && Number.isFinite(Date.parse(meta.lastSeenAt)) ? Date.parse(meta.lastSeenAt) : 0;
        const next = Math.max(previous, now);
        if (meta) meta.lastSeenAt = new Date(next).toISOString();
        return next;
    }

    /** Horloge effective : le plus récent entre l'horloge système et le repère enregistré. */
    function effectiveNow(meta, now = Date.now()) {
        const previous = meta && Number.isFinite(Date.parse(meta.lastSeenAt)) ? Date.parse(meta.lastSeenAt) : 0;
        return Math.max(previous, now);
    }

    function emptyMeta() {
        return {
            lastSeenAt: null,
            lastRevocationCheck: null,
            lastRevocationAttempt: null,
            revocation: null
        };
    }

    /** Normalise une méta lue depuis le coffre (tolère l'absence de V5 dans un ancien coffre). */
    function normalizeMeta(raw) {
        if (!isPlainObject(raw)) return emptyMeta();
        return {
            lastSeenAt: Number.isFinite(Date.parse(raw.lastSeenAt)) ? raw.lastSeenAt : null,
            lastRevocationCheck: Number.isFinite(Date.parse(raw.lastRevocationCheck)) ? raw.lastRevocationCheck : null,
            lastRevocationAttempt: Number.isFinite(Date.parse(raw.lastRevocationAttempt)) ? raw.lastRevocationAttempt : null,
            revocation: isPlainObject(raw.revocation) ? raw.revocation : null
        };
    }

    /* ------------------------------------------------------------------ */
    /* Statut de licence                                                  */
    /* ------------------------------------------------------------------ */

    const GRACE_DAYS = 14;

    /**
     * Statut lisible pour l'interface.
     * @returns {{state: 'none'|'active'|'grace'|'expired'|'revoked'|'invalid',
     *            reason: string|null, entry: object|null, daysLeft: number|null}}
     */
    async function licenseStatus(options = {}) {
        const { attestation, meta, clinicianPubKey, now } = options;
        // Toujours le plus tardif entre le repère persistant et l'horloge fournie :
        // même avec un `now` explicite (tests, appelant futur), l'anti-recul tient.
        const clock = effectiveNow(meta, Number.isFinite(now) ? now : Date.now());

        if (!attestation) return { state: 'none', reason: null, entry: null, daysLeft: null };

        const result = await verifyAttestation(attestation, { now: clock, expectedPubKey: clinicianPubKey });
        const revokedEntry = isRevoked(meta && meta.revocation, attestation.fingerprint);
        if (revokedEntry) {
            return { state: 'revoked', reason: revokedEntry.reason, entry: revokedEntry, daysLeft: null };
        }

        if (result.ok) {
            const daysLeft = Math.ceil((Date.parse(attestation.expiresAt) - clock) / 86400000);
            return { state: 'active', reason: null, entry: null, daysLeft };
        }

        if (result.reason === 'expired') {
            const graceEndsAt = Date.parse(attestation.expiresAt) + GRACE_DAYS * 86400000;
            if (clock <= graceEndsAt) {
                return { state: 'grace', reason: 'expired', entry: null, daysLeft: 0 };
            }
            return { state: 'expired', reason: 'expired', entry: null, daysLeft: 0 };
        }

        return { state: 'invalid', reason: result.reason, entry: null, daysLeft: null };
    }

    function reasonLabel(reason) {
        const labels = {
            unpaid: 'licence non réglée',
            struck_off: 'radiation professionnelle',
            compromised: 'clé compromise',
            replaced: 'clé remplacée'
        };
        return labels[reason] || 'révoquée';
    }

    function verifyReasonLabel(reason) {
        const labels = {
            not_object: 'format illisible',
            unknown_field: 'champ inconnu',
            missing_field: 'champ manquant',
            bad_version: 'version non prise en charge',
            bad_type: 'type de document incorrect',
            bad_field: 'champ invalide',
            bad_role: 'rôle inconnu',
            bad_dates: 'dates invalides',
            bad_signature: 'signature invalide',
            unknown_root: 'autorité de signature inconnue',
            root_out_of_window: 'autorité de signature hors période de validité',
            fingerprint_mismatch: 'empreinte incohérente',
            other_key: 'licence émise pour une autre clé',
            expired: 'licence expirée',
            bad_claim: 'demande de signature illisible',
            bad_approval: 'approbation illisible ou incomplète',
            license_expired: 'licence du praticien expirée',
            approval_future: 'approbation datée dans le futur',
            approval_before_claim: 'approbation antérieure à la demande',
            approval_too_late: 'approbation trop ancienne (plus de 30 jours)',
            other_practitioner: 'approbation d’un autre praticien',
            revoked: 'praticien révoqué',
            bad_delegation: 'autorisation de session illisible',
            delegation_expired: 'autorisation de session expirée — scannez à nouveau le badge',
            delegation_future: 'autorisation de session datée dans le futur'
        };
        return labels[reason] || 'vérification impossible';
    }

    /* ------------------------------------------------------------------ */

    global.V5Crypto = {
        ROOT_KEYS,
        BADGE_PREFIX,
        SESSION_CLAIM_PREFIX,
        SESSION_APPROVAL_PREFIX,
        SESSION_BADGE_PREFIX,
        SESSION_BADGE_MS,
        createSessionBadge,
        decodeSessionBadge,
        validateSessionDelegation,
        verifySessionDelegation,
        MAX_CLAIM_ITEMS,
        REVOCATION_URL,
        GRACE_DAYS,
        ATTESTATION_FIELDS,
        canonicalJson,
        b64uFromBytes,
        bytesFromB64u,
        generateClinicianKeypair,
        fingerprintOfSpki,
        importPrivateKey,
        importPublicSpki,
        signObject,
        verifyObjectSignature,
        validateAttestationShape,
        verifyAttestation,
        encodeBadge,
        decodeBadge,
        validateSessionClaim,
        validateSessionApproval,
        verifySessionApproval,
        encodeSessionClaim,
        encodeSessionApproval,
        decodeSessionCode,
        parseAttestationJson,
        validateRevocationList,
        verifyRevocationList,
        isRevoked,
        advanceClock,
        effectiveNow,
        emptyMeta,
        normalizeMeta,
        licenseStatus,
        IDENTITY_EXPORT_ITERATIONS,
        encryptIdentityExport,
        decryptIdentityExport,
        validateIdentityExportRecord,
        reasonLabel,
        verifyReasonLabel
    };
})(typeof window !== 'undefined' ? window : globalThis);

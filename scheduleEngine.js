/**
 * ScheduleEngine: Evaluates complex dosing schedules for a given calendar date.
 * Supported schedule patterns:
 * - 'daily' / 'once_daily' / 'multi_daily': fixed time slots on active days
 * - 'every_x_hours': expands from anchorStartTime by intervalHours (optionally within waking window)
 * - 'every_x_days' (use intervalDays = 2 for every other day): day delta from startDate
 * - 'weekdays' / 'weekly': matches ISO/JS weekday numbers (0=Sun .. 6=Sat)
 * - 'monthly': matches dayOfMonth (1..31) or every intervalDays (e.g. 28/30)
 * - 'tapering': array of { startDate, endDate, times, label } steps
 * - 'cyclic': repeating activeDays on + restDays off from startDate
 * - 'prn': as-needed; no scheduled overdue slots, enforces minIntervalHours & maxDailyDoses
 * - 'stat': single one-time dose; hidden once logged as taken
 */
const ScheduleEngine = {
    toDateKey(dateObj) {
        const y = dateObj.getFullYear();
        const m = String(dateObj.getMonth() + 1).padStart(2, '0');
        const d = String(dateObj.getDate()).padStart(2, '0');
        return `${y}-${m}-${d}`;
    },

    parseLocalDate(dateStr) {
        if (!dateStr) return null;
        const [y, m, d] = dateStr.split('-').map(Number);
        return new Date(y, m - 1, d);
    },

    expandEveryXHours(startTime = '08:00', intervalHours = 8, wakingOnly = false, wakeStart = '07:00', wakeEnd = '22:00', anchorDate = null, targetDate = null) {
        const [sh, sm] = String(startTime || '08:00').split(':').map(Number);
        const safeH = Number.isInteger(sh) && sh >= 0 && sh <= 23 ? sh : 8;
        const safeM = Number.isInteger(sm) && sm >= 0 && sm <= 59 ? sm : 0;
        const parsedHours = Number(intervalHours);
        const safeHours = Number.isFinite(parsedHours) && parsedHours > 0 ? parsedHours : 8;
        const intervalMs = Math.max(1, safeHours) * 3600000;
        const target = targetDate || new Date();
        const anchor = this.parseLocalDate(anchorDate || this.toDateKey(target)) || new Date(target.getTime());
        anchor.setHours(safeH, safeM, 0, 0);
        const dayStart = new Date(target.getFullYear(), target.getMonth(), target.getDate());
        const dayEnd = new Date(target.getFullYear(), target.getMonth(), target.getDate() + 1);

        const [wh1, wm1] = wakeStart.split(':').map(Number);
        const [wh2, wm2] = wakeEnd.split(':').map(Number);
        const minCap = wh1 * 60 + wm1;
        const maxCap = wh2 * 60 + wm2;

        const slots = [];
        if (dayEnd <= anchor) return slots;
        const firstIndex = Math.max(0, Math.ceil((dayStart.getTime() - anchor.getTime()) / intervalMs));
        for (let doseTime = anchor.getTime() + firstIndex * intervalMs; doseTime < dayEnd.getTime(); doseTime += intervalMs) {
            const doseDate = new Date(doseTime);
            const mins = doseDate.getHours() * 60 + doseDate.getMinutes();
            if (wakingOnly && (mins < minCap || mins > maxCap)) continue;
            slots.push(`${String(doseDate.getHours()).padStart(2, '0')}:${String(doseDate.getMinutes()).padStart(2, '0')}`);
        }
        return slots;
    },

    daysBetween(startStr, targetDate) {
        const start = this.parseLocalDate(startStr);
        if (!start) return 0;
        const targetMidnight = new Date(targetDate.getFullYear(), targetDate.getMonth(), targetDate.getDate());
        const startMidnight = new Date(start.getFullYear(), start.getMonth(), start.getDate());
        return Math.round((targetMidnight - startMidnight) / 86400000);
    },

    isDateActive(med, dateObj) {
        const norm = normalizeMedSchedule(med);
        const dateKey = this.toDateKey(dateObj);

        if (norm.startDate && dateKey < norm.startDate) return false;
        if (norm.endDate && dateKey > norm.endDate) return false;

        const deltaDays = this.daysBetween(norm.startDate || dateKey, dateObj);
        if (deltaDays < 0) return false;

        if (norm.asNeeded || norm.pattern === 'prn' || norm.pattern === 'stat') return true;

        switch (norm.pattern) {
            case 'daily':
            case 'once_daily':
            case 'multi_daily':
            case 'every_x_hours':
                return true;

            case 'every_x_days': {
                const everyN = Math.max(1, norm.period || 2);
                return deltaDays % everyN === 0;
            }

            case 'weekdays':
            case 'weekly': {
                return norm.dayOfWeek.length > 0 && norm.dayOfWeek.includes(dateObj.getDay());
            }

            case 'monthly': {
                if (norm.periodUnit === 'd' && norm.period > 1) {
                    return deltaDays % norm.period === 0;
                }
                const targetDay = Number(norm.dayOfMonth || (this.parseLocalDate(norm.startDate)?.getDate() ?? dateObj.getDate()));
                const daysInMonth = new Date(dateObj.getFullYear(), dateObj.getMonth() + 1, 0).getDate();
                const effectiveDay = Math.min(targetDay, daysInMonth);
                return dateObj.getDate() === effectiveDay;
            }

            case 'cyclic': {
                const activeDays = Math.max(1, Number(norm.activeDays || 21));
                const restDays = Math.max(0, Number(norm.restDays || 7));
                return (deltaDays % (activeDays + restDays)) < activeDays;
            }

            case 'tapering': {
                return norm.phases.some(p => (!p.startDate || dateKey >= p.startDate) && (!p.endDate || dateKey <= p.endDate));
            }

            default:
                return true;
        }
    },

    resolveTimeSlots(med, dateObj) {
        const norm = normalizeMedSchedule(med);
        const dateKey = this.toDateKey(dateObj);

        if (norm.pattern === 'tapering') {
            const activePhase = norm.phases.find(
                p => (!p.startDate || dateKey >= p.startDate) && (!p.endDate || dateKey <= p.endDate)
            );
            return {
                times: activePhase?.times || norm.timeOfDay,
                phaseLabel: activePhase?.label || null
            };
        }

        if (norm.pattern === 'every_x_hours' || norm.periodUnit === 'h') {
            return {
                times: this.expandEveryXHours(
                    norm.timeOfDay[0] || '08:00',
                    norm.period || 8,
                    norm.wakingOnly,
                    norm.wakeStart,
                    norm.wakeEnd,
                    norm.startDate,
                    dateObj
                ),
                phaseLabel: null
            };
        }

        return { times: norm.timeOfDay, phaseLabel: null };
    },

    getDosesForDate(med, dateObj, logs = []) {
        const norm = normalizeMedSchedule(med);
        const dateKey = this.toDateKey(dateObj);
        if (!this.isDateActive(med, dateObj)) return [];
        const dayLogs = logs.filter(l => {
            if (l.medId !== med.id || !l.timestamp) return false;
            const logDate = l.dateKey || (l.timestamp ? l.timestamp.split('T')[0] : '');
            return logDate === dateKey;
        });

        if (norm.pattern === 'stat') {
            const everTaken = logs.some(l => l.medId === med.id && l.action === 'taken');
            if (everTaken) return [];
            return [{
                doseKey: `${med.id}_stat`,
                medId: med.id,
                time: norm.timeOfDay[0] || '08:00',
                isPrn: false,
                isStat: true,
                alreadyTaken: false,
                takenCountToday: 0,
                phaseLabel: 'Dose unique'
            }];
        }

        if (norm.asNeeded || norm.pattern === 'prn') {
            const takenLogs = dayLogs.filter(l => l.action === 'taken');
            const nowMs = Date.now();
            const takenHistory = logs
                .filter(l => l.medId === med.id && l.action === 'taken' &&
                    (l.doseKey?.endsWith('_prn') || l.timeSlot === 'Si besoin' || l.time === 'Si besoin') &&
                    Number.isFinite(Date.parse(l.timestamp)))
                .sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));
            const lastTakenLog = takenHistory[0] || null;
            const recentCutoff = nowMs - 24 * 60 * 60 * 1000;
            const takenCount24h = takenHistory.filter(l => Date.parse(l.timestamp) >= recentCutoff && Date.parse(l.timestamp) <= nowMs).length;

            return [{
                doseKey: `${med.id}_prn`,
                medId: med.id,
                time: 'Si besoin',
                isPrn: true,
                isStat: false,
                alreadyTaken: false,
                takenCountToday: takenLogs.length,
                takenCount24h,
                maxDailyDoses: norm.maxDailyDoses ? Number(norm.maxDailyDoses) : null,
                minIntervalHours: norm.minIntervalHours ? Number(norm.minIntervalHours) : null,
                lastTakenAt: lastTakenLog ? lastTakenLog.timestamp : null,
                phaseLabel: null
            }];
        }

        const { times, phaseLabel } = this.resolveTimeSlots(med, dateObj);

        return times.map((timeSlot, idx) => {
            const doseKey = `${med.id}_${dateKey}_${timeSlot.replace(':', '')}`;
            const legacyKey = `${med.id}_${dateKey}_${idx}`;
            const matchingLog = dayLogs.find(l => l.doseKey === doseKey || l.doseKey === legacyKey)
                || dayLogs.find(l => !l.doseKey && (l.timeSlot === timeSlot || l.time === timeSlot));

            return {
                doseKey,
                legacyKey,
                medId: med.id,
                time: timeSlot,
                isPrn: false,
                isStat: false,
                status: matchingLog ? matchingLog.action : 'pending',
                alreadyTaken: Boolean(matchingLog && matchingLog.action === 'taken'),
                takenCountToday: dayLogs.filter(l => l.action === 'taken').length,
                phaseLabel
            };
        });
    }
};

if (typeof window !== 'undefined') {
    window.ScheduleEngine = ScheduleEngine;
}
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { ScheduleEngine };
}

const DAY_NAME_TO_INDEX = {
    sun: 0, sunday: 0,
    mon: 1, monday: 1,
    tue: 2, tuesday: 2,
    wed: 3, wednesday: 3,
    thu: 4, thursday: 4,
    fri: 5, friday: 5,
    sat: 6, saturday: 6
};

function normalizeDayOfWeek(days = []) {
    if (!Array.isArray(days)) return [];
    return days
        .map(d => (typeof d === 'number' ? d : DAY_NAME_TO_INDEX[String(d).trim().toLowerCase()]))
        .filter(d => Number.isInteger(d) && d >= 0 && d <= 6);
}

function normalizeMedSchedule(med) {
    const t = med.timing || {};
    const legacy = med.schedule || {};

    const rawPeriod = Number(t.period ?? legacy.intervalDays ?? legacy.intervalHours ?? 1);
    const period = Number.isFinite(rawPeriod) && rawPeriod > 0 ? rawPeriod : 1;

    const periodUnit = t.periodUnit
        || (legacy.pattern === 'every_x_hours' ? 'h'
            : (legacy.pattern === 'weekly' || legacy.pattern === 'weekdays') ? 'wk'
            : 'd');

    const pattern = legacy.pattern
        || med.frequency
        || (periodUnit === 'h' ? 'every_x_hours'
            : periodUnit === 'wk' ? 'weekly'
            : period > 1 ? 'every_x_days'
            : 'daily');

    const timeOfDay = Array.isArray(t.timeOfDay) && t.timeOfDay.length > 0
        ? t.timeOfDay
        : (Array.isArray(med.times) && med.times.length > 0 ? med.times : [med.time || '08:00']);

    return {
        pattern,
        asNeeded: Boolean(med.asNeeded ?? (med.frequency === 'prn' || legacy.pattern === 'prn')),
        startDate: t.boundsPeriod?.start || legacy.startDate || null,
        endDate: t.boundsPeriod?.end || legacy.endDate || null,
        period,
        periodUnit,
        dayOfWeek: normalizeDayOfWeek(Array.isArray(t.dayOfWeek) && t.dayOfWeek.length > 0 ? t.dayOfWeek : (legacy.weekdays || [])),
        timeOfDay,
        when: t.when || null,
        maxDailyDoses: t.maxDailyDoses ?? legacy.maxDailyDoses ?? null,
        minIntervalHours: t.minIntervalHours ?? legacy.minIntervalHours ?? null,
        activeDays: legacy.activeDays ?? 21,
        restDays: legacy.restDays ?? 7,
        dayOfMonth: legacy.dayOfMonth ?? null,
        phases: legacy.phases || [],
        wakingOnly: Boolean(legacy.wakingOnly),
        wakeStart: legacy.wakeStart || '07:00',
        wakeEnd: legacy.wakeEnd || '22:00'
    };
}

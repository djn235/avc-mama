// Register Service Worker for Offline PWA Capabilities
(function() {
    const offlineReadinessStatus = document.getElementById('offlineReadinessStatus');
    const setOfflineReadiness = (message, ready) => {
        if (!offlineReadinessStatus) return;
        offlineReadinessStatus.textContent = message;
        offlineReadinessStatus.className = ready
            ? 'px-2 py-0.5 rounded-full bg-emerald-100 dark:bg-emerald-900 text-emerald-800 dark:text-emerald-200'
            : 'px-2 py-0.5 rounded-full bg-amber-100 dark:bg-amber-900 text-amber-800 dark:text-amber-200';
    };
    const reportOfflineReadinessFailure = () => {
        setOfflineReadiness('Mode hors ligne non prêt', false);
        if (typeof window.recordDiagnostic === 'function') {
            window.recordDiagnostic('offline_support_unavailable');
        }
    };

    if (window.location.protocol.startsWith('http')) {
        if ('serviceWorker' in navigator) {
            setOfflineReadiness('Préparation du mode hors ligne…', false);
            window.addEventListener('load', () => {
                let settled = false;
                const timeoutId = window.setTimeout(() => {
                    if (settled) return;
                    settled = true;
                    reportOfflineReadinessFailure();
                }, 10000);

                navigator.serviceWorker.register('./service-worker.js')
                    .then(() => navigator.serviceWorker.ready)
                    .then(() => {
                        if (settled) return;
                        settled = true;
                        window.clearTimeout(timeoutId);
                        setOfflineReadiness('Mode hors ligne prêt', true);
                    })
                    .catch(() => {
                        if (settled) return;
                        settled = true;
                        window.clearTimeout(timeoutId);
                        reportOfflineReadinessFailure();
                    });
            });
        } else {
            reportOfflineReadinessFailure();
        }
    }
})();

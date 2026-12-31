/**
 * Dwaya — Maps Integration
 *
 * Pharmacy and clinic finder using browser geolocation + OpenStreetMap.
 * Uses Leaflet.js (loaded from CDN) for map rendering.
 */
(function () {
  'use strict';

  let map = null;
  let markers = [];
  let userLocation = null;

  function loadLeaflet(callback) {
    if (window.L) { callback(); return; }
    const link = document.createElement('link');
    link.rel = 'stylesheet';
    link.href = 'https://unpkg.com/leaflet@1.9.4/dist/leaflet.css';
    document.head.appendChild(link);

    const script = document.createElement('script');
    script.src = 'https://unpkg.com/leaflet@1.9.4/dist/leaflet.js';
    script.onload = callback;
    script.onerror = function () { console.warn('Leaflet failed to load'); };
    document.head.appendChild(script);
  }

  function initMap(containerId) {
    const container = document.getElementById(containerId);
    if (!container) return;

    loadLeaflet(function () {
      if (map) { map.remove(); map = null; }
      map = L.map(containerId).setView([36.75, 3.06], 12); // Algiers default
      L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
        attribution: '&copy; OpenStreetMap contributors',
        maxZoom: 19
      }).addTo(map);

      // Try to get user location
      if (navigator.geolocation) {
        navigator.geolocation.getCurrentPosition(function (pos) {
          userLocation = { lat: pos.coords.latitude, lng: pos.coords.longitude };
          map.setView([userLocation.lat, userLocation.lng], 14);
          L.marker([userLocation.lat, userLocation.lng])
            .addTo(map)
            .bindPopup('Votre position')
            .openPopup();
        }, function () {
          console.warn('Geolocation denied or unavailable');
        });
      }
    });
  }

  function clearMarkers() {
    markers.forEach(function (m) { if (map) map.removeLayer(m); });
    markers = [];
  }

  function addMarker(lat, lng, label, type) {
    if (!map) return;
    const color = type === 'pharmacy' ? 'green' : 'blue';
    const marker = L.marker([lat, lng])
      .addTo(map)
      .bindPopup(label || 'Lieu');
    markers.push(marker);
  }

  function searchNearby(type) {
    if (!userLocation) {
      alert('Position non disponible. Veuillez autoriser la géolocalisation.');
      return;
    }
    clearMarkers();

    // Use Overpass API to find nearby pharmacies/clinics
    const query = type === 'pharmacy'
      ? '[out:json];node["amenity"="pharmacy"](around:5000,' + userLocation.lat + ',' + userLocation.lng + ');out;'
      : '[out:json];node["amenity"~"clinic|hospital|doctors"](around:5000,' + userLocation.lat + ',' + userLocation.lng + ');out;';

    fetch('https://overpass-api.de/api/interpreter?data=' + encodeURIComponent(query))
      .then(function (res) { return res.json(); })
      .then(function (data) {
        if (!data.elements || data.elements.length === 0) {
          alert('Aucun résultat trouvé à proximité.');
          return;
        }
        data.elements.forEach(function (el) {
          const name = (el.tags && el.tags.name) || (type === 'pharmacy' ? 'Pharmacie' : 'Clinique');
          const addr = el.tags && el.tags['addr:street'] ? el.tags['addr:street'] : '';
          addMarker(el.lat, el.lon, name + (addr ? '<br>' + addr : ''), type);
        });
      })
      .catch(function (err) {
        console.error('Overpass API error:', err);
        alert('Erreur lors de la recherche. Vérifiez votre connexion.');
      });
  }

  function renderMapsUI(containerId) {
    const container = document.getElementById(containerId);
    if (!container) return;
    container.innerHTML = '';

    const toolbar = document.createElement('div');
    toolbar.className = 'flex gap-2 mb-3 flex-wrap';

    const btnPharmacy = document.createElement('button');
    btnPharmacy.className = 'px-3 py-1.5 bg-emerald-600 text-white rounded-lg text-sm font-semibold hover:bg-emerald-700';
    btnPharmacy.textContent = '🏥 Pharmacies';
    btnPharmacy.addEventListener('click', function () { searchNearby('pharmacy'); });

    const btnClinic = document.createElement('button');
    btnClinic.className = 'px-3 py-1.5 bg-blue-600 text-white rounded-lg text-sm font-semibold hover:bg-blue-700';
    btnClinic.textContent = '🏥 Cliniques';
    btnClinic.addEventListener('click', function () { searchNearby('clinic'); });

    toolbar.appendChild(btnPharmacy);
    toolbar.appendChild(btnClinic);
    container.appendChild(toolbar);

    const mapDiv = document.createElement('div');
    mapDiv.id = 'dwayaMap';
    mapDiv.style.height = '400px';
    mapDiv.className = 'rounded-lg border border-slate-200 dark:border-slate-700';
    container.appendChild(mapDiv);

    initMap('dwayaMap');
  }

  window.DwayaMaps = {
    initMap: initMap,
    searchNearby: searchNearby,
    renderMapsUI: renderMapsUI
  };
})();

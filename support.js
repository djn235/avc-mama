/**
 * Dwaya — Support System
 *
 * In-app support bot and ticket system.
 * Tickets are stored locally and can be exported.
 */
(function () {
  'use strict';

  const TICKETS_KEY = 'supportTickets';

  const BOT_RESPONSES = {
    greeting: 'Bonjour ! Je suis l\'assistant Dwaya. Comment puis-je vous aider ?',
    medication: 'Pour ajouter un médicament, cliquez sur "+ Ajouter" dans la section "Mes médicaments". Vous pouvez définir la posologie, la fréquence et les heures de prise.',
    vault: 'Le coffre-fort protège vos données avec un chiffrement AES-256-GCM. Votre phrase secrète ne peut pas être récupérée si vous l\'oubliez. Conservez une sauvegarde !',
    backup: 'Pour exporter vos données, utilisez le bouton "Exporter Sauvegarde (JSON)". Pour restaurer, utilisez "Restaurer Sauvegarde".',
    notification: 'Les notifications vous rappellent vos prises. Activez-les avec le bouton 🔔. Vous pouvez aussi activer les rappels vocaux.',
    language: 'Vous pouvez changer la langue avec le sélecteur en haut de la page (Français, العربية, English).',
    default: 'Je ne suis pas sûr de comprendre. Vous pouvez créer un ticket de support pour une assistance personnalisée.'
  };

  let tickets = [];

  function loadTickets() {
    try {
      const saved = window.localStorage.getItem(TICKETS_KEY);
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) tickets = parsed;
      }
    } catch (_) {}
  }

  function saveTickets() {
    try {
      window.localStorage.setItem(TICKETS_KEY, JSON.stringify(tickets));
    } catch (_) {}
  }

  function createTicket(subject, message, category) {
    const ticket = {
      id: 'tk_' + Date.now() + '_' + Math.random().toString(36).substr(2, 6),
      subject: subject || 'Sans objet',
      message: message || '',
      category: category || 'general',
      status: 'open',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      replies: []
    };
    tickets.push(ticket);
    saveTickets();
    return ticket;
  }

  function replyToTicket(ticketId, message, isBot) {
    const ticket = tickets.find(function (t) { return t.id === ticketId; });
    if (!ticket) return null;
    ticket.replies.push({
      id: 'r_' + Date.now(),
      message: message,
      isBot: !!isBot,
      createdAt: new Date().toISOString()
    });
    ticket.updatedAt = new Date().toISOString();
    saveTickets();
    return ticket;
  }

  function closeTicket(ticketId) {
    const ticket = tickets.find(function (t) { return t.id === ticketId; });
    if (!ticket) return null;
    ticket.status = 'closed';
    ticket.updatedAt = new Date().toISOString();
    saveTickets();
    return ticket;
  }

  function getTickets(status) {
    if (status) return tickets.filter(function (t) { return t.status === status; });
    return tickets.slice();
  }

  function getBotResponse(input) {
    const lower = (input || '').toLowerCase();
    if (lower.indexOf('médicament') !== -1 || lower.indexOf('medicament') !== -1 || lower.indexOf('posologie') !== -1) return BOT_RESPONSES.medication;
    if (lower.indexOf('coffre') !== -1 || lower.indexOf('vault') !== -1 || lower.indexOf('pin') !== -1) return BOT_RESPONSES.vault;
    if (lower.indexOf('sauvegarde') !== -1 || lower.indexOf('backup') !== -1 || lower.indexOf('export') !== -1) return BOT_RESPONSES.backup;
    if (lower.indexOf('notif') !== -1 || lower.indexOf('rappel') !== -1) return BOT_RESPONSES.notification;
    if (lower.indexOf('langue') !== -1 || lower.indexOf('language') !== -1) return BOT_RESPONSES.language;
    if (lower.indexOf('bonjour') !== -1 || lower.indexOf('salut') !== -1 || lower.indexOf('hello') !== -1 || lower.indexOf('hi') !== -1) return BOT_RESPONSES.greeting;
    return BOT_RESPONSES.default;
  }

  function renderSupportBot(containerId) {
    const container = document.getElementById(containerId);
    if (!container) return;
    container.innerHTML = '';

    const chatBox = document.createElement('div');
    chatBox.id = 'supportChatBox';
    chatBox.className = 'flex flex-col h-64 border border-slate-200 dark:border-slate-700 rounded-lg overflow-hidden';

    const messages = document.createElement('div');
    messages.id = 'supportMessages';
    messages.className = 'flex-1 overflow-y-auto p-3 space-y-2 bg-slate-50 dark:bg-slate-900';

    const inputRow = document.createElement('div');
    inputRow.className = 'flex gap-2 p-2 border-t border-slate-200 dark:border-slate-700';

    const input = document.createElement('input');
    input.type = 'text';
    input.id = 'supportInput';
    input.placeholder = 'Posez votre question...';
    input.className = 'flex-1 px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-800 text-sm focus:ring-2 focus:ring-emerald-500';

    const sendBtn = document.createElement('button');
    sendBtn.type = 'button';
    sendBtn.className = 'px-3 py-2 bg-emerald-600 text-white rounded-lg text-sm font-semibold hover:bg-emerald-700';
    sendBtn.textContent = 'Envoyer';

    inputRow.appendChild(input);
    inputRow.appendChild(sendBtn);
    chatBox.appendChild(messages);
    chatBox.appendChild(inputRow);
    container.appendChild(chatBox);

    // Initial greeting
    addBotMessage(messages, BOT_RESPONSES.greeting);

    function addUserMessage(text) {
      const div = document.createElement('div');
      div.className = 'flex justify-end';
      div.innerHTML = '<div class="bg-emerald-600 text-white rounded-lg px-3 py-2 text-sm max-w-[80%]">' + escapeHtml(text) + '</div>';
      messages.appendChild(div);
      messages.scrollTop = messages.scrollHeight;
    }

    function addBotMessage(text) {
      const div = document.createElement('div');
      div.className = 'flex justify-start';
      div.innerHTML = '<div class="bg-slate-200 dark:bg-slate-700 rounded-lg px-3 py-2 text-sm max-w-[80%]">' + escapeHtml(text) + '</div>';
      messages.appendChild(div);
      messages.scrollTop = messages.scrollHeight;
    }

    function handleSend() {
      const text = input.value.trim();
      if (!text) return;
      addUserMessage(text);
      input.value = '';
      setTimeout(function () {
        addBotMessage(getBotResponse(text));
      }, 300);
    }

    sendBtn.addEventListener('click', handleSend);
    input.addEventListener('keydown', function (e) {
      if (e.key === 'Enter') handleSend();
    });
  }

  function renderTickets(containerId) {
    const container = document.getElementById(containerId);
    if (!container) return;
    container.innerHTML = '';

    if (tickets.length === 0) {
      container.innerHTML = '<p class="text-slate-400 text-center py-4 text-sm">Aucun ticket de support.</p>';
      return;
    }

    tickets.forEach(function (ticket) {
      const card = document.createElement('div');
      card.className = 'p-3 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 mb-2 text-xs';
      let html = '<div class="flex justify-between items-center mb-1">';
      html += '<span class="font-semibold">' + escapeHtml(ticket.subject) + '</span>';
      html += '<span class="px-2 py-0.5 rounded-full text-[10px] ' + (ticket.status === 'open' ? 'bg-amber-100 text-amber-800' : 'bg-slate-200 text-slate-600') + '">' + ticket.status + '</span>';
      html += '</div>';
      html += '<p class="text-slate-500 mb-1">' + escapeHtml(ticket.message) + '</p>';
      html += '<p class="text-[10px] text-slate-400">' + new Date(ticket.createdAt).toLocaleDateString('fr-FR') + '</p>';
      if (ticket.status === 'open') {
        html += '<button class="mt-1 text-xs text-emerald-600 hover:text-emerald-700" data-close-ticket="' + ticket.id + '">Fermer le ticket</button>';
      }
      card.innerHTML = html;
      container.appendChild(card);
    });

    container.querySelectorAll('[data-close-ticket]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        closeTicket(btn.getAttribute('data-close-ticket'));
        renderTickets(containerId);
      });
    });
  }

  function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
  }

  loadTickets();

  window.DwayaSupport = {
    createTicket: createTicket,
    replyToTicket: replyToTicket,
    closeTicket: closeTicket,
    getTickets: getTickets,
    getBotResponse: getBotResponse,
    renderSupportBot: renderSupportBot,
    renderTickets: renderTickets
  };
})();

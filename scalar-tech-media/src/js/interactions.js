import { CASE_STUDIES, BRAND_CONTACT } from '../data/scalarData.js';
import { renderServices, renderClientele } from './renderers.js';

/**
 * Interactive UI controllers: service tabs, full 19-service directory toggle,
 * case study detail modal, clientele search, and honest frontend form validation.
 */
export function initInteractions() {
  initServiceFilters();
  initAllServicesDrawer();
  initCaseStudyModal();
  initClienteleSearch();
  initServicePreselectLinks();
  initContactForm();
}

function initServiceFilters() {
  const buttons = document.querySelectorAll('[data-service-filter]');
  if (!buttons.length) return;

  buttons.forEach((btn) => {
    btn.addEventListener('click', () => {
      const filter = btn.getAttribute('data-service-filter') || 'all';
      buttons.forEach((b) => {
        const active = b === btn;
        b.setAttribute('aria-pressed', String(active));
        b.classList.toggle('bg-scalar', active);
        b.classList.toggle('text-white', active);
        b.classList.toggle('border-scalar', active);
        b.classList.toggle('bg-paper', !active);
        b.classList.toggle('text-ink', !active);
        b.classList.toggle('border-ink/15', !active);
      });
      renderServices(filter);
      bindServicePreselectLinks();
    });
  });
}

function initAllServicesDrawer() {
  const toggleBtn = document.getElementById('toggle-all-services');
  const panel = document.getElementById('all-services-panel');
  const label = document.getElementById('toggle-all-services-label');
  if (!toggleBtn || !panel) return;

  toggleBtn.addEventListener('click', () => {
    const isHidden = panel.classList.contains('hidden');
    panel.classList.toggle('hidden', !isHidden);
    toggleBtn.setAttribute('aria-expanded', String(isHidden));
    if (label) {
      label.textContent = isHidden
        ? 'Hide complete 19-service directory'
        : 'Explore all 19 verified services';
    }
  });
}

function initCaseStudyModal() {
  const modal = document.getElementById('case-study-modal');
  const closeBtn = document.getElementById('modal-close-btn');
  const titleEl = document.getElementById('modal-title');
  const categoryEl = document.getElementById('modal-category');
  const locationEl = document.getElementById('modal-location');
  const outcomeEl = document.getElementById('modal-outcome');
  const summaryEl = document.getElementById('modal-summary');
  const quoteEl = document.getElementById('modal-quote');
  const disciplinesEl = document.getElementById('modal-disciplines');
  const officialLinkEl = document.getElementById('modal-official-link');
  const ctaLinkEl = document.getElementById('modal-cta-link');

  if (!modal) return;

  function openModal(study) {
    if (!study) return;
    titleEl.textContent = study.name;
    categoryEl.textContent = study.category;
    locationEl.textContent = study.location;
    outcomeEl.textContent = study.outcome;
    summaryEl.textContent = study.summary;
    quoteEl.textContent = `“${study.quote}”`;
    officialLinkEl.href = study.url;
    disciplinesEl.innerHTML = study.disciplines
      .map(
        (d) =>
          `<span class="px-3 py-1 rounded-full text-xs font-medium bg-scalar-tint text-scalar">${d}</span>`
      )
      .join('');

    modal.classList.add('is-open');
    modal.setAttribute('aria-hidden', 'false');
    document.body.classList.add('overflow-hidden');
    closeBtn?.focus();
  }

  function closeModal() {
    modal.classList.remove('is-open');
    modal.setAttribute('aria-hidden', 'true');
    document.body.classList.remove('overflow-hidden');
  }

  document.addEventListener('click', (e) => {
    const trigger = e.target.closest?.('[data-case-id]');
    if (trigger) {
      const id = trigger.getAttribute('data-case-id');
      const study = CASE_STUDIES.find((c) => c.id === id);
      openModal(study);
    }
  });

  closeBtn?.addEventListener('click', closeModal);
  ctaLinkEl?.addEventListener('click', closeModal);
  modal.addEventListener('click', (e) => {
    if (e.target === modal) closeModal();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && modal.classList.contains('is-open')) {
      closeModal();
    }
  });
}

function initClienteleSearch() {
  const input = document.getElementById('clientele-search');
  if (!input) return;
  input.addEventListener('input', (e) => {
    renderClientele(e.target.value);
  });
}

function bindServicePreselectLinks() {
  const select = document.getElementById('contact-service');
  document.querySelectorAll('[data-select-service]').forEach((link) => {
    link.addEventListener('click', () => {
      const serviceName = link.getAttribute('data-select-service');
      if (select && serviceName) {
        select.value = serviceName;
      }
    });
  });
}

function initServicePreselectLinks() {
  bindServicePreselectLinks();
}

function initContactForm() {
  const form = document.getElementById('scalar-contact-form');
  const statusBox = document.getElementById('form-status-box');
  if (!form || !statusBox) return;

  const fields = {
    name: document.getElementById('contact-name'),
    email: document.getElementById('contact-email'),
    phone: document.getElementById('contact-phone'),
    service: document.getElementById('contact-service'),
    message: document.getElementById('contact-message'),
  };

  function setError(input, message) {
    const errorEl = document.getElementById(`${input.id}-error`);
    if (errorEl) {
      errorEl.textContent = message;
      errorEl.classList.toggle('hidden', !message);
    }
    input.classList.toggle('border-red-600', Boolean(message));
    input.setAttribute('aria-invalid', String(Boolean(message)));
  }

  function validate() {
    let valid = true;

    const nameVal = fields.name.value.trim();
    if (nameVal.length < 2) {
      setError(fields.name, 'Please enter your full name (at least 2 characters).');
      valid = false;
    } else {
      setError(fields.name, '');
    }

    const emailVal = fields.email.value.trim();
    const emailOk = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(emailVal);
    if (!emailOk) {
      setError(fields.email, 'Please enter a valid email address.');
      valid = false;
    } else {
      setError(fields.email, '');
    }

    const phoneVal = fields.phone.value.trim();
    const digits = phoneVal.replace(/\D/g, '');
    if (phoneVal && digits.length < 8) {
      setError(fields.phone, 'Please enter a valid phone number or leave it blank.');
      valid = false;
    } else {
      setError(fields.phone, '');
    }

    const msgVal = fields.message.value.trim();
    if (msgVal.length < 10) {
      setError(fields.message, 'Please share a brief note about your project (at least 10 characters).');
      valid = false;
    } else {
      setError(fields.message, '');
    }

    return valid;
  }

  Object.values(fields).forEach((el) => {
    el?.addEventListener('input', () => {
      if (el.getAttribute('aria-invalid') === 'true') validate();
    });
  });

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    if (!validate()) {
      statusBox.classList.add('hidden');
      return;
    }

    const name = fields.name.value.trim();
    const email = fields.email.value.trim();
    const phone = fields.phone.value.trim() || 'Not provided';
    const service = fields.service.value;
    const message = fields.message.value.trim();

    const subject = encodeURIComponent(`Project Inquiry: ${service} — ${name}`);
    const bodyText = `Name: ${name}\nEmail: ${email}\nPhone: ${phone}\nService: ${service}\n\nProject Details:\n${message}`;
    const mailtoUrl = `${BRAND_CONTACT.emailHref}?subject=${subject}&body=${encodeURIComponent(bodyText)}`;
    const waUrl = `${BRAND_CONTACT.whatsappHref}?text=${encodeURIComponent(bodyText)}`;

    statusBox.classList.remove('hidden');
    statusBox.innerHTML = `
      <div class="rounded-xl border border-scalar/25 bg-scalar-tint p-5 text-sm text-ink space-y-3">
        <div class="flex items-start gap-3">
          <span class="mt-0.5 w-2.5 h-2.5 rounded-full bg-scalar shrink-0"></span>
          <div>
            <p class="font-semibold text-ink">Validation passed — Frontend Demonstration Mode</p>
            <p class="text-slate-ink mt-1 leading-relaxed">
              This local build does not connect to a backend mail server, so your message was not transmitted automatically. Use a direct channel below to send your pre-filled inquiry to Scalar Tech Media:
            </p>
          </div>
        </div>
        <div class="flex flex-wrap gap-3 pt-1">
          <a href="${mailtoUrl}" class="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-scalar text-white text-xs font-semibold uppercase tracking-[0.14em] hover:bg-scalar-deep transition-colors">
            Open in Email App ↗
          </a>
          <a href="${waUrl}" target="_blank" rel="noopener noreferrer" class="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-scalar/30 bg-white text-scalar text-xs font-semibold uppercase tracking-[0.14em] hover:bg-scalar/5 transition-colors">
            Send via WhatsApp ↗
          </a>
        </div>
      </div>
    `;
  });
}

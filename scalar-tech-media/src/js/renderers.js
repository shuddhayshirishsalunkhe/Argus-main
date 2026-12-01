import {
  CORE_SERVICES,
  ALL_19_SERVICES,
  WHY_PILLARS,
  CASE_STUDIES,
  PROCESS_STEPS,
  CLIENTELE,
  TESTIMONIALS,
  BLOG_POSTS,
  FORM_SERVICE_OPTIONS,
  MARQUEE_PHRASES,
} from '../data/scalarData.js';

const SERVICE_ICONS = {
  globe: `<svg class="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>`,
  layers: `<svg class="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="m12 3 9 4.5-9 4.5-9-4.5L12 3Z"/><path d="m3 12 9 4.5 9-4.5"/><path d="m3 16.5 9 4.5 9-4.5"/></svg>`,
  cpu: `<svg class="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 6V3m6 3V3M9 21v-3m6 3v-3M6 9H3m3 6H3m18-6h-3m3 6h-3"/></svg>`,
  code: `<svg class="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="m8 7-5 5 5 5M16 7l5 5-5 5M13.5 4.5l-3 15"/></svg>`,
  search: `<svg class="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5M11 8v6M8 11h6"/></svg>`,
  share: `<svg class="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><circle cx="18" cy="5" r="2.5"/><circle cx="6" cy="12" r="2.5"/><circle cx="18" cy="19" r="2.5"/><path d="m8.2 10.9 7.6-4.8m-7.6 7 7.6 4.8"/></svg>`,
  sparkles: `<svg class="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8L12 3Z"/><path d="M19 16l.8 2.2L22 19l-2.2.8L19 22l-.8-2.2L16 19l2.2-.8L19 16Z"/></svg>`,
  megaphone: `<svg class="w-6 h-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M3 11v2a1 1 0 0 0 1 1h2l4 5h2l-1.5-5H15l5 3V7l-5 3H4a1 1 0 0 0-1 1Z"/></svg>`,
};

function getCaseStudyArtwork(study) {
  const motifs = {
    pulse: `
      <svg viewBox="0 0 360 200" class="w-full h-full" aria-hidden="true">
        <defs>
          <linearGradient id="g-pulse" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stop-color="#194965"/>
            <stop offset="100%" stop-color="#0d1220"/>
          </linearGradient>
        </defs>
        <rect width="360" height="200" fill="url(#g-pulse)"/>
        <g stroke="rgba(255,255,255,0.1)" stroke-width="1">
          <line x1="0" y1="50" x2="360" y2="50"/><line x1="0" y1="100" x2="360" y2="100"/><line x1="0" y1="150" x2="360" y2="150"/>
          <line x1="90" y1="0" x2="90" y2="200"/><line x1="180" y1="0" x2="180" y2="200"/><line x1="270" y1="0" x2="270" y2="200"/>
        </g>
        <path d="M24 146 C72 142, 92 112, 136 116 C174 120, 198 78, 240 82 C276 85, 304 48, 336 42" fill="none" stroke="#ffffff" stroke-width="2.5" stroke-linecap="round"/>
        <path d="M24 146 C72 142, 92 112, 136 116 C174 120, 198 78, 240 82 C276 85, 304 48, 336 42 L336 200 L24 200 Z" fill="rgba(255,255,255,0.08)"/>
        <circle cx="240" cy="82" r="5" fill="#ffffff"/>
        <circle cx="336" cy="42" r="6" fill="#eef2f4" stroke="#194965" stroke-width="2"/>
      </svg>`,
    arch: `
      <svg viewBox="0 0 360 200" class="w-full h-full" aria-hidden="true">
        <rect width="360" height="200" fill="#113346"/>
        <circle cx="290" cy="40" r="95" fill="none" stroke="rgba(255,255,255,0.12)" stroke-width="1"/>
        <circle cx="290" cy="40" r="62" fill="none" stroke="rgba(255,255,255,0.18)" stroke-width="1"/>
        <path d="M60 190 V105 A65 65 0 0 1 190 105 V190" fill="rgba(255,255,255,0.08)" stroke="rgba(255,255,255,0.45)" stroke-width="1.5"/>
        <path d="M92 190 V112 A33 33 0 0 1 158 112 V190" fill="none" stroke="rgba(255,255,255,0.28)" stroke-width="1.2"/>
        <rect x="220" y="92" width="108" height="72" rx="6" fill="rgba(255,255,255,0.07)" stroke="rgba(255,255,255,0.25)"/>
        <line x1="236" y1="116" x2="310" y2="116" stroke="rgba(255,255,255,0.65)" stroke-width="2"/>
        <line x1="236" y1="132" x2="290" y2="132" stroke="rgba(255,255,255,0.35)" stroke-width="2"/>
        <line x1="236" y1="148" x2="275" y2="148" stroke="rgba(255,255,255,0.25)" stroke-width="2"/>
      </svg>`,
    grid: `
      <svg viewBox="0 0 360 200" class="w-full h-full" aria-hidden="true">
        <rect width="360" height="200" fill="#0d1220"/>
        <rect x="34" y="28" width="182" height="144" rx="8" fill="#162133" stroke="rgba(255,255,255,0.18)"/>
        <rect x="48" y="44" width="60" height="10" rx="2" fill="rgba(255,255,255,0.6)"/>
        <rect x="48" y="64" width="154" height="44" rx="4" fill="rgba(25,73,101,0.55)" stroke="rgba(255,255,255,0.18)"/>
        <rect x="48" y="118" width="72" height="38" rx="4" fill="rgba(255,255,255,0.08)"/>
        <rect x="130" y="118" width="72" height="38" rx="4" fill="rgba(255,255,255,0.08)"/>
        <rect x="234" y="48" width="92" height="104" rx="8" fill="#194965" stroke="rgba(255,255,255,0.32)"/>
        <circle cx="280" cy="84" r="14" fill="rgba(255,255,255,0.2)" stroke="#ffffff" stroke-width="1.5"/>
        <line x1="252" y1="116" x2="308" y2="116" stroke="#ffffff" stroke-width="2"/>
        <line x1="258" y1="130" x2="302" y2="130" stroke="rgba(255,255,255,0.5)" stroke-width="2"/>
      </svg>`,
    rings: `
      <svg viewBox="0 0 360 200" class="w-full h-full" aria-hidden="true">
        <rect width="360" height="200" fill="#194965"/>
        <circle cx="180" cy="100" r="82" fill="none" stroke="rgba(255,255,255,0.16)" stroke-width="1"/>
        <circle cx="180" cy="100" r="56" fill="none" stroke="rgba(255,255,255,0.28)" stroke-width="1.2"/>
        <circle cx="180" cy="100" r="30" fill="rgba(255,255,255,0.1)" stroke="#ffffff" stroke-width="1.5"/>
        <circle cx="236" cy="100" r="4.5" fill="#ffffff"/>
        <circle cx="142" cy="58" r="4" fill="#eef2f4"/>
        <circle cx="152" cy="148" r="3.5" fill="#eef2f4" opacity="0.8"/>
      </svg>`,
  };
  return motifs[study.motif] || motifs.pulse;
}

export function renderMarquee() {
  const track = document.getElementById('marquee-track');
  if (!track) return;
  const items = [...MARQUEE_PHRASES, ...MARQUEE_PHRASES];
  track.innerHTML = items
    .map(
      (phrase) => `
      <span class="inline-flex items-center gap-6 px-6 text-xs md:text-sm font-semibold uppercase tracking-[0.22em] text-slate-ink">
        <span>${phrase}</span>
        <span class="w-1.5 h-1.5 rounded-full bg-scalar inline-block" aria-hidden="true"></span>
      </span>`
    )
    .join('');
}

export function renderWhyPillars() {
  const container = document.getElementById('why-pillars');
  if (!container) return;
  container.innerHTML = WHY_PILLARS.map(
    (item, idx) => `
    <article
      class="scalar-card corner-ticks rounded-2xl border border-ink/10 bg-paper p-7 md:p-8 flex flex-col justify-between"
      data-reveal
      style="transition-delay: ${idx * 90}ms"
    >
      <span class="tick top-3 left-3 border-t border-l"></span>
      <span class="tick top-3 right-3 border-t border-r"></span>
      <span class="tick bottom-3 left-3 border-b border-l"></span>
      <span class="tick bottom-3 right-3 border-b border-r"></span>
      <div>
        <div class="flex items-center justify-between mb-6">
          <span class="text-xs font-semibold tracking-[0.22em] uppercase text-scalar bg-scalar-tint px-3 py-1 rounded-full">${item.number}</span>
          <span class="w-8 h-[1px] bg-ink/15" aria-hidden="true"></span>
        </div>
        <h3 class="font-display text-2xl font-semibold text-ink mb-3">${item.title}</h3>
        <p class="text-slate-ink leading-relaxed text-[15px]">${item.description}</p>
      </div>
    </article>`
  ).join('');
}

export function renderServices(filter = 'all') {
  const grid = document.getElementById('services-grid');
  if (!grid) return;

  const filtered =
    filter === 'all'
      ? CORE_SERVICES
      : CORE_SERVICES.filter((s) =>
          filter === 'technology'
            ? s.category === 'Technology'
            : s.category === 'Digital Marketing'
        );

  grid.innerHTML = filtered
    .map(
      (service, idx) => `
    <article
      class="scalar-card corner-ticks group rounded-2xl border border-ink/10 bg-paper p-7 flex flex-col justify-between"
      data-reveal
      style="transition-delay: ${idx * 65}ms"
    >
      <span class="tick top-3 left-3 border-t border-l"></span>
      <span class="tick top-3 right-3 border-t border-r"></span>
      <span class="tick bottom-3 left-3 border-b border-l"></span>
      <span class="tick bottom-3 right-3 border-b border-r"></span>
      <div>
        <div class="flex items-center justify-between mb-6">
          <div class="w-12 h-12 rounded-xl bg-scalar-tint text-scalar flex items-center justify-center group-hover:bg-scalar group-hover:text-white transition-colors duration-300">
            ${SERVICE_ICONS[service.icon] || SERVICE_ICONS.globe}
          </div>
          <span class="text-[11px] font-semibold uppercase tracking-[0.18em] text-slate-ink">${service.number} / ${service.category}</span>
        </div>
        <h3 class="font-display text-xl md:text-2xl font-semibold text-ink mb-3 group-hover:text-scalar transition-colors">${service.title}</h3>
        <p class="text-slate-ink text-sm md:text-[15px] leading-relaxed mb-6">${service.description}</p>
      </div>
      <div class="pt-4 border-t border-ink/8 flex items-center justify-between">
        <a href="#contact" data-select-service="${service.title}" class="inline-flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.16em] text-scalar hover:text-scalar-deep transition-colors">
          <span>Discuss this service</span>
          <svg class="w-3.5 h-3.5 transition-transform duration-300 group-hover:translate-x-1" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 8h10M9 4l4 4-4 4"/></svg>
        </a>
        <a href="${service.url}" target="_blank" rel="noopener noreferrer" aria-label="View ${service.title} on scalartechmedia.com" class="text-xs text-slate-light hover:text-scalar transition-colors">
          Details ↗
        </a>
      </div>
    </article>`
    )
    .join('');

  // Re-reveal newly rendered cards right away when switching tabs
  grid.querySelectorAll('[data-reveal]').forEach((el) => {
    requestAnimationFrame(() => el.classList.add('is-revealed'));
  });
}

export function renderFullDirectory() {
  const dir = document.getElementById('all-services-directory');
  if (!dir) return;
  dir.innerHTML = ALL_19_SERVICES.map(
    (s) => `
    <div class="rounded-xl border border-ink/10 bg-paper-panel p-4 flex flex-col justify-between gap-2 hover:border-scalar/35 transition-colors">
      <div class="flex items-center justify-between">
        <span class="text-[11px] font-semibold uppercase tracking-[0.16em] text-scalar">${s.number} · ${s.category}</span>
      </div>
      <h4 class="font-semibold text-ink text-sm">${s.title}</h4>
      <p class="text-xs text-slate-ink leading-relaxed">${s.description}</p>
    </div>`
  ).join('');
}

export function renderCaseStudies() {
  const grid = document.getElementById('case-studies-grid');
  if (!grid) return;
  grid.innerHTML = CASE_STUDIES.map(
    (study, idx) => `
    <article
      class="scalar-card group rounded-2xl border border-ink/10 bg-paper overflow-hidden flex flex-col justify-between"
      data-reveal
      style="transition-delay: ${idx * 85}ms"
    >
      <div>
        <div class="relative aspect-[16/9] overflow-hidden bg-void">
          <div class="w-full h-full transition-transform duration-700 ease-out group-hover:scale-105">
            ${getCaseStudyArtwork(study)}
          </div>
          <div class="absolute inset-0 bg-gradient-to-t from-void/80 via-void/10 to-transparent pointer-events-none"></div>
          <div class="absolute top-4 left-4">
            <span class="inline-flex items-center px-3 py-1 rounded-full text-[11px] font-semibold uppercase tracking-[0.16em] bg-white/95 text-ink">
              ${study.category}
            </span>
          </div>
          <div class="absolute bottom-4 left-4 right-4 flex items-end justify-between gap-3">
            <div>
              <p class="text-[11px] uppercase tracking-[0.18em] text-white/75">${study.location}</p>
              <h3 class="font-display text-2xl font-semibold text-white">${study.name}</h3>
            </div>
          </div>
        </div>
        <div class="p-7">
          <p class="text-xs font-semibold uppercase tracking-[0.18em] text-scalar mb-2">${study.outcome}</p>
          <p class="text-slate-ink text-[15px] leading-relaxed">${study.summary}</p>
        </div>
      </div>
      <div class="px-7 pb-7 pt-4 border-t border-ink/8 flex items-center justify-between">
        <button
          type="button"
          data-case-id="${study.id}"
          class="inline-flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.16em] text-ink hover:text-scalar transition-colors cursor-pointer"
        >
          <span>Inspect Case Study</span>
          <svg class="w-3.5 h-3.5 transition-transform duration-300 group-hover:translate-x-1" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 8h10M9 4l4 4-4 4"/></svg>
        </button>
        <a href="${study.url}" target="_blank" rel="noopener noreferrer" class="text-xs text-slate-light hover:text-scalar transition-colors">
          Official Page ↗
        </a>
      </div>
    </article>`
  ).join('');
}

export function renderProcessSteps() {
  const list = document.getElementById('process-steps');
  if (!list) return;
  list.innerHTML = PROCESS_STEPS.map((item, idx) => {
    const isEven = idx % 2 === 1;
    return `
    <div class="relative grid md:grid-cols-2 gap-6 md:gap-14 items-center pl-10 md:pl-0" data-process-item>
      <div class="process-node absolute left-2 md:left-1/2 top-7 md:top-1/2 -translate-x-1/2 md:-translate-y-1/2 w-4 h-4 rounded-full bg-paper border-2 border-scalar z-10 transition-colors duration-300"></div>
      <div class="${isEven ? 'md:col-start-2' : 'md:col-start-1 md:text-right'}" data-reveal="${isEven ? 'right' : 'left'}">
        <div class="scalar-card rounded-2xl border border-ink/10 bg-paper p-7 md:p-8 text-left">
          <div class="flex items-center justify-between gap-4 mb-4">
            <span class="text-xs font-semibold uppercase tracking-[0.2em] text-scalar bg-scalar-tint px-3 py-1 rounded-full">Step ${item.step}</span>
            <span class="text-[11px] uppercase tracking-[0.16em] text-slate-light">${item.tag}</span>
          </div>
          <h3 class="font-display text-2xl md:text-3xl font-semibold text-ink mb-3">${item.title}</h3>
          <p class="text-slate-ink text-[15px] leading-relaxed">${item.description}</p>
        </div>
      </div>
    </div>`;
  }).join('');
}

export function renderClientele(query = '') {
  const grid = document.getElementById('clientele-grid');
  const empty = document.getElementById('clientele-empty');
  if (!grid || !empty) return;

  const q = query.trim().toLowerCase();
  const matches = CLIENTELE.filter((name) => name.toLowerCase().includes(q));

  if (matches.length === 0) {
    grid.innerHTML = '';
    empty.classList.remove('hidden');
    return;
  }

  empty.classList.add('hidden');
  grid.innerHTML = matches
    .map(
      (name, idx) => `
    <div
      class="scalar-card rounded-xl border border-ink/10 bg-paper px-5 py-6 flex flex-col items-center justify-center text-center min-h-[104px]"
      data-reveal
      style="transition-delay: ${Math.min(idx * 35, 280)}ms"
    >
      <span class="font-display text-lg md:text-xl font-medium text-ink tracking-tight">${name}</span>
      <span class="mt-1.5 text-[10px] uppercase tracking-[0.22em] text-slate-light">Verified Client</span>
    </div>`
    )
    .join('');

  if (q) {
    grid.querySelectorAll('[data-reveal]').forEach((el) => el.classList.add('is-revealed'));
  }
}

export function renderTestimonials() {
  const track = document.getElementById('testimonials-grid');
  if (!track) return;
  track.innerHTML = TESTIMONIALS.map(
    (t, idx) => `
    <blockquote
      class="scalar-card rounded-2xl border border-ink/10 bg-paper p-7 md:p-8 flex flex-col justify-between"
      data-reveal
      style="transition-delay: ${idx * 75}ms"
    >
      <div>
        <div class="flex items-center gap-1 text-scalar mb-5" aria-label="5 out of 5 stars">
          ${'★★★★★'}
        </div>
        <p class="font-display text-lg md:text-xl text-ink leading-relaxed mb-6">“${t.quote}”</p>
      </div>
      <footer class="pt-4 border-t border-ink/8">
        <div class="font-semibold text-ink text-sm">${t.author}</div>
        <div class="text-xs text-slate-ink mt-0.5">${t.role}</div>
      </footer>
    </blockquote>`
  ).join('');
}

export function renderBlogPosts() {
  const grid = document.getElementById('blog-grid');
  if (!grid) return;
  grid.innerHTML = BLOG_POSTS.map(
    (post, idx) => `
    <article
      class="scalar-card group rounded-2xl border border-ink/10 bg-paper p-7 flex flex-col justify-between"
      data-reveal
      style="transition-delay: ${idx * 85}ms"
    >
      <div>
        <div class="flex items-center justify-between gap-2 text-xs text-slate-ink mb-5">
          <span class="px-2.5 py-1 rounded-full bg-scalar-tint text-scalar font-semibold uppercase tracking-[0.14em] text-[10px]">${post.category}</span>
          <span>${post.date} · ${post.readTime}</span>
        </div>
        <h3 class="font-display text-xl md:text-2xl font-semibold text-ink leading-snug mb-3 group-hover:text-scalar transition-colors">
          <a href="${post.url}" target="_blank" rel="noopener noreferrer" class="focus:outline-none">
            ${post.title}
          </a>
        </h3>
        <p class="text-slate-ink text-sm md:text-[15px] leading-relaxed mb-6">${post.excerpt}</p>
      </div>
      <div class="pt-4 border-t border-ink/8">
        <a
          href="${post.url}"
          target="_blank"
          rel="noopener noreferrer"
          class="inline-flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.16em] text-scalar hover:text-scalar-deep transition-colors"
        >
          <span>Read article</span>
          <svg class="w-3.5 h-3.5 transition-transform duration-300 group-hover:translate-x-1" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 8h10M9 4l4 4-4 4"/></svg>
        </a>
      </div>
    </article>`
  ).join('');
}

export function populateContactServices() {
  const select = document.getElementById('contact-service');
  if (!select) return;
  select.innerHTML = FORM_SERVICE_OPTIONS.map(
    (opt) => `<option value="${opt}">${opt}</option>`
  ).join('');
}

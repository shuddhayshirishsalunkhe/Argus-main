/**
 * Sticky adaptive navbar, active section tracking, and responsive mobile drawer.
 */
export function initNavigation() {
  const header = document.getElementById('site-header');
  const menuBtn = document.getElementById('mobile-menu-btn');
  const closeBtn = document.getElementById('mobile-menu-close');
  const drawer = document.getElementById('mobile-drawer');
  const navLinks = document.querySelectorAll('.nav-link[data-section]');
  const mobileLinks = drawer ? drawer.querySelectorAll('a') : [];

  // 1. Sticky glassmorphic state on scroll
  function updateHeaderScroll() {
    if (!header) return;
    header.classList.toggle('is-scrolled', window.scrollY > 24);
  }
  window.addEventListener('scroll', updateHeaderScroll, { passive: true });
  updateHeaderScroll();

  // 2. Mobile menu drawer open/close
  function setDrawerOpen(open) {
    if (!drawer || !menuBtn) return;
    drawer.classList.toggle('is-open', open);
    drawer.setAttribute('aria-hidden', String(!open));
    menuBtn.setAttribute('aria-expanded', String(open));
    document.body.classList.toggle('overflow-hidden', open);
  }

  menuBtn?.addEventListener('click', () => {
    const isOpen = drawer?.classList.contains('is-open');
    setDrawerOpen(!isOpen);
  });

  closeBtn?.addEventListener('click', () => setDrawerOpen(false));

  mobileLinks.forEach((link) => {
    link.addEventListener('click', () => setDrawerOpen(false));
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && drawer?.classList.contains('is-open')) {
      setDrawerOpen(false);
      menuBtn?.focus();
    }
  });

  // 3. Active navigation indicator synced with scroll position
  const sections = document.querySelectorAll('section[id]');
  if ('IntersectionObserver' in window && sections.length) {
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          const id = entry.target.getAttribute('id');
          navLinks.forEach((link) => {
            const match = link.getAttribute('data-section') === id;
            link.classList.toggle('is-active', match);
          });
        });
      },
      {
        rootMargin: '-38% 0px -52% 0px',
        threshold: 0,
      }
    );

    sections.forEach((section) => observer.observe(section));
  }
}

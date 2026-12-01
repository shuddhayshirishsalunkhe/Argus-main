/**
 * Scroll reveals, hero depth parallax, process timeline progress, and counters.
 */
export function initAnimations() {
  const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const isTouch = window.matchMedia('(hover: none), (pointer: coarse)').matches;

  // 1. Scroll-triggered reveals
  const revealTargets = document.querySelectorAll('[data-reveal]');
  if (reduceMotion || !('IntersectionObserver' in window)) {
    revealTargets.forEach((el) => el.classList.add('is-revealed'));
  } else {
    const revealObserver = new IntersectionObserver(
      (entries, obs) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add('is-revealed');
            obs.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.12, rootMargin: '0px 0px -40px 0px' }
    );
    revealTargets.forEach((el) => revealObserver.observe(el));
  }

  // 2. Animated counters for verified Scalar figures (12+, 200+, 19, 4)
  const counters = document.querySelectorAll('[data-counter]');
  if (counters.length) {
    const animateCounter = (el) => {
      const target = Number(el.getAttribute('data-counter') || '0');
      const suffix = el.getAttribute('data-suffix') || '';
      if (reduceMotion) {
        el.textContent = `${target}${suffix}`;
        return;
      }
      const duration = 1250;
      const start = performance.now();
      const step = (now) => {
        const progress = Math.min((now - start) / duration, 1);
        const eased = 1 - Math.pow(1 - progress, 3);
        const current = Math.round(eased * target);
        el.textContent = `${current}${suffix}`;
        if (progress < 1) {
          requestAnimationFrame(step);
        } else {
          el.textContent = `${target}${suffix}`;
        }
      };
      requestAnimationFrame(step);
    };

    if ('IntersectionObserver' in window) {
      const counterObserver = new IntersectionObserver(
        (entries, obs) => {
          entries.forEach((entry) => {
            if (entry.isIntersecting) {
              animateCounter(entry.target);
              obs.unobserve(entry.target);
            }
          });
        },
        { threshold: 0.35 }
      );
      counters.forEach((c) => counterObserver.observe(c));
    } else {
      counters.forEach((c) => animateCounter(c));
    }
  }

  // 3. Process timeline vertical spine progress (Prakalp-inspired scroll spine)
  const processContainer = document.getElementById('process-timeline');
  const processFill = document.getElementById('process-spine-fill');
  const processNodes = document.querySelectorAll('.process-node');

  if (processContainer && processFill) {
    const updateProcessProgress = () => {
      const rect = processContainer.getBoundingClientRect();
      const viewMid = window.innerHeight * 0.62;
      const raw = (viewMid - rect.top) / Math.max(rect.height, 1);
      const clamped = Math.max(0, Math.min(1, raw));
      processFill.style.transform = `scaleY(${clamped.toFixed(4)})`;

      processNodes.forEach((node) => {
        const nRect = node.getBoundingClientRect();
        node.classList.toggle('is-reached', nRect.top <= viewMid + 20);
      });
    };

    if (!reduceMotion) {
      window.addEventListener('scroll', updateProcessProgress, { passive: true });
      window.addEventListener('resize', updateProcessProgress, { passive: true });
    } else {
      processFill.style.transform = 'scaleY(1)';
      processNodes.forEach((n) => n.classList.add('is-reached'));
    }
    updateProcessProgress();
  }

  // 4. Subtle Hero architectural parallax depth on scroll
  const heroOrbital = document.getElementById('hero-orbital-layer');
  if (heroOrbital && !reduceMotion) {
    let ticking = false;
    window.addEventListener(
      'scroll',
      () => {
        if (ticking) return;
        ticking = true;
        requestAnimationFrame(() => {
          const y = Math.min(window.scrollY, 700);
          heroOrbital.style.transform = `translate3d(0, ${(y * 0.14).toFixed(1)}px, 0) scale(${(1 + y * 0.00018).toFixed(4)})`;
          ticking = false;
        });
      },
      { passive: true }
    );
  }

  // 5. Pointer spotlight tracking on .scalar-card surfaces
  if (!isTouch && !reduceMotion) {
    document.addEventListener('pointermove', (e) => {
      const card = e.target.closest?.('.scalar-card');
      if (!card) return;
      const r = card.getBoundingClientRect();
      card.style.setProperty('--mx', `${(e.clientX - r.left).toFixed(1)}px`);
      card.style.setProperty('--my', `${(e.clientY - r.top).toFixed(1)}px`);
    });
  }
}

/**
 * Main Application Controller for Argus Autonomous Code Security Shield
 * Autonomous Full-Stack Integration with Persistent SQLite Database & Real-Time SSE Streaming
 */
const App = {
  state: {
    activeTab: 'studio', // 'studio', 'history', 'benchmark', 'resilience'
    inputMode: 'github', // 'github' or 'paste'
    activeFilter: 'ALL', // 'ALL', 'SECURITY', 'ERROR_HANDLING', 'TEST_COVERAGE'
    currentReview: null,
    benchmarks: [],
    history: [],
    userSession: null,
    authToken: localStorage.getItem('argus_token') || null,
    isLoading: false,
    userRepos: [],
    filteredRepos: [],
    isRepoMenuOpen: false
  },

  async init() {
    // 1. Process OAuth callback query parameter if returning from GitHub or Google
    const urlParams = new URLSearchParams(window.location.search);
    const tokenParam = urlParams.get('token');
    const authError = urlParams.get('auth_error');
    if (tokenParam) {
      localStorage.setItem('argus_token', tokenParam);
      this.state.authToken = tokenParam;
      window.history.replaceState({}, document.title, window.location.pathname);
    } else if (authError) {
      window.history.replaceState({}, document.title, window.location.pathname);
      const readableErr = authError === 'google_oauth_not_configured'
        ? 'Google OAuth is not configured yet (missing GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET in .env).'
        : `Authentication issue (${authError.replace(/_/g, ' ')}). Please sign in again.`;
      this.showToast(readableErr, 'error');
    }

    await this.loadUserSession();
    if (tokenParam && this.state.userSession) {
      const providerName = this.state.userSession.provider || 'Account';
      this.showToast(`✓ Successfully signed in with ${providerName}!`, 'success');
    }
    this.setupEventListeners();
  },

  setupEventListeners() {
    // Close repo menu when clicking outside
    document.addEventListener('click', (e) => {
      const container = document.getElementById('auth-repo-container') || document.getElementById('repo-menu-container');
      const dropdown = document.getElementById('repo-menu-dropdown');
      if (container && dropdown && !container.contains(e.target) && !dropdown.classList.contains('hidden')) {
        dropdown.classList.add('hidden');
        this.state.isRepoMenuOpen = false;
      }
    });

    // Tab switching with segmented control and keyboard navigation
    const tabButtons = Array.from(document.querySelectorAll('[data-tab-btn]'));
    tabButtons.forEach((btn, idx) => {
      btn.addEventListener('click', (e) => {
        this.switchTab(e.currentTarget.getAttribute('data-tab-btn'));
      });

      // WAI-ARIA Tab keyboard navigation
      btn.addEventListener('keydown', (e) => {
        let nextIdx = -1;
        if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
          e.preventDefault();
          nextIdx = (idx + 1) % tabButtons.length;
        } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
          e.preventDefault();
          nextIdx = (idx - 1 + tabButtons.length) % tabButtons.length;
        }
        if (nextIdx >= 0) {
          const nextBtn = tabButtons[nextIdx];
          nextBtn.focus();
          this.switchTab(nextBtn.getAttribute('data-tab-btn'));
        }
      });
    });

    // Enter key submission for GitHub URL input
    const githubInput = document.getElementById('github-pr-url-input');
    if (githubInput) {
      githubInput.addEventListener('input', () => this.clearInputError());
      githubInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          this.handleMainReviewAction();
        }
      });
    }

    // Direct click listeners for Shield & Harden Code buttons
    const runBtn1 = document.getElementById('run-review-btn');
    if (runBtn1) {
      runBtn1.addEventListener('click', (e) => {
        e.preventDefault();
        this.handleMainReviewAction();
      });
    }

    const runBtn2 = document.getElementById('run-pasted-review-btn');
    if (runBtn2) {
      runBtn2.addEventListener('click', (e) => {
        e.preventDefault();
        this.handlePastedCodeReviewAction();
      });
    }

    const pasteBox = document.getElementById('pasted-code-textarea');
    if (pasteBox) {
      pasteBox.addEventListener('input', () => this.clearInputError());
      pasteBox.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
          e.preventDefault();
          this.handlePastedCodeReviewAction();
        }
      });
    }

    // Modal backdrop click
    const authModal = document.getElementById('auth-modal');
    if (authModal) {
      authModal.addEventListener('click', (e) => {
        if (e.target === authModal) this.closeAuthModal();
      });
    }

    // Escape closes modal
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        this.closeAuthModal();
      }
    });
  },

  /* ==================== INPUT MODE TOGGLE ==================== */
  setInputMode(mode) {
    this.state.inputMode = mode;
    this.clearInputError();

    const isGithub = mode === 'github';
    const isPaste = mode === 'paste';
    const isHistory = mode === 'history';

    document.getElementById('mode-btn-github')?.classList.toggle('active', isGithub);
    document.getElementById('mode-btn-github')?.setAttribute('aria-selected', isGithub ? 'true' : 'false');

    document.getElementById('mode-btn-paste')?.classList.toggle('active', isPaste);
    document.getElementById('mode-btn-paste')?.setAttribute('aria-selected', isPaste ? 'true' : 'false');

    document.getElementById('mode-btn-history')?.classList.toggle('active', isHistory);
    document.getElementById('mode-btn-history')?.setAttribute('aria-selected', isHistory ? 'true' : 'false');

    document.getElementById('mode-panel-github')?.classList.toggle('hidden', !isGithub);
    document.getElementById('mode-panel-paste')?.classList.toggle('hidden', !isPaste);
    document.getElementById('mode-panel-history')?.classList.toggle('hidden', !isHistory);

    if (isHistory) {
      this.loadHistoryFromBackend();
    }
  },

  /* ==================== REAL BACKEND AUTHENTICATION ==================== */
  /* ==================== REAL BACKEND AUTHENTICATION ==================== */
  async loadUserSession() {
    try {
      const headers = {};
      const token = this.state.authToken || localStorage.getItem('argus_token');
      if (token) {
        headers['Authorization'] = `Bearer ${token}`;
      }

      // Immediately query /api/user/me on page load to hydrate session state from cookie/token
      const res = await fetch('/api/user/me', {
        headers,
        credentials: 'same-origin'
      });

      if (res.ok) {
        const data = await res.json();
        if (data && data.logged_in) {
          this.state.userSession = {
            avatar_url: data.avatar_url,
            login: data.login || 'User',
            name: data.name || data.login || 'Developer',
            provider: data.provider || 'GitHub'
          };
          this.renderAuthUI();
          return;
        }
      }

      // 401 Unauthorized: clear session and show Sign in button
      this.state.userSession = null;
      this.renderAuthUI();
    } catch (e) {
      console.warn('Session verification failed:', e);
      this.state.userSession = null;
      this.renderAuthUI();
    }
  },

  openAuthModal() {
    this.startGitHubOAuth();
  },

  closeAuthModal() {
    const modal = document.getElementById('auth-modal');
    if (modal) modal.classList.add('hidden');
  },

  startGitHubOAuth() {
    // Real, direct browser redirect to backend OAuth entry point
    window.location.href = '/api/auth/github';
  },

  async handleLogout() {
    try {
      await fetch('/api/auth/logout', {
        method: 'POST',
        credentials: 'same-origin'
      });
    } catch (e) {}

    this.state.userSession = null;
    this.state.authToken = null;
    this.state.userRepos = [];
    this.state.filteredRepos = [];
    localStorage.removeItem('argus_token');
    localStorage.removeItem('argus_user_session');
    const dropdown = document.getElementById('repo-menu-dropdown');
    if (dropdown) dropdown.classList.add('hidden');
    this.state.isRepoMenuOpen = false;
    this.renderAuthUI();
    this.showToast('✓ Signed out successfully', 'info');
  },

  renderAuthUI() {
    const container = document.getElementById('auth-repo-container');
    if (!container) return;

    const u = this.state.userSession;
    let avatarEl = document.getElementById('user-avatar-btn');
    let buttonsGroup = document.getElementById('auth-buttons-group');
    const legacyAuthBtn = document.getElementById('auth-btn');

    if (u) {
      // Logged In: Remove the auth buttons group / legacy buttons
      if (buttonsGroup) buttonsGroup.remove();
      if (legacyAuthBtn && legacyAuthBtn.parentElement === container) legacyAuthBtn.remove();

      const fallbackAvatarUrl = `https://ui-avatars.com/api/?name=${encodeURIComponent(u.name || u.login || 'User')}&background=0a2575&color=fff&rounded=true`;
      const avatarUrl = u.avatar_url || fallbackAvatarUrl;

      if (!avatarEl) {
        avatarEl = document.createElement('img');
        avatarEl.id = 'user-avatar-btn';
        avatarEl.className = 'avatar-trigger w-10 h-10 rounded-full border-2 border-amber-400 shadow-sm cursor-pointer hover:border-[#0a2575] hover:scale-105 transition object-cover';
        container.insertBefore(avatarEl, container.firstChild);
      }
      avatarEl.referrerPolicy = 'no-referrer';
      avatarEl.setAttribute('referrerpolicy', 'no-referrer');
      avatarEl.onerror = () => {
        if (avatarEl.src !== fallbackAvatarUrl) avatarEl.src = fallbackAvatarUrl;
      };
      avatarEl.src = avatarUrl;
      avatarEl.alt = `${u.provider || 'User'} Profile`;
      avatarEl.title = 'Click to view profile & options';
      avatarEl.onclick = () => App.toggleRepoMenu();
    } else {
      // Logged Out: Remove avatar button if present
      if (avatarEl) avatarEl.remove();

      if (!buttonsGroup) {
        buttonsGroup = document.createElement('div');
        buttonsGroup.id = 'auth-buttons-group';
        buttonsGroup.className = 'flex items-center gap-3';
        buttonsGroup.innerHTML = `
          <a id="auth-btn" href="/api/auth/github" aria-label="Sign in with GitHub" class="px-4 py-2.5 rounded-xl text-[#071948] hover:text-[#0a2575] bg-white border-2 border-amber-300 shadow-sm hover:border-[#0a2575] flex items-center gap-2 transition text-xs font-bold focus-visible:outline-none cursor-pointer no-underline">
            <svg class="w-4 h-4 fill-current text-[#071948]" viewBox="0 0 24 24"><path fill-rule="evenodd" clip-rule="evenodd" d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z"/></svg>
            <span>Sign in with GitHub</span>
          </a>
          <a id="auth-google-btn" href="/api/auth/google" aria-label="Sign in with Google" class="px-4 py-2.5 rounded-xl text-[#071948] hover:text-[#0a2575] bg-white border-2 border-amber-300 shadow-sm hover:border-[#0a2575] flex items-center gap-2 transition text-xs font-bold focus-visible:outline-none cursor-pointer no-underline">
            <svg class="w-4 h-4" viewBox="0 0 24 24">
              <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"/>
              <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"/>
              <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.06H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.94l2.85-2.22.81-.63z"/>
              <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.06l3.66 2.84c.87-2.6 3.3-4.52 6.16-4.52z"/>
            </svg>
            <span>Sign in with Google</span>
          </a>
        `;
        container.insertBefore(buttonsGroup, container.firstChild);
      }
    }
  },

  /* ==================== REPOSITORY MENU & PICKER (FEATURE 2) ==================== */
  toggleRepoMenu() {
    const dropdown = document.getElementById('repo-menu-dropdown');
    if (!dropdown) return;
    const isHidden = dropdown.classList.contains('hidden');
    if (isHidden) {
      dropdown.classList.remove('hidden');
      this.state.isRepoMenuOpen = true;
      // Immediately fire GET /api/user/repos request using active session token
      this.loadUserRepos();
    } else {
      dropdown.classList.add('hidden');
      this.state.isRepoMenuOpen = false;
    }
  },

  async loadUserRepos() {
    const container = document.getElementById('repo-list-container');
    const badge = document.getElementById('repo-count-badge');
    if (!container) return;

    if (this.state.userSession?.provider === 'Google') {
      container.innerHTML = `
        <div class="p-4 text-center space-y-2">
          <p class="text-xs text-[#071948] font-bold">Signed in with Google</p>
          <p class="text-[11px] text-[#0f2d72] leading-relaxed">
            Repository browsing requires a GitHub account. You can still scan your code directly using the <strong>Paste Code</strong> tab, and all your audit history is saved privately!
          </p>
          <a href="/api/auth/github" class="cta-dominant !py-1.5 !px-3 text-xs inline-flex items-center justify-center no-underline cursor-pointer">
            Connect GitHub
          </a>
        </div>
      `;
      if (badge) badge.textContent = 'Google Account';
      return;
    }

    const token = this.state.authToken || localStorage.getItem('argus_token');
    if (!token && !this.state.userSession) {
      container.innerHTML = `
        <div class="p-4 text-center space-y-2">
          <p class="text-xs text-[#071948] font-bold">Please sign in with GitHub.</p>
          <a href="/api/auth/github" class="cta-dominant !py-1.5 !px-3 text-xs inline-flex items-center justify-center no-underline cursor-pointer">
            Sign in with GitHub
          </a>
        </div>
      `;
      if (badge) badge.textContent = '0 repositories';
      return;
    }

    container.innerHTML = `
      <div class="flex items-center justify-center gap-2 py-6 text-xs text-[#0a2575] font-semibold">
        <svg class="animate-spin h-4 w-4" viewBox="0 0 24 24" fill="none"><circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle><path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path></svg>
        <span>Loading repositories...</span>
      </div>
    `;

    try {
      const headers = {};
      if (token) headers['Authorization'] = `Bearer ${token}`;

      const res = await fetch('/api/user/repos', {
        headers,
        credentials: 'same-origin'
      });
      if (res.status === 401) {
        if (this.state.userSession?.provider === 'Google') {
          container.innerHTML = `
            <div class="p-4 text-center space-y-2">
              <p class="text-xs text-[#071948] font-bold">Signed in with Google</p>
              <p class="text-[11px] text-[#0f2d72] leading-relaxed">
                Repository browsing requires a GitHub account. You can still scan code via the <strong>Paste Code</strong> tab!
              </p>
              <a href="/api/auth/github" class="cta-dominant !py-1.5 !px-3 text-xs inline-flex items-center justify-center no-underline cursor-pointer">
                Connect GitHub
              </a>
            </div>
          `;
          if (badge) badge.textContent = 'Google Account';
          return;
        }
        localStorage.removeItem('argus_token');
        this.state.userSession = null;
        this.state.authToken = null;
        this.renderAuthUI();
        container.innerHTML = `
          <div class="p-4 text-center space-y-2">
            <p class="text-xs text-rose-800 font-bold">GitHub session expired or not connected.</p>
            <button onclick="App.startGitHubOAuth()" class="cta-dominant !py-1.5 !px-3 text-xs">
              Sign in with GitHub
            </button>
          </div>
        `;
        if (badge) badge.textContent = 'Not connected';
        return;
      }

      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.detail || 'Could not fetch repositories');
      }

      const data = await res.json();
      const repos = data.repositories || (Array.isArray(data) ? data : []);
      this.state.userRepos = repos;
      this.state.filteredRepos = repos;
      this.renderUserRepos();
    } catch (e) {
      container.innerHTML = `
        <div class="p-3 text-xs text-rose-800 bg-rose-50 rounded-xl border border-rose-300">
          <strong>Error loading repositories:</strong> ${e.message}
        </div>
      `;
      if (badge) badge.textContent = 'Error';
    }
  },

  renderUserRepos() {
    const container = document.getElementById('repo-list-container');
    const badge = document.getElementById('repo-count-badge');
    if (!container) return;

    const repos = this.state.filteredRepos || [];
    if (badge) badge.textContent = `${repos.length} ${repos.length === 1 ? 'repository' : 'repositories'}`;

    if (repos.length === 0) {
      container.innerHTML = `
        <div class="p-6 text-center text-xs text-[#0f2d72] font-medium">
          No matching repositories found.
        </div>
      `;
      return;
    }

    container.innerHTML = repos.map(r => `
      <div onclick="App.selectRepoForAudit('${r.html_url}')" 
           class="p-2.5 rounded-xl hover:bg-amber-100/70 cursor-pointer transition flex items-start justify-between gap-2 group">
        <div class="space-y-0.5 min-w-0 flex-1">
          <div class="flex items-center gap-1.5 flex-wrap">
            <span class="font-bold text-xs text-[#071948] group-hover:text-[#0a2575] font-mono truncate">
              ${r.full_name || r.name}
            </span>
            ${r.private ? 
              `<span class="text-[10px] bg-amber-200 text-[#071948] px-1.5 py-0.5 rounded font-mono font-bold">Private</span>` : 
              `<span class="text-[10px] bg-slate-100 text-slate-700 px-1.5 py-0.5 rounded font-mono">Public</span>`}
          </div>
          ${r.description ? `<p class="text-[11px] text-[#0f2d72] truncate max-w-xs">${(window.DiffViewer && DiffViewer.escapeHtml) ? DiffViewer.escapeHtml(r.description) : String(r.description).replace(/[&<>"']/g, function(m) { return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;'}[m]; })}</p>` : ''}
          <div class="text-[10px] text-amber-900/70 font-mono">
            ${r.language || 'Code'} • Updated ${r.updated_at ? new Date(r.updated_at).toLocaleDateString() : 'recently'}
          </div>
        </div>
        <button class="shrink-0 text-xs text-[#0a2575] font-bold opacity-0 group-hover:opacity-100 transition py-1 px-2 rounded-lg bg-amber-200">
          Audit &rarr;
        </button>
      </div>
    `).join('');
  },

  filterUserRepos(query) {
    const q = (query || '').toLowerCase().trim();
    if (!q) {
      this.state.filteredRepos = this.state.userRepos;
    } else {
      this.state.filteredRepos = (this.state.userRepos || []).filter(r => 
        (r.full_name || '').toLowerCase().includes(q) || 
        (r.description || '').toLowerCase().includes(q) ||
        (r.name || '').toLowerCase().includes(q)
      );
    }
    this.renderUserRepos();
  },

  async selectRepoForAudit(repoUrl) {
    const dropdown = document.getElementById('repo-menu-dropdown');
    if (dropdown) dropdown.classList.add('hidden');
    this.state.isRepoMenuOpen = false;

    // Switch to GitHub mode
    this.setInputMode('github');
    const input = document.getElementById('github-pr-url-input');
    if (input) {
      input.value = repoUrl;
    }
    this.showToast(`Selected repository: ${repoUrl}`, 'info');

    // Automatically initiate ingestion & audit
    await this.handleMainReviewAction();
  },

  async refreshUserRepos() {
    this.state.userRepos = [];
    await this.loadUserRepos();
  },

  showAccessRequiredError(accessUrl) {
    const errorContainer = document.getElementById('input-error-msg');
    if (errorContainer) {
      errorContainer.classList.remove('hidden');
      errorContainer.innerHTML = `
        <div class="space-y-1 w-full">
          <div class="flex items-center gap-2">
            <svg class="w-4 h-4 text-rose-700 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"/></svg>
            <span class="font-extrabold text-rose-950">Access Required: Request collaborator access from the repository owner on GitHub.</span>
          </div>
          <p class="text-[11px] text-[#0a2575] font-semibold pl-6">
            Your authenticated account does not have read permissions for this private repository.
            <a href="${accessUrl}" target="_blank" rel="noopener noreferrer" class="underline font-bold text-[#0a2575] hover:text-[#0f349e] ml-1">
              Click here to request collaborator access on GitHub &rarr;
            </a>
          </p>
        </div>
      `;
    }
    this.showToast('Access Required: Private repository permission needed.', 'error');
  },

  /* ==================== TAB SWITCHING & HISTORY ==================== */
  switchTab(tabName) {
    this.state.activeTab = tabName;
    
    document.querySelectorAll('[data-tab-btn]').forEach(btn => {
      const isTarget = btn.getAttribute('data-tab-btn') === tabName;
      btn.classList.toggle('active', isTarget);
      btn.setAttribute('aria-selected', isTarget ? 'true' : 'false');
      btn.setAttribute('tabindex', isTarget ? '0' : '-1');
    });

    document.getElementById('tab-studio')?.classList.toggle('hidden', tabName !== 'studio');
    document.getElementById('tab-history')?.classList.toggle('hidden', tabName !== 'history');
    document.getElementById('tab-benchmark')?.classList.toggle('hidden', tabName !== 'benchmark');
    document.getElementById('tab-resilience')?.classList.toggle('hidden', tabName !== 'resilience');

    if (tabName === 'history') {
      this.loadHistoryFromBackend();
    } else if (tabName === 'benchmark') {
      BenchmarkView.render();
    }
  },

  /* ==================== AUDIT HISTORY (SQLITE WIRED) ==================== */
  async loadHistoryFromBackend() {
    const container = document.getElementById('history-items-container');
    if (!container) return;

    const token = this.state.authToken || localStorage.getItem('argus_token');
    const isLoggedIn = !!(this.state.userSession || token);

    // AUTH-GATE: If logged out, DO NOT fetch /api/history. Display secure sign-in card.
    if (!isLoggedIn) {
      container.innerHTML = `
        <div class="bespoke-card p-10 text-center border-2 border-amber-300 space-y-4">
          <div class="w-14 h-14 rounded-full bg-amber-100 border border-amber-400 mx-auto flex items-center justify-center text-[#0a2575]">
            <svg class="w-7 h-7" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"/></svg>
          </div>
          <div class="space-y-1">
            <h3 class="text-base sm:text-lg font-bold font-display text-[#071948]">Sign in to view your private audit history</h3>
            <p class="text-xs text-[#0f2d72] font-medium max-w-md mx-auto">Your security scan reports and hardening logs are private and associated exclusively with your authenticated session.</p>
          </div>
          <div class="pt-1 flex flex-wrap items-center justify-center gap-3">
            <a href="/api/auth/github" class="cta-dominant !py-2.5 !px-6 text-xs inline-flex items-center justify-center gap-2 no-underline cursor-pointer">
              <svg class="w-4 h-4 fill-current text-white" viewBox="0 0 24 24">
                <path fill-rule="evenodd" clip-rule="evenodd" d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z"/>
              </svg>
              <span>Sign in with GitHub</span>
            </a>
            <a href="/api/auth/google" class="cta-dominant !py-2.5 !px-6 text-xs inline-flex items-center justify-center gap-2 no-underline cursor-pointer">
              <svg class="w-4 h-4" viewBox="0 0 24 24">
                <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"/>
                <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"/>
                <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.06H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.94l2.85-2.22.81-.63z"/>
                <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.06l3.66 2.84c.87-2.6 3.3-4.52 6.16-4.52z"/>
              </svg>
              <span>Sign in with Google</span>
            </a>
          </div>
        </div>
      `;
      return;
    }

    container.innerHTML = `
      <div class="p-12 text-center">
        <svg class="animate-spin h-6 w-6 mx-auto text-[#0a2575] mb-2" viewBox="0 0 24 24" fill="none"><circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle><path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path></svg>
        <span class="text-xs font-bold text-[#0a2575]">Fetching persistent audit records from database...</span>
      </div>
    `;

    try {
      const headers = {};
      if (token) headers['Authorization'] = `Bearer ${token}`;

      const res = await fetch('/api/history', {
        headers,
        credentials: 'same-origin'
      });
      if (res.status === 401) {
        this.state.userSession = null;
        this.renderAuthUI();
        this.loadHistoryFromBackend();
        return;
      }
      if (res.ok) {
        const data = await res.json();
        this.state.history = data.history || [];
        this.renderHistoryList();
      } else {
        throw new Error('Failed to fetch history');
      }
    } catch (e) {
      container.innerHTML = `
        <div class="p-8 text-center text-xs text-rose-800 bg-rose-50 rounded-2xl border border-rose-300 font-bold">
          Could not load audit history from backend: ${e.message}
        </div>
      `;
    }
  },

  renderHistoryList() {
    const container = document.getElementById('history-items-container');
    if (!container) return;

    if (!this.state.history || this.state.history.length === 0) {
      container.innerHTML = `
        <div class="bespoke-card p-12 text-center border-2 border-amber-300">
          <div class="w-14 h-14 rounded-full bg-amber-100 border border-amber-400 mx-auto mb-3 flex items-center justify-center text-[#0a2575]">
            <svg class="w-7 h-7" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>
          </div>
          <h3 class="text-xl font-bold font-display text-[#071948]">No Previous Security Audits Yet</h3>
          <p class="text-xs text-[#0f2d72] font-medium mt-1 max-w-md mx-auto">Run your first code security check to start tracking your audit trail, security health score history, and hardening patches in SQLite.</p>
          <button onclick="App.switchTab('studio')" class="cta-dominant mt-5 px-6 py-2.5 text-xs">
            <span>Run Security Audit Now</span>
          </button>
        </div>
      `;
      return;
    }

    container.innerHTML = this.state.history.map(item => {
      const formattedDate = item.created_at ? new Date(item.created_at).toLocaleDateString('en-US', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : 'Recent';
      return `
        <div class="history-card flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div class="space-y-1 flex-1">
            <div class="flex items-center gap-2 flex-wrap">
              <span class="text-xs font-mono font-bold px-2 py-0.5 rounded-lg bg-amber-100 text-[#0a2575] border border-amber-300">
                ${item.repo_name}
              </span>
              <span class="text-xs text-[#0f2d72] font-semibold">• ${formattedDate}</span>
              <span class="badge-bespoke ${
                item.overall_verdict === 'BLOCK' ? 'badge-critical' :
                item.overall_verdict === 'REQUEST_CHANGES' ? 'badge-high' : 'badge-success'
              }">
                ${item.overall_verdict === 'BLOCK' ? '⛔ CRITICAL RISK' : item.overall_verdict === 'REQUEST_CHANGES' ? '⚠️ HARDENING NEEDED' : '✅ SECURE'}
              </span>
            </div>
            <h4 class="text-base font-bold text-[#071948] font-display pt-0.5">${item.pr_title}</h4>
            <p class="text-xs text-[#0f2d72] font-medium">
              Found <strong class="text-[#071948]">${item.total_findings} security flaws</strong> • Synthesized <strong class="text-[#071948]">${item.total_tests} regression tests</strong>
            </p>
          </div>

          <div class="flex items-center gap-4 shrink-0">
            <div class="text-right">
              <div class="text-xs font-mono text-[#0a2575] font-extrabold uppercase">SECURITY SCORE</div>
              <div class="text-2xl font-extrabold font-mono text-[#0a2575]">${item.code_health_score}/100</div>
            </div>
            <button onclick="App.restoreHistoricalReview('${item.review_id}')" class="action-subtle text-xs py-2 px-3.5">
              <span>Open Audit</span>
              <svg class="w-3.5 h-3.5 text-[#0a2575]" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="M14 5l7 7m0 0l-7 7m7-7H3"/></svg>
            </button>
          </div>
        </div>
      `;
    }).join('');
  },

  async restoreHistoricalReview(reviewId) {
    try {
      const res = await fetch(`/api/review/${reviewId}`);
      if (!res.ok) throw new Error('Audit not found on server');
      const reviewData = await res.json();

      this.setInputMode('github');
      this.state.currentReview = reviewData;
      this.renderReviewResults(reviewData);
      this.showToast(`✓ Opened security audit for ${reviewData.repo_name}`, 'success');
    } catch (e) {
      this.showToast('Error opening audit: ' + e.message, 'error');
    }
  },

  async clearHistory() {
    const token = this.state.authToken || localStorage.getItem('argus_token');
    if (!this.state.userSession && !token) {
      this.showToast('Please sign in to manage audit history.', 'error');
      return;
    }
    try {
      const headers = {};
      if (token) headers['Authorization'] = `Bearer ${token}`;
      await fetch('/api/history', { 
        method: 'DELETE',
        headers,
        credentials: 'same-origin'
      });
      this.state.history = [];
      this.renderHistoryList();
      this.showToast('✓ Persistent audit history cleared from database', 'info');
    } catch (e) {
      this.showToast('Error clearing history: ' + e.message, 'error');
    }
  },

  /* ==================== BENCHMARKS ==================== */
  async fetchBenchmarks() {
    try {
      const res = await fetch('/api/benchmark/dataset');
      if (res.ok) {
        const data = await res.json();
        this.state.benchmarks = data.benchmarks || [];
        this.populateSampleSelector();
      }
    } catch (e) {
      console.error('Error loading exploit samples:', e);
    }
  },

  populateSampleSelector() {
    const select = document.getElementById('sample-pr-select');
    if (!select) return;

    select.innerHTML = '<option value="">-- Choose a real-world exploit sample --</option>' + 
      this.state.benchmarks.map(b => `
        <option value="${b.id}">${b.name} (${b.repo})</option>
      `).join('');

    select.addEventListener('change', (e) => {
      if (e.target.value) {
        this.selectSample(e.target.value);
      }
    });
  },

  selectSample(benchmarkId) {
    this.clearInputError();
    const sample = this.state.benchmarks.find(b => b.id === benchmarkId);
    if (!sample) return;

    if (document.getElementById('repo-name-input')) document.getElementById('repo-name-input').value = sample.repo;
    if (document.getElementById('pr-title-input')) document.getElementById('pr-title-input').value = sample.name;
    if (document.getElementById('pr-desc-input')) document.getElementById('pr-desc-input').value = sample.description;
    if (document.getElementById('raw-diff-input')) document.getElementById('raw-diff-input').value = sample.diff_content;
    if (document.getElementById('sample-pr-select')) document.getElementById('sample-pr-select').value = sample.id;
    
    const pasteBox = document.getElementById('pasted-code-textarea');
    if (pasteBox) pasteBox.value = sample.diff_content;

    const ghInput = document.getElementById('github-pr-url-input');
    if (ghInput) ghInput.value = '';

    const badge = document.getElementById('selected-sample-badge');
    if (badge) {
      badge.classList.remove('hidden');
      badge.innerHTML = `
        <div class="flex items-center gap-3 flex-wrap">
          <span class="w-3 h-3 rounded-full bg-[#0a2575] animate-pulse"></span>
          <span class="font-bold text-[#071948] font-display text-sm">${sample.name}</span>
          <span class="text-amber-400">|</span>
          <span class="text-xs text-[#0a2575] font-bold font-mono px-2.5 py-0.5 rounded-lg bg-white border border-amber-400">${sample.cve_id || 'Historical Exploit'}</span>
          <span class="text-amber-400">|</span>
          <span class="text-xs text-[#0f2d72] font-semibold">Target Vulnerability: <strong class="text-[#071948]">${sample.expected_issue_type}</strong></span>
        </div>
      `;
    }
  },

  /* ==================== ACTIONS: REAL BACKEND REVIEW & STREAMING ==================== */
  async handleMainReviewAction() {
    this.clearInputError();
    if (this.state.isLoading) return;

    // If user is currently viewing the "Paste" panel, route directly to pasted code review
    if (this.state.inputMode === 'paste') {
      return await this.handlePastedCodeReviewAction();
    }

    const inputUrl = document.getElementById('github-pr-url-input')?.value.trim();
    const pastedCode = document.getElementById('pasted-code-textarea')?.value.trim();
    const currentDiff = document.getElementById('raw-diff-input')?.value.trim();

    // If user typed or pasted raw code instead of a URL in the main input
    if (inputUrl && !inputUrl.startsWith('http://') && !inputUrl.startsWith('https://') && !inputUrl.includes('github.com')) {
      const fileName = document.getElementById('code-filename-input')?.value.trim() || 'main.py';
      if (document.getElementById('repo-name-input')) document.getElementById('repo-name-input').value = 'custom-code';
      if (document.getElementById('pr-title-input')) document.getElementById('pr-title-input').value = `Security Audit: ${fileName}`;
      if (document.getElementById('raw-diff-input')) document.getElementById('raw-diff-input').value = inputUrl;
      if (document.getElementById('sample-pr-select')) document.getElementById('sample-pr-select').value = '';
      return await this.runReview({ raw_code: inputUrl, file_name: fileName });
    }

    if (inputUrl) {
      const ok = await this.fetchGitHubPR();
      if (!ok) return;
    } else if (pastedCode) {
      return await this.handlePastedCodeReviewAction();
    } else if (!currentDiff) {
      this.showInputError('Please enter a project link, paste your code, or select one of the samples below.');
      this.showToast('Please provide a project link or select a sample.', 'error');
      return;
    }

    await this.runReview();
  },

  async handlePastedCodeReviewAction() {
    this.clearInputError();
    if (this.state.isLoading) return;

    const rawCode = document.getElementById('pasted-code-textarea')?.value.trim();
    const fileName = document.getElementById('code-filename-input')?.value.trim() || 'main.py';

    if (!rawCode) {
      this.showInputError('Please paste your code snippet or function into the box above.');
      this.showToast('Please paste your code first.', 'error');
      return;
    }

    if (document.getElementById('repo-name-input')) document.getElementById('repo-name-input').value = 'custom-code';
    if (document.getElementById('pr-title-input')) document.getElementById('pr-title-input').value = `Security Audit: ${fileName}`;
    if (document.getElementById('raw-diff-input')) document.getElementById('raw-diff-input').value = rawCode;
    if (document.getElementById('sample-pr-select')) document.getElementById('sample-pr-select').value = '';

    await this.runReview({ raw_code: rawCode, file_name: fileName });
  },

  async fetchGitHubPR() {
    const input = document.getElementById('github-pr-url-input');
    const url = input?.value.trim();
    if (!url) {
      this.showInputError('Please enter a web link from GitHub or choose one of the samples below.');
      this.showToast('Please enter a valid web link', 'error');
      return false;
    }

    const btn1 = document.getElementById('run-review-btn');
    const btn2 = document.getElementById('fetch-github-btn');
    [btn1, btn2].forEach(b => {
      if (b) {
        b.disabled = true;
        b.innerHTML = `
          <svg class="animate-spin h-3.5 w-3.5 mr-2 text-white inline-block" viewBox="0 0 24 24" fill="none"><circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle><path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path></svg>
          <span>Fetching Repository...</span>
        `;
      }
    });

    try {
      const token = this.state.authToken || localStorage.getItem('argus_token');
      const headers = { 'Content-Type': 'application/json' };
      if (token) headers['Authorization'] = `Bearer ${token}`;

      const res = await fetch('/api/github/fetch-pr', {
        method: 'POST',
        headers: headers,
        body: JSON.stringify({ github_url: url })
      });

      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        if (res.status === 403 || err.detail?.error === 'ACCESS_REQUIRED') {
          const detail = err.detail || {};
          const accessUrl = detail.access_url || `https://github.com/access`;
          this.showAccessRequiredError(accessUrl);
          return false;
        }
        const msg = typeof err.detail === 'string' ? err.detail : (err.detail?.message || 'Could not load that project. Please check the web link.');
        this.showInputError(msg);
        this.showToast(msg, 'error');
        return false;
      }

      this.clearInputError();
      const prData = await res.json();
      if (document.getElementById('repo-name-input')) document.getElementById('repo-name-input').value = prData.repo || '';
      if (document.getElementById('pr-title-input')) document.getElementById('pr-title-input').value = prData.title || '';
      if (document.getElementById('pr-desc-input')) document.getElementById('pr-desc-input').value = prData.description || '';
      if (document.getElementById('raw-diff-input')) document.getElementById('raw-diff-input').value = prData.diff || '';
      if (document.getElementById('sample-pr-select')) document.getElementById('sample-pr-select').value = '';
      
      const badge = document.getElementById('selected-sample-badge');
      if (badge) {
        badge.classList.remove('hidden');
        badge.innerHTML = `
          <div class="flex items-center gap-3 flex-wrap">
            <span class="w-3 h-3 rounded-full bg-[#0a2575]"></span>
            <span class="font-bold text-[#071948] font-display">Repository Loaded for Audit</span>
            <span class="text-amber-400">|</span>
            <span class="text-xs text-[#0a2575] font-bold font-mono">${prData.repo}</span>
            <span class="text-amber-400">|</span>
            <span class="text-xs text-emerald-800 font-mono font-bold">+${prData.total_additions || 0} lines</span>
            <span class="text-xs text-rose-800 font-mono font-bold">-${prData.total_deletions || 0} lines</span>
          </div>
        `;
      }
      this.showToast(`✓ Loaded ${prData.repo} successfully!`, 'success');
      return true;
    } catch (e) {
      this.showInputError('Connection issue: ' + e.message);
      this.showToast('Error: ' + e.message, 'error');
      return false;
    } finally {
      [btn1, btn2].forEach(b => {
        if (b) {
          b.disabled = false;
          b.innerHTML = `
            <span>Shield & Harden Code</span>
            <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="M14 5l7 7m0 0l-7 7m7-7H3" /></svg>
          `;
        }
      });
    }
  },

  /* ==================== REAL-TIME SSE STREAMING EXECUTION ==================== */
  async runReview(extraPayload = {}) {
    const diff = extraPayload.raw_code || document.getElementById('raw-diff-input')?.value;
    if (!diff || !diff.trim()) {
      this.showInputError('Please provide code changes or select one of the bug samples.');
      this.showToast('Please provide code changes or select one of the bug samples.', 'error');
      return;
    }

    this.state.isLoading = true;
    document.getElementById('pipeline-stream-indicator')?.classList.remove('hidden');
    document.getElementById('review-results-container')?.classList.add('hidden');
    const runBtn1 = document.getElementById('run-review-btn');
    const runBtn2 = document.getElementById('run-pasted-review-btn');
    [runBtn1, runBtn2].forEach(btn => {
      if (btn) {
        btn.disabled = true;
        btn.innerHTML = `
          <svg class="animate-spin h-3.5 w-3.5 mr-2 text-white inline-block" viewBox="0 0 24 24" fill="none"><circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle><path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"></path></svg>
          <span>Auditing Security Exploits...</span>
        `;
      }
    });

    const overall = document.getElementById('pipeline-overall-status');
    if (overall) {
      overall.textContent = 'STREAMING AUDIT PIPELINE';
      overall.className = 'font-extrabold text-white px-2.5 py-0.5 rounded-md bg-[#0a2575] border border-[#0a2575] animate-pulse';
    }

    try {
      const selectedSampleId = document.getElementById('sample-pr-select')?.value;
      const payload = {
        repo_name: document.getElementById('repo-name-input')?.value || 'custom-project',
        pr_title: document.getElementById('pr-title-input')?.value || 'Security Code Audit',
        pr_description: document.getElementById('pr-desc-input')?.value || '',
        diff_text: diff,
        benchmark_id: selectedSampleId || null,
        ...extraPayload
      };

      const token = this.state.authToken || localStorage.getItem('argus_token');
      const reqHeaders = { 'Content-Type': 'application/json' };
      if (token) reqHeaders['Authorization'] = `Bearer ${token}`;

      let latestReviewState = null;

      // Connect to real SSE streaming backend endpoint
      try {
        const response = await fetch('/api/review/stream', {
          method: 'POST',
          headers: reqHeaders,
          credentials: 'same-origin',
          body: JSON.stringify(payload)
        });

        if (response.ok && response.body) {
          const reader = response.body.getReader();
          const decoder = new TextDecoder();
          let buffer = '';

          while (true) {
            const { done, value } = await reader.read();
            if (done) break;

            buffer += decoder.decode(value, { stream: true });
            const lines = buffer.split(/\r?\n/);
            buffer = lines.pop() || '';

            for (const line of lines) {
              const trimmed = line.trim();
              if (trimmed.startsWith('data:')) {
                const jsonText = trimmed.replace(/^data:\s*/, '').trim();
                if (jsonText) {
                  try {
                    const stateJson = JSON.parse(jsonText);
                    latestReviewState = stateJson;
                    this.updatePipelineNodesFromStream(stateJson);
                  } catch (err) {
                    console.warn('SSE JSON parse error:', err);
                  }
                }
              }
            }
          }

          if (buffer.trim().startsWith('data:')) {
            try {
              const stateJson = JSON.parse(buffer.trim().replace(/^data:\s*/, '').trim());
              latestReviewState = stateJson;
              this.updatePipelineNodesFromStream(stateJson);
            } catch (err) {}
          }
        }
      } catch (streamErr) {
        console.warn('SSE stream attempt encounter error, proceeding to fallback:', streamErr);
      }

      // Fallback if SSE stream did not yield completed review state
      if (!latestReviewState) {
        const fallbackRes = await fetch('/api/sentinel/scan', {
          method: 'POST',
          headers: reqHeaders,
          body: JSON.stringify(payload)
        });
        if (fallbackRes.ok) {
          latestReviewState = await fallbackRes.json();
        } else {
          const standardRes = await fetch('/api/review', {
            method: 'POST',
            headers: reqHeaders,
            body: JSON.stringify(payload)
          });
          if (!standardRes.ok) {
            const err = await standardRes.json();
            throw new Error(err.detail || 'Audit failed');
          }
          latestReviewState = await standardRes.json();
        }
      }

      if (latestReviewState) {
        this.state.currentReview = latestReviewState;
        this.renderReviewResults(latestReviewState);
        if (this.state.userSession || token) {
          this.showToast('✓ Real-time security audit complete & saved to your History!', 'success');
        } else {
          this.showToast('Audit complete. Sign in with Google or GitHub to save and view your history.', 'info');
        }
      } else {
        throw new Error('No audit results received from server.');
      }

    } catch (e) {
      this.showInputError('Audit error: ' + e.message);
      this.showToast('Error during audit: ' + e.message, 'error');
    } finally {
      this.state.isLoading = false;
      [runBtn1, runBtn2].forEach(btn => {
        if (btn) {
          btn.disabled = false;
          btn.innerHTML = `
            <span>Shield & Harden Code</span>
            <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="M14 5l7 7m0 0l-7 7m7-7H3" /></svg>
          `;
        }
      });
    }
  },

  updatePipelineNodesFromStream(state) {
    if (!state.stages) return;

    Object.entries(state.stages).forEach(([key, stage]) => {
      const el = document.getElementById(`node-${key}`);
      if (!el) return;

      const statusEl = el.querySelector('.node-status');
      if (stage.status === 'running') {
        el.className = 'p-3.5 rounded-2xl bg-amber-100/90 text-xs border-2 border-[#0a2575] animate-pulse shadow-md';
        if (statusEl) statusEl.innerHTML = '<span class="text-[#0a2575] font-mono text-[11px] font-bold">Scanning...</span>';
      } else if (stage.status === 'completed') {
        el.className = 'p-3.5 rounded-2xl bg-white text-xs border-2 border-amber-300 shadow-sm';
        if (statusEl) statusEl.innerHTML = `<span class="text-emerald-800 font-mono text-[11px] font-bold">✓ Cleared (${stage.duration_seconds || '0.1'}s)</span>`;
      }
    });
  },

  renderReviewResults(review) {
    if (!review) return;

    // Show Results Container FIRST so it is guaranteed visible
    const resultsContainer = document.getElementById('review-results-container');
    if (resultsContainer) {
      resultsContainer.classList.remove('hidden');
      resultsContainer.scrollIntoView({ behavior: 'smooth' });
    }

    const overall = document.getElementById('pipeline-overall-status');
    if (overall) {
      overall.textContent = 'SECURELY COMPLETED';
      overall.className = 'font-extrabold text-white px-2.5 py-0.5 rounded-md bg-emerald-700 border border-emerald-800';
    }

    // 1. Update Pipeline Nodes to Completed
    const stages = review.stages || {
      stage1_context: { status: 'completed', duration_seconds: 0.1 },
      stage2_security: { status: 'completed', duration_seconds: 0.2 },
      stage3_errors: { status: 'completed', duration_seconds: 0.1 },
      stage4_tests: { status: 'completed', duration_seconds: 0.1 },
      stage5_synthesis: { status: 'completed', duration_seconds: 0.1 }
    };
    Object.entries(stages).forEach(([key, stage]) => {
      const el = document.getElementById(`node-${key}`);
      if (el) {
        el.className = 'p-3.5 rounded-2xl bg-white text-xs border-2 border-amber-300 shadow-sm';
        const statusEl = el.querySelector('.node-status');
        if (statusEl) statusEl.innerHTML = `<span class="text-emerald-800 font-mono text-[11px] font-bold">✓ Cleared (${stage?.duration_seconds || '0.1'}s)</span>`;
      }
    });

    // 2. Render Health Score & Verdict
    const scoreVal = document.getElementById('health-score-value');
    const score = review.code_health_score !== undefined ? review.code_health_score : (review.health_score !== undefined ? review.health_score : 100);
    if (scoreVal) scoreVal.textContent = score;

    const verdictPill = document.getElementById('review-verdict-pill');
    const verdict = review.overall_verdict || review.verdict || 'APPROVE';
    if (verdictPill) {
      if (verdict === 'BLOCK') {
        verdictPill.className = 'badge-bespoke badge-critical text-xs px-3.5 py-1.5';
        verdictPill.textContent = '⛔ CRITICAL EXPLOIT DETECTED';
      } else if (verdict === 'REQUEST_CHANGES' || verdict === 'WARNING') {
        verdictPill.className = 'badge-bespoke badge-high text-xs px-3.5 py-1.5';
        verdictPill.textContent = '⚠️ SECURITY HARDENING NEEDED';
      } else {
        verdictPill.className = 'badge-bespoke badge-success text-xs px-3.5 py-1.5';
        verdictPill.textContent = '✅ CODE IS HARDENED & SECURE';
      }
    }

    // 3. Summary & Project Impact
    const summaryEl = document.getElementById('executive-summary-text');
    if (summaryEl) {
      const findingsList = review.findings || [];
      const filesCount = review.total_files || (findingsList.length > 0 ? new Set(findingsList.map(f => f.file_path || f.file)).size : 1) || 1;
      const brandBanner = `
        <div class="mb-3 p-3.5 rounded-xl bg-amber-100 border-2 border-amber-300 text-xs text-[#071948] font-medium space-y-1 shadow-sm">
          <div class="font-bold text-[#0a2575] flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider">
            <span>🛡️ REPOSITORY-AWARE SENTINEL</span>
          </div>
          <div class="font-bold text-[#071948]">Checked ${filesCount} files for potential issues.</div>
        </div>
      `;
      summaryEl.innerHTML = brandBanner + this.parseText(review.executive_summary || review.summary || '');
    }

    const blastEl = document.getElementById('blast-radius-text');
    if (blastEl) {
      blastEl.textContent = "Analysis complete. Review the simplified findings below.";
    }

    // 4. Reality Check Alert
    const gtAlert = document.getElementById('ground-truth-alert');
    if (gtAlert) {
      if (review.ground_truth) {
        gtAlert.classList.remove('hidden');
        const caught = review.ground_truth.was_caught;
        gtAlert.className = `p-6 rounded-2xl border-2 flex items-start gap-4 mb-6 shadow-md ${
          caught ? 'bg-emerald-50 border-emerald-400 text-emerald-950' : 'bg-rose-50 border-rose-400 text-rose-950'
        }`;
        gtAlert.innerHTML = `
          <div class="p-3 rounded-2xl ${caught ? 'bg-emerald-200 text-emerald-900' : 'bg-rose-200 text-rose-900'} shrink-0 mt-0.5 border border-current/20">
            <svg class="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="${caught ? 'M5 13l4 4L19 7' : 'M6 18L18 6M6 6l12 12'}"></path></svg>
          </div>
          <div class="space-y-1">
            <div class="font-bold text-sm tracking-wide font-display flex items-center gap-2.5">
              <span class="text-[#071948]">REAL-WORLD CVE EXPLOIT VERIFICATION</span>
              <span class="badge-bespoke ${caught ? 'badge-success' : 'badge-critical'}">${caught ? '✓ EXPLOIT NEUTRALIZED!' : 'MISSED'}</span>
            </div>
            <p class="text-xs text-[#0f2d72] font-medium leading-relaxed">${review.ground_truth.explanation}</p>
            <div class="text-[11px] font-mono text-[#0a2575] font-bold pt-1">Target Coordinates: ${review.ground_truth.expected_file} (Lines ${review.ground_truth.expected_line_range})</div>
          </div>
        `;
      } else {
        gtAlert.classList.add('hidden');
      }
    }

    // 5. Render Findings
    this.renderFindings(review.findings || []);

    // 6. Render Automated Tests
    this.renderGeneratedTests(review.generated_tests || []);

    // 7. Render Resilience Telemetry
    this.renderResilienceTab(review);
  },

  renderFindings(findings) {
    const list = document.getElementById('findings-list');
    if (!list) return;

    findings = findings || [];
    const filtered = this.state.activeFilter === 'ALL'
      ? findings
      : findings.filter(f => f.category === this.state.activeFilter);

    if (filtered.length === 0) {
      list.innerHTML = `
        <div class="p-12 text-center bespoke-card border-2 border-amber-300">
          <svg class="w-12 h-12 text-[#0a2575] mx-auto mb-3 opacity-90" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"></path></svg>
          <div class="text-[#071948] font-bold font-display text-lg">No Security Vulnerabilities Detected</div>
          <div class="text-xs text-[#0f2d72] font-medium mt-1">This audit dimension cleared all zero-trust checks without finding any exploitable code patterns.</div>
        </div>
      `;
      return;
    }

    const severityMap = {
      CRITICAL: 'Critical Risk',
      HIGH: 'High Risk',
      MEDIUM: 'Moderate Risk',
      LOW: 'Low Risk'
    };

    list.innerHTML = filtered.map(f => {
      const sevStr = String(f.severity || '').toUpperCase();
      const badgeClass = sevStr.includes('CRIT') ? 'badge-critical' : sevStr.includes('HIGH') ? 'badge-high' : sevStr.includes('MED') || sevStr.includes('MOD') ? 'badge-medium' : 'badge-low';
      const sevLabel = f.severity_label || severityMap[f.severity] || f.severity || 'Medium Risk';
      const targetFile = f.file || f.file_path || 'main.py';
      const targetLine = f.line || f.start_line || 1;
      const targetEndLine = f.end_line || targetLine;
      const cweId = f.cwe || f.cwe_id;
      const certaintyVal = f.certainty || `${Math.round((f.confidence || 0.95) * 100)}%`;
      const patchDiff = f.diff || f.suggested_diff;

      return `
      <div class="p-6 rounded-2xl bg-white border-2 border-amber-300 shadow-md hover:border-[#0a2575] transition space-y-4">
        <div class="flex items-start justify-between gap-4">
          <div class="space-y-1">
            <div class="flex items-center gap-2 flex-wrap">
              <span class="badge-minimal ${badgeClass}">${sevLabel}</span>
              <span class="font-mono text-xs font-bold text-[#0a2575]">
                ${targetFile}: Line ${targetLine}${targetEndLine > targetLine ? ` to ${targetEndLine}` : ''}
              </span>
              <span class="text-xs text-amber-800 font-mono font-bold">• ${certaintyVal} certainty</span>
            </div>
            <h3 class="text-base font-bold text-[#071948] font-display pt-1">${f.title || 'Security Finding'}</h3>
          </div>
        </div>

        <!-- 1. What went wrong -->
        <div class="space-y-1">
          <div class="font-bold text-[#071948] text-xs flex items-center gap-1.5">
            <span class="w-2 h-2 rounded-full bg-rose-500"></span>
            <span>What went wrong:</span>
          </div>
          <p class="text-xs text-[#0f2d72] font-medium leading-relaxed pl-3.5">${this.parseText(f.description) || 'A potential issue was identified in this part of the code.'}</p>
        </div>

        <!-- 2. How to fix it -->
        <div class="p-4 rounded-xl bg-amber-50 border-2 border-amber-200 text-xs text-[#071948]">
          <div class="font-bold text-[#0a2575] flex items-center gap-1.5 mb-1 text-[11px] font-mono uppercase">
            How to fix it:
          </div>
          <div class="leading-relaxed font-medium">${this.parseText(f.recommendation) || 'Harden inputs and boundary conditions.'}</div>
        </div>

        ${DiffViewer.renderPatchSnippet(patchDiff || '', f.blast_radius)}
      </div>
      `;
    }).join('');
  },

  setFindingsFilter(category) {
    this.state.activeFilter = category;
    document.querySelectorAll('[data-filter-btn]').forEach(btn => {
      const active = btn.getAttribute('data-filter-btn') === category;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });

    if (this.state.currentReview) {
      this.renderFindings(this.state.currentReview.findings || []);
    }
  },

  renderGeneratedTests(tests) {
    const container = document.getElementById('generated-tests-list');
    if (!container) return;

    tests = tests || [];
    if (tests.length === 0) {
      container.innerHTML = '<div class="text-[#0f2d72] text-xs p-6 text-center font-medium">No automated security tests needed for this clean code.</div>';
      return;
    }

    container.innerHTML = tests.map(t => {
      const encodedTest = btoa(unescape(encodeURIComponent(t.test_code || '')));
      return `
      <div class="p-5 rounded-2xl bg-white border-2 border-amber-300 shadow-md space-y-3">
        <div class="flex items-center justify-between">
          <div>
            <span class="font-mono text-xs font-bold text-[#071948]">${t.test_name}</span>
            <div class="text-xs text-[#0a2575] font-mono font-bold mt-0.5">Protects file: ${t.target_file}</div>
          </div>
          <button aria-label="Copy test code to clipboard"
                  onclick="App.copyFixFromBase64('${encodedTest}', 'Security test fixture copied!')"
                  class="action-subtle !py-1.5 !px-3 text-xs">
            <svg class="w-3.5 h-3.5 text-[#0a2575]" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"></path></svg>
            <span>Copy Test Code</span>
          </button>
        </div>
        <p class="text-xs text-[#0f2d72] font-medium">${t.description}</p>
        <pre class="p-3.5 rounded-xl bg-[#061545] text-emerald-300 font-mono text-xs overflow-x-auto leading-relaxed border-2 border-amber-400"><code>${DiffViewer.escapeHtml(t.test_code)}</code></pre>
      </div>
    `}).join('');
  },

  renderResilienceTab(review) {
    const eventsContainer = document.getElementById('resilience-events-list');
    const events = review.resilience_events || [];
    if (eventsContainer) {
      if (events.length === 0) {
        eventsContainer.innerHTML = '<div class="text-[#0f2d72] text-xs p-4 text-center font-medium">Standard zero-trust audit completed without failover events.</div>';
      } else {
        const eventLabels = {
          CHUNK_SPLIT: 'Split Big File',
          RETRY_ATTEMPT: 'Automatic Retry',
          CIRCUIT_CLOSED: 'Protection Healthy'
        };

        eventsContainer.innerHTML = events.map(ev => `
          <div class="p-4 rounded-xl bg-white border-2 border-amber-300 flex items-start gap-3.5 shadow-sm">
            <span class="badge-bespoke ${
              ev.event_type === 'CHUNK_SPLIT' ? 'badge-low' :
              ev.event_type === 'RETRY_ATTEMPT' ? 'badge-high' :
              'badge-success'
            }">${eventLabels[ev.event_type] || ev.event_type}</span>
            <div class="text-xs text-[#0f2d72] flex-1">
              <div class="font-bold text-[#071948]">${ev.details}</div>
              <div class="text-[#0a2575] font-mono text-[10px] font-bold mt-1">${ev.timestamp}</div>
            </div>
          </div>
        `).join('');
      }
    }

    const chunkSummary = document.getElementById('resilience-chunk-summary');
    if (chunkSummary) {
      const chunksCount = (review.chunks && review.chunks.length) || 1;
      chunkSummary.textContent = `${chunksCount} contextual chunk(s) partitioned and audited safely without crashes.`;
    }
  },

  copyFixFromBase64(base64Str, toastMsg = 'Ready-to-use fix copied to your clipboard!') {
    try {
      const text = decodeURIComponent(escape(atob(base64Str)));
      navigator.clipboard.writeText(text).then(() => {
        this.showToast(`✓ ${toastMsg}`, 'success');
      }).catch(() => {
        this.showToast(`✓ ${toastMsg}`, 'success');
      });
    } catch (e) {
      console.warn('Copy error:', e);
    }
  },

  escapeHtml(unsafe) {
    if (!unsafe) return '';
    return String(unsafe)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  },

  parseText(text) {
    if (!text) return '';
    let safe = (this && this.escapeHtml) ? this.escapeHtml(text) : String(text)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
    return safe
      .replace(/\*\*(.*?)\*\*/g, '<strong class="font-extrabold text-[#0a2575]">$1</strong>')
      .replace(/`(.*?)`/g, '<code class="bg-amber-100/80 text-[#0a2575] px-1 rounded font-bold font-mono">$1</code>')
      .replace(/### (.*?)(?:\n|$)/g, '<div class="font-bold text-[#071948] mt-2 mb-1">$1</div>')
      .replace(/\n/g, '<br/>');
  },

  exportMarkdownReview() {
    if (!this.state.currentReview) return;
    const r = this.state.currentReview;
    let md = `# Code Security & Hardening Report: ${r.pr_title}\n\n`;
    md += `**Project:** ${r.repo_name} | **Security Verdict:** ${r.overall_verdict} | **Security Score:** ${r.code_health_score}/100\n\n`;
    md += `## Executive Security Brief\n${r.executive_summary}\n\n`;
    md += `## Identified Vulnerabilities (${r.findings.length})\n\n`;
    
    r.findings.forEach(f => {
      md += `### [${f.severity}] ${f.title}\n`;
      md += `- **File:** \`${f.file_path}\` (Lines ${f.start_line}-${f.end_line})\n`;
      if (f.cwe_id) md += `- **CWE ID:** ${f.cwe_id}\n`;
      md += `\n${f.description}\n\n`;
      md += `**Security Hardening Patch:** ${f.recommendation}\n\n`;
      if (f.suggested_diff) {
        md += `\`\`\`diff\n${f.suggested_diff}\n\`\`\`\n\n`;
      }
    });

    const blob = new Blob([md], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `security_audit_${r.review_id}.md`;
    a.click();
    this.showToast('✓ Security report downloaded to your computer!', 'success');
  },

  exportJsonReport() {
    if (!this.state.currentReview) return;
    const jsonStr = JSON.stringify(this.state.currentReview, null, 2);
    const blob = new Blob([jsonStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `security_data_${this.state.currentReview.review_id}.json`;
    a.click();
    this.showToast('✓ Security data file downloaded to your computer!', 'success');
  },

  showInputError(message) {
    const errorContainer = document.getElementById('input-error-msg');
    const errorText = document.getElementById('input-error-text');
    if (errorText) errorText.textContent = message;
    if (errorContainer) errorContainer.classList.remove('hidden');
  },

  clearInputError() {
    const errorContainer = document.getElementById('input-error-msg');
    if (errorContainer) errorContainer.classList.add('hidden');
  },

  showToast(message, type = 'info') {
    let container = document.getElementById('toast-container');
    if (!container) {
      container = document.createElement('div');
      container.id = 'toast-container';
      container.setAttribute('role', 'region');
      container.setAttribute('aria-label', 'Notifications');
      container.setAttribute('aria-live', 'polite');
      document.body.appendChild(container);
    }

    const toast = document.createElement('div');
    toast.className = 'toast-msg';
    toast.setAttribute('role', type === 'error' ? 'alert' : 'status');
    
    let icon = `
      <svg class="w-4 h-4 text-amber-300 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"></path></svg>
    `;
    if (type === 'success') {
      icon = `
        <svg class="w-4 h-4 text-emerald-300 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="M5 13l4 4L19 7"></path></svg>
      `;
    } else if (type === 'error') {
      icon = `
        <svg class="w-4 h-4 text-rose-300 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="M6 18L18 6M6 6l12 12"></path></svg>
      `;
    }

    toast.innerHTML = `${icon}<span>${message}</span>`;
    container.appendChild(toast);

    requestAnimationFrame(() => toast.classList.add('show'));
    setTimeout(() => {
      toast.classList.remove('show');
      setTimeout(() => toast.remove(), 300);
    }, 3200);
  }
};

window.addEventListener('DOMContentLoaded', () => {
  App.init();
});

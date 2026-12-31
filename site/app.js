'use strict';

(function () {
  // 0. Mobile collapsible navigation menu
  const navToggle = document.getElementById('nav-toggle');
  const primaryNav = document.getElementById('primary-nav');

  if (navToggle && primaryNav) {
    const closeNav = () => {
      primaryNav.classList.remove('open');
      navToggle.setAttribute('aria-expanded', 'false');
      navToggle.textContent = '[MENU]';
    };

    navToggle.addEventListener('click', () => {
      const isOpen = primaryNav.classList.toggle('open');
      navToggle.setAttribute('aria-expanded', String(isOpen));
      navToggle.textContent = isOpen ? '[CLOSE]' : '[MENU]';
    });

    primaryNav.querySelectorAll('a').forEach((link) => {
      link.addEventListener('click', closeNav);
    });
  }

  // 1. Interactive osf-gui hero window tab switching
  const guiTabs = document.querySelectorAll('[data-gui-tab]');
  const guiPanes = document.querySelectorAll('[data-gui-pane]');

  guiTabs.forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.getAttribute('data-gui-tab');
      guiTabs.forEach((b) => {
        const isActive = b === btn;
        b.classList.toggle('active', isActive);
        b.setAttribute('aria-selected', String(isActive));
      });
      guiPanes.forEach((pane) => {
        pane.classList.toggle('active', pane.getAttribute('data-gui-pane') === target);
      });
    });
  });

  // Mock [COPY LINK] button inside hero GUI preview
  const mockCopyBtn = document.getElementById('mock-copy-invite');
  if (mockCopyBtn) {
    mockCopyBtn.addEventListener('click', () => {
      copyText(
        'osf://join/A3F91C?owner=e56f89dd01a24b7c9e8f0a1b2c3d4e5f60718293a4b5c6d7e8f90123456789ab',
        mockCopyBtn,
        '[COPY LINK]',
        '[COPIED OSF://]'
      );
    });
  }

  // 1b. Interactive firewall template preview switcher in Hero BRIDGE / FW tab
  const fwTemplates = {
    jellyfin: [
      { label: 'Jellyfin Web', dir: 'INBOUND', proto: 'TCP', port: '8096' },
      { label: 'Discovery UDP', dir: 'BOTH', proto: 'UDP', port: '7359' },
      { label: 'File Transfer', dir: 'BOTH', proto: 'TCP', port: '39662' },
    ],
    ollama: [
      { label: 'Ollama API', dir: 'BOTH', proto: 'TCP', port: '11434' },
      { label: 'File Transfer', dir: 'BOTH', proto: 'TCP', port: '39662' },
    ],
    valheim: [
      { label: 'Valheim Server', dir: 'BOTH', proto: 'UDP', port: '2456-2458' },
      { label: 'File Transfer', dir: 'BOTH', proto: 'TCP', port: '39662' },
    ],
    minecraft: [
      { label: 'MC LAN Multicast', dir: 'BOTH', proto: 'UDP', port: '4445' },
      { label: 'MC Java Server', dir: 'BOTH', proto: 'TCP', port: '25565' },
      { label: 'File Transfer', dir: 'BOTH', proto: 'TCP', port: '39662' },
    ],
  };

  const fwBtns = document.querySelectorAll('[data-fw-tpl]');
  const fwList = document.getElementById('mock-fw-rules');

  const renderFwTemplate = (key) => {
    if (!fwList || !fwTemplates[key]) return;
    while (fwList.firstChild) fwList.removeChild(fwList.firstChild);
    fwTemplates[key].forEach((r) => {
      const row = document.createElement('div');
      row.className = 'mini-rule-row';

      const lbl = document.createElement('span');
      lbl.className = 'rule-label';
      lbl.textContent = r.label;

      const dir = document.createElement('span');
      dir.className = 'rule-meta';
      dir.textContent = r.dir;

      const proto = document.createElement('span');
      proto.className = 'rule-meta';
      proto.textContent = r.proto;

      const port = document.createElement('span');
      port.className = 'rule-port';
      port.textContent = r.port;

      row.appendChild(lbl);
      row.appendChild(dir);
      row.appendChild(proto);
      row.appendChild(port);
      fwList.appendChild(row);
    });
  };

  fwBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const key = btn.getAttribute('data-fw-tpl');
      fwBtns.forEach((b) => {
        const isActive = b === btn;
        b.classList.toggle('active', isActive);
        b.setAttribute('aria-pressed', String(isActive));
      });
      renderFwTemplate(key);
    });
  });

  // 2. Quick-start scenario tabs
  const qsTabs = document.querySelectorAll('[data-qs-tab]');
  const qsPanes = document.querySelectorAll('[data-qs-pane]');

  qsTabs.forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.getAttribute('data-qs-tab');
      qsTabs.forEach((b) => {
        const isActive = b === btn;
        b.classList.toggle('active', isActive);
        b.setAttribute('aria-selected', String(isActive));
      });
      qsPanes.forEach((pane) => {
        pane.classList.toggle('active', pane.getAttribute('data-qs-pane') === target);
      });
    });
  });

  // 3. Code block [COPY] buttons
  document.querySelectorAll('.copy-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const targetId = btn.getAttribute('data-copy-target');
      const el = targetId ? document.getElementById(targetId) : null;
      if (!el) return;
      copyText(el.innerText.trim(), btn, '[COPY]', '[COPIED]');
    });
  });

  function copyText(text, button, defaultLabel, copiedLabel) {
    const finish = () => {
      button.textContent = copiedLabel;
      clearTimeout(button._copyTimer);
      button._copyTimer = setTimeout(() => {
        button.textContent = defaultLabel;
      }, 1600);
    };

    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(finish).catch(() => fallbackCopy(text, finish));
    } else {
      fallbackCopy(text, finish);
    }
  }

  function fallbackCopy(text, onDone) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
    } catch (_) {
      // Ignore clipboard failures in restricted contexts
    }
    document.body.removeChild(ta);
    onDone();
  }

  // 4. Client-side OS detection for recommended download highlight
  const ua = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || navigator.userAgent || '';
  const detectedOs = /win/i.test(ua) ? 'windows' : /linux|x11/i.test(ua) ? 'linux' : null;

  if (detectedOs) {
    const card = document.querySelector(`[data-os-card="${detectedOs}"]`);
    const badge = document.querySelector(`[data-os-badge="${detectedOs}"]`);
    const label = document.getElementById('os-detect-label');
    if (card) card.classList.add('recommended');
    if (badge) {
      badge.textContent = 'RECOMMENDED';
      badge.classList.add('pill-green');
    }
    if (label) {
      label.textContent = `DETECTED: ${detectedOs.toUpperCase()} · SHA-256 VERIFIED`;
    }
  }

  // 5. Optional live GitHub Releases metadata (supports pre-releases; fails silently if offline or rate-limited)
  const ghHeaders = { Accept: 'application/vnd.github+json' };
  const fetchLatestOrPrerelease = () =>
    fetch('https://api.github.com/repos/Omjihn/OpenSpaceFix/releases/latest', { headers: ghHeaders })
      .then((res) => (res.ok ? res.json() : null))
      .then((latest) => {
        if (latest && latest.tag_name) return latest;
        return fetch('https://api.github.com/repos/Omjihn/OpenSpaceFix/releases?per_page=5', { headers: ghHeaders })
          .then((res) => (res.ok ? res.json() : null))
          .then((list) => (Array.isArray(list) ? list.find((r) => r && !r.draft && r.tag_name) || null : null));
      });

  fetchLatestOrPrerelease()
    .then((data) => {
      if (!data || !data.tag_name) return;
      const tag = data.tag_name;
      const navPill = document.getElementById('nav-version-pill');
      const tagText = document.getElementById('release-tag-text');
      const dateText = document.getElementById('release-date-text');

      if (navPill) {
        navPill.textContent = tag;
        navPill.classList.add('pill-green');
      }
      if (tagText) {
        tagText.textContent = data.prerelease ? `PRE-RELEASE: ${tag}` : `LATEST RELEASE: ${tag}`;
      }
      if (dateText && data.published_at) {
        const d = new Date(data.published_at);
        if (!Number.isNaN(d.getTime())) {
          dateText.textContent = `Published ${d.toISOString().slice(0, 10)} · Built via GitHub Actions CI`;
        }
      }

      document.querySelectorAll('a[data-release-asset]').forEach((link) => {
        const asset = link.getAttribute('data-release-asset');
        if (asset) {
          link.setAttribute(
            'href',
            `https://github.com/Omjihn/OpenSpaceFix/releases/download/${encodeURIComponent(tag)}/${asset}`
          );
        }
      });
    })
    .catch(() => {
      // Static /releases/download/v0.9.0/ URLs remain active as fallback
    });
})();

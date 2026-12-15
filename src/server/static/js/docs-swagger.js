'use strict';

(() => {
  const mount = document.getElementById('swagger-ui');
  if (!mount || typeof SwaggerUIBundle !== 'function') return;

  const themePreference = () => {
    const match = document.documentElement.className.match(/theme-(dark|light|auto)/);
    if (match && match[1] !== 'auto') return match[1];
    let theme = '';
    const cookie = document.cookie.split('; ').find((entry) => entry.startsWith('theme='));
    try {
      theme = cookie ? decodeURIComponent(cookie.slice('theme='.length)) : '';
    } catch {
      theme = '';
    }
    if (theme === 'dark' || theme === 'light') return theme;
    return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  };

  const updateTheme = () => {
    const theme = themePreference();
    mount.classList.toggle('theme-light', theme === 'light');
    mount.classList.toggle('theme-dark', theme === 'dark');
    const ui = mount.querySelector('.swagger-ui');
    if (ui) {
      ui.classList.toggle('theme-light', theme === 'light');
      ui.classList.toggle('theme-dark', theme === 'dark');
    }
  };

  const observer = new MutationObserver(updateTheme);
  observer.observe(mount, { childList: true, subtree: true });
  updateTheme();
  window.addEventListener('themechange', updateTheme);
  const colorScheme = window.matchMedia('(prefers-color-scheme: light)');
  if (typeof colorScheme.addEventListener === 'function') {
    colorScheme.addEventListener('change', updateTheme);
  } else {
    colorScheme.addListener(updateTheme);
  }
  window.addEventListener('storage', updateTheme);

  SwaggerUIBundle({
    dom_id: '#swagger-ui',
    url: mount.dataset.specUrl,
    deepLinking: true,
    displayRequestDuration: true,
    filter: true,
    presets: [SwaggerUIBundle.presets.apis, SwaggerUIStandalonePreset],
    layout: 'StandaloneLayout',
    supportedSubmitMethods: ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'],
  });
})();

'use strict';

(() => {
  const buildMeta = document.querySelector('meta[name="build-stamp"]');
  const offlineMeta = document.querySelector('meta[name="offline-strings"]');
  const offlineStrings = (() => { try { return JSON.parse(offlineMeta?.content || '{}'); } catch { return {}; } })();
  const offlineIndicator = document.getElementById('offline-indicator');
  let pendingBuild = false;
  let acceptedUpdate = false;
  let dirtyForm = false;
  let recoveryTimer;
  let sendWorkerState = () => {};
  const setBusy = (form, busy) => {
    Array.from(form.elements).filter((element) => element.type === 'submit').forEach((button) => {
      const isInput = button.tagName === 'INPUT';
      if (busy) {
        button.dataset.idleText ??= isInput ? button.value : button.textContent;
        button.style.minWidth = `${button.offsetWidth}px`;
        button.setAttribute('aria-busy', 'true');
        button.setAttribute('aria-disabled', 'true');
        const idleText = button.dataset.idleText.trim().toLowerCase();
        const loadingText = button.dataset.loadingText || ({
          save: 'Saving...', search: 'Searching...', submit: 'Submitting...',
          create: 'Creating...', delete: 'Deleting...', remove: 'Removing...',
          send: 'Sending...', login: 'Logging in...', register: 'Registering...',
          upload: 'Uploading...', download: 'Downloading...',
        }[idleText] || 'Submitting...');
        if (isInput) button.value = loadingText;
        else button.textContent = loadingText;
      } else {
        button.removeAttribute('aria-busy');
        button.removeAttribute('aria-disabled');
        if (button.dataset.idleText !== undefined) {
          if (isInput) button.value = button.dataset.idleText;
          else button.textContent = button.dataset.idleText;
        }
        button.style.minWidth = '';
      }
    });
    if (busy) form.dataset.submitting = 'true';
    else delete form.dataset.submitting;
  };
  document.addEventListener('submit', (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || form.method === 'dialog') return;
    if (form.dataset.submitting) {
      event.preventDefault();
      event.stopImmediatePropagation();
      return;
    }
    setBusy(form, true);
  }, true);
  window.addEventListener('pageshow', (event) => {
    if (event.persisted) document.querySelectorAll('form[data-submitting]').forEach((form) => setBusy(form, false));
  });
  const installButton = document.querySelector('[data-install-action]');
  let installPrompt;
  const recoveredKey = 'usenexus_recovered';
  const getRecoveryState = () => {
    try { return JSON.parse(sessionStorage.getItem(recoveredKey) || '{}'); } catch { return {}; }
  };
  const setRecoveryState = (state) => {
    try { sessionStorage.setItem(recoveredKey, JSON.stringify(state)); } catch { /* Recovery remains bounded without tab storage. */ }
  };
  const showOffline = () => { if (offlineIndicator) { offlineIndicator.hidden = false; offlineIndicator.classList.add('offline-indicator-visible'); } };
  const hideOffline = () => { if (offlineIndicator) { offlineIndicator.hidden = true; offlineIndicator.classList.remove('offline-indicator-visible'); } };
  if (!navigator.onLine) showOffline();
  window.addEventListener('offline', showOffline);
  window.addEventListener('online', hideOffline);

  document.addEventListener('input', (event) => { if (event.target.closest('form')) dirtyForm = true; }, true);
  document.addEventListener('change', (event) => { if (event.target.closest('form')) dirtyForm = true; }, true);
  const reloadForBuild = () => {
    if (dirtyForm) { pendingBuild = true; showUpdatePrompt(); return; }
    const recoveryState = getRecoveryState();
    if (recoveryState.buildStamp === buildMeta.content) return;
    recoveryState.buildStamp = buildMeta.content;
    setRecoveryState(recoveryState);
    window.location.reload();
  };
  const showUpdatePrompt = () => {
    const dock = document.getElementById('banner-dock');
    if (!dock || dock.querySelector('[data-pwa-update]')) return;
    const panel = document.createElement('div');
    panel.dataset.pwaUpdate = 'true';
    panel.setAttribute('role', 'status');
    const text = document.createElement('span');
    text.textContent = dock.dataset.updateAvailable || 'An update is available.';
    const now = document.createElement('button');
    now.type = 'button';
    now.textContent = dock.dataset.updateNow || 'Update now';
    now.addEventListener('click', activateUpdate);
    const later = document.createElement('button');
    later.type = 'button';
    later.textContent = dock.dataset.updateLater || 'Later';
    later.addEventListener('click', () => panel.remove());
    panel.append(text, now, later);
    dock.append(panel);
  };
  let waitingWorker;
  let takeoverTimer;
  const activateUpdate = () => {
    acceptedUpdate = true;
    dirtyForm = false;
    if (takeoverTimer) clearTimeout(takeoverTimer);
    takeoverTimer = window.setTimeout(reloadForBuild, 5000);
    if (waitingWorker) waitingWorker.postMessage({ type: 'SKIP_WAITING' });
    else reloadForBuild();
  };
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.addEventListener('controllerchange', () => {
      sendWorkerState(navigator.serviceWorker.controller);
      if (!acceptedUpdate) return;
      if (takeoverTimer) clearTimeout(takeoverTimer);
      reloadForBuild();
    });
    window.addEventListener('load', async () => {
      if (!buildMeta) return;
      try {
        const registration = await navigator.serviceWorker.register('/sw.js', { scope: '/', updateViaCache: 'none' });
        const variant = document.querySelector('meta[name="offline-variant"]')?.content;
        sendWorkerState = (worker) => {
          if (!worker) return;
          if (variant) worker.postMessage({ type: 'OFFLINE_VARIANT', variant });
          worker.postMessage({ type: 'OFFLINE_STRINGS', strings: offlineStrings });
        };
        sendWorkerState(navigator.serviceWorker.controller || registration.active);
        registration.addEventListener('updatefound', () => {
          const worker = registration.installing;
          if (!worker) return;
          worker.addEventListener('statechange', () => {
            if (worker.state !== 'installed' || !navigator.serviceWorker.controller) return;
            waitingWorker = worker;
            const installedApp = window.matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
            if (installedApp) showUpdatePrompt();
            else activateUpdate();
          });
        });
        if (registration.waiting && navigator.serviceWorker.controller) {
          waitingWorker = registration.waiting;
          activateUpdate();
        }
        const checkForUpdate = () => registration.update().catch(() => {});
        checkForUpdate();
        document.addEventListener('visibilitychange', () => {
          if (document.visibilityState === 'visible') checkForUpdate();
        });
        window.addEventListener('online', checkForUpdate);
        window.setInterval(checkForUpdate, 60 * 60 * 1000);
      } catch { /* The server-rendered site remains usable without a worker. */ }
    }, { once: true });
  }
  window.addEventListener('beforeinstallprompt', (event) => {
    if (!installButton) return;
    event.preventDefault();
    installPrompt = event;
    installButton.hidden = false;
  });
  if (installButton) installButton.addEventListener('click', async () => {
    if (!installPrompt) return;
    installPrompt.prompt();
    await installPrompt.userChoice;
    installPrompt = null;
    installButton.hidden = true;
  });
  window.addEventListener('appinstalled', () => { if (installButton) installButton.hidden = true; });

  if (buildMeta) {
    const nativeFetch = window.fetch.bind(window);
    window.fetch = async (input, init = {}) => {
      const controller = new AbortController();
      const timer = window.setTimeout(() => controller.abort(), 30000);
      const abortFromCaller = () => controller.abort();
      try {
        if (init.signal) {
          if (init.signal.aborted) controller.abort();
          else init.signal.addEventListener('abort', abortFromCaller, { once: true });
        }
        const response = await nativeFetch(input, { ...init, signal: controller.signal });
        const serverBuild = response.headers.get('X-Build');
        if (serverBuild && serverBuild !== buildMeta.content) {
          if (waitingWorker && (window.matchMedia('(display-mode: standalone)').matches || navigator.standalone === true)) showUpdatePrompt();
          else reloadForBuild();
        }
        if (!response.ok && response.status === 503) showOffline();
        else if (response.ok) hideOffline();
        return response;
      } finally {
        clearTimeout(timer);
        init.signal?.removeEventListener('abort', abortFromCaller);
      }
    };
    recoveryTimer = window.setTimeout(async () => {
      const recoveryState = getRecoveryState();
      if (recoveryState.watchdog) {
        document.title = offlineStrings.title || 'Offline';
        document.body.replaceChildren();
        const main = document.createElement('main');
        const heading = document.createElement('h1');
        heading.textContent = offlineStrings.heading || 'You are offline';
        const message = document.createElement('p');
        message.textContent = offlineStrings.message || 'The page could not be loaded.';
        const link = document.createElement('a');
        link.href = '/';
        link.textContent = offlineStrings.reload || 'Reload';
        main.append(heading, message, link);
        document.body.append(main);
        return;
      }
      recoveryState.watchdog = true;
      setRecoveryState(recoveryState);
      try {
        const registrations = await navigator.serviceWorker?.getRegistrations() || [];
        await Promise.all(registrations.map((registration) => registration.unregister()));
        const keys = await caches.keys();
        await Promise.all(keys.map((key) => caches.delete(key)));
      } catch { /* Recovery still proceeds if storage APIs are unavailable. */ }
      window.location.reload();
    }, 10000);
  }
  const clearRecoveryTimer = () => { if (recoveryTimer) clearTimeout(recoveryTimer); };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', clearRecoveryTimer, { once: true });
  else clearRecoveryTimer();

  const notificationStream = document.querySelector('[data-notification-stream]');
  if (notificationStream) {
    const status = notificationStream.querySelector('[data-notification-status]');
    const unread = notificationStream.querySelector('[data-notification-unread]');
    const list = notificationStream.querySelector('.notification-list');
    const known = new Set(Array.from(notificationStream.querySelectorAll('[data-notification-id]'), (item) => item.dataset.notificationId));
    let retryDelay = 1000;
    let pollRetryDelay = 1000;
    let connected = false;
    let socket;
    const appendNotification = (item) => {
      if (!list || !item || typeof item.id !== 'string' || known.has(item.id)) return;
      known.add(item.id);
      const entry = document.createElement('li');
      entry.className = 'notification-item';
      entry.dataset.notificationId = item.id;
      const title = document.createElement('h3');
      title.textContent = item.title || '';
      const body = document.createElement('p');
      body.textContent = item.body || '';
      const metadata = document.createElement('p');
      const level = document.createElement('span');
      level.textContent = item.level || '';
      const created = document.createElement('time');
      if (item.created_at) {
        created.dateTime = item.created_at;
        created.textContent = item.created_at;
      }
      metadata.append(level, document.createTextNode(' · '), created);
      const form = document.createElement('form');
      form.method = 'post';
      form.action = `${notificationStream.dataset.historyUrl}/${encodeURIComponent(item.id)}/read`;
      const csrf = document.querySelector('input[name="csrf_token"]');
      if (csrf) {
        const token = document.createElement('input');
        token.type = 'hidden';
        token.name = 'csrf_token';
        token.value = csrf.value;
        form.append(token);
      }
      const readButton = document.createElement('button');
      readButton.type = 'submit';
      readButton.textContent = notificationStream.dataset.markReadText || '';
      form.append(readButton);
      entry.append(title, body, metadata, form);
      list.prepend(entry);
    };
    const updateUnread = (count) => {
      if (unread && Number.isInteger(count) && count >= 0) {
        unread.textContent = (notificationStream.dataset.unreadTemplate || '').replace('{count}', String(count));
      }
    };
    const poll = async () => {
      if (connected) {
        window.setTimeout(poll, 30000);
        return;
      }
      let retryAfterSet = false;
      try {
        const response = await fetch(notificationStream.dataset.historyUrl, { headers: { Accept: 'application/json' }, credentials: 'same-origin' });
        if (!response.ok) {
          if (response.status === 503) {
            const retryAfter = Number(response.headers.get('Retry-After'));
            if (Number.isFinite(retryAfter) && retryAfter > 0) {
              pollRetryDelay = Math.min(30000, retryAfter * 1000);
              retryAfterSet = true;
            }
          }
          throw new Error('notification poll unavailable');
        }
        const payload = await response.json();
        const data = payload.data || payload;
        const notifications = data.notifications || [];
        notifications.forEach((item) => appendNotification({
          id: item.id,
          title: item.title,
          body: item.message,
          level: item.type,
          created_at: item.created_at,
        }));
        updateUnread(notifications.filter((item) => !(item.Read ?? item.read)).length);
        pollRetryDelay = 1000;
      } catch {
        // The server-rendered history remains available while the connection is offline.
        if (!retryAfterSet) pollRetryDelay = Math.min(30000, pollRetryDelay * 2);
      } finally {
        const delay = Math.min(30000, pollRetryDelay * (0.8 + Math.random() * 0.4));
        window.setTimeout(poll, delay);
      }
    };
    const connect = () => {
      const endpoint = new URL(notificationStream.dataset.websocketUrl, window.location.href);
      endpoint.protocol = endpoint.protocol === 'https:' ? 'wss:' : 'ws:';
      socket = new WebSocket(endpoint);
      socket.addEventListener('open', () => {
        connected = true;
        retryDelay = 1000;
        if (status) status.textContent = notificationStream.dataset.connectedText || '';
      });
      socket.addEventListener('message', (event) => {
        try {
          const message = JSON.parse(event.data);
          if (message.type === 'notification') appendNotification(message);
          if (message.type === 'unread_count') updateUnread(message.count);
          if (message.type === 'ping') socket.send(JSON.stringify({ type: 'pong' }));
        } catch {
          socket.close();
        }
      });
      socket.addEventListener('close', () => {
        connected = false;
        if (status) status.textContent = notificationStream.dataset.disconnectedText || '';
        const delay = Math.min(30000, retryDelay * (0.8 + Math.random() * 0.4));
        retryDelay = Math.min(30000, retryDelay * 2);
        window.setTimeout(connect, delay);
      });
      socket.addEventListener('error', () => socket.close());
    };
    notificationStream.addEventListener('submit', (event) => {
      if (!socket || socket.readyState !== WebSocket.OPEN) return;
      const form = event.target.closest('form');
      if (!form) return;
      if (form.action.endsWith('/notifications/read-all')) {
        event.preventDefault();
        socket.send(JSON.stringify({ type: 'read_all' }));
        return;
      }
      const entry = form.closest('[data-notification-id]');
      if (entry && form.action.endsWith('/read')) {
        event.preventDefault();
        socket.send(JSON.stringify({ type: 'read', id: entry.dataset.notificationId }));
      }
    });
    document.querySelectorAll('form[action$="/notifications/read-all"]').forEach((form) => {
      form.addEventListener('submit', (event) => {
        if (!socket || socket.readyState !== WebSocket.OPEN) return;
        event.preventDefault();
        socket.send(JSON.stringify({ type: 'read_all' }));
      });
    });
    poll();
    if ('WebSocket' in window) connect();
  }

  document.addEventListener('click', async (event) => {
    const button = event.target.closest('[data-copy-target]');
    if (!button) return;
    const target = document.getElementById(button.dataset.copyTarget);
    if (!target) return;
    const value = target.textContent || '';
    try {
      await navigator.clipboard.writeText(value);
      button.textContent = 'Copied';
    } catch {
      const selection = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(target);
      selection.removeAllRanges();
      selection.addRange(range);
      button.textContent = 'Select and copy';
    }
  });

  const form = document.querySelector('[data-graphql-endpoint]');
  if (form) {
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const result = document.getElementById('result');
      result.textContent = 'Loading…';
      try {
        const response = await fetch(form.dataset.graphqlEndpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify({ query: document.getElementById('source').value }),
        });
        result.textContent = JSON.stringify(await response.json(), null, 2);
      } catch {
        result.textContent = 'The query could not be completed.';
      }
    });
  }

  const decodeBase64URL = (value) => {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
    const binary = window.atob(padded);
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  };

  const encodeBase64URL = (value) => {
    const bytes = new Uint8Array(value);
    let binary = "";
    bytes.forEach((byte) => { binary += String.fromCharCode(byte); });
    return window.btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  };

  const requestJSON = async (url, body, csrf = "") => {
    const headers = { "Content-Type": "application/json", Accept: "application/json" };
    if (csrf) headers["X-CSRF-Token"] = csrf;
    const response = await fetch(url, { method: "POST", headers, body: JSON.stringify(body), credentials: "same-origin" });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok || payload.ok === false) {
      throw new Error(payload.error?.message || payload.message || "Passkey request failed.");
    }
    return payload.data || payload;
  };

  const creationOptions = (value) => {
    if (window.PublicKeyCredential?.parseCreationOptionsFromJSON) {
      return PublicKeyCredential.parseCreationOptionsFromJSON(value);
    }
    return {
      ...value,
      challenge: decodeBase64URL(value.challenge),
      user: { ...value.user, id: decodeBase64URL(value.user.id) },
      excludeCredentials: (value.excludeCredentials || []).map((item) => ({ ...item, id: decodeBase64URL(item.id) })),
    };
  };

  const requestOptions = (value) => {
    if (window.PublicKeyCredential?.parseRequestOptionsFromJSON) {
      return PublicKeyCredential.parseRequestOptionsFromJSON(value);
    }
    return {
      ...value,
      challenge: decodeBase64URL(value.challenge),
      allowCredentials: (value.allowCredentials || []).map((item) => ({ ...item, id: decodeBase64URL(item.id) })),
    };
  };

  const serializeCredential = (credential) => {
    const response = credential.response;
    const result = {
      id: credential.id,
      rawId: encodeBase64URL(credential.rawId),
      type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment,
      clientExtensionResults: credential.getClientExtensionResults(),
    };
    if (response.attestationObject) {
      result.response = {
        clientDataJSON: encodeBase64URL(response.clientDataJSON),
        attestationObject: encodeBase64URL(response.attestationObject),
        transports: response.getTransports ? response.getTransports() : [],
      };
      return result;
    }
    result.response = {
      clientDataJSON: encodeBase64URL(response.clientDataJSON),
      authenticatorData: encodeBase64URL(response.authenticatorData),
      signature: encodeBase64URL(response.signature),
      userHandle: response.userHandle ? encodeBase64URL(response.userHandle) : null,
    };
    return result;
  };

  const setupForm = document.getElementById("passkey-registration");
  if (setupForm) {
    const status = document.getElementById("passkey-status");
    const acknowledgement = document.getElementById("recovery-key-ack");
    const saved = document.getElementById("recovery-key-saved");
    const continueButton = document.getElementById("recovery-key-continue");
    let ceremonyID = "";
    let acknowledgementID = "";
    const setStatus = (message) => { status.textContent = message; };
    setupForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!navigator.credentials?.create || !window.isSecureContext) {
        setStatus("Passkeys require a supported browser on a secure connection.");
        setBusy(setupForm, false);
        return;
      }
      setStatus("Waiting for your authenticator…");
      try {
        const setupRequest = { password: setupForm.elements.password.value };
        const setup = await requestJSON(setupForm.dataset.setupUrl, setupRequest, setupForm.dataset.csrf);
        ceremonyID = setup.challenge_id;
        const credential = await navigator.credentials.create({ publicKey: creationOptions(setup.options) });
        if (!credential) throw new Error("The authenticator did not return a credential.");
        const registrationRequest = {
          challenge_id: ceremonyID,
          credential: serializeCredential(credential),
          name: setupForm.elements.name.value,
        };
        const result = await requestJSON(setupForm.dataset.registerUrl, registrationRequest, setupForm.dataset.csrf);
        if (result.acknowledgement_required) {
          acknowledgementID = result.acknowledgement_id;
          const list = document.getElementById("recovery-key-list");
          result.recovery_keys.forEach((key) => {
            const item = document.createElement("li");
            const code = document.createElement("code");
            code.textContent = key;
            item.append(code);
            list.append(item);
          });
          acknowledgement.hidden = false;
          setStatus("Save your recovery keys before continuing.");
        } else {
          setStatus("Passkey registered.");
          window.location.reload();
        }
      } catch (error) {
        setStatus(error instanceof Error ? error.message : "Passkey registration failed.");
      } finally {
        setBusy(setupForm, false);
      }
    });
    saved.addEventListener("change", () => { continueButton.disabled = !saved.checked; });
    continueButton.addEventListener("click", async () => {
      continueButton.disabled = true;
      try {
        await requestJSON(setupForm.dataset.ackUrl, { acknowledgement_id: acknowledgementID, acknowledged: true }, setupForm.dataset.csrf);
        setStatus("Passkey enabled.");
        window.location.reload();
      } catch (error) {
        setStatus(error instanceof Error ? error.message : "Recovery key acknowledgement failed.");
        continueButton.disabled = !saved.checked;
      }
    });
  }

  const loginButton = document.getElementById("passkey-login");
  if (loginButton) {
    const status = document.getElementById("passkey-login-status");
    loginButton.addEventListener("click", async () => {
      if (!navigator.credentials?.get || !window.isSecureContext) {
        status.textContent = "Passkeys require a supported browser on a secure connection.";
        return;
      }
      loginButton.disabled = true;
      status.textContent = "Waiting for your authenticator…";
      try {
        const start = await requestJSON(loginButton.dataset.challengeUrl, {});
        const credential = await navigator.credentials.get({ publicKey: requestOptions(start.options) });
        if (!credential) throw new Error("The authenticator did not return a credential.");
        const response = await fetch(loginButton.dataset.verifyUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "text/html" },
          body: JSON.stringify({ ceremony_id: start.ceremony_id, credential: serializeCredential(credential) }),
          credentials: "same-origin",
          redirect: "follow",
        });
        if (!response.ok) throw new Error("Passkey sign-in failed. Try again.");
        window.location.assign(response.url);
      } catch (error) {
        status.textContent = error instanceof Error ? error.message : "Passkey sign-in failed.";
        loginButton.disabled = false;
      }
    });
  }

  const toastContainer = document.getElementById('toast-container');
  const toastQueue = [];
  const toastRecords = new Map();
  const toastDurations = {
    success: readToastDuration('toastDuration', 3),
    info: readToastDuration('toastDuration', 3),
    warning: readToastDuration('toastWarningDuration', 5),
    error: 0,
  };
  let nextToastID = 0;

  function readToastDuration(attribute, fallback) {
    if (!toastContainer) return fallback * 1000;
    const value = Number(toastContainer.dataset[attribute]);
    return Number.isFinite(value) && value >= 0 ? value * 1000 : fallback * 1000;
  }

  function showToast(message, type = 'info') {
    const kind = Object.prototype.hasOwnProperty.call(toastDurations, type) ? type : 'info';
    const id = `toast-${++nextToastID}`;
    const toast = document.createElement('div');
    toast.className = `toast toast-${kind}`;
    toast.dataset.toastId = id;
    toast.setAttribute('role', kind === 'error' ? 'alert' : 'status');
    toast.setAttribute('aria-live', kind === 'error' ? 'assertive' : 'polite');
    const icon = document.createElement('span');
    icon.className = 'toast-icon';
    icon.setAttribute('aria-hidden', 'true');
    icon.textContent = { success: '✓', error: '✗', warning: '⚠', info: 'ℹ' }[kind];
    const text = document.createElement('span');
    text.className = 'toast-message';
    text.textContent = String(message);
    const close = document.createElement('button');
    close.className = 'toast-close';
    close.type = 'button';
    close.setAttribute('aria-label', 'Dismiss notification');
    close.textContent = '×';
    const progress = document.createElement('span');
    progress.className = 'toast-progress';
    progress.setAttribute('aria-hidden', 'true');
    toast.append(icon, text, close, progress);
    const record = { id, toast, duration: toastDurations[kind], remaining: toastDurations[kind], timer: 0, startedAt: 0, dismissed: false };
    toastRecords.set(id, record);
    toastQueue.push(record);
    close.addEventListener('click', () => dismissToast(id));
    toast.addEventListener('click', (event) => {
      if (event.target === toast || event.target === icon || event.target === text) dismissToast(id);
    });
    toast.addEventListener('pointerenter', () => pauseToast(record));
    toast.addEventListener('pointerleave', () => resumeToast(record));
    presentQueuedToasts();
    return id;
  }

  function presentQueuedToasts() {
    if (!toastContainer) return;
    while (toastContainer.children.length < 5 && toastQueue.length > 0) {
      const record = toastQueue.shift();
      if (record.dismissed) continue;
      toastContainer.prepend(record.toast);
      if (record.duration > 0) startToastTimer(record);
    }
  }

  function startToastTimer(record) {
    record.startedAt = performance.now();
    record.timer = window.setTimeout(() => dismissToast(record.id), record.remaining);
  }

  function pauseToast(record) {
    if (!record.timer) return;
    window.clearTimeout(record.timer);
    record.timer = 0;
    record.remaining = Math.max(0, record.remaining - (performance.now() - record.startedAt));
  }

  function resumeToast(record) {
    if (record.dismissed || record.duration === 0 || record.timer || !record.toast.isConnected) return;
    startToastTimer(record);
  }

  function dismissToast(id) {
    const record = toastRecords.get(id);
    if (!record || record.dismissed) return;
    record.dismissed = true;
    if (record.timer) window.clearTimeout(record.timer);
    record.timer = 0;
    const queuedIndex = toastQueue.indexOf(record);
    if (queuedIndex !== -1) toastQueue.splice(queuedIndex, 1);
    record.toast.classList.add('toast-removing');
    window.setTimeout(() => {
      record.toast.remove();
      toastRecords.delete(id);
      presentQueuedToasts();
    }, 200);
  }

  function dismissAllToasts() {
    for (const id of toastRecords.keys()) dismissToast(id);
  }

  if (toastContainer) {
    document.addEventListener('keydown', (event) => {
      if (event.key !== 'Escape') return;
      const topmost = toastContainer.firstElementChild;
      if (topmost) dismissToast(topmost.dataset.toastId);
    });
  }
  window.showToast = showToast;
  window.dismissToast = dismissToast;
  window.dismissAllToasts = dismissAllToasts;


})();

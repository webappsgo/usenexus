'use strict';

const BUILD_STAMP = '__BUILD_STAMP__';
const CACHE_NAME = `usenexus-cache-${BUILD_STAMP}`;
const STRINGS_CACHE = 'usenexus-offline-strings';
const STATIC_META_PREFIX = '/__static_meta/';
const VARIANT_KEY = '/__offline/current-variant';
const NAV_TIMEOUT_MS = 8000;
const STATIC_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_CACHE_BYTES = 50 * 1024 * 1024;
const PRECACHE_ASSETS = [
  `/static/css/common.css?v=${BUILD_STAMP}`,
  `/static/css/components.css?v=${BUILD_STAMP}`,
  `/static/css/public.css?v=${BUILD_STAMP}`,
  `/static/js/app.js?v=${BUILD_STAMP}`,
  `/static/icons/icon-192.png?v=${BUILD_STAMP}`,
  `/static/icons/icon-512.png?v=${BUILD_STAMP}`,
];
const DEFAULT_STRINGS = {
  lang: 'en',
  dir: 'ltr',
  title: 'Offline',
  heading: 'You are offline',
  message: 'This page could not be loaded and no cached copy is available. Check your connection and try again.',
  unavailable_title: 'Unavailable',
  unavailable_heading: 'This page could not be loaded',
  unavailable_message: 'The site did not respond. It may be restarting; this page tries again automatically.',
  reload: 'Reload',
};

const validVariant = (value) => /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value);
const offlineKey = (variant, url) => new Request(`/__offline/${variant}${url.pathname}${url.search}`);
const staticMetaKey = (request) => {
  const url = new URL(request.url);
  return new Request(`${STATIC_META_PREFIX}${url.pathname}${url.search}`);
};

function responseFromBytes(bytes, response) {
  return new Response(bytes, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
}

async function staticMetadata(cache, request) {
  try {
    const response = await cache.match(staticMetaKey(request));
    return response ? await response.json() : null;
  } catch {
    return null;
  }
}

async function removeStaticAsset(cache, request) {
  await cache.delete(request);
  await cache.delete(staticMetaKey(request));
}

async function pruneStaticAssets(cache, requiredBytes, protectedRequest) {
  const records = [];
  let totalBytes = 0;
  for (const request of await cache.keys()) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith('/static/') || request.url === protectedRequest.url) continue;
    const metadata = await staticMetadata(cache, request);
    if (!metadata || Date.now() - metadata.storedAt > STATIC_MAX_AGE_MS) {
      await removeStaticAsset(cache, request);
      continue;
    }
    totalBytes += metadata.size;
    records.push({ request, size: metadata.size, storedAt: metadata.storedAt });
  }
  records.sort((left, right) => left.storedAt - right.storedAt);
  while (totalBytes + requiredBytes > MAX_CACHE_BYTES && records.length > 0) {
    const oldest = records.shift();
    totalBytes -= oldest.size;
    await removeStaticAsset(cache, oldest.request);
  }
  return totalBytes + requiredBytes <= MAX_CACHE_BYTES;
}

async function cacheStaticResponse(cache, request, response) {
  if (!response.ok || response.redirected) return;
  const bytes = await response.clone().arrayBuffer();
  const size = bytes.byteLength;
  if (size > MAX_CACHE_BYTES) return;
  if (size > 1024 * 1024 && self.navigator.storage?.estimate) {
    try {
      const estimate = await self.navigator.storage.estimate();
      if (Number.isFinite(estimate.quota) && Number.isFinite(estimate.usage) && estimate.quota - estimate.usage < size) return;
    } catch {
      return;
    }
  }
  if (!await pruneStaticAssets(cache, size, request)) return;
  await cache.put(request, responseFromBytes(bytes, response));
  await cache.put(staticMetaKey(request), new Response(JSON.stringify({ storedAt: Date.now(), size }), {
    headers: { 'Content-Type': 'application/json' },
  }));
}

async function cachedStaticResponse(cache, request) {
  const response = await cache.match(request);
  if (!response) return null;
  const metadata = await staticMetadata(cache, request);
  if (!metadata || Date.now() - metadata.storedAt > STATIC_MAX_AGE_MS) {
    await removeStaticAsset(cache, request);
    return null;
  }
  return response;
}

async function storeOfflineStrings(cache, values) {
  const strings = Object.assign({}, DEFAULT_STRINGS, values);
  await cache.put('/offline-strings.json', new Response(JSON.stringify(strings), {
    headers: { 'Content-Type': 'application/json' },
  }));
}

function withTimeout(promise, milliseconds) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('network timeout')), milliseconds);
    promise.then(
      (value) => { clearTimeout(timer); resolve(value); },
      (error) => { clearTimeout(timer); reject(error); },
    );
  });
}

function escapeHTML(value) {
  return String(value).replace(/[&<>"']/g, (character) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[character]);
}

async function offlineFallbackResponse(url) {
  let strings = DEFAULT_STRINGS;
  try {
    const cached = await (await caches.open(STRINGS_CACHE)).match('/offline-strings.json');
    if (cached) strings = Object.assign({}, DEFAULT_STRINGS, await cached.json());
  } catch {
    strings = DEFAULT_STRINGS;
  }
  const offline = self.navigator.onLine === false;
  const title = offline ? strings.title : strings.unavailable_title;
  const heading = offline ? strings.heading : strings.unavailable_heading;
  const message = offline ? strings.message : strings.unavailable_message;
  const target = url ? `${url.pathname}${url.search}` : '/';
  const body = `<!doctype html><html lang="${escapeHTML(strings.lang)}" dir="${escapeHTML(strings.dir)}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><meta http-equiv="refresh" content="10"><title>${escapeHTML(title)}</title></head><body><main><h1>${escapeHTML(heading)}</h1><p>${escapeHTML(message)}</p><a href="${escapeHTML(target)}">${escapeHTML(strings.reload)}</a></main></body></html>`;
  return new Response(body, {
    status: 503,
    statusText: 'Service Unavailable',
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

async function fetchNavigation(request) {
  const deadline = Date.now() + NAV_TIMEOUT_MS;
  try {
    return await withTimeout(fetch(request.clone()), NAV_TIMEOUT_MS);
  } catch (error) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw error;
    return withTimeout(fetch(request.clone()), remaining);
  }
}

async function currentVariant(cache) {
  try {
    const response = await cache.match(VARIANT_KEY);
    return response ? await response.text() : '';
  } catch {
    return '';
  }
}

async function deleteOfflineCopies(cache, url) {
  const wanted = url.pathname + url.search;
  for (const request of await cache.keys()) {
    const cachedURL = new URL(request.url);
    const path = cachedURL.pathname + cachedURL.search;
    if (!path.startsWith('/__offline/')) continue;
    const rest = path.slice('/__offline/'.length);
    const slash = rest.indexOf('/');
    if (slash > 0 && rest.slice(slash) === wanted) await cache.delete(request);
  }
}

self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE_NAME);
    for (const asset of PRECACHE_ASSETS) {
      const request = new Request(asset, { cache: 'no-cache' });
      const response = await fetch(request);
      if (!response.ok || response.redirected) throw new Error(`precache failed: ${asset}`);
      await cacheStaticResponse(cache, request, response);
    }
  })());
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter((key) => key.startsWith('usenexus-cache-') && key !== CACHE_NAME).map((key) => caches.delete(key)));
    await self.clients.claim();
  })());
});

self.addEventListener('message', (event) => {
  const data = event.data || {};
  if (data.type === 'SKIP_WAITING') {
    event.waitUntil(self.skipWaiting());
    return;
  }
  if (data.type === 'OFFLINE_VARIANT' && validVariant(data.variant || '')) {
    event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.put(VARIANT_KEY, new Response(data.variant))));
    return;
  }
  if (data.type === 'OFFLINE_STRINGS' && data.strings && typeof data.strings === 'object') {
    event.waitUntil(caches.open(STRINGS_CACHE).then((cache) => storeOfflineStrings(cache, data.strings)));
  }
});

self.addEventListener('fetch', (event) => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin || url.pathname === '/api' || url.pathname.startsWith('/api/')) return;

  if (request.mode === 'navigate') {
    event.respondWith(fetchNavigation(request).then(async (response) => {
      const variant = response.headers.get('X-Offline-Variant') || '';
      const cache = await caches.open(CACHE_NAME);
      if (response.ok && !response.redirected && response.headers.get('X-Offline-Cache') === 'public' && validVariant(variant)) {
        await cache.put(offlineKey(variant, url), response.clone());
      } else {
        await deleteOfflineCopies(cache, url);
      }
      return response;
    }).catch(async () => {
      const cache = await caches.open(CACHE_NAME);
      const variant = await currentVariant(cache);
      if (variant) {
        const cached = await cache.match(offlineKey(variant, url));
        if (cached && !cached.redirected) return cached;
      }
      return offlineFallbackResponse(url);
    }).catch(() => offlineFallbackResponse(url)));
    return;
  }

  if (url.pathname.startsWith('/static/')) {
    event.respondWith(caches.open(CACHE_NAME).then(async (cache) => {
      const cached = await cachedStaticResponse(cache, request);
      if (cached) return cached;
      const response = await fetch(request);
      await cacheStaticResponse(cache, request, response);
      return response;
    }).catch(() => new Response('', { status: 504, statusText: 'Gateway Timeout' })));
    return;
  }

  event.respondWith(fetch(request).catch(async () => {
    try {
      const cached = await (await caches.open(CACHE_NAME)).match(request);
      if (cached && !cached.redirected) return cached;
    } catch {
      return new Response('', { status: 504, statusText: 'Gateway Timeout' });
    }
    return new Response('', { status: 504, statusText: 'Gateway Timeout' });
  }).catch(() => new Response('', { status: 504, statusText: 'Gateway Timeout' })));
});

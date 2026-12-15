'use strict';

(() => {
  const mount = document.getElementById('graphiql');
  const vendor = window.GraphiQLVendor;
  if (!mount || !vendor || !vendor.ReactDOM || !vendor.GraphiQL) return;

  const fetcher = (parameters) => fetch(mount.dataset.endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify(parameters),
  }).then((response) => response.json());

  vendor.ReactDOM.render(
    vendor.React.createElement(vendor.GraphiQL, { fetcher }),
    mount,
  );
})();

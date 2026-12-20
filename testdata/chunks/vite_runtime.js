// Synthetic Vite/Rollup runtime fixture for unit tests.
const __vite__mapDeps = (
  i,
  m = __vite__mapDeps,
  d = m.f || (m.f = ["assets/AdminPanel-a1b2c3d4.js", "assets/vendor-e5f6g7h8.js", "assets/styles-1111.css"])
) => i.map((i) => d[i]);

const workerUrl = new URL("./workers/sync-worker.js", import.meta.url);
console.log(__vite__mapDeps, workerUrl);

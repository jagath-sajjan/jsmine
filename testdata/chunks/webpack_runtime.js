// Synthetic webpack 5 runtime fixture for unit tests.
(() => {
  const __webpack_require__ = {};
  __webpack_require__.p = "/static/";
  __webpack_require__.u = (chunkId) =>
    "js/" +
    ({ 101: "admin", 202: "billing" }[chunkId] || chunkId) +
    "." +
    { 101: "aaaa1111", 202: "bbbb2222" }[chunkId] +
    ".chunk.js";
})();

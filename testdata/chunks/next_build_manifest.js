// Synthetic Next.js build manifest fixture for unit tests.
self.__BUILD_MANIFEST = {
  "/": ["static/chunks/pages/index-1111aaaa.js"],
  "/admin": ["static/chunks/pages/admin-2222bbbb.js", "static/chunks/commons-3333cccc.js"],
  "/internal/ops": ["static/chunks/pages/internal/ops-4444dddd.js"],
  sortedPages: ["/", "/admin", "/internal/ops"]
};
self.__BUILD_MANIFEST_CB && self.__BUILD_MANIFEST_CB();

const API_BASE = "https://api.example.com/v1";
const ROUTES = {
  users: "/users",
  admin: { audit: "/admin/audit" }
};

async function run(id) {
  await fetch(API_BASE + ROUTES.users + "/" + id + "?include=roles", {
    method: "POST",
    headers: { Authorization: "Bearer fake-placeholder", "X-Trace-Id": "1" },
    body: JSON.stringify({ email: "a@b.test", role: "member" })
  });
  await axios.delete(ROUTES.admin.audit);
  const query = `query GetAccount($id: ID!) { account(id: $id) { name } }`;
  const ws = new WebSocket("wss://ws.example.com/stream");
  const svg = "http://www.w3.org/2000/svg";
  const mime = "application/json";
  return { query, ws, svg, mime };
}

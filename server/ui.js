import path from "node:path";
import { fileURLToPath } from "node:url";
import fs from "node:fs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const CSS = `
:root{--bg:#0a1628;--panel:#0d1f33;--line:#1c3550;--text:#e8f0f8;--text2:#b6c6d8;--muted:#7d92a8;--accent:#29d5c3;--amber:#e8a13c;}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--text);line-height:1.55;min-height:100vh;}
a{color:var(--accent);text-decoration:none}
.wrap{max-width:960px;margin:0 auto;padding:24px 20px 80px}
.topbar{display:flex;justify-content:space-between;align-items:center;padding:16px 20px;border-bottom:1px solid var(--line);}
.topbar .brand{font-weight:800;letter-spacing:2px;font-size:16px;color:var(--text)}
.topbar .brand span{color:var(--accent)}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:22px;margin-bottom:18px}
h1{font-size:24px;margin-bottom:6px}
h2{font-size:18px;margin-bottom:10px;color:var(--accent)}
.muted{color:var(--muted);font-size:13.5px}
input,textarea{width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:#0a1e33;color:var(--text);font-size:14px;margin-bottom:12px;font-family:inherit}
input:focus,textarea:focus{outline:none;border-color:var(--accent)}
.btn{display:inline-block;padding:10px 18px;border-radius:8px;font-weight:600;font-size:14px;cursor:pointer;border:none}
.btn-primary{background:var(--accent);color:#04222e}
.btn-ghost{border:1px solid var(--line);color:var(--text);background:transparent}
.btn-danger{border:1px solid #5c2b2b;color:#ff8a8a;background:transparent}
table{width:100%;border-collapse:collapse;font-size:13.5px}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-weight:600;font-size:12px;letter-spacing:.5px;text-transform:uppercase}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:11.5px;font-weight:700}
.badge-pilot{background:rgba(232,161,60,.15);color:var(--amber)}
.badge-active{background:rgba(62,207,142,.15);color:#3ecf8e}
.badge-suspended{background:rgba(224,85,85,.15);color:#ff8a8a}
.row{display:flex;gap:12px;flex-wrap:wrap;align-items:center}
.grow{flex:1}
.alert{padding:12px 16px;border-radius:8px;margin-bottom:14px;font-size:14px}
.alert-err{background:rgba(224,85,85,.12);border:1px solid #5c2b2b;color:#ffb0b0}
.alert-ok{background:rgba(62,207,142,.12);border:1px solid #1c4a34;color:#7feab0}
.check{color:#3ecf8e;font-weight:700}
.cross{color:#ff8a8a;font-weight:700}
.small{font-size:12px}
`;

const PAGE = (title, body, opts = {}) => `<!DOCTYPE html>
<html lang="en-AU">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>${title} — SentinelID</title>
<style>${CSS}</style>
</head>
<body>
<div class="topbar">
  <a class="brand" href="/">SENTINEL<span>ID</span></a>
  ${opts.topRight || `<a class="btn btn-ghost" href="/login">${opts.loggedIn ? "Sign out" : "Sign in"}</a>`}
</div>
<div class="wrap">${body}</div>
${opts.script ? `<script>${opts.script}</script>` : ""}
</body>
</html>`;

export { PAGE };

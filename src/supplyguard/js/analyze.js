// SupplyGuard JavaScript analyzer (Node.js + Acorn).
//
// Reads JSON from stdin:  {"files": [{"name": "index.js", "code": "..."}]}
// Writes JSON to stdout:  {"files": [{"name", "ok", "counts": {...}, "strings": [...]}]}
//
// Only PARSES code into an abstract syntax tree; it never runs it.

const acorn = require("acorn");
const walk = require("acorn-walk");

const EXEC = new Set(["eval", "Function"]);
const VM_EXEC = new Set(["runInThisContext", "runInNewContext", "runInContext", "compileFunction"]);
const SHELL = new Set(["exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "fork"]);
const NETWORK_MODULES = new Set(["http", "https", "net", "dns", "tls", "dgram", "axios", "node-fetch",
  "request", "got", "ws", "superagent", "undici", "node:http", "node:https", "node:net", "node:dns",
  "node:tls", "node:dgram"]);
const SHELL_MODULES = new Set(["child_process", "node:child_process", "shelljs", "execa"]);
const MAX_STRINGS = 3000;
const MAX_STRING_LEN = 5000;

function parse(code) {
  const base = { ecmaVersion: "latest", allowHashBang: true, allowReturnOutsideFunction: true,
    allowAwaitOutsideFunction: true, allowImportExportEverywhere: true, allowReserved: true };
  try { return acorn.parse(code, { ...base, sourceType: "module" }); } catch (e) { /* try script */ }
  return acorn.parse(code, { ...base, sourceType: "script" });
}

function moduleName(node) {
  if (node && node.type === "Literal" && typeof node.value === "string") return node.value;
  if (node && node.type === "TemplateLiteral" && node.expressions.length === 0) return node.quasis[0].value.cooked;
  return null;
}

function analyze(code) {
  const c = { exec_calls: 0, dynamic_imports: 0, shell_calls: 0, decode_calls: 0, network_imports: 0,
    shell_imports: 0, env_access: 0, chr_obfuscation: 0 };
  let bareShellCalls = 0; // exec(...) after `const {exec} = require("child_process")`
  const strings = [];
  const addString = (s) => { if (typeof s === "string" && strings.length < MAX_STRINGS) strings.push(s.slice(0, MAX_STRING_LEN)); };
  const addModule = (m) => {
    if (!m) return;
    if (NETWORK_MODULES.has(m)) c.network_imports++;
    if (SHELL_MODULES.has(m)) c.shell_imports++;
  };
  const ast = parse(code);
  walk.full(ast, (node) => {
    switch (node.type) {
      case "Literal":
        if (typeof node.value === "string") addString(node.value);
        break;
      case "TemplateElement":
        addString(node.value.cooked || node.value.raw);
        break;
      case "ImportDeclaration":
        addModule(moduleName(node.source));
        break;
      case "ImportExpression": {
        const m = moduleName(node.source);
        if (m) addModule(m); else c.dynamic_imports++;
        break;
      }
      case "NewExpression":
        if (node.callee.type === "Identifier" && node.callee.name === "Function") c.exec_calls++;
        break;
      case "MemberExpression":
        if (node.object.type === "Identifier" && node.object.name === "process" &&
            ((node.property.type === "Identifier" && node.property.name === "env") ||
             (node.property.type === "Literal" && node.property.value === "env"))) c.env_access++;
        break;
      case "CallExpression": {
        const callee = node.callee;
        let name = null;
        if (callee.type === "Identifier") name = callee.name;
        else if (callee.type === "MemberExpression" && !callee.computed && callee.property.type === "Identifier") name = callee.property.name;
        if (!name) break;
        if (name === "require") {
          const m = moduleName(node.arguments[0]);
          if (m) addModule(m); else c.dynamic_imports++;
        }
        if (EXEC.has(name) && callee.type === "Identifier") c.exec_calls++;
        if (VM_EXEC.has(name)) c.exec_calls++;
        if (SHELL.has(name) && callee.type === "MemberExpression") c.shell_calls++;
        if (SHELL.has(name) && callee.type === "Identifier") bareShellCalls++;
        if (name === "atob") c.decode_calls++;
        if (name === "from" && callee.type === "MemberExpression" && callee.object.type === "Identifier" &&
            callee.object.name === "Buffer" && node.arguments.length > 1) {
          const enc = moduleName(node.arguments[1]);
          if (enc === "base64" || enc === "hex" || enc === "base64url") c.decode_calls++;
        }
        if (["inflateSync", "gunzipSync", "inflate", "gunzip", "brotliDecompressSync", "unzipSync"].includes(name)) c.decode_calls++;
        if (name === "fromCharCode") c.chr_obfuscation++;
        break;
      }
      default:
        break;
    }
  });
  if (c.shell_imports > 0) c.shell_calls += bareShellCalls;
  return { counts: c, strings };
}

let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (d) => { input += d; });
process.stdin.on("end", () => {
  const req = JSON.parse(input || '{"files": []}');
  const out = { files: [] };
  for (const f of req.files) {
    try {
      const r = analyze(f.code);
      out.files.push({ name: f.name, ok: true, counts: r.counts, strings: r.strings });
    } catch (e) {
      out.files.push({ name: f.name, ok: false, error: String(e && e.message || e).slice(0, 200) });
    }
  }
  process.stdout.write(JSON.stringify(out));
});

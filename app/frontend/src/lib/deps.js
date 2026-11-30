// Dependency file parsers for "내 프로젝트 검사". Everything runs in the browser; nothing is uploaded.
// Each parser returns [{e: ecosystem, n: name, v: version|null, exact: bool, dev: bool, spec?: manifest range}].
import { baseVersion } from "./version.js";

export const normPy = (n) => String(n).toLowerCase().replace(/[-_.]+/g, "-");
export const pkgKey = (e, n) => e + ":" + (e === "PyPI" ? normPy(n) : String(n).toLowerCase());

function dep(e, n, spec, dev = false) {
  const b = baseVersion(spec);
  return { e, n, v: b ? b.v : null, exact: b ? b.exact : false, dev, spec: String(spec || "").trim() };
}
const pinned = (e, n, v, dev = false) => ({ e, n, v, exact: true, dev });

// pnpm-lock.yaml (v5-v9): package keys look like "/name@1.2.3", "name@1.2.3" or "/@scope/name/1.2.3"
function pnpmLock(text) {
  const out = [];
  let inPk = false;
  text.split(/\r?\n/).forEach((line) => {
    if (/^(packages|snapshots):\s*$/.test(line)) { inPk = true; return; }
    if (/^\S/.test(line)) { inPk = false; return; }
    if (!inPk) return;
    const m = line.match(/^ {2}['"]?\/?((?:@[^/@\s]+\/)?[^/@\s'"]+)[@/]([0-9][^()'":\s]*)/);
    if (m) out.push(pinned("npm", m[1], m[2]));
  });
  return out;
}

// yarn.lock (v1 and berry): a header line of specs, then "  version "1.2.3"" / "  version: 1.2.3"
function yarnLock(text) {
  const out = [];
  let names = [];
  text.split(/\r?\n/).forEach((line) => {
    if (/^\S/.test(line) && line.trim().endsWith(":") && !line.startsWith("#")) {
      names = line.slice(0, -1).split(/,\s*/).map((s) => s.replace(/^"|"$/g, "")).map((s) => s.replace(/@(npm:)?[^@]*$/, "")).filter(Boolean);
      return;
    }
    const v = line.match(/^\s+version:?\s+"?([^"\s]+)"?/);
    if (v && names.length) { [...new Set(names)].forEach((n) => out.push(pinned("npm", n, v[1]))); names = []; }
  });
  return out;
}

// poetry.lock and uv.lock: [[package]] tables with name = "x" and version = "1.2.3"
function tomlLock(text) {
  const out = [];
  text.split(/\n(?=\[\[package\]\])/).forEach((block) => {
    if (!block.startsWith("[[package]]")) return;
    const n = block.match(/^name\s*=\s*"([^"]+)"/m), v = block.match(/^version\s*=\s*"([^"]+)"/m);
    if (n && v) out.push(pinned("PyPI", n[1], v[1], /^category\s*=\s*"dev"/m.test(block)));
  });
  return out;
}

function packageJson(j) {
  const out = [];
  [["dependencies", false], ["optionalDependencies", false], ["peerDependencies", false], ["devDependencies", true]].forEach(([k, dev]) => {
    Object.entries(j[k] || {}).forEach(([n, spec]) => {
      // "npm:other@1.0", git urls, workspaces and file paths carry no registry version
      if (typeof spec !== "string" || /^(file:|link:|workspace:|git|https?:|github:)/.test(spec)) out.push({ e: "npm", n, v: null, exact: false, dev });
      else out.push(dep("npm", n, spec, dev));
    });
  });
  return out;
}

function packageLock(j) {
  const out = [];
  if (j.packages) {
    Object.entries(j.packages).forEach(([path, p]) => {
      if (!path || !p || !p.version) return;
      const n = p.name || path.slice(path.lastIndexOf("node_modules/") + 13);
      if (n) out.push({ e: "npm", n, v: p.version, exact: true, dev: !!p.dev });
    });
  } else if (j.dependencies) {
    const walk = (deps) => Object.entries(deps || {}).forEach(([n, p]) => {
      if (p && p.version) out.push({ e: "npm", n, v: p.version, exact: true, dev: !!p.dev });
      if (p && p.dependencies) walk(p.dependencies);
    });
    walk(j.dependencies);
  }
  return out;
}

function requirements(text) {
  const out = [];
  text.split(/\r?\n/).forEach((line) => {
    const l = line.replace(/\s+#.*$/, "").trim();
    if (!l || l.startsWith("#") || l.startsWith("-")) return;
    const m = l.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$/);
    if (!m) return;
    const spec = m[3].split(";")[0].trim();
    const eq = spec.match(/^===?\s*([^\s,]+)/);
    out.push(eq ? { e: "PyPI", n: m[1], v: eq[1], exact: true, dev: false } : dep("PyPI", m[1], spec));
  });
  return out;
}

// PEP 621 [project] dependencies, optional-dependencies, and [tool.poetry.*dependencies] tables.
function pyproject(text) {
  const out = [];
  const pep = (s, dev) => {
    const r = requirements(s)[0];
    if (r) out.push({ ...r, dev });
  };
  // array form: dependencies = ["a>=1", "b==2"]
  const arr = /(^|\n)\s*([\w-]*dependencies)\s*=\s*\[([\s\S]*?)\]/g;
  let m;
  while ((m = arr.exec(text))) {
    const dev = /dev|test/i.test(m[2]);
    (m[3].match(/"([^"]+)"|'([^']+)'/g) || []).forEach((q) => pep(q.slice(1, -1), dev));
  }
  // table form: [tool.poetry.dependencies]  name = "^1.2" | { version = "^1.2" }
  let section = "";
  text.split(/\r?\n/).forEach((line) => {
    const h = line.match(/^\s*\[([^\]]+)\]\s*$/);
    if (h) { section = h[1].trim(); return; }
    if (!/^tool\.poetry\.(.*\.)?dependencies$|^tool\.poetry\.group\.[^.]+\.dependencies$/.test(section)) return;
    const kv = line.match(/^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*(.+)$/);
    if (!kv || kv[1].toLowerCase() === "python") return;
    const v = kv[2].match(/version\s*=\s*["']([^"']+)["']/) || kv[2].match(/^["']([^"']+)["']/);
    out.push(dep("PyPI", kv[1], v ? v[1] : "", section.includes("group") || section.includes("dev")));
  });
  return out;
}

function goMod(text) {
  const out = [];
  let inReq = false;
  text.split(/\r?\n/).forEach((line) => {
    const l = line.replace(/\/\/.*$/, "").trim();
    if (/^require\s*\($/.test(l)) { inReq = true; return; }
    if (inReq && l === ")") { inReq = false; return; }
    const s = inReq ? l : /^require\s+/.test(l) ? l.replace(/^require\s+/, "") : "";
    const m = s.match(/^([\w.\-/~]+\.[\w.\-/~]+)\s+(v[\w.+-]+)/);
    if (m) out.push({ e: "Go", n: m[1], v: m[2].replace(/^v/, ""), exact: true, dev: false });
  });
  return out;
}

export const FORMATS = {
  "package-lock.json": "npm lockfile", "pnpm-lock.yaml": "pnpm lockfile", "yarn.lock": "yarn lockfile",
  "package.json": "package.json", "requirements.txt": "requirements.txt", "pyproject.toml": "pyproject.toml",
  "poetry.lock": "poetry.lock", "uv.lock": "uv.lock", "go.mod": "go.mod",
};

// Guess the format from the file name, falling back to the content.
export function detect(text, name = "") {
  const f = name.toLowerCase().split(/[\\/]/).pop();
  if (f === "package-lock.json" || f === "npm-shrinkwrap.json") return "package-lock.json";
  if (f === "package.json") return "package.json";
  if (f === "pnpm-lock.yaml" || f === "pnpm-lock.yml") return "pnpm-lock.yaml";
  if (f === "yarn.lock") return "yarn.lock";
  if (f === "poetry.lock") return "poetry.lock";
  if (f === "uv.lock") return "uv.lock";
  if (f.endsWith(".toml")) return "pyproject.toml";
  if (f === "go.mod") return "go.mod";
  if (f.endsWith(".txt") || f.endsWith(".in")) return "requirements.txt";
  const t = text.trim();
  if (t.startsWith("{")) {
    try { const j = JSON.parse(t); return j.lockfileVersion ? "package-lock.json" : "package.json"; } catch { return null; }
  }
  if (/^lockfileVersion:\s*['"]?\d/m.test(t)) return "pnpm-lock.yaml";
  if (/^# (yarn lockfile|THIS IS AN AUTOGENERATED FILE)|^__metadata:/m.test(t)) return "yarn.lock";
  if (/^\[\[package\]\]/m.test(t)) return /^requires-python|^revision\s*=/m.test(t) ? "uv.lock" : "poetry.lock";
  if (/^module\s+\S+/m.test(t)) return "go.mod";
  if (/^\s*\[(project|tool\.)/m.test(t)) return "pyproject.toml";
  if (/^[A-Za-z0-9][A-Za-z0-9._-]*\s*(\[[^\]]*\])?\s*([=<>!~]=|$)/m.test(t)) return "requirements.txt";
  return null;
}

export function parseDeps(text, name = "") {
  const fmt = detect(text, name);
  let deps = [];
  if (fmt === "package.json" || fmt === "package-lock.json") {
    let j;
    try { j = JSON.parse(text); } catch { return { fmt, deps: [], error: "JSON 형식이 아닙니다" }; }
    deps = fmt === "package.json" ? packageJson(j) : packageLock(j);
  } else if (fmt === "pnpm-lock.yaml") deps = pnpmLock(text);
  else if (fmt === "yarn.lock") deps = yarnLock(text);
  else if (fmt === "poetry.lock" || fmt === "uv.lock") deps = tomlLock(text);
  else if (fmt === "requirements.txt") deps = requirements(text);
  else if (fmt === "pyproject.toml") deps = pyproject(text);
  else if (fmt === "go.mod") deps = goMod(text);
  else return { fmt: null, deps: [], error: "형식을 알아보지 못했습니다" };
  // Lockfiles can hold several versions of one package (nested node_modules): keep each exact version.
  // A manifest range only stays when no exact version of that package is known.
  const exact = new Map(), ranged = new Map();
  deps.filter((d) => d && d.n).forEach((d) => {
    const k = pkgKey(d.e, d.n);
    if (d.exact) exact.set(k + "@" + d.v, d);
    else if (!ranged.has(k)) ranged.set(k, d);
  });
  const withExact = new Set([...exact.values()].map((d) => pkgKey(d.e, d.n)));
  return { fmt, deps: [...exact.values(), ...[...ranged].filter(([k]) => !withExact.has(k)).map(([, d]) => d)], error: null };
}

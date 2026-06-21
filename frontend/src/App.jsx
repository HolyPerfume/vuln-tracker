import React from "react";
import { useState, useEffect, useCallback } from "react";
import "./App.css";

const API = "http://localhost:5000";

// ── Utilities ─────────────────────────────────────────────────────────────────

function getValueByPath(obj, path) {
  try {
    return path.replace(/\[(\d+)\]/g, ".$1").split(".").reduce((acc, part) => acc && acc[part], obj);
  } catch { return "N/A"; }
}

function renderLicense(item) {
  const licenses = item.licenses;
  if (!licenses || licenses.length === 0) return "NA";
  const first = licenses[0];
  const block = first.license || first;
  let name = block?.id || block?.name || first?.expression || null;
  let url  = block?.url || block?.seeAlso || null;
  const isUrl = (v) => typeof v === "string" && (v.startsWith("http://") || v.startsWith("https://"));
  if (!url && isUrl(name)) { url = name; name = null; }
  if (name && url)  return <a href={url} target="_blank" rel="noreferrer">{name}</a>;
  if (!name && url) return <a href={url} target="_blank" rel="noreferrer">License</a>;
  if (name)         return name;
  return "NA";
}

function extractFields(obj, prefix = "") {
  let fields = [];
  for (const key in obj) {
    if (key === "properties") continue;
    const value = obj[key];
    const path  = prefix ? `${prefix}.${key}` : key;
    if (value === null) continue;
    if (typeof value !== "object") { fields.push(path); }
    else if (Array.isArray(value) && value.length > 0) {
      if (key === "licenses") { fields.push("licenses"); continue; }
      fields.push(...extractFields(value[0], `${path}[0]`));
    } else if (typeof value === "object") { fields.push(...extractFields(value, path)); }
  }
  return [...new Set(fields)];
}

function computeFields(components, defaultCount = 3) {
  const all = [];
  components.forEach((c) => all.push(...extractFields(c)));
  const unique = [...new Set(all)];
  return { available: unique, selected: unique.slice(0, defaultCount) };
}

const SEVERITY_RANK  = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, UNKNOWN: 0 };
const SEVERITY_COLOR = { CRITICAL: "#7c3aed", HIGH: "#dc2626", MEDIUM: "#d97706", LOW: "#16a34a", UNKNOWN: "#6b7280" };

// ── CVSS parsing ──────────────────────────────────────────────────────────────

const SOURCE_LABELS = { nvd: "NVD", redhat: "Red Hat", ghsa: "GHSA", bitnami: "Bitnami" };

const V3_METRICS = {
  AV:  { label: "Attack Vector",       values: { N: "Network", A: "Adjacent", L: "Local", P: "Physical" } },
  AC:  { label: "Attack Complexity",   values: { L: "Low", H: "High" } },
  PR:  { label: "Privileges Required", values: { N: "None", L: "Low", H: "High" } },
  UI:  { label: "User Interaction",    values: { N: "None", R: "Required" } },
  S:   { label: "Scope",               values: { U: "Unchanged", C: "Changed" } },
  C:   { label: "Confidentiality",     values: { N: "None", L: "Low", H: "High" } },
  I:   { label: "Integrity",           values: { N: "None", L: "Low", H: "High" } },
  A:   { label: "Availability",        values: { N: "None", L: "Low", H: "High" } },
};

const V4_METRICS = {
  AV:  { label: "Attack Vector",          values: { N: "Network", A: "Adjacent", L: "Local", P: "Physical" } },
  AC:  { label: "Attack Complexity",      values: { L: "Low", H: "High" } },
  AT:  { label: "Attack Requirements",    values: { N: "None", P: "Present" } },
  PR:  { label: "Privileges Required",    values: { N: "None", L: "Low", H: "High" } },
  UI:  { label: "User Interaction",       values: { N: "None", P: "Passive", A: "Active" } },
  VC:  { label: "Vuln. Confidentiality",  values: { N: "None", L: "Low", H: "High" } },
  VI:  { label: "Vuln. Integrity",        values: { N: "None", L: "Low", H: "High" } },
  VA:  { label: "Vuln. Availability",     values: { N: "None", L: "Low", H: "High" } },
  SC:  { label: "Subseq. Confidentiality",values: { N: "None", L: "Low", H: "High" } },
  SI:  { label: "Subseq. Integrity",      values: { N: "None", L: "Low", H: "High" } },
  SA:  { label: "Subseq. Availability",   values: { N: "None", L: "Low", H: "High" } },
};

const V2_METRICS = {
  AV:  { label: "Access Vector",      values: { N: "Network", A: "Adjacent", L: "Local" } },
  AC:  { label: "Access Complexity",  values: { L: "Low", M: "Medium", H: "High" } },
  Au:  { label: "Authentication",     values: { N: "None", S: "Single", M: "Multiple" } },
  C:   { label: "Confidentiality",    values: { N: "None", P: "Partial", C: "Complete" } },
  I:   { label: "Integrity",          values: { N: "None", P: "Partial", C: "Complete" } },
  A:   { label: "Availability",       values: { N: "None", P: "Partial", C: "Complete" } },
};

// Per-metric risk coloring — the same value means different things on different metrics
// e.g. PR:None is RED (no privileges = anyone can attack), C:None is GREEN (no data exposed)
const METRIC_RISK = {
  // Attack Vector: Network is worst, Physical is safest
  AV:  { Network: "red", Adjacent: "orange", Local: "orange", Physical: "green" },
  // Attack Complexity: Low = easy to exploit = bad
  AC:  { Low: "red", High: "green" },
  // Attack Requirements (V4): None = bad
  AT:  { None: "red", Present: "green" },
  // Privileges Required: None = anyone can attack = red
  PR:  { None: "red", Low: "orange", High: "green" },
  // User Interaction: None = victim does nothing = red
  UI:  { None: "red", Passive: "orange", Active: "green", Required: "green" },
  // Scope / Changed: Changed = blast radius grows = bad
  S:   { Changed: "red", Unchanged: "green" },
  // CIA impact (V2 + V3): High/Complete = bad, None = good
  C:   { High: "red", Complete: "red", Medium: "orange", Partial: "orange", Low: "orange", None: "green" },
  I:   { High: "red", Complete: "red", Medium: "orange", Partial: "orange", Low: "orange", None: "green" },
  A:   { High: "red", Complete: "red", Medium: "orange", Partial: "orange", Low: "orange", None: "green" },
  // V4 vulnerable system CIA
  VC:  { High: "red", Low: "orange", None: "green" },
  VI:  { High: "red", Low: "orange", None: "green" },
  VA:  { High: "red", Low: "orange", None: "green" },
  // V4 subsequent system CIA — High is still bad but slightly less immediate
  SC:  { High: "red", Low: "orange", None: "green" },
  SI:  { High: "red", Low: "orange", None: "green" },
  SA:  { High: "red", Low: "orange", None: "green" },
  // V2 Authentication: None = bad (no auth needed)
  Au:  { None: "red", Single: "orange", Multiple: "green" },
};

const RISK_HEX = { red: "#dc2626", orange: "#d97706", green: "#16a34a" };

const IMPACT_COLOR = (metricKey, val) => {
  const risk = METRIC_RISK[metricKey]?.[val];
  return RISK_HEX[risk] || "#6b7280";
};

function parseVector(vectorStr, metricDefs) {
  // Strip prefix like "CVSS:3.1/" or "CVSS:4.0/"
  const clean = vectorStr.replace(/^CVSS:[\d.]+\//, "");
  const parts = clean.split("/");
  return parts.map((part) => {
    const [key, val] = part.split(":");
    const def = metricDefs[key];
    if (!def) return null;
    return { key, label: def.label, code: val, value: def.values[val] || val };
  }).filter(Boolean);
}

function scoreColor(score) {
  if (score >= 9.0) return "#7c3aed";
  if (score >= 7.0) return "#dc2626";
  if (score >= 4.0) return "#d97706";
  if (score > 0)    return "#16a34a";
  return "#6b7280";
}

function CvssPanel({ cvss }) {
  const [activeSource, setActiveSource] = useState(null);
  const sources = Object.keys(cvss);

  // Auto-select first source
  const selected = activeSource || sources[0];
  const srcData  = cvss[selected] || {};

  const versions = [];
  if (srcData.V2Vector) versions.push({ label: "V2", vector: srcData.V2Vector, score: srcData.V2Score, defs: V2_METRICS });
  if (srcData.V3Vector) versions.push({ label: "V3.1", vector: srcData.V3Vector, score: srcData.V3Score, defs: V3_METRICS });
  if (srcData.V40Vector) versions.push({ label: "V4.0", vector: srcData.V40Vector, score: srcData.V40Score, defs: V4_METRICS });

  return (
    <div style={{ background: "#f8fafc", border: "1px solid #e2e8f0", borderRadius: 8, padding: "12px 16px", marginTop: 6 }}>
      {/* Source tabs */}
      <div style={{ display: "flex", gap: 6, marginBottom: 12, flexWrap: "wrap" }}>
        {sources.map((src) => (
          <button
            key={src}
            onClick={() => setActiveSource(src)}
            style={{
              padding: "3px 12px", borderRadius: 20, border: "1.5px solid",
              borderColor: selected === src ? "#3b82f6" : "#cbd5e1",
              background: selected === src ? "#eff6ff" : "#fff",
              color: selected === src ? "#1d4ed8" : "#64748b",
              fontWeight: selected === src ? 600 : 400,
              fontSize: 12, cursor: "pointer",
            }}
          >
            {SOURCE_LABELS[src] || src.toUpperCase()}
          </button>
        ))}
      </div>

      {/* Version sections */}
      {versions.map(({ label, vector, score, defs }) => {
        const metrics = parseVector(vector, defs);
        return (
          <div key={label} style={{ marginBottom: 14 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 8 }}>
              <span style={{ fontSize: 11, fontWeight: 700, background: "#e2e8f0", borderRadius: 4, padding: "2px 7px", color: "#475569" }}>
                {label}
              </span>
              {score != null && (
                <span style={{ fontWeight: 700, fontSize: 15, color: scoreColor(score) }}>
                  {score.toFixed(1)}
                </span>
              )}
              <span style={{ fontSize: 10, color: "var(--text-faint)", fontFamily: "monospace" }}>{vector}</span>
            </div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
              {metrics.map(({ key, label: mLabel, code, value }) => (
                <div key={key} style={{
                  background: "#fff", border: "1px solid #e2e8f0", borderRadius: 6,
                  padding: "4px 10px", fontSize: 12, minWidth: 120,
                }}>
                  <div style={{ color: "var(--text-faint)", fontSize: 10, marginBottom: 2 }}>{mLabel}</div>
                  <div style={{ fontWeight: 600, color: IMPACT_COLOR(key, value) }}>{value}</div>
                </div>
              ))}
            </div>
          </div>
        );
      })}
    </div>
  );
}



// ── Toast ─────────────────────────────────────────────────────────────────────

function Toast({ toasts }) {
  return (
    <div style={{ position: "fixed", bottom: 24, right: 24, zIndex: 9999, display: "flex", flexDirection: "column", gap: 8 }}>
      {toasts.map((t) => (
        <div key={t.id} style={{
          padding: "10px 18px", borderRadius: 8, fontWeight: 500, fontSize: 14,
          background: t.type === "error" ? "#dc2626" : t.type === "warning" ? "#d97706" : "#16a34a",
          color: "#fff", boxShadow: "0 4px 12px rgba(0,0,0,.2)",
        }}>
          {t.msg}
        </div>
      ))}
    </div>
  );
}

function useToast() {
  const [toasts, setToasts] = useState([]);
  const push = useCallback((msg, type = "success", duration = 3000) => {
    const id = Date.now();
    setToasts((prev) => [...prev, { id, msg, type }]);
    setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), duration);
  }, []);
  return { toasts, push };
}

// ── Confirm dialog ────────────────────────────────────────────────────────────

function ConfirmDialog({ message, onConfirm, onCancel }) {
  return (
    <div style={{ position: "fixed", inset: 0, background: "rgba(0,0,0,.45)", zIndex: 9000, display: "flex", alignItems: "center", justifyContent: "center" }}>
      <div style={{ background: "#fff", borderRadius: 12, padding: "28px 32px", maxWidth: 380, width: "90%", boxShadow: "0 8px 32px rgba(0,0,0,.2)" }}>
        <p style={{ margin: "0 0 20px", fontSize: 15 }}>{message}</p>
        <div style={{ display: "flex", gap: 10, justifyContent: "flex-end" }}>
          <button onClick={onCancel} style={{ background: "#f1f5f9", color: "#334155", border: "none", borderRadius: 6, padding: "8px 18px", cursor: "pointer" }}>Cancel</button>
          <button onClick={onConfirm} style={{ background: "#dc2626", color: "#fff", border: "none", borderRadius: 6, padding: "8px 18px", cursor: "pointer", fontWeight: 600 }}>Delete</button>
        </div>
      </div>
    </div>
  );
}

function useConfirm() {
  const [state, setState] = useState(null);
  const confirm = (message) => new Promise((resolve) => setState({ message, resolve }));
  const handleConfirm = () => { state.resolve(true);  setState(null); };
  const handleCancel  = () => { state.resolve(false); setState(null); };
  const Dialog = state ? <ConfirmDialog message={state.message} onConfirm={handleConfirm} onCancel={handleCancel} /> : null;
  return { confirm, Dialog };
}

// ── Severity summary badges ───────────────────────────────────────────────────

function SeveritySummary({ vulns }) {
  const counts = vulns.reduce((acc, v) => { acc[v.severity] = (acc[v.severity] || 0) + 1; return acc; }, {});
  return (
    <div style={{ display: "flex", gap: 8, flexWrap: "wrap", margin: "10px 0" }}>
      {["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"].map((s) => counts[s] ? (
        <span key={s} style={{ background: SEVERITY_COLOR[s], color: "#fff", borderRadius: 6, padding: "3px 10px", fontSize: 13, fontWeight: 600 }}>
          {s}: {counts[s]}
        </span>
      ) : null)}
    </div>
  );
}

// ── App ───────────────────────────────────────────────────────────────────────

export default function App() {
  const { toasts, push }    = useToast();
  const { confirm, Dialog } = useConfirm();

  const [mode, setMode] = useState("parser");

  // Theme — persisted across sessions via React state seeded from system preference
  const [theme, setTheme] = useState(() => {
    if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) return "dark";
    return "light";
  });

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  function toggleTheme() {
    setTheme((t) => (t === "light" ? "dark" : "light"));
  }

  // Parser
  const [comp,            setComp]            = useState([]);
  const [availableFields, setAvailableFields] = useState([]);
  const [selectedFields,  setSelectedFields]  = useState([]);
  const [searchTerm,      setSearchTerm]      = useState("");
  const [sortConfig,      setSortConfig]      = useState({ key: null, direction: "asc" });
  const [projectName,     setProjectName]     = useState("");
  const [savedProjects,   setSavedProjects]   = useState([]);
  const [parserLoading,   setParserLoading]   = useState(false);

  // Compare (SBOM)
  const [selectedIds,    setSelectedIds]    = useState([]);
  const [comparedNames,  setComparedNames]  = useState([]);
  const [differences,    setDifferences]    = useState([]);
  const [compareName,    setCompareName]    = useState("");
  const [compareLoading, setCompareLoading] = useState(false);

  // Vulnerabilities
  const [vulProjects,     setVulProjects]     = useState([]);
  const [vulnerabilities, setVulnerabilities] = useState([]);
  const [selectedVulId,   setSelectedVulId]   = useState(null);
  const [vulLoading,      setVulLoading]      = useState(false);
  const [statusFilter,    setStatusFilter]    = useState("all");
  const [severityFilter,  setSeverityFilter]  = useState({ mode: "all", value: "", min: "", max: "" });
  const [vulSearchTerm,   setVulSearchTerm]   = useState("");
  const [expanded,        setExpanded]        = useState({});
  const [cvssExpanded,    setCvssExpanded]    = useState({});
  const [refCounts,       setRefCounts]       = useState({});
  const [refCountLoading, setRefCountLoading] = useState({});

  // Vul-compare
  const [vulCompareIds,     setVulCompareIds]     = useState([]);
  const [vulComparedNames,  setVulComparedNames]  = useState([]);
  const [vulDifferences,    setVulDifferences]    = useState([]);
  const [vulCompareLoading, setVulCompareLoading] = useState(false);

  // Tooltip
  const TOOLTIP_W = 300;
  const TOOLTIP_H = 160;
  const [tooltip, setTooltip] = useState({ visible: false, x: 0, y: 0, flipX: false, flipY: false, content: null });
  const calcPos    = (cx, cy) => ({ x: cx, y: cy, flipX: cx + TOOLTIP_W + 20 > window.innerWidth, flipY: cy + TOOLTIP_H + 20 > window.innerHeight });
  const showTooltip = (e, content) => setTooltip({ visible: true, ...calcPos(e.clientX, e.clientY), content });
  const moveTooltip = (e) => { if (!e.target.closest(".global-tooltip")) setTooltip((p) => ({ ...p, ...calcPos(e.clientX, e.clientY) })); };
  const hideTooltip = () => setTooltip((p) => ({ ...p, visible: false }));

  // ── Data fetching ──────────────────────────────────────────────────────────

  const fetchProjects = useCallback(async () => {
    try {
      const res = await fetch(`${API}/projects`);
      if (!res.ok) throw new Error();
      setSavedProjects(await res.json());
    } catch { push("Failed to load projects", "error"); }
  }, [push]);

  const fetchVulProjects = useCallback(async () => {
    try {
      const res = await fetch(`${API}/vul-projects`);
      if (!res.ok) throw new Error();
      setVulProjects(await res.json());
    } catch { push("Failed to load vulnerability projects", "error"); }
  }, [push]);

  useEffect(() => { fetchProjects(); fetchVulProjects(); }, [fetchProjects, fetchVulProjects]);

  // ── Upload ─────────────────────────────────────────────────────────────────

  function resetParser() { setComp([]); setAvailableFields([]); setSelectedFields([]); }

  async function handleUpload(e) {
    const file = e.target.files[0];
    if (!file) return;
    if (!file.name.toLowerCase().endsWith(".json")) { push("Only .json files allowed", "error"); return; }
    if (file.size > 5 * 1024 * 1024) { push("File too large (max 5MB)", "error"); return; }
    setParserLoading(true);
    try {
      const form = new FormData();
      form.append("file", file);
      form.append("project_name", projectName || file.name);
      const res  = await fetch(`${API}/upload`, { method: "POST", body: form });
      const data = await res.json();
      if (!res.ok) { push(data.error || "Upload failed", "error"); resetParser(); return; }
      const text       = await file.text();
      const parsed     = JSON.parse(text);
      const components = parsed.components || [];
      setComp(components);
      if (components.length > 0) {
        const { available, selected } = computeFields(components, 3);
        setAvailableFields(available); setSelectedFields(selected);
      }
      await fetchProjects();
      push("File uploaded successfully");
    } catch { push("Upload failed — check file format", "error"); resetParser(); }
    finally { setParserLoading(false); e.target.value = ""; }
  }

  async function handleVulnUpload(e) {
    const file = e.target.files[0];
    if (!file) return;
    if (!file.name.toLowerCase().endsWith(".json")) { push("Only .json files allowed", "error"); return; }
    if (file.size > 5 * 1024 * 1024) { push("File too large (max 5MB)", "error"); return; }
    setVulLoading(true);
    try {
      const form = new FormData();
      form.append("file", file);
      const res  = await fetch(`${API}/upload-vul`, { method: "POST", body: form });
      const data = await res.json();
      if (!res.ok) { push(data.error || "Upload failed", "error"); return; }
      push("Vulnerability file uploaded");
      await fetchVulProjects();
    } catch { push("Upload failed", "error"); }
    finally { setVulLoading(false); e.target.value = ""; }
  }

  // ── Delete ─────────────────────────────────────────────────────────────────

  async function handleDeleteProject(id) {
    if (!await confirm("Delete this project? This cannot be undone.")) return;
    try {
      const res = await fetch(`${API}/project/${id}`, { method: "DELETE" });
      if (!res.ok) throw new Error();
      push("Project deleted");
      fetchProjects(); resetParser();
      setSelectedIds((prev) => prev.filter((x) => x !== id));
    } catch { push("Delete failed", "error"); }
  }

  async function handleDeleteVulProject(id) {
    if (!await confirm("Delete this vulnerability file?")) return;
    try {
      const res = await fetch(`${API}/vul-project/${id}`, { method: "DELETE" });
      if (!res.ok) throw new Error();
      push("File deleted");
      fetchVulProjects();
      if (selectedVulId === id) { setVulnerabilities([]); setSelectedVulId(null); }
      setVulCompareIds((prev) => prev.filter((x) => x !== id));
      setRefCounts((prev) => { const n = { ...prev }; delete n[id]; return n; });
    } catch { push("Delete failed", "error"); }
  }

  // ── Vulnerability loading ──────────────────────────────────────────────────

  async function loadVulnerabilities(id) {
    setVulLoading(true); setExpanded({});
    try {
      const res = await fetch(`${API}/vulnerabilities/${id}`);
      if (!res.ok) throw new Error();
      setVulnerabilities(await res.json());
      setSelectedVulId(id);
    } catch { push("Failed to load vulnerabilities", "error"); }
    finally { setVulLoading(false); }
  }

  // ── References ─────────────────────────────────────────────────────────────

  async function fetchRefCount(id) {
    setRefCountLoading((p) => ({ ...p, [id]: true }));
    try {
      const res  = await fetch(`${API}/get-references/count?id=${id}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error);
      setRefCounts((p) => ({ ...p, [id]: data.count }));
    } catch { push("Could not fetch reference count", "error"); setRefCounts((p) => ({ ...p, [id]: "?" })); }
    finally { setRefCountLoading((p) => ({ ...p, [id]: false })); }
  }

  function downloadReferences(id, format = "txt") {
    window.open(`${API}/get-references?id=${id}&format=${format}`, "_blank");
  }

  // ── Filtering / sorting ────────────────────────────────────────────────────

  let displayedComponents = comp;
  if (searchTerm.trim()) {
    const lower = searchTerm.toLowerCase();
    displayedComponents = comp.filter((item) =>
      selectedFields.some((f) => { const v = getValueByPath(item, f); return v && String(v).toLowerCase().includes(lower); })
    );
  }
  if (sortConfig.key) {
    displayedComponents = [...displayedComponents].sort((a, b) => {
      const av = getValueByPath(a, sortConfig.key), bv = getValueByPath(b, sortConfig.key);
      const an = Number(av), bn = Number(bv);
      const cmp = !isNaN(an) && !isNaN(bn) ? an - bn : String(av).localeCompare(String(bv));
      return sortConfig.direction === "asc" ? cmp : -cmp;
    });
  }

  function filterVulnerabilities(vulns) {
    return vulns.filter((v) => {
      const level = SEVERITY_RANK[v.severity] ?? 0;
      let sevOk = true;
      if (severityFilter.mode === "exact" && severityFilter.value) sevOk = v.severity === severityFilter.value;
      if (severityFilter.mode === "above" && severityFilter.value) sevOk = level > SEVERITY_RANK[severityFilter.value];
      if (severityFilter.mode === "below" && severityFilter.value) sevOk = level < SEVERITY_RANK[severityFilter.value];
      if (severityFilter.mode === "range") sevOk = level >= SEVERITY_RANK[severityFilter.min] && level <= SEVERITY_RANK[severityFilter.max];
      const statusOk = statusFilter === "affected" ? v.status !== "fixed" : statusFilter === "fixed" ? v.status === "fixed" : true;
      const searchOk = !vulSearchTerm.trim() || (v.id || "").toLowerCase().includes(vulSearchTerm.toLowerCase());
      return sevOk && statusOk && searchOk;
    });
  }

  function groupVulnerabilities(vulns) {
    return vulns.reduce((acc, v) => { (acc[v.package] = acc[v.package] || []).push(v); return acc; }, {});
  }

  const filteredVulns = filterVulnerabilities(vulnerabilities);
  const groupedVulns  = groupVulnerabilities(filteredVulns);
  const vulSummary = {
    new:      vulDifferences.filter((d) => d.change_type === "new").length,
    resolved: vulDifferences.filter((d) => d.change_type === "resolved").length,
    changed:  vulDifferences.filter((d) => d.change_type === "changed").length,
  };

  // ── Reusable vul project row ───────────────────────────────────────────────

  function VulProjectRow({ proj }) {
    return (
      <li style={{ display: "flex", alignItems: "center", gap: 8, padding: "6px 0", flexWrap: "wrap" }}>
        <button className="primary" onClick={() => loadVulnerabilities(proj.id)} style={{ minWidth: 180, textAlign: "left" }}>
          {proj.name}
        </button>
        <button onClick={() => fetchRefCount(proj.id)} style={{ minWidth: 140 }}>
          {refCountLoading[proj.id] ? "Counting…"
            : refCounts[proj.id] != null ? `${refCounts[proj.id]} References`
            : "Count References"}
        </button>
        <button onClick={() => downloadReferences(proj.id, "txt")}>Download .txt</button>
        <button onClick={() => downloadReferences(proj.id, "csv")}>Download .csv</button>
        <button className="danger" onClick={() => handleDeleteVulProject(proj.id)}>Delete</button>
      </li>
    );
  }

  // ── Render ─────────────────────────────────────────────────────────────────

  return (
    <div className="app-container">
      {Dialog}
      <Toast toasts={toasts} />

      <header>
        <h1>SBOM COMPONENT DATA</h1>
        <button className="theme-toggle" onClick={toggleTheme}>
          {theme === "light" ? "🌙 Dark" : "☀️ Light"}
        </button>
      </header>

      <div className="mode-buttons">
        {[
          { key: "parser",          label: "Single File Parser" },
          { key: "compare",         label: "Comparison Dashboard" },
          { key: "vulnerabilities", label: "Vulnerabilities Dashboard" },
          { key: "vul-compare",     label: "Vulnerability Compare" },
        ].map(({ key, label }) => (
          <button key={key} onClick={() => setMode(key)} className={mode === key ? "primary" : ""}>{label}</button>
        ))}
      </div>

      {/* ── PARSER ── */}
      {mode === "parser" && (
        <main>
          <h3>Upload File</h3>
          <div className="upload-section">
            <input type="text" placeholder="Project name (optional)" value={projectName} onChange={(e) => setProjectName(e.target.value)} style={{ marginBottom: 8 }} />
            <input type="file" accept=".json" onChange={handleUpload} disabled={parserLoading} />
            {parserLoading && <span style={{ marginLeft: 10, color: "var(--text-muted)" }}>Uploading…</span>}
          </div>

          <h3>Load From Saved Projects</h3>
          {savedProjects.length === 0 ? <p className="empty-state">No projects uploaded yet.</p> : (
            <ul>
              {savedProjects.map((proj) => (
                <li key={proj.id} style={{ display: "flex", alignItems: "center", gap: 8, padding: "4px 0" }}>
                  <button onClick={async () => {
                    const res  = await fetch(`${API}/project/${proj.id}`);
                    const data = await res.json();
                    const components = data.components || [];
                    setComp(components);
                    if (components.length > 0) {
                      const { available, selected } = computeFields(components, 5);
                      setAvailableFields(available); setSelectedFields(selected);
                    }
                  }}>{proj.name}</button>
                  <span style={{ color: "var(--text-faint)", fontSize: 12 }}>{proj.upload_date?.slice(0, 10)}</span>
                  <button className="danger" onClick={() => handleDeleteProject(proj.id)}>Delete</button>
                </li>
              ))}
            </ul>
          )}

          {comp.length > 0 && (
            <>
              <div className="field-selector">
                <strong>Toggle fields:</strong>
                {availableFields.map((field) => (
                  <label key={field} className="field-checkbox">
                    <input type="checkbox" checked={selectedFields.includes(field)}
                      onChange={() => setSelectedFields((prev) => prev.includes(field) ? prev.filter((f) => f !== field) : [...prev, field])} />
                    {field}
                  </label>
                ))}
              </div>
              <div className="table-wrapper">
                <table>
                  <thead>
                    <tr>
                      {selectedFields.map((field) => (
                        <th key={field} style={{ cursor: "pointer" }}
                          onClick={() => setSortConfig((prev) => ({ key: field, direction: prev.key === field && prev.direction === "asc" ? "desc" : "asc" }))}>
                          {field.toUpperCase()}{sortConfig.key === field && (sortConfig.direction === "asc" ? " ↑" : " ↓")}
                        </th>
                      ))}
                    </tr>
                    <tr>
                      <td colSpan={selectedFields.length}>
                        <input type="text" placeholder="Search…" value={searchTerm} onChange={(e) => setSearchTerm(e.target.value)} style={{ width: "100%" }} />
                      </td>
                    </tr>
                  </thead>
                  <tbody>
                    {displayedComponents.map((item, i) => (
                      <tr key={i}>
                        {selectedFields.map((field) => (
                          <td key={field}>{field === "licenses" ? renderLicense(item) : String(getValueByPath(item, field) ?? "")}</td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="footer-count">{displayedComponents.length} of {comp.length} components{searchTerm && ` matching "${searchTerm}"`}</p>
            </>
          )}
        </main>
      )}

      {/* ── COMPARE ── */}
      {mode === "compare" && (
        <main>
          <h2>Upload Project to Compare</h2>
          <div className="upload-section">
            <input type="text" placeholder="Project name (optional)" value={compareName} onChange={(e) => setCompareName(e.target.value)} style={{ marginBottom: 8 }} />
            <input type="file" accept=".json" onChange={async (e) => {
              const file = e.target.files[0];
              if (!file) return;
              const form = new FormData();
              form.append("file", file);
              form.append("project_name", compareName || file.name);
              const res = await fetch(`${API}/upload`, { method: "POST", body: form });
              if (!res.ok) { const d = await res.json(); push(d.error || "Upload failed", "error"); return; }
              e.target.value = ""; push("Project uploaded"); fetchProjects();
            }} />
          </div>

          <h3>Select Two Projects to Compare</h3>
          {savedProjects.length === 0 ? <p className="empty-state">No projects uploaded yet.</p> : (
            <ul>
              {savedProjects.map((proj) => {
                const id = Number(proj.id);
                return (
                  <li key={id} style={{ display: "flex", alignItems: "center", gap: 8, padding: "4px 0" }}>
                    <input type="checkbox" checked={selectedIds.includes(id)}
                      onChange={() => setSelectedIds((prev) => prev.includes(id) ? prev.filter((x) => x !== id) : prev.length < 2 ? [...prev, id] : prev)} />
                    <span className="project-info">
                      {proj.name}
                      <span style={{ color: "var(--text-faint)", fontSize: 12, marginLeft: 6 }}>{proj.upload_date?.slice(0, 10)}</span>
                    </span>
                    <button className="danger" onClick={() => handleDeleteProject(proj.id)}>Delete</button>
                  </li>
                );
              })}
            </ul>
          )}

          <div style={{ display: "flex", gap: 10, alignItems: "center", margin: "12px 0" }}>
            <button className="primary" disabled={selectedIds.length !== 2 || compareLoading} onClick={async () => {
              setCompareLoading(true);
              try {
                const projects = savedProjects.filter((p) => selectedIds.includes(Number(p.id)));
                setComparedNames([projects[0]?.name, projects[1]?.name]);
                const res = await fetch(`${API}/compare`, {
                  method: "POST", headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ id1: selectedIds[0], id2: selectedIds[1] }),
                });
                if (!res.ok) throw new Error((await res.json()).error);
                const data = await res.json();
                const diffs = Array.isArray(data) ? data : data.data || [];
                setDifferences(diffs);
                if (diffs.length === 0) push("No differences found — files are identical", "warning");
              } catch (err) { push(err.message || "Comparison failed", "error"); }
              finally { setCompareLoading(false); }
            }}>
              {compareLoading ? "Comparing…" : "Compare Selected"}
            </button>
            {selectedIds.length > 0 && (
              <button onClick={() => { setSelectedIds([]); setDifferences([]); setComparedNames([]); }}>Clear selection</button>
            )}
          </div>

          {differences.length > 0 && (
            <>
              <p style={{ color: "var(--text-muted)", fontSize: 13 }}>{differences.length} difference{differences.length !== 1 ? "s" : ""} found</p>
              <div className="table-wrapper">
                <table style={{ marginTop: 8 }}>
                  <thead>
                    <tr>
                      <th>Component</th><th>Field</th>
                      <th>{comparedNames[0] || "File 1"}</th>
                      <th>{comparedNames[1] || "File 2"}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {differences.map((diff, i) => (
                      <tr key={i}>
                        <td>{diff.component}</td><td>{diff.field}</td>
                        <td className="old-value">{String(diff.file1 ?? "—")}</td>
                        <td className="new-value">{String(diff.file2 ?? "—")}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </main>
      )}

      {/* ── VULNERABILITIES ── */}
      {mode === "vulnerabilities" && (
        <main>
          <h3>Upload Vulnerability File</h3>
          <div className="upload-section">
            <input type="file" accept=".json" onChange={handleVulnUpload} disabled={vulLoading} />
            {vulLoading && <span style={{ marginLeft: 10, color: "var(--text-muted)" }}>Loading…</span>}
          </div>

          <h3>Select Project</h3>
          {vulProjects.length === 0 ? <p className="empty-state">No vulnerability files uploaded yet.</p>
            : <ul>{vulProjects.map((proj) => <VulProjectRow key={proj.id} proj={proj} />)}</ul>}

          {selectedVulId && (
            <div style={{ margin: "16px 0", display: "flex", gap: 16, flexWrap: "wrap", alignItems: "center" }}>
              <div>
                <strong style={{ marginRight: 8 }}>Status:</strong>
                {["all", "affected", "fixed"].map((val) => (
                  <label key={val} style={{ marginRight: 10 }}>
                    <input type="radio" value={val} checked={statusFilter === val} onChange={(e) => setStatusFilter(e.target.value)} />
                    {" "}{val.charAt(0).toUpperCase() + val.slice(1)}
                  </label>
                ))}
              </div>
              <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                <strong>Severity:</strong>
                <select value={severityFilter.mode} onChange={(e) => setSeverityFilter({ mode: e.target.value, value: "", min: "", max: "" })}>
                  <option value="all">All</option>
                  <option value="exact">Exact</option>
                  <option value="above">Above</option>
                  <option value="below">Below</option>
                  <option value="range">Range</option>
                </select>
                {["exact", "above", "below"].includes(severityFilter.mode) && (
                  <select value={severityFilter.value} onChange={(e) => setSeverityFilter((p) => ({ ...p, value: e.target.value }))}>
                    <option value="">Select…</option>
                    {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((s) => <option key={s}>{s}</option>)}
                  </select>
                )}
                {severityFilter.mode === "range" && (
                  <>
                    <select value={severityFilter.min} onChange={(e) => setSeverityFilter((p) => ({ ...p, min: e.target.value }))}>
                      <option value="">Min</option>
                      {["LOW", "MEDIUM", "HIGH", "CRITICAL"].map((s) => <option key={s}>{s}</option>)}
                    </select>
                    <span>–</span>
                    <select value={severityFilter.max} onChange={(e) => setSeverityFilter((p) => ({ ...p, max: e.target.value }))}>
                      <option value="">Max</option>
                      {["LOW", "MEDIUM", "HIGH", "CRITICAL"].map((s) => <option key={s}>{s}</option>)}
                    </select>
                  </>
                )}
              </div>
            </div>
          )}

          {selectedVulId && vulnerabilities.length > 0 && (
            <>
              <SeveritySummary vulns={filteredVulns} />
              <input type="text" placeholder="Search by CVE ID…" value={vulSearchTerm} onChange={(e) => setVulSearchTerm(e.target.value)}
                style={{ marginBottom: 10, width: "100%", maxWidth: 400 }} />
              <div className="table-wrapper">
                <table>
                  <thead>
                    <tr><th></th><th>ID</th><th>Package</th><th>Installed</th><th>Fixed</th><th>Status</th><th>Severity</th><th>CVSS</th></tr>
                  </thead>
                  <tbody>
                    {Object.entries(groupedVulns).map(([pkg, vulns]) => (
                      <React.Fragment key={pkg}>
                        <tr onClick={() => setExpanded((p) => ({ ...p, [pkg]: !p[pkg] }))}
                          className="group-row">
                          <td>{expanded[pkg] ? "▼" : "▶"}</td>
                          <td>{pkg}</td>
                          <td colSpan={5}>{vulns.length} vulnerabilit{vulns.length === 1 ? "y" : "ies"}</td>
                        </tr>
                        {expanded[pkg] && vulns.map((v, i) => {
                          const cvssKey = pkg + i;
                          const hasCvss = v.cvss && Object.keys(v.cvss).length > 0;
                          return (
                            <React.Fragment key={cvssKey}>
                              <tr>
                                <td />
                                <td className="hoverable"
                                  onMouseEnter={v.title ? (e) => showTooltip(e, <><strong>{v.id}</strong><br />{v.title}</>) : undefined}
                                  onMouseMove={v.title ? moveTooltip : undefined}
                                  onMouseLeave={v.title ? hideTooltip : undefined}>{v.id}</td>
                                <td className="hoverable"
                                  onMouseEnter={v.description ? (e) => showTooltip(e, v.description) : undefined}
                                  onMouseMove={v.description ? moveTooltip : undefined}
                                  onMouseLeave={v.description ? hideTooltip : undefined}>{pkg}</td>
                                <td>{v.installed}</td>
                                <td>{v.fixed || "Not fixed"}</td>
                                <td style={{ color: v.status === "fixed" ? "#16a34a" : "#dc2626", fontWeight: 500 }}>{v.status}</td>
                                <td style={{ fontWeight: "bold", color: SEVERITY_COLOR[v.severity] || "#6b7280" }}>{v.severity}</td>
                                <td>
                                  {hasCvss && (
                                    <button
                                      onClick={() => setCvssExpanded((p) => ({ ...p, [cvssKey]: !p[cvssKey] }))}
                                      style={{ fontSize: 11, padding: "2px 8px", borderRadius: 4, border: "1px solid #cbd5e1",
                                        background: cvssExpanded[cvssKey] ? "#eff6ff" : "#fff",
                                        color: cvssExpanded[cvssKey] ? "#1d4ed8" : "#64748b", cursor: "pointer" }}
                                    >
                                      CVSS {cvssExpanded[cvssKey] ? "▲" : "▼"}
                                    </button>
                                  )}
                                </td>
                              </tr>
                              {hasCvss && cvssExpanded[cvssKey] && (
                                <tr>
                                  <td colSpan={8} style={{ padding: "0 0 8px 32px" }}>
                                    <CvssPanel cvss={v.cvss} />
                                  </td>
                                </tr>
                              )}
                            </React.Fragment>
                          );
                        })}
                      </React.Fragment>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="footer-count">
                {Object.values(groupedVulns).reduce((a, v) => a + v.length, 0)} vulnerabilities
                across {Object.keys(groupedVulns).length} packages
                {vulSearchTerm && ` matching "${vulSearchTerm}"`}
              </p>
            </>
          )}
          {selectedVulId && !vulLoading && vulnerabilities.length === 0 && (
            <p className="empty-state">No vulnerabilities found in this file.</p>
          )}
        </main>
      )}

      {/* ── VUL-COMPARE ── */}
      {mode === "vul-compare" && (
        <main>
          <h2>Compare Two Vulnerability Files</h2>
          <h3>Upload Vulnerability File</h3>
          <div className="upload-section">
            <input type="file" accept=".json" onChange={handleVulnUpload} disabled={vulLoading} />
          </div>

          <h3>Select Two Files to Compare</h3>
          {vulProjects.length === 0 ? <p className="empty-state">No files uploaded yet — upload one above.</p> : (
            <ul>
              {vulProjects.map((proj) => {
                const id      = proj.id;
                const checked = vulCompareIds.includes(id);
                const maxed   = vulCompareIds.length >= 2 && !checked;
                return (
                  <li key={id} style={{ display: "flex", alignItems: "center", gap: 8, padding: "4px 0" }}>
                    <input type="checkbox" checked={checked} disabled={maxed}
                      onChange={() => setVulCompareIds((prev) => prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id])} />
                    <span className="project-info" style={{ opacity: maxed ? 0.45 : 1 }}>{proj.name}</span>
                  </li>
                );
              })}
            </ul>
          )}

          <div style={{ display: "flex", gap: 10, alignItems: "center", margin: "12px 0" }}>
            <button className="primary" disabled={vulCompareIds.length !== 2 || vulCompareLoading} onClick={async () => {
              setVulCompareLoading(true);
              try {
                const names = vulCompareIds.map((id) => vulProjects.find((p) => p.id === id)?.name);
                setVulComparedNames(names); setVulDifferences([]);
                const res = await fetch(`${API}/compare-vul`, {
                  method: "POST", headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ id1: vulCompareIds[0], id2: vulCompareIds[1] }),
                });
                if (!res.ok) throw new Error((await res.json()).error);
                const data = await res.json();
                setVulDifferences(data);
                if (data.length === 0) push("No differences found — files are identical", "warning");
              } catch (err) { push(err.message || "Comparison failed", "error"); }
              finally { setVulCompareLoading(false); }
            }}>
              {vulCompareLoading ? "Comparing…" : "Compare Selected"}
            </button>
            {vulCompareIds.length > 0 && (
              <button onClick={() => { setVulCompareIds([]); setVulDifferences([]); setVulComparedNames([]); }}>Clear selection</button>
            )}
          </div>

          {vulComparedNames.length > 0 && vulDifferences.length > 0 && (
            <div className="compare-summary">
              <span className="summary-tag tag-new">🆕 {vulSummary.new} New</span>
              <span className="summary-tag tag-resolved">✅ {vulSummary.resolved} Resolved</span>
              <span className="summary-tag tag-changed">🔄 {vulSummary.changed} Changed</span>
            </div>
          )}

          {vulDifferences.length > 0 && (
            <div className="table-wrapper">
              <table style={{ marginTop: 12 }}>
                <thead>
                  <tr>
                    <th>CVE ID</th><th>Package</th><th>Change</th>
                    <th>Severity ({vulComparedNames[1] || "File 2"})</th>
                    <th>Status ({vulComparedNames[1] || "File 2"})</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {vulDifferences.map((diff, i) => (
                    <tr key={i} className={diff.change_type === "new" ? "row-new" : diff.change_type === "resolved" ? "row-resolved" : "row-changed"}>
                      <td>{diff.id}</td>
                      <td>{diff.package}</td>
                      <td style={{ fontWeight: "bold" }}>
                        {diff.change_type === "new" && "🆕 New"}
                        {diff.change_type === "resolved" && "✅ Resolved"}
                        {diff.change_type === "changed"  && "🔄 Changed"}
                      </td>
                      <td style={{ fontWeight: "bold", color: SEVERITY_COLOR[diff.severity] }}>{diff.severity}</td>
                      <td>{diff.status}</td>
                      <td>
                        {diff.change_type === "changed" && diff.changed_fields?.map((f) => (
                          <div key={f}><b>{f}:</b> {diff.file1_values[f]} → {diff.file2_values[f]}</div>
                        ))}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </main>
      )}

      {tooltip.visible && tooltip.content && (
        <div className="global-tooltip" style={{
          left: tooltip.flipX ? tooltip.x - TOOLTIP_W - 14 : tooltip.x + 14,
          top:  tooltip.flipY ? tooltip.y - TOOLTIP_H      : tooltip.y + 10,
        }}>
          {tooltip.content}
        </div>
      )}
    </div>
  );
}
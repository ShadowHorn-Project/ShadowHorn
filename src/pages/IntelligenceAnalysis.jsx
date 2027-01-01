import React, { useState, useEffect, useRef, useContext, useCallback } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";
import { ThemeContext } from "../contexts/ThemeContext";
import { authFetch } from "../utils/auth";

import virusTotalIcon from "../assets/icons/virustotal.png";
import shodanIcon from "../assets/icons/shodan.png";
import abuseipdbIcon from "../assets/icons/abuseipdb.png";
import alienvaultIcon from "../assets/icons/alienvault.png";
import abusechIcon from "../assets/icons/abusech.png";
import nvdIcon from "../assets/icons/nvd.png";

const IOC_TYPES = {
  ip: { label: "IP Address", cls: "bg-blue-500/15 text-blue-400 border-blue-500/30" },
  domain: { label: "Domain", cls: "bg-violet-500/15 text-violet-400 border-violet-500/30" },
  url: { label: "URL", cls: "bg-sky-500/15 text-sky-400 border-sky-500/30" },
  hash: { label: "File Hash", cls: "bg-orange-500/15 text-orange-400 border-orange-500/30" },
  cve: { label: "CVE", cls: "bg-red-500/15 text-red-400 border-red-500/30" },
  unknown: { label: "Unknown", cls: "bg-zinc-500/15 text-zinc-400 border-zinc-500/30" },
};

const SEVERITY_CONFIG = {
  critical: { dot: "bg-red-500", badge: "bg-red-500/15 text-red-400 border-red-500/30", text: "text-red-400", label: "CRITICAL" },
  high: { dot: "bg-orange-500", badge: "bg-orange-500/15 text-orange-400 border-orange-500/30", text: "text-orange-400", label: "HIGH" },
  medium: { dot: "bg-amber-500", badge: "bg-amber-500/15 text-amber-400 border-amber-500/30", text: "text-amber-400", label: "MEDIUM" },
  low: { dot: "bg-blue-500", badge: "bg-blue-500/15 text-blue-400 border-blue-500/30", text: "text-blue-400", label: "LOW" },
  clean: { dot: "bg-emerald-500", badge: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30", text: "text-emerald-400", label: "CLEAN" },
  unknown: { dot: "bg-zinc-500", badge: "bg-zinc-500/15 text-zinc-400 border-zinc-500/30", text: "text-zinc-400", label: "N/A" },
};

const SOURCE_LABELS = {
  virustotal: "VirusTotal",
  shodan: "Shodan",
  internetdb: "Shodan InternetDB (Keyless)",
  abuseipdb: "AbuseIPDB",
  alienvault_otx: "AlienVault OTX",
  threatfox: "ThreatFox",
  urlhaus: "URLhaus",
  malwarebazaar: "MalwareBazaar",
  nvd: "NVD / CVE",
  cisa_kev: "CISA KEV (Exploited)",
  epss: "FIRST EPSS",
};

const SOURCE_ICONS = {
  virustotal: virusTotalIcon,
  shodan: shodanIcon,
  abuseipdb: abuseipdbIcon,
  alienvault_otx: alienvaultIcon,
  threatfox: abusechIcon,
  urlhaus: abusechIcon,
  malwarebazaar: abusechIcon,
  nvd: nvdIcon,
};

function detectIOCType(value) {
  value = (value || "")
    .trim()
    .replace(/^hxxps/i, "https")
    .replace(/^hxxp/i, "http")
    .replace(/\[\.\]/g, ".")
    .replace(/\(\.\)/g, ".")
    .replace(/\[:\]/g, ":");
  if (!value) return "unknown";
  if (/^CVE-\d{4}-\d{4,}$/i.test(value)) return "cve";
  if (/^https?:\/\//i.test(value)) return "url";
  if (/^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/.test(value)) return "ip";
  if (
    /^[0-9a-fA-F:]+$/.test(value) &&
    value.split(":").length >= 3 &&
    value.split(":").length <= 8 &&
    value.split("::").length <= 2 &&
    value.split(":").every((g) => g.length <= 4)
  ) return "ip";
  if (/^[0-9a-fA-F]{32}$/.test(value) || /^[0-9a-fA-F]{40}$/.test(value) || /^[0-9a-fA-F]{64}$/.test(value)) return "hash";
  if (/^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}$/.test(value)) return "domain";
  return "unknown";
}

const ScoreGauge = ({ score, severity }) => {
  const config = SEVERITY_CONFIG[severity] || SEVERITY_CONFIG.unknown;
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (score / 100) * circumference;

  return (
    <div className="flex flex-col items-center">
      <div className="relative w-32 h-32">
        <svg className="w-full h-full -rotate-90" viewBox="0 0 128 128">
          <circle cx="64" cy="64" r={radius} fill="none" stroke="currentColor" strokeWidth="8" className="text-zinc-500/20" />
          <circle
            cx="64"
            cy="64"
            r={radius}
            fill="none"
            strokeWidth="8"
            strokeLinecap="round"
            stroke="currentColor"
            className={config.text}
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            style={{ transition: "stroke-dashoffset 0.7s ease-out" }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-2xl font-semibold tabular-nums">{score}</span>
          <span className={`text-[10.5px] font-mono font-semibold mt-0.5 ${config.text}`}>{config.label}</span>
        </div>
      </div>
    </div>
  );
};

const SourceTab = ({ name, icon, data, isDark }) => {
  const [expanded, setExpanded] = useState(false);
  if (!data) return null;
  const hasError = !!data.error;
  const borderCls = isDark ? "border-[#20222b]" : "border-zinc-200";

  return (
    <div className="app-surface rounded-lg overflow-hidden mb-2.5">
      <button
        onClick={() => setExpanded(!expanded)}
        className={`w-full flex items-center justify-between px-4 py-2.5 transition cursor-pointer ${
          isDark ? "hover:bg-white/[0.03]" : "hover:bg-zinc-50"
        }`}
      >
        <div className="flex items-center gap-2.5">
          {icon && <img src={icon} alt="" className="w-4 h-4 rounded-sm object-contain" />}
          <span className="font-medium text-[13px]">{name}</span>
          <span className={`w-1.5 h-1.5 rounded-full ${hasError ? "bg-red-500" : "bg-emerald-500"}`} />
        </div>
        <span className={`text-[11px] font-mono ${isDark ? "text-zinc-500" : "text-zinc-400"}`}>
          {expanded ? "Hide" : "JSON"}
        </span>
      </button>
      {expanded && (
        <div className={`px-4 py-3 border-t text-[12px] ${borderCls} ${isDark ? "bg-[#0b0c10]" : "bg-zinc-50"}`}>
          {hasError ? (
            <p className="text-red-400">{data.error}</p>
          ) : (
            <pre className={`whitespace-pre-wrap break-words text-[11.5px] max-h-80 overflow-auto font-mono ${isDark ? "text-zinc-300" : "text-zinc-700"}`}>
              {JSON.stringify(data, null, 2)}
            </pre>
          )}
        </div>
      )}
    </div>
  );
};

const KeyFindings = ({ result, isDark }) => {
  if (!result || !result.sources) return null;

  const findings = [];
  const sources = result.sources;

  const vt = sources.virustotal;
  if (vt && !vt.error) {
    if (vt.malicious > 0) findings.push({ severity: "critical", text: `VirusTotal: ${vt.detection_ratio} engines flagged as malicious` });
    else if (vt.suspicious > 0) findings.push({ severity: "medium", text: `VirusTotal: ${vt.suspicious} engines flagged as suspicious` });
    else findings.push({ severity: "clean", text: `VirusTotal: No detections (${vt.total_engines} engines scanned)` });
  }

  const abuse = sources.abuseipdb;
  if (abuse && !abuse.error) {
    if (abuse.abuse_confidence_score >= 75) findings.push({ severity: "critical", text: `AbuseIPDB: ${abuse.abuse_confidence_score}% abuse confidence, ${abuse.total_reports} reports` });
    else if (abuse.abuse_confidence_score >= 25) findings.push({ severity: "medium", text: `AbuseIPDB: ${abuse.abuse_confidence_score}% confidence, ${abuse.total_reports} reports` });
    else findings.push({ severity: "clean", text: `AbuseIPDB: Low abuse confidence (${abuse.abuse_confidence_score}%)` });
    if (abuse.is_tor) findings.push({ severity: "high", text: "AbuseIPDB: Known Tor exit node" });
  }

  const sh = sources.shodan;
  if (sh && !sh.error && sh.found) {
    const vulnCount = sh.vuln_count || 0;
    const portCount = sh.open_port_count || 0;
    findings.push({
      severity: vulnCount > 0 ? "high" : "low",
      text: `Shodan: ${portCount} open port(s), ${vulnCount} known vulnerability(ies)`,
    });
    if (sh.os) findings.push({ severity: "low", text: `Shodan: OS detected as ${sh.os}` });
  }

  const otx = sources.alienvault_otx;
  if (otx && !otx.error) {
    const pulseCount = otx.pulse_count || 0;
    findings.push({
      severity: pulseCount > 5 ? "high" : pulseCount > 0 ? "medium" : "clean",
      text: pulseCount > 0 ? `AlienVault OTX: Found in ${pulseCount} threat pulse(s)` : "AlienVault OTX: Not found in threat pulses",
    });
  }

  const tf = sources.threatfox;
  if (tf && tf.found) findings.push({ severity: "critical", text: `ThreatFox: ${tf.count} IOC match(es) — ${tf.results?.[0]?.malware || "malware"}` });

  const uh = sources.urlhaus;
  if (uh && uh.found) findings.push({ severity: "critical", text: `URLhaus: Malicious (${uh.threat || "malware distribution"})` });

  const mb = sources.malwarebazaar;
  if (mb && mb.found) findings.push({ severity: "critical", text: `MalwareBazaar: Known malware — ${mb.samples?.[0]?.signature || "unclassified"}` });

  const nvd = sources.nvd;
  if (nvd && nvd.found) {
    findings.push({
      severity: nvd.score >= 9 ? "critical" : nvd.score >= 7 ? "high" : nvd.score >= 4 ? "medium" : "low",
      text: `NVD: ${nvd.cve_id} — CVSS ${nvd.score} (${nvd.severity}) — ${(nvd.description || "").substring(0, 140)}`,
    });
  }

  const kev = sources.cisa_kev;
  if (kev && kev.in_kev) {
    findings.push({
      severity: "critical",
      text: `CISA KEV: ACTIVELY EXPLOITED (${kev.vendor} ${kev.product}) — added ${kev.date_added}, ransomware: ${kev.known_ransomware_campaign_use || "Unknown"}`,
    });
  }

  const epss = sources.epss;
  if (epss && epss.found) {
    const pct = epss.probability_percent || 0;
    findings.push({
      severity: pct >= 50 ? "critical" : pct >= 15 ? "high" : pct >= 5 ? "medium" : "low",
      text: `FIRST EPSS: ${pct}% exploitation probability (top ${(100 - (epss.percentile || 0)).toFixed(1)}% of CVEs)`,
    });
  }

  const idb = sources.internetdb;
  if (idb && idb.found) {
    const vCount = idb.vuln_count || 0;
    const pCount = idb.open_port_count || 0;
    findings.push({
      severity: vCount > 0 ? "high" : pCount > 5 ? "medium" : "low",
      text: `Shodan InternetDB (keyless): ${pCount} open port(s) [${(idb.ports || []).slice(0, 8).join(", ")}], ${vCount} CVE(s)`,
    });
  }

  if (findings.length === 0) return null;

  const borderCls = isDark ? "border-[#20222b]" : "border-zinc-200";
  const divideCls = isDark ? "divide-[#20222b]" : "divide-zinc-200";

  return (
    <div className="app-surface rounded-lg overflow-hidden">
      <div className={`px-4 py-2.5 border-b text-[13px] font-semibold ${borderCls}`}>
        Key Findings ({findings.length})
      </div>
      <div className={`divide-y ${divideCls}`}>
        {findings.map((f, i) => {
          const sev = SEVERITY_CONFIG[f.severity] || SEVERITY_CONFIG.unknown;
          return (
            <div key={i} className="px-4 py-2.5 flex items-start gap-2.5 text-[12.5px]">
              <span className={`mt-1.5 w-2 h-2 rounded-full shrink-0 ${sev.dot}`} />
              <span className={isDark ? "text-zinc-200" : "text-zinc-800"}>{f.text}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
};

const HistoryTable = ({ history, onSelect, isDark }) => {
  if (!history || history.length === 0) return null;
  const borderCls = isDark ? "border-[#20222b]" : "border-zinc-200";
  const divideCls = isDark ? "divide-[#20222b]" : "divide-zinc-200";
  const mutedCls = isDark ? "text-zinc-400" : "text-zinc-500";
  const rowHoverCls = isDark ? "hover:bg-white/[0.025]" : "hover:bg-zinc-50";

  return (
    <div className="app-surface rounded-lg overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full text-left text-[12px]">
          <thead>
            <tr className={`border-b text-[11px] font-medium ${borderCls} ${mutedCls}`}>
              <th className="px-4 py-2.5">IOC</th>
              <th className="px-3 py-2.5">Type</th>
              <th className="px-3 py-2.5">Score</th>
              <th className="px-3 py-2.5">Severity</th>
              <th className="px-4 py-2.5">Looked Up</th>
            </tr>
          </thead>
          <tbody className={`divide-y ${divideCls}`}>
            {history.map((item, idx) => {
              const sev = SEVERITY_CONFIG[item.threat_score?.severity] || SEVERITY_CONFIG.unknown;
              const tcfg = IOC_TYPES[item.ioc_type] || IOC_TYPES.unknown;
              return (
                <tr key={idx} onClick={() => onSelect(item.ioc)} className={`cursor-pointer transition ${rowHoverCls}`}>
                  <td className="px-4 py-2.5 font-mono truncate max-w-[280px]">{item.ioc}</td>
                  <td className="px-3 py-2.5">
                    <span className={`px-2 py-0.5 rounded border text-[10.5px] font-mono ${tcfg.cls}`}>{tcfg.label}</span>
                  </td>
                  <td className="px-3 py-2.5 font-mono font-semibold tabular-nums">{item.threat_score?.score ?? "—"}</td>
                  <td className="px-3 py-2.5">
                    <span className={`px-2 py-0.5 rounded border text-[10.5px] font-mono ${sev.badge}`}>{sev.label}</span>
                  </td>
                  <td className={`px-4 py-2.5 font-mono text-[11px] ${mutedCls}`}>
                    {item.looked_up_at ? new Date(item.looked_up_at).toLocaleString() : "—"}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
};

const CVESearch = ({ isDark }) => {
  const [query, setQuery] = useState("");
  const [results, setResults] = useState(null);
  const [cveError, setCveError] = useState("");
  const [loading, setLoading] = useState(false);

  const borderCls = isDark ? "border-[#20222b]" : "border-zinc-200";
  const divideCls = isDark ? "divide-[#20222b]" : "divide-zinc-200";
  const mutedCls = isDark ? "text-zinc-400" : "text-zinc-500";
  const inputCls = isDark
    ? "bg-[#16181f] border-[#262934] text-zinc-100 placeholder-zinc-500 focus:border-zinc-500"
    : "bg-white border-zinc-300 text-zinc-900 placeholder-zinc-400 focus:border-zinc-500";
  const primaryBtnCls = isDark
    ? "bg-zinc-100 text-zinc-950 hover:bg-white disabled:opacity-40"
    : "bg-zinc-900 text-white hover:bg-zinc-800 disabled:opacity-40";

  const handleSearch = async () => {
    if (!query.trim()) return;
    setLoading(true);
    setCveError("");
    try {
      if (/^CVE-\d{4}-\d{4,}$/i.test(query.trim())) {
        const res = await authFetch(`/api/threat-intel/cve/${encodeURIComponent(query.trim())}`);
        const data = await res.json();
        if (!res.ok || data.error) {
          setCveError(data.error || `CVE lookup failed (HTTP ${res.status})`);
          setResults(null);
        } else {
          setResults(data.found ? { results: [data], total_results: 1 } : { results: [], total_results: 0 });
        }
      } else {
        const res = await authFetch(`/api/threat-intel/cve/search?q=${encodeURIComponent(query.trim())}&limit=15`);
        const data = await res.json();
        if (!res.ok || data.error) {
          setCveError(data.error || `NVD search failed (HTTP ${res.status})`);
          setResults(null);
        } else {
          setResults(data);
        }
      }
    } catch {
      setCveError("Unable to reach CVE lookup service.");
      setResults(null);
    } finally {
      setLoading(false);
    }
  };

  const severityColor = (sev) => {
    const s = (sev || "").toUpperCase();
    if (s === "CRITICAL") return "text-red-400";
    if (s === "HIGH") return "text-orange-400";
    if (s === "MEDIUM") return "text-amber-400";
    if (s === "LOW") return "text-blue-400";
    return mutedCls;
  };

  return (
    <div className="app-surface rounded-lg overflow-hidden">
      <div className={`p-4 border-b space-y-2.5 ${borderCls}`}>
        <div className="text-[13px] font-semibold">NVD CVE &amp; Vulnerability Search</div>
        <div className="flex gap-2">
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && handleSearch()}
            placeholder="CVE-2024-1234 or keyword (e.g. apache, log4j, openssl)"
            className={`flex-1 h-9 px-3 rounded-md border text-[13px] font-mono focus:outline-none ${inputCls}`}
          />
          <button
            onClick={handleSearch}
            disabled={loading || !query.trim()}
            className={`h-9 px-4 rounded-md text-[13px] font-medium cursor-pointer transition ${primaryBtnCls}`}
          >
            {loading ? "Searching..." : "Search"}
          </button>
        </div>
      </div>

      {cveError && (
        <div className="p-3.5 text-[12.5px] text-red-400 bg-red-500/10 border-b border-red-500/20">
          {cveError}
        </div>
      )}

      {results && (
        <div>
          <div className={`px-4 py-2 border-b text-[11.5px] font-mono ${borderCls} ${mutedCls}`}>
            {results.total_results || 0} result(s)
          </div>
          <div className={`divide-y max-h-[520px] overflow-y-auto ${divideCls}`}>
            {(results.results || []).map((cve, i) => (
              <div key={i} className="p-4 space-y-1.5">
                <div className="flex flex-wrap items-center gap-2.5">
                  <span className="font-mono font-semibold text-[13px]">{cve.cve_id}</span>
                  {cve.score > 0 && (
                    <span className={`font-mono text-[12px] font-semibold ${severityColor(cve.severity)}`}>
                      CVSS {cve.score} ({cve.severity})
                    </span>
                  )}
                  <span className={`font-mono text-[11px] ${mutedCls}`}>{cve.published?.split("T")[0]}</span>
                </div>
                <p className={`text-[12px] leading-relaxed ${mutedCls}`}>
                  {(cve.description || "").substring(0, 280)}
                  {cve.description?.length > 280 ? "..." : ""}
                </p>
                {cve.affected_products?.length > 0 && (
                  <div className="flex flex-wrap gap-1 pt-0.5">
                    {cve.affected_products.slice(0, 5).map((p, j) => (
                      <span key={j} className={`px-1.5 py-0.5 rounded border font-mono text-[10.5px] ${borderCls} ${mutedCls}`}>
                        {p.vendor}/{p.product}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

const IntelligenceAnalysis = () => {
  const navigate = useNavigate();
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";

  const [searchParams] = useSearchParams();
  const lastDeepLinkRef = useRef("");
  const [iocInput, setIocInput] = useState("");
  const [detectedType, setDetectedType] = useState("unknown");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [history, setHistory] = useState([]);
  const [activeTab, setActiveTab] = useState("lookup");
  const [bulkText, setBulkText] = useState("");
  const [bulkLoading, setBulkLoading] = useState(false);
  const [bulkResult, setBulkResult] = useState(null);
  const [bulkError, setBulkError] = useState("");

  const [investigations, setInvestigations] = useState([]);
  const [activeInvestigation, setActiveInvestigation] = useState("");
  const [showNewInvModal, setShowNewInvModal] = useState(false);
  const [newInvName, setNewInvName] = useState("");
  const [newInvDesc, setNewInvDesc] = useState("");
  const [newInvTags, setNewInvTags] = useState("");
  const [invCreating, setInvCreating] = useState(false);

  const fetchInvestigations = useCallback(async () => {
    try {
      const res = await authFetch("/api/investigations");
      const data = await res.json();
      setInvestigations(data.investigations || []);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    fetchInvestigations();
  }, [fetchInvestigations]);

  const createInvestigation = async () => {
    if (!newInvName.trim()) return;
    setInvCreating(true);
    try {
      const res = await authFetch("/api/investigations", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: newInvName.trim(),
          description: newInvDesc.trim(),
          tags: newInvTags
            .split(",")
            .map((t) => t.trim())
            .filter(Boolean),
        }),
      });
      const data = await res.json();
      if (data.id) {
        setActiveInvestigation(data.id);
        setShowNewInvModal(false);
        setNewInvName("");
        setNewInvDesc("");
        setNewInvTags("");
        fetchInvestigations();
      }
    } catch {
      // ignore
    } finally {
      setInvCreating(false);
    }
  };

  const fetchHistory = useCallback(async () => {
    try {
      const url = activeInvestigation
        ? `/api/threat-intel/history?limit=30&investigation_id=${activeInvestigation}`
        : "/api/threat-intel/history?limit=30";
      const res = await authFetch(url);
      const data = await res.json();
      setHistory(data.history || []);
    } catch {
      // ignore
    }
  }, [activeInvestigation]);

  useEffect(() => {
    fetchHistory();
  }, [fetchHistory]);

  useEffect(() => {
    setDetectedType(detectIOCType(iocInput));
  }, [iocInput]);

  const handleLookup = async (iocOverride, forceRefresh = false) => {
    const value = iocOverride || iocInput;
    if (!value.trim()) return;
    setLoading(true);
    setError("");
    setResult(null);

    try {
      const body = { ioc: value.trim(), force: Boolean(forceRefresh) };
      if (activeInvestigation) body.investigation_id = activeInvestigation;
      const res = await authFetch("/api/threat-intel/lookup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (data.error) {
        setError(data.error);
      } else {
        setResult(data);
        if (iocOverride) setIocInput(value);
        fetchHistory();
        if (activeInvestigation) fetchInvestigations();
      }
    } catch (e) {
      setError(e.message || "Lookup failed");
    } finally {
      setLoading(false);
    }
  };

  const handleHistorySelect = (ioc) => {
    setIocInput(ioc);
    handleLookup(ioc, false);
    setActiveTab("lookup");
  };

  useEffect(() => {
    const qTab = searchParams.get("tab");
    const qIoc = searchParams.get("ioc");
    if (qTab && ["lookup", "bulk", "cve", "history"].includes(qTab)) setActiveTab(qTab);
    if (qIoc && qIoc.trim() && lastDeepLinkRef.current !== qIoc.trim()) {
      lastDeepLinkRef.current = qIoc.trim();
      setActiveTab("lookup");
      setIocInput(qIoc.trim());
      handleLookup(qIoc.trim());
    }
  }, [searchParams]);

  const handleBulkLookup = async () => {
    if (!bulkText.trim()) return;
    setBulkLoading(true);
    setBulkError("");
    setBulkResult(null);
    try {
      const res = await authFetch("/api/threat-intel/bulk-lookup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: bulkText,
          investigation_id: activeInvestigation || undefined,
          max_iocs: 25,
        }),
      });
      const data = await res.json();
      if (!res.ok) setBulkError(data.error || "Bulk lookup failed");
      else {
        setBulkResult(data);
        fetchHistory();
        fetchInvestigations();
      }
    } catch {
      setBulkError("Unable to connect to server");
    } finally {
      setBulkLoading(false);
    }
  };

  const handleExport = async (format) => {
    const query = activeInvestigation ? `?investigation_id=${encodeURIComponent(activeInvestigation)}` : "";
    try {
      const res = await authFetch(`/api/threat-intel/export/${format}${query}`);
      if (!res.ok) return;
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = format === "stix" ? "shadowhorn-cti-stix21.json" : "shadowhorn-cti-iocs.csv";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch {
      // ignore
    }
  };

  const typeConfig = IOC_TYPES[detectedType] || IOC_TYPES.unknown;
  const score = result?.threat_score?.score ?? null;
  const severity = result?.threat_score?.severity || "unknown";
  const sourceNames = result?.sources ? Object.keys(result.sources) : [];

  const borderCls = isDark ? "border-[#20222b]" : "border-zinc-200";
  const mutedCls = isDark ? "text-zinc-400" : "text-zinc-500";
  const inputCls = isDark
    ? "bg-[#16181f] border-[#262934] text-zinc-100 placeholder-zinc-500 focus:border-zinc-500"
    : "bg-white border-zinc-300 text-zinc-900 placeholder-zinc-400 focus:border-zinc-500";
  const primaryBtnCls = isDark
    ? "bg-zinc-100 text-zinc-950 hover:bg-white disabled:opacity-40"
    : "bg-zinc-900 text-white hover:bg-zinc-800 disabled:opacity-40";
  const secondaryBtnCls = isDark
    ? "bg-[#111217] border-[#262934] text-zinc-300 hover:bg-[#1b1e27] disabled:opacity-40"
    : "bg-white border-zinc-200 text-zinc-700 hover:bg-zinc-50 disabled:opacity-40";

  return (
    <div className="flex h-screen overflow-hidden app-shell">
      <Sidebar />
      <div className="flex-1 flex flex-col px-6 py-4 overflow-auto min-h-0">
        <Topbar />

        <div className="max-w-[1360px] w-full mx-auto space-y-5 pb-10">
          {/* Header */}
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <h1 className="text-xl font-semibold tracking-tight">Threat Intelligence</h1>
              <p className={`text-[13px] mt-0.5 ${mutedCls}`}>
                Single and bulk IOC enrichment with CISA KEV, FIRST EPSS, InternetDB, VirusTotal, Shodan, and STIX 2.1 export.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button onClick={() => handleExport("stix")} className={`h-8 px-3 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}>
                Export STIX 2.1
              </button>
              <button onClick={() => handleExport("csv")} className={`h-8 px-3 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}>
                Export CSV
              </button>
            </div>
          </div>

          {/* Tabs */}
          <div className={`flex items-center gap-6 border-b ${borderCls}`}>
            {[
              { id: "lookup", label: "IOC Lookup" },
              { id: "bulk", label: "Bulk Extractor" },
              { id: "cve", label: "CVE Search" },
              { id: "history", label: `History (${history.length})` },
            ].map((tab) => (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`pb-2.5 text-[13px] font-medium border-b-2 transition cursor-pointer -mb-px ${
                  activeTab === tab.id
                    ? isDark
                      ? "border-zinc-100 text-zinc-100"
                      : "border-zinc-900 text-zinc-900"
                    : `border-transparent ${mutedCls}`
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          {/* Bulk Tab */}
          {activeTab === "bulk" && (
            <div className="space-y-4">
              <div className="app-surface rounded-lg p-4 space-y-3">
                <div>
                  <h3 className="text-[13px] font-semibold">Bulk IOC &amp; Defanged Log Extractor</h3>
                  <p className={`text-[12px] mt-0.5 ${mutedCls}`}>
                    Paste raw alerts, headers, or defanged IOCs (<code className="font-mono">hxxps://bad[.]example[.]com</code>,{" "}
                    <code className="font-mono">1[.]2[.]3[.]4</code>, <code className="font-mono">CVE-2021-44228</code>). Extracts, refangs, and enriches up to 25 indicators.
                  </p>
                </div>
                <textarea
                  rows={6}
                  value={bulkText}
                  onChange={(e) => setBulkText(e.target.value)}
                  placeholder={"Paste logs or indicators here...\nExample: Suspicious callback to hxxps://evil[.]example[.]org from 45[.]33[.]32[.]156 exploiting CVE-2021-44228"}
                  className={`w-full p-3 rounded-md border font-mono text-[12px] focus:outline-none ${inputCls}`}
                />
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <span className={`text-[12px] ${mutedCls}`}>
                    {activeInvestigation ? "Linked to active investigation." : "Tip: pick an investigation on IOC Lookup to group bulk results."}
                  </span>
                  <button
                    onClick={handleBulkLookup}
                    disabled={bulkLoading || !bulkText.trim()}
                    className={`h-9 px-4 rounded-md text-[13px] font-medium cursor-pointer transition ${primaryBtnCls}`}
                  >
                    {bulkLoading ? "Extracting & Enriching..." : "Extract & Enrich All"}
                  </button>
                </div>
              </div>

              {bulkError && (
                <div className="p-3.5 rounded-lg border border-red-500/30 bg-red-500/10 text-red-400 text-[13px]">{bulkError}</div>
              )}

              {bulkResult && (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[13px] font-semibold">Enriched {bulkResult.total_extracted} Indicator(s)</span>
                    <div className="flex flex-wrap gap-1.5">
                      {Object.entries(bulkResult.severity_counts || {}).map(([sev, count]) => (
                        <span
                          key={sev}
                          className={`px-2 py-0.5 rounded border text-[11px] font-mono ${(SEVERITY_CONFIG[sev] || SEVERITY_CONFIG.unknown).badge}`}
                        >
                          {sev.toUpperCase()}: {count}
                        </span>
                      ))}
                    </div>
                  </div>
                  <HistoryTable
                    history={bulkResult.results || []}
                    onSelect={(ioc) => {
                      setIocInput(ioc);
                      setActiveTab("lookup");
                      handleLookup(ioc);
                    }}
                    isDark={isDark}
                  />
                </div>
              )}
            </div>
          )}

          {/* Lookup Tab */}
          {activeTab === "lookup" && (
            <div className="space-y-4">
              {/* Investigation Context Bar */}
              <div className="app-surface rounded-lg p-3.5 space-y-2">
                <div className="flex flex-wrap items-center gap-2.5">
                  <span className={`text-[11px] font-medium uppercase tracking-wide ${mutedCls}`}>Investigation</span>
                  <select
                    value={activeInvestigation}
                    onChange={(e) => setActiveInvestigation(e.target.value)}
                    className={`flex-1 min-w-[220px] h-8 px-2.5 rounded-md border text-[12px] focus:outline-none cursor-pointer ${inputCls}`}
                  >
                    <option value="">General (unassigned)</option>
                    {investigations
                      .filter((inv) => inv.status === "active")
                      .map((inv) => (
                        <option key={inv.id} value={inv.id}>
                          {inv.name} ({inv.ioc_count || 0} IOCs)
                        </option>
                      ))}
                  </select>
                  <button
                    onClick={() => setShowNewInvModal(true)}
                    className={`h-8 px-3 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}
                  >
                    + New Investigation
                  </button>
                </div>
                {activeInvestigation &&
                  (() => {
                    const inv = investigations.find((i) => i.id === activeInvestigation);
                    return inv ? (
                      <div className="flex flex-wrap items-center gap-2 text-[11.5px]">
                        <span className="px-1.5 py-0.5 rounded border border-blue-500/30 bg-blue-500/10 text-blue-400 font-mono text-[10px] uppercase">
                          {inv.status}
                        </span>
                        {inv.description && <span className={mutedCls}>{inv.description}</span>}
                        {inv.tags?.map((tag, i) => (
                          <span key={i} className={`px-1.5 py-0.5 rounded border font-mono text-[10px] ${borderCls} ${mutedCls}`}>
                            #{tag}
                          </span>
                        ))}
                      </div>
                    ) : null;
                  })()}
              </div>

              {/* Search Input */}
              <div className="app-surface rounded-lg p-4 space-y-2.5">
                <div className="flex flex-wrap gap-2">
                  <div className="flex-1 min-w-[260px] relative">
                    <input
                      type="text"
                      value={iocInput}
                      onChange={(e) => setIocInput(e.target.value)}
                      onKeyDown={(e) => e.key === "Enter" && handleLookup()}
                      placeholder="Enter IP, domain, URL, SHA256/MD5 hash, or CVE ID..."
                      className={`w-full h-9 px-3 pr-24 rounded-md border text-[13px] font-mono focus:outline-none ${inputCls}`}
                    />
                    {iocInput && (
                      <span className={`absolute right-2 top-1/2 -translate-y-1/2 px-1.5 py-0.5 rounded border text-[10px] font-mono ${typeConfig.cls}`}>
                        {typeConfig.label}
                      </span>
                    )}
                  </div>
                  <button
                    onClick={() => handleLookup()}
                    disabled={loading || !iocInput.trim()}
                    className={`h-9 px-4 rounded-md text-[13px] font-medium cursor-pointer transition shrink-0 ${primaryBtnCls}`}
                  >
                    {loading ? "Analyzing..." : "Analyze IOC"}
                  </button>
                </div>
                <p className={`text-[11.5px] ${mutedCls}`}>
                  Queries CISA KEV, FIRST EPSS, Shodan InternetDB, ThreatFox, URLhaus, MalwareBazaar, NVD — plus VirusTotal, Shodan, AbuseIPDB, and OTX when API keys are set.
                </p>
              </div>

              {loading && (
                <div className="app-surface rounded-lg overflow-hidden">
                  <div className="h-[2px] progress-indeterminate" />
                  <div className="px-4 py-2.5 text-[12px]">Querying threat intelligence feeds for <span className="font-mono font-medium">{iocInput}</span>...</div>
                </div>
              )}

              {error && (
                <div className="p-3.5 rounded-lg border border-red-500/30 bg-red-500/10 text-red-400 text-[13px]">{error}</div>
              )}

              {result && (
                <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
                  {/* Left: Score + Breakdown */}
                  <div className="lg:col-span-4 space-y-4">
                    <div className="app-surface rounded-lg p-5 text-center space-y-3">
                      <ScoreGauge score={score ?? 0} severity={severity} />
                      <div>
                        <p className="font-mono text-[13px] font-medium break-all">{result.ioc}</p>
                        <p className={`text-[11.5px] mt-0.5 ${mutedCls}`}>
                          {IOC_TYPES[result.ioc_type]?.label || result.ioc_type}
                          {result.cached ? " · cached" : ""}
                        </p>
                      </div>
                      <div className="flex flex-col gap-2">
                        <button
                          onClick={() => navigate(`/node-visualization?seed=${encodeURIComponent(result.ioc)}`)}
                          className={`w-full h-8 rounded-md text-[12px] font-medium cursor-pointer transition ${primaryBtnCls}`}
                        >
                          Open in Investigation Graph &rarr;
                        </button>
                        <button
                          onClick={() => handleLookup(result.ioc, true)}
                          disabled={loading}
                          className={`w-full h-8 rounded-md text-[12px] font-medium cursor-pointer transition ${secondaryBtnCls}`}
                        >
                          Refresh Live Feeds
                        </button>
                      </div>
                    </div>

                    {result.threat_score?.breakdown && Object.keys(result.threat_score.breakdown).length > 0 && (
                      <div className="app-surface rounded-lg overflow-hidden">
                        <div className={`px-4 py-2.5 border-b text-[12px] font-semibold ${borderCls}`}>Score Breakdown</div>
                        <div className="p-4 space-y-3">
                          {Object.entries(result.threat_score.breakdown).map(([source, sourceScore]) => (
                            <div key={source}>
                              <div className="flex items-center justify-between text-[12px] mb-1">
                                <span className={`flex items-center gap-1.5 ${mutedCls}`}>
                                  {SOURCE_ICONS[source] && <img src={SOURCE_ICONS[source]} alt="" className="w-3.5 h-3.5 rounded-sm object-contain" />}
                                  {SOURCE_LABELS[source] || source}
                                </span>
                                <span className="font-mono font-semibold tabular-nums">{sourceScore}/100</span>
                              </div>
                              <div className={`w-full h-1.5 rounded-full ${isDark ? "bg-zinc-800" : "bg-zinc-200"}`}>
                                <div
                                  className={`h-full rounded-full ${
                                    sourceScore >= 75 ? "bg-red-500" : sourceScore >= 50 ? "bg-orange-500" : sourceScore >= 25 ? "bg-amber-500" : "bg-emerald-500"
                                  }`}
                                  style={{ width: `${sourceScore}%` }}
                                />
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>

                  {/* Right: Key Findings + Raw Source Tabs */}
                  <div className="lg:col-span-8 space-y-4">
                    <KeyFindings result={result} isDark={isDark} />
                    <div>
                      <div className={`text-[12px] font-semibold mb-2 ${mutedCls}`}>Feed Responses ({sourceNames.length})</div>
                      {sourceNames.map((name) => (
                        <SourceTab
                          key={name}
                          name={SOURCE_LABELS[name] || name}
                          icon={SOURCE_ICONS[name]}
                          data={result.sources[name]}
                          isDark={isDark}
                        />
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {activeTab === "cve" && <CVESearch isDark={isDark} />}

          {activeTab === "history" && (
            <div>
              {history.length > 0 ? (
                <HistoryTable history={history} onSelect={handleHistorySelect} isDark={isDark} />
              ) : (
                <div className="app-surface rounded-lg p-8 text-center text-[13px] text-zinc-500">
                  No lookups recorded yet. Run an IOC lookup to populate history.
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* New Investigation Modal */}
      {showNewInvModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
          <div className="app-surface rounded-lg p-5 max-w-md w-full space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-[15px] font-semibold">New Investigation</h2>
              <button onClick={() => setShowNewInvModal(false)} className={`text-[12px] cursor-pointer hover:underline ${mutedCls}`}>
                Close
              </button>
            </div>
            <div className="space-y-3">
              <div>
                <label className={`block text-[11.5px] font-medium mb-1 ${mutedCls}`}>Name *</label>
                <input
                  type="text"
                  value={newInvName}
                  onChange={(e) => setNewInvName(e.target.value)}
                  placeholder="e.g. Firewall Alert Investigation"
                  className={`w-full h-9 px-3 rounded-md border text-[13px] focus:outline-none ${inputCls}`}
                  autoFocus
                />
              </div>
              <div>
                <label className={`block text-[11.5px] font-medium mb-1 ${mutedCls}`}>Description</label>
                <textarea
                  value={newInvDesc}
                  onChange={(e) => setNewInvDesc(e.target.value)}
                  placeholder="Brief scope of the investigation..."
                  rows={2}
                  className={`w-full p-2.5 rounded-md border text-[12.5px] resize-none focus:outline-none ${inputCls}`}
                />
              </div>
              <div>
                <label className={`block text-[11.5px] font-medium mb-1 ${mutedCls}`}>Tags (comma-separated)</label>
                <input
                  type="text"
                  value={newInvTags}
                  onChange={(e) => setNewInvTags(e.target.value)}
                  placeholder="apt, phishing, c2"
                  className={`w-full h-9 px-3 rounded-md border text-[12.5px] font-mono focus:outline-none ${inputCls}`}
                />
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-1">
              <button onClick={() => setShowNewInvModal(false)} className={`h-8 px-3 rounded-md border text-[12px] cursor-pointer ${secondaryBtnCls}`}>
                Cancel
              </button>
              <button
                onClick={createInvestigation}
                disabled={!newInvName.trim() || invCreating}
                className={`h-8 px-4 rounded-md text-[12px] font-medium cursor-pointer transition ${primaryBtnCls}`}
              >
                {invCreating ? "Creating..." : "Create Investigation"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default IntelligenceAnalysis;

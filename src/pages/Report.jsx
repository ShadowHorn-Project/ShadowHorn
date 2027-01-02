import React, { useEffect, useState, useContext, useCallback } from "react";
import { useNavigate } from "react-router-dom";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";
import { ThemeContext } from "../contexts/ThemeContext";
import { authFetch } from "../utils/auth";
import { safeHttpUrl, triggerBlobDownload } from "../utils/safeUrl";

import virusTotalIcon from "../assets/icons/virustotal.png";
import shodanIcon from "../assets/icons/shodan.png";
import abuseipdbIcon from "../assets/icons/abuseipdb.png";
import alienvaultIcon from "../assets/icons/alienvault.png";
import abusechIcon from "../assets/icons/abusech.png";
import nvdIcon from "../assets/icons/nvd.png";

const SOURCE_ICONS = {
  virustotal: virusTotalIcon,
  shodan: shodanIcon,
  abuseipdb: abuseipdbIcon,
  alienvault_otx: alienvaultIcon,
  threatfox: abusechIcon,
  urlhaus: abusechIcon,
  malwarebazaar: abusechIcon,
  nvd: nvdIcon,
  abusech: abusechIcon,
};

const SEVERITY_CONFIG = {
  critical: { bar: "bg-red-500", badge: "bg-red-500/15 text-red-400 border-red-500/30", text: "text-red-400" },
  high: { bar: "bg-orange-500", badge: "bg-orange-500/15 text-orange-400 border-orange-500/30", text: "text-orange-400" },
  medium: { bar: "bg-amber-500", badge: "bg-amber-500/15 text-amber-400 border-amber-500/30", text: "text-amber-400" },
  low: { bar: "bg-blue-500", badge: "bg-blue-500/15 text-blue-400 border-blue-500/30", text: "text-blue-400" },
  clean: { bar: "bg-emerald-500", badge: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30", text: "text-emerald-400" },
  unknown: { bar: "bg-zinc-500", badge: "bg-zinc-500/15 text-zinc-400 border-zinc-500/30", text: "text-zinc-400" },
};

const PRIORITY_STYLES = {
  critical: "bg-red-500/15 text-red-400 border-red-500/30",
  high: "bg-orange-500/15 text-orange-400 border-orange-500/30",
  medium: "bg-amber-500/15 text-amber-400 border-amber-500/30",
  ongoing: "bg-blue-500/15 text-blue-400 border-blue-500/30",
  low: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
};

const getPriorityStyle = (label) => {
  const l = (label || "").toLowerCase();
  for (const [k, v] of Object.entries(PRIORITY_STYLES)) {
    if (l.includes(k)) return v;
  }
  return PRIORITY_STYLES.medium;
};

const riskMeterPercent = (level) => {
  const l = (level || "").toLowerCase();
  if (l === "critical") return 95;
  if (l === "high") return 75;
  if (l === "medium" || l === "moderate") return 50;
  return 20;
};

const riskColor = (level) => {
  const l = (level || "").toLowerCase();
  if (l === "critical" || l === "high") return { bar: "bg-red-500", text: "text-red-400" };
  if (l === "medium" || l === "moderate") return { bar: "bg-amber-500", text: "text-amber-400" };
  return { bar: "bg-emerald-500", text: "text-emerald-400" };
};

const SectionCard = ({ title, children, isDark }) => (
  <div className="app-surface rounded-lg overflow-hidden">
    <div className={`px-5 py-3 border-b ${isDark ? "border-[#20222b]" : "border-zinc-200"}`}>
      <h3 className="text-[13px] font-semibold">{title}</h3>
    </div>
    <div className="p-5">{children}</div>
  </div>
);

const Pill = ({ children, className = "" }) => (
  <span className={`inline-block px-2 py-0.5 rounded text-[10.5px] font-mono font-medium border shrink-0 ${className}`}>
    {children}
  </span>
);

const KV = ({ label, value, isDark }) => {
  if (!value || value === "None" || value === "Unknown" || value === "—") return null;
  return (
    <div className="flex flex-col gap-0.5">
      <span className={`text-[11px] font-medium ${isDark ? "text-zinc-500" : "text-zinc-400"}`}>{label}</span>
      <span className={`text-[13px] leading-relaxed ${isDark ? "text-zinc-200" : "text-zinc-800"}`}>{value}</span>
    </div>
  );
};

const Report = () => {
  const navigate = useNavigate();
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";
  const [reportMode, setReportMode] = useState("osint"); // osint | cti
  const [pdfTheme, setPdfTheme] = useState("dark"); // dark | light
  const [pdfTlp, setPdfTlp] = useState("TLP:CLEAR");

  // OSINT state
  const [identifiers, setIdentifiers] = useState([]);
  const [selectedIdentifier, setSelectedIdentifier] = useState("");
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [tiFindings, setTiFindings] = useState(null);

  // Saved Graph Cases + Saved Unified Profiles
  const [savedCases, setSavedCases] = useState([]);
  const [savedProfiles, setSavedProfiles] = useState([]);

  // CTI state
  const [ctiSubMode, setCtiSubMode] = useState("investigation"); // investigation | ioc
  const [investigations, setInvestigations] = useState([]);
  const [selectedInvestigation, setSelectedInvestigation] = useState("");
  const [tiHistory, setTiHistory] = useState([]);
  const [selectedIOC, setSelectedIOC] = useState("");
  const [ctiReport, setCtiReport] = useState(null);
  const [ctiLoading, setCtiLoading] = useState(false);
  const [ctiError, setCtiError] = useState("");

  useEffect(() => {
    authFetch("/api/cases?limit=25")
      .then((r) => r.json())
      .then((d) => setSavedCases(d.cases || []))
      .catch(() => {});

    authFetch("/api/profiler/profiles?limit=25")
      .then((r) => r.json())
      .then((d) => setSavedProfiles(d.profiles || []))
      .catch(() => {});

    authFetch("/api/list-identifiers")
      .then((res) => res.json())
      .then((data) => {
        if (data.identifiers) {
          setIdentifiers(data.identifiers);
          if (data.identifiers.length > 0) setSelectedIdentifier(data.identifiers[0].identifier);
        }
      })
      .catch(() => setError("Failed to load identifiers"));
  }, []);

  const openSavedCaseReport = async (caseId, format = "html") => {
    try {
      const res = await authFetch(
        `/api/cases/${encodeURIComponent(caseId)}/report?format=${encodeURIComponent(format)}&theme=${encodeURIComponent(pdfTheme)}&tlp=${encodeURIComponent(pdfTlp)}`
      );
      if (!res.ok) {
        setError(`Failed to load case report (HTTP ${res.status})`);
        return;
      }
      const text = await res.text();
      const blob = new Blob([text], { type: format === "html" ? "text/html;charset=utf-8" : "text/markdown;charset=utf-8" });
      if (format === "html") {
        const url = URL.createObjectURL(blob);
        window.open(url, "_blank", "noopener,noreferrer");
        setTimeout(() => URL.revokeObjectURL(url), 60000);
      } else {
        triggerBlobDownload(blob, `shadowhorn_${caseId}.md`);
      }
    } catch {
      setError("Failed to open saved case report.");
    }
  };

  const openSavedProfileReport = async (profileId) => {
    try {
      const res = await authFetch(
        `/api/profiler/profiles/${encodeURIComponent(profileId)}/report?theme=${encodeURIComponent(pdfTheme)}&tlp=${encodeURIComponent(pdfTlp)}`
      );
      if (!res.ok) {
        setError(`Failed to load profile dossier (HTTP ${res.status})`);
        return;
      }
      const htmlText = await res.text();
      const blob = new Blob([htmlText], { type: "text/html;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      window.open(url, "_blank", "noopener,noreferrer");
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    } catch {
      setError("Failed to open saved profile dossier.");
    }
  };

  const fetchCtiData = useCallback(async () => {
    try {
      const [invRes, histRes] = await Promise.all([
        authFetch("/api/investigations"),
        authFetch("/api/threat-intel/history?limit=50"),
      ]);
      const invData = await invRes.json();
      const histData = await histRes.json();
      setInvestigations(invData.investigations || []);
      setTiHistory(histData.history || []);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    if (reportMode === "cti") fetchCtiData();
  }, [reportMode, fetchCtiData]);

  const generateCtiReport = async () => {
    setCtiLoading(true);
    setCtiError("");
    setCtiReport(null);
    try {
      let res;
      if (ctiSubMode === "investigation") {
        if (!selectedInvestigation) {
          setCtiError("Select an investigation first");
          setCtiLoading(false);
          return;
        }
        res = await authFetch("/api/report/cti/investigation", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ investigation_id: selectedInvestigation }),
        });
      } else {
        if (!selectedIOC) {
          setCtiError("Select an IOC first");
          setCtiLoading(false);
          return;
        }
        res = await authFetch("/api/report/cti/ioc", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ioc: selectedIOC }),
        });
      }
      const data = await res.json();
      if (data.error) setCtiError(data.error);
      else setCtiReport(data.report);
    } catch (e) {
      setCtiError(e.message || "Failed to generate CTI report");
    } finally {
      setCtiLoading(false);
    }
  };

  const exportCtiPDF = async () => {
    if (!ctiReport) return;
    setCtiLoading(true);
    try {
      const isInvestigation = ctiReport.report_type === "investigation" || ctiReport.type === "investigation";
      const endpoint = isInvestigation ? "/api/report/cti/investigation/pdf" : "/api/report/cti/ioc/pdf";
      const res = await authFetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ report: ctiReport, theme: pdfTheme, tlp: pdfTlp }),
      });
      if (!res.ok) throw new Error("PDF generation failed");
      const blob = await res.blob();
      triggerBlobDownload(blob, `CTI_Report_${Date.now()}.pdf`);
    } catch {
      setCtiError("PDF generation failed");
    } finally {
      setCtiLoading(false);
    }
  };

  const downloadCtiJSON = () => {
    if (!ctiReport) return;
    const blob = new Blob([JSON.stringify(ctiReport, null, 2)], { type: "application/json" });
    triggerBlobDownload(blob, `CTI_Report_${Date.now()}.json`);
  };

  const generateReport = async () => {
    if (!selectedIdentifier) {
      setError("Select a profile first");
      return;
    }
    setReport(null);
    setTiFindings(null);
    setLoading(true);
    setError("");
    try {
      const res = await authFetch("/api/report/comprehensive", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ identifier: selectedIdentifier }),
      });
      if (!res.ok) {
        const d = await res.json();
        setError(d.error || "Failed to generate report");
        return;
      }
      const data = await res.json();
      setReport(data.report);
      try {
        const tiRes = await authFetch("/api/threat-intel/history?limit=10");
        const tiData = await tiRes.json();
        if (tiData.history?.length > 0) setTiFindings(tiData.history);
      } catch {
        // optional
      }
    } catch {
      setError("Failed to generate report");
    } finally {
      setLoading(false);
    }
  };

  const downloadJSON = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${report.meta?.identifier || "report"}-comprehensive.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportPDF = async () => {
    if (!report) return;
    setLoading(true);
    setError("");
    try {
      const res = await authFetch("/api/report/pdf", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ report, theme: pdfTheme, tlp: pdfTlp }),
      });
      if (!res.ok) throw new Error("PDF generation failed");
      const blob = await res.blob();
      const ident = (report?.meta?.identifier || "report").replace(/\s+/g, "_");
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${ident}_comprehensive_${Date.now()}.pdf`;
      a.click();
      URL.revokeObjectURL(url);
    } catch {
      setError("Failed to generate PDF");
    } finally {
      setLoading(false);
    }
  };

  const r = report;
  const exec = r?.executive_summary;
  const meta = r?.meta;
  const platforms = r?.platform_presence || [];
  const repos = r?.repositories || [];
  const iocs = r?.indicators_of_compromise || {};
  const recs = r?.recommendations || [];
  const pivots = r?.investigation_pivots || [];
  const sections = r?.sections || [];

  const findSection = (kw) => sections.find((s) => (s.title || "").toLowerCase().includes(kw));
  const postSection = findSection("content") || findSection("post");
  const behaviorSection = findSection("behavior");
  const timelineSection = findSection("evidence") || findSection("timeline");
  const relationshipSection = findSection("relationship");
  const subjectSection = findSection("subject profile");
  const correlationSection = findSection("correlation summary");

  const borderCls = isDark ? "border-[#20222b]" : "border-zinc-200";
  const divideCls = isDark ? "divide-[#20222b]" : "divide-zinc-200";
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
  const subtleBoxCls = isDark ? "bg-[#0d0e12] border-[#20222b]" : "bg-zinc-50 border-zinc-200";

  return (
    <div className="flex h-screen overflow-hidden app-shell">
      <Sidebar />
      <div className="flex-1 flex flex-col px-6 py-4 overflow-hidden min-h-0">
        <Topbar />

        <div className="flex-1 flex overflow-hidden gap-5 min-h-0">
          {/* LEFT CONTROL COLUMN */}
          <div className="w-80 shrink-0 flex flex-col gap-3.5 overflow-y-auto pr-1 pb-4">
            {/* Quick-Export Saved Profiles */}
            <div className="app-surface rounded-lg p-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <h2 className="text-[13px] font-semibold">Saved Profile Dossiers</h2>
                <span className={`text-[11px] font-mono ${mutedCls}`}>{savedProfiles.length}</span>
              </div>
              {savedProfiles.length > 0 ? (
                <div className="space-y-1.5 max-h-36 overflow-y-auto">
                  {savedProfiles.slice(0, 8).map((p) => (
                    <div key={p.id} className={`p-2 rounded-md border flex items-center justify-between gap-2 text-[12px] ${subtleBoxCls}`}>
                      <button
                        onClick={() => navigate(`/profiler?id=${encodeURIComponent(p.id)}`)}
                        className="truncate font-mono text-[11.5px] hover:underline cursor-pointer text-left"
                      >
                        {p.target}
                      </button>
                      <button
                        onClick={() => openSavedProfileReport(p.id)}
                        className="text-[11px] text-blue-400 hover:underline cursor-pointer shrink-0"
                      >
                        PDF / HTML
                      </button>
                    </div>
                  ))}
                </div>
              ) : (
                <p className={`text-[12px] ${mutedCls}`}>
                  Build a target in <button onClick={() => navigate("/profiler")} className="underline cursor-pointer">Target Profiler</button> to export dossiers here.
                </p>
              )}
            </div>

            {/* Quick-Export Saved Graph Cases */}
            <div className="app-surface rounded-lg p-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <h2 className="text-[13px] font-semibold">Saved Case Reports</h2>
                <span className={`text-[11px] font-mono ${mutedCls}`}>{savedCases.length}</span>
              </div>
              {savedCases.length > 0 ? (
                <div className="space-y-1.5 max-h-36 overflow-y-auto">
                  {savedCases.slice(0, 8).map((c) => (
                    <div key={c.id} className={`p-2 rounded-md border flex items-center justify-between gap-2 text-[12px] ${subtleBoxCls}`}>
                      <span className="truncate font-medium">{c.title}</span>
                      <div className="flex items-center gap-2 shrink-0">
                        <button onClick={() => openSavedCaseReport(c.id, "html")} className="text-[11px] text-blue-400 hover:underline cursor-pointer">
                          PDF
                        </button>
                        <button onClick={() => openSavedCaseReport(c.id, "markdown")} className={`text-[11px] hover:underline cursor-pointer ${mutedCls}`}>
                          .md
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className={`text-[12px] ${mutedCls}`}>
                  Save any graph in <button onClick={() => navigate("/node-visualization")} className="underline cursor-pointer">Entity Graph</button> to export PDF/HTML reports.
                </p>
              )}
            </div>

            {/* Report Mode Switcher */}
            <div className="app-surface rounded-lg p-4 space-y-3">
              <div>
                <h2 className="text-[13px] font-semibold">Report Generator</h2>
                <p className={`text-[11.5px] mt-0.5 ${mutedCls}`}>Generate structured PDF &amp; JSON assessments</p>
              </div>
              <div className={`inline-flex w-full rounded-md p-0.5 border ${subtleBoxCls}`}>
                <button
                  onClick={() => {
                    setReportMode("osint");
                    setCtiReport(null);
                  }}
                  className={`flex-1 py-1.5 rounded text-[12px] font-medium cursor-pointer transition ${
                    reportMode === "osint" ? (isDark ? "bg-zinc-100 text-zinc-950" : "bg-zinc-900 text-white") : mutedCls
                  }`}
                >
                  OSINT
                </button>
                <button
                  onClick={() => {
                    setReportMode("cti");
                    setReport(null);
                  }}
                  className={`flex-1 py-1.5 rounded text-[12px] font-medium cursor-pointer transition ${
                    reportMode === "cti" ? (isDark ? "bg-zinc-100 text-zinc-950" : "bg-zinc-900 text-white") : mutedCls
                  }`}
                >
                  CTI
                </button>
              </div>

              {reportMode === "osint" ? (
                <div className="space-y-3 pt-1">
                  <div>
                    <label className={`block text-[11px] font-medium mb-1 ${mutedCls}`}>Collected Profile</label>
                    <select
                      value={selectedIdentifier}
                      onChange={(e) => setSelectedIdentifier(e.target.value)}
                      className={`w-full h-9 px-2.5 rounded-md border text-[12.5px] focus:outline-none cursor-pointer ${inputCls}`}
                    >
                      <option value="">-- Select Profile --</option>
                      {identifiers.map((id) => (
                        <option key={id.identifier} value={id.identifier}>
                          {id.identifier} ({id.platforms.length} sources)
                        </option>
                      ))}
                    </select>
                  </div>
                  <button
                    onClick={generateReport}
                    type="button"
                    disabled={loading || !selectedIdentifier}
                    className={`w-full h-9 rounded-md text-[12.5px] font-medium cursor-pointer transition ${primaryBtnCls}`}
                  >
                    {loading ? "Generating..." : "Generate OSINT Report"}
                  </button>
                  <div className="grid grid-cols-2 gap-1.5">
                    <select
                      value={pdfTheme}
                      onChange={(e) => setPdfTheme(e.target.value)}
                      className={`h-8 px-2 rounded-md border text-[11.5px] focus:outline-none cursor-pointer ${inputCls}`}
                      title="PDF Theme (Dark for screen briefings, Light for printing/email)"
                    >
                      <option value="dark">PDF: Dark</option>
                      <option value="light">PDF: Print Light</option>
                    </select>
                    <select
                      value={pdfTlp}
                      onChange={(e) => setPdfTlp(e.target.value)}
                      className={`h-8 px-2 rounded-md border text-[11.5px] font-mono focus:outline-none cursor-pointer ${inputCls}`}
                      title="Traffic Light Protocol classification badge"
                    >
                      <option value="TLP:CLEAR">TLP:CLEAR</option>
                      <option value="TLP:GREEN">TLP:GREEN</option>
                      <option value="TLP:AMBER">TLP:AMBER</option>
                      <option value="TLP:RED">TLP:RED</option>
                    </select>
                  </div>
                  <div className="flex gap-2">
                    <button onClick={exportPDF} type="button" disabled={!report || loading} className={`flex-1 h-8 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}>
                      Export PDF
                    </button>
                    <button onClick={downloadJSON} type="button" disabled={!report || loading} className={`flex-1 h-8 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}>
                      JSON
                    </button>
                  </div>
                </div>
              ) : (
                <div className="space-y-3 pt-1">
                  <div className="grid grid-cols-2 gap-1.5">
                    {[
                      { id: "investigation", label: "Investigation" },
                      { id: "ioc", label: "Single IOC" },
                    ].map((sub) => (
                      <button
                        key={sub.id}
                        type="button"
                        onClick={() => setCtiSubMode(sub.id)}
                        className={`h-8 rounded-md border text-[12px] font-medium cursor-pointer transition ${
                          ctiSubMode === sub.id
                            ? isDark
                              ? "bg-zinc-100 text-zinc-950 border-zinc-100"
                              : "bg-zinc-900 text-white border-zinc-900"
                            : secondaryBtnCls
                        }`}
                      >
                        {sub.label}
                      </button>
                    ))}
                  </div>

                  {ctiSubMode === "investigation" ? (
                    <div>
                      <label className={`block text-[11px] font-medium mb-1 ${mutedCls}`}>Investigation</label>
                      <select
                        value={selectedInvestigation}
                        onChange={(e) => setSelectedInvestigation(e.target.value)}
                        className={`w-full h-9 px-2.5 rounded-md border text-[12.5px] focus:outline-none cursor-pointer ${inputCls}`}
                      >
                        <option value="">-- Choose Investigation --</option>
                        {investigations.map((inv) => (
                          <option key={inv.id} value={inv.id}>
                            {inv.name} ({inv.ioc_count || 0} IOCs)
                          </option>
                        ))}
                      </select>
                    </div>
                  ) : (
                    <div>
                      <label className={`block text-[11px] font-medium mb-1 ${mutedCls}`}>IOC Record</label>
                      <select
                        value={selectedIOC}
                        onChange={(e) => setSelectedIOC(e.target.value)}
                        className={`w-full h-9 px-2.5 rounded-md border text-[12.5px] focus:outline-none cursor-pointer ${inputCls}`}
                      >
                        <option value="">-- Choose IOC --</option>
                        {tiHistory.map((item, i) => (
                          <option key={i} value={item.ioc}>
                            {item.ioc} ({item.threat_score?.score ?? "?"}/100)
                          </option>
                        ))}
                      </select>
                    </div>
                  )}

                  <button
                    onClick={generateCtiReport}
                    type="button"
                    disabled={ctiLoading || (ctiSubMode === "investigation" ? !selectedInvestigation : !selectedIOC)}
                    className={`w-full h-9 rounded-md text-[12.5px] font-medium cursor-pointer transition ${primaryBtnCls}`}
                  >
                    {ctiLoading ? "Generating..." : "Generate CTI Report"}
                  </button>
                  <div className="grid grid-cols-2 gap-1.5">
                    <select
                      value={pdfTheme}
                      onChange={(e) => setPdfTheme(e.target.value)}
                      className={`h-8 px-2 rounded-md border text-[11.5px] focus:outline-none cursor-pointer ${inputCls}`}
                      title="PDF Theme (Dark for screen briefings, Light for printing/email)"
                    >
                      <option value="dark">PDF: Dark</option>
                      <option value="light">PDF: Print Light</option>
                    </select>
                    <select
                      value={pdfTlp}
                      onChange={(e) => setPdfTlp(e.target.value)}
                      className={`h-8 px-2 rounded-md border text-[11.5px] font-mono focus:outline-none cursor-pointer ${inputCls}`}
                      title="Traffic Light Protocol classification badge"
                    >
                      <option value="TLP:AMBER">TLP:AMBER</option>
                      <option value="TLP:CLEAR">TLP:CLEAR</option>
                      <option value="TLP:GREEN">TLP:GREEN</option>
                      <option value="TLP:RED">TLP:RED</option>
                    </select>
                  </div>
                  <div className="flex gap-2">
                    <button onClick={exportCtiPDF} type="button" disabled={!ctiReport || ctiLoading} className={`flex-1 h-8 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}>
                      Export PDF
                    </button>
                    <button onClick={downloadCtiJSON} type="button" disabled={!ctiReport || ctiLoading} className={`flex-1 h-8 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}>
                      JSON
                    </button>
                  </div>
                </div>
              )}
            </div>

            {(reportMode === "osint" ? error : ctiError) && (
              <div className="p-3 rounded-lg border border-red-500/30 bg-red-500/10 text-red-400 text-[12px]">
                {reportMode === "osint" ? error : ctiError}
              </div>
            )}

            <div className={`mt-auto pt-3 flex gap-2 border-t ${borderCls}`}>
              <button type="button" onClick={() => navigate("/node-visualization")} className={`flex-1 h-8 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}>
                &larr; Graph
              </button>
              <button type="button" onClick={() => navigate("/dashboard")} className={`flex-1 h-8 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}>
                Dashboard &rarr;
              </button>
            </div>
          </div>

          {/* RIGHT REPORT VIEWPORT */}
          <div className="flex-1 flex flex-col min-w-0 overflow-hidden app-surface rounded-lg">
            {/* CTI Empty State */}
            {reportMode === "cti" && !ctiReport && (
              <div className="flex-1 flex items-center justify-center p-8">
                <div className="text-center max-w-md space-y-2">
                  <h3 className="text-[15px] font-semibold">No CTI Report Generated</h3>
                  <p className={`text-[13px] leading-relaxed ${mutedCls}`}>
                    {ctiSubMode === "investigation"
                      ? "Select an investigation from the left panel and click Generate CTI Report."
                      : "Select a looked-up IOC from the left panel and click Generate CTI Report."}
                  </p>
                </div>
              </div>
            )}

            {/* CTI Report Content */}
            {reportMode === "cti" && ctiReport && (() => {
              const isInv = ctiReport.report_type === "investigation" || ctiReport.type === "investigation";
              const isIoc = ctiReport.report_type === "ioc_deep_dive" || ctiReport.type === "ioc";
              const sevDist = ctiReport.severity_distribution || ctiReport.stats?.severity_distribution || null;
              const breakdown =
                (typeof ctiReport.threat_score === "object" ? ctiReport.threat_score?.breakdown : null) ||
                ctiReport.score_breakdown?.breakdown ||
                null;
              const summaryText =
                typeof ctiReport.executive_summary === "string"
                  ? ctiReport.executive_summary
                  : ctiReport.executive_summary?.summary || "";
              const totalIocs = ctiReport.meta?.total_iocs ?? ctiReport.stats?.total_iocs ?? 0;
              const avgScore = ctiReport.meta?.average_score ?? ctiReport.stats?.avg_score ?? 0;
              const iocScore =
                ctiReport.meta?.score ??
                (typeof ctiReport.threat_score === "number" ? ctiReport.threat_score : ctiReport.threat_score?.score) ??
                0;
              const riskLabel = (
                ctiReport.meta?.risk_level ||
                ctiReport.meta?.severity ||
                ctiReport.severity ||
                "unknown"
              ).toLowerCase();

              return (
              <div className="flex-1 overflow-y-auto">
                <div className={`px-6 py-5 border-b ${borderCls}`}>
                  <div className="flex flex-wrap items-start justify-between gap-4">
                    <div>
                      <span className={`text-[10.5px] font-mono uppercase tracking-wide ${mutedCls}`}>
                        CTI Assessment Report
                      </span>
                      <h1 className="text-xl font-semibold mt-0.5">
                        {isInv ? ctiReport.meta?.investigation_name : ctiReport.meta?.ioc}
                      </h1>
                      <p className={`text-[12px] mt-0.5 ${mutedCls}`}>
                        Generated {new Date(ctiReport.meta?.generated_at).toLocaleString()}
                      </p>
                    </div>
                    <div className="flex gap-2">
                      {isInv && (
                        <>
                          <div className={`px-3 py-1.5 rounded-md border ${subtleBoxCls}`}>
                            <div className={`text-[10px] uppercase ${mutedCls}`}>IOCs</div>
                            <div className="font-mono font-semibold text-[15px]">{totalIocs}</div>
                          </div>
                          <div className={`px-3 py-1.5 rounded-md border ${subtleBoxCls}`}>
                            <div className={`text-[10px] uppercase ${mutedCls}`}>Avg Score</div>
                            <div className="font-mono font-semibold text-[15px]">{avgScore}</div>
                          </div>
                        </>
                      )}
                      {isIoc && (
                        <div className={`px-3 py-1.5 rounded-md border ${subtleBoxCls}`}>
                          <div className={`text-[10px] uppercase ${mutedCls}`}>Score</div>
                          <div className={`font-mono font-semibold text-[15px] ${(SEVERITY_CONFIG[riskLabel] || SEVERITY_CONFIG.unknown).text}`}>
                            {iocScore}/100
                          </div>
                        </div>
                      )}
                      <div className={`px-3 py-1.5 rounded-md border ${subtleBoxCls}`}>
                        <div className={`text-[10px] uppercase ${mutedCls}`}>Risk</div>
                        <div className={`font-mono font-semibold text-[15px] ${(SEVERITY_CONFIG[riskLabel] || SEVERITY_CONFIG.unknown).text}`}>
                          {riskLabel.toUpperCase()}
                        </div>
                      </div>
                    </div>
                  </div>
                </div>

                <div className="p-6 space-y-5">
                  <SectionCard title="Executive Summary" isDark={isDark}>
                    <p className={`text-[13px] leading-relaxed ${mutedCls}`}>{summaryText}</p>
                  </SectionCard>

                  {sevDist && (
                    <SectionCard title="Severity Distribution" isDark={isDark}>
                      <div className="space-y-3">
                        {["critical", "high", "medium", "low", "clean", "unknown"].map((sev) => {
                          const count = sevDist[sev] || 0;
                          if (sev === "unknown" && count === 0) return null;
                          const total = totalIocs || 1;
                          const pct = Math.round((count / total) * 100);
                          const sc = SEVERITY_CONFIG[sev] || SEVERITY_CONFIG.unknown;
                          return (
                            <div key={sev}>
                              <div className="flex justify-between text-[12px] mb-1">
                                <span className={`font-mono uppercase font-medium ${sc.text}`}>{sev}</span>
                                <span className={`font-mono ${mutedCls}`}>{count} ({pct}%)</span>
                              </div>
                              <div className={`w-full h-1.5 rounded-full ${isDark ? "bg-zinc-800" : "bg-zinc-200"}`}>
                                <div className={`h-full rounded-full ${sc.bar}`} style={{ width: `${pct}%` }} />
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </SectionCard>
                  )}

                  {breakdown && Object.keys(breakdown).length > 0 && (
                    <SectionCard title="Score Breakdown" isDark={isDark}>
                      <div className="space-y-3">
                        {Object.entries(breakdown)
                          .sort((a, b) => b[1] - a[1])
                          .map(([src, srcScore]) => (
                            <div key={src}>
                              <div className="flex items-center justify-between text-[12px] mb-1">
                                <span className={`flex items-center gap-1.5 ${mutedCls}`}>
                                  {SOURCE_ICONS[src] && <img src={SOURCE_ICONS[src]} alt="" className="w-3.5 h-3.5 rounded-sm" />}
                                  {src}
                                </span>
                                <span className="font-mono font-semibold">{srcScore}/100</span>
                              </div>
                              <div className={`w-full h-1.5 rounded-full ${isDark ? "bg-zinc-800" : "bg-zinc-200"}`}>
                                <div
                                  className={`h-full rounded-full ${
                                    srcScore >= 75 ? "bg-red-500" : srcScore >= 50 ? "bg-orange-500" : srcScore >= 25 ? "bg-amber-500" : "bg-emerald-500"
                                  }`}
                                  style={{ width: `${srcScore}%` }}
                                />
                              </div>
                            </div>
                          ))}
                      </div>
                    </SectionCard>
                  )}

                  {ctiReport.key_findings?.length > 0 && (
                    <SectionCard title="Key Findings" isDark={isDark}>
                      <div className="space-y-2">
                        {ctiReport.key_findings.map((f, i) => {
                          const text = typeof f === "string" ? f : f?.text || "";
                          const sevKey = typeof f === "string" ? riskLabel : f?.severity;
                          const sc = SEVERITY_CONFIG[sevKey] || SEVERITY_CONFIG.unknown;
                          return (
                            <div key={i} className="flex items-start gap-2.5 text-[13px]">
                              <span className={`mt-1.5 w-2 h-2 rounded-full shrink-0 ${sc.bar}`} />
                              <span className={isDark ? "text-zinc-200" : "text-zinc-800"}>{text}</span>
                            </div>
                          );
                        })}
                      </div>
                    </SectionCard>
                  )}

                  {ctiReport.top_threats?.length > 0 && (
                    <SectionCard title={`Top Threats (${ctiReport.top_threats.length})`} isDark={isDark}>
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-[12px]">
                          <thead>
                            <tr className={`border-b text-[11px] ${borderCls} ${mutedCls}`}>
                              <th className="pb-2 pr-4">IOC</th>
                              <th className="pb-2 px-3">Type</th>
                              <th className="pb-2 px-3">Score</th>
                              <th className="pb-2 pl-3">Severity</th>
                            </tr>
                          </thead>
                          <tbody className={`divide-y ${divideCls}`}>
                            {ctiReport.top_threats.map((t, i) => {
                              const sc = SEVERITY_CONFIG[t.severity] || SEVERITY_CONFIG.unknown;
                              return (
                                <tr key={i}>
                                  <td className="py-2 pr-4 font-mono truncate max-w-[240px]">{t.ioc}</td>
                                  <td className={`py-2 px-3 uppercase font-mono text-[11px] ${mutedCls}`}>{t.ioc_type}</td>
                                  <td className="py-2 px-3 font-mono font-semibold">{t.score}</td>
                                  <td className="py-2 pl-3">
                                    <Pill className={sc.badge}>{(t.severity || "").toUpperCase()}</Pill>
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    </SectionCard>
                  )}

                  {ctiReport.source_findings?.length > 0 && (
                    <SectionCard title={`Source Analysis (${ctiReport.source_findings.length})`} isDark={isDark}>
                      <div className="space-y-3">
                        {ctiReport.source_findings.map((sf, i) => {
                          const hl = sf.highlights || Object.fromEntries(
                            Object.entries(sf).filter(([k]) => !["source", "key", "status", "highlights"].includes(k))
                          );
                          return (
                          <div key={i} className={`rounded-md border p-3.5 ${subtleBoxCls}`}>
                            <div className="flex items-center gap-2 mb-2">
                              {SOURCE_ICONS[sf.key] && <img src={SOURCE_ICONS[sf.key]} alt="" className="w-4 h-4 rounded-sm" />}
                              <span className="font-semibold text-[13px]">{sf.source}</span>
                              {sf.status && (
                              <Pill
                                className={
                                  sf.status === "malicious" || sf.status === "abusive"
                                    ? SEVERITY_CONFIG.critical.badge
                                    : sf.status === "vulnerable" || sf.status === "found" || sf.status === "flagged" || sf.status === "suspicious"
                                    ? SEVERITY_CONFIG.high.badge
                                    : SEVERITY_CONFIG.clean.badge
                                }
                              >
                                {sf.status}
                              </Pill>
                              )}
                            </div>
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-1 text-[12px]">
                              {Object.entries(hl).map(([k, v]) => {
                                if (v === null || v === undefined || String(v).toLowerCase() === "none" || String(v) === "0" || String(v).toLowerCase() === "no" || (Array.isArray(v) && v.length === 0)) return null;
                                const displayVal = Array.isArray(v) ? v.join(", ") : String(v);
                                return (
                                  <div key={k} className="flex gap-2">
                                    <span className={`shrink-0 ${mutedCls}`}>{k}:</span>
                                    <span className="font-mono truncate">{displayVal}</span>
                                  </div>
                                );
                              })}
                            </div>
                          </div>
                          );
                        })}
                      </div>
                    </SectionCard>
                  )}

                  {ctiReport.detailed_findings?.length > 0 && (
                    <SectionCard title={`Detailed Findings (${ctiReport.detailed_findings.length} IOCs)`} isDark={isDark}>
                      <div className="space-y-2.5">
                        {ctiReport.detailed_findings.slice(0, 20).map((d, i) => {
                          const sc = SEVERITY_CONFIG[d.severity] || SEVERITY_CONFIG.unknown;
                          return (
                            <div key={i} className={`rounded-md border p-3 ${subtleBoxCls}`}>
                              <div className="flex items-center gap-2">
                                <Pill className={sc.badge}>{d.severity}</Pill>
                                <span className="font-mono text-[12px] truncate">{d.ioc}</span>
                                <span className={`ml-auto font-mono text-[12px] font-semibold ${sc.text}`}>{d.score}/100</span>
                              </div>
                              {d.key_findings?.length > 0 && (
                                <div className="mt-1.5 space-y-0.5">
                                  {d.key_findings.slice(0, 3).map((f, j) => (
                                    <p key={j} className={`text-[11.5px] ${mutedCls}`}>&bull; {f}</p>
                                  ))}
                                </div>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    </SectionCard>
                  )}

                  {ctiReport.recommendations?.length > 0 && (
                    <SectionCard title="Recommendations" isDark={isDark}>
                      <div className="space-y-2.5">
                        {ctiReport.recommendations.map((rec, i) => {
                          const action = typeof rec === "string" ? rec : rec?.action || "";
                          const priority =
                            typeof rec === "string"
                              ? action.startsWith("URGENT") || action.startsWith("CRITICAL")
                                ? "HIGH"
                                : "MEDIUM"
                              : rec?.priority || "MEDIUM";
                          return (
                            <div key={i} className="flex items-start gap-2.5 text-[13px]">
                              <Pill className={getPriorityStyle(priority)}>{priority}</Pill>
                              <span className={mutedCls}>{action}</span>
                            </div>
                          );
                        })}
                      </div>
                    </SectionCard>
                  )}
                </div>
              </div>
              );
            })()}

            {/* OSINT Empty State */}
            {reportMode === "osint" && !report && (
              <div className="flex-1 flex items-center justify-center p-8">
                <div className="text-center max-w-md space-y-2">
                  <h3 className="text-[15px] font-semibold">No Report Generated</h3>
                  <p className={`text-[13px] leading-relaxed ${mutedCls}`}>
                    Select a collected profile on the left and click Generate OSINT Report, or open any saved Profile Dossier or Case Report directly.
                  </p>
                </div>
              </div>
            )}

            {/* OSINT Report Content */}
            {reportMode === "osint" && report && (
              <div className="flex-1 overflow-y-auto">
                <div className={`px-6 py-5 border-b space-y-4 ${borderCls}`}>
                  <div className="flex flex-wrap items-start justify-between gap-4">
                    <div>
                      <span className={`text-[10.5px] font-mono uppercase tracking-wide ${mutedCls}`}>
                        Comprehensive OSINT Intelligence Report
                      </span>
                      <h1 className="text-xl font-semibold mt-0.5">{meta?.name || meta?.identifier || "Intelligence Report"}</h1>
                      <div className={`flex flex-wrap items-center gap-2 text-[12px] mt-1 ${mutedCls}`}>
                        <span className="font-mono">{meta?.identifier}</span>
                        {meta?.profile_type && <span>&middot; {meta.profile_type}</span>}
                        {meta?.location && meta.location !== "Unknown" && <span>&middot; {meta.location}</span>}
                        {meta?.compromised && <Pill className={SEVERITY_CONFIG.critical.badge}>COMPROMISED</Pill>}
                      </div>
                    </div>
                    <div className="text-right">
                      <div className={`text-[11px] ${mutedCls}`}>Generated</div>
                      <div className="font-mono text-[12px]">
                        {meta?.generated_at ? new Date(meta.generated_at).toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric" }) : "—"}
                      </div>
                    </div>
                  </div>

                  {/* 4-Column Divided KPI Bar */}
                  <div className={`rounded-md border grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x ${borderCls} ${divideCls}`}>
                    {[
                      { label: "Platforms", value: platforms.length || meta?.sources?.length || 0 },
                      { label: "Identifiers", value: r?.counts?.identifiers || 0 },
                      { label: "Repositories", value: repos.length },
                      { label: "Connections", value: r?.counts?.connections || 0 },
                    ].map((s, i) => (
                      <div key={i} className="p-3">
                        <div className={`text-[11px] ${mutedCls}`}>{s.label}</div>
                        <div className="text-lg font-semibold tabular-nums mt-0.5">{s.value}</div>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="p-6 space-y-5">
                  {exec && (
                    <SectionCard title="Executive Summary" isDark={isDark}>
                      <p className={`text-[13px] leading-relaxed mb-4 ${mutedCls}`}>{exec.summary}</p>
                      <div className="flex items-center gap-4 mb-3">
                        <div className="flex-1">
                          <div className="flex items-center justify-between text-[12px] mb-1">
                            <span className={mutedCls}>Risk Level</span>
                            <span className={`font-mono font-semibold ${riskColor(exec.risk_level).text}`}>{exec.risk_level}</span>
                          </div>
                          <div className={`w-full h-1.5 rounded-full ${isDark ? "bg-zinc-800" : "bg-zinc-200"}`}>
                            <div className={`h-full rounded-full ${riskColor(exec.risk_level).bar}`} style={{ width: `${riskMeterPercent(exec.risk_level)}%` }} />
                          </div>
                        </div>
                        <Pill className={meta?.compromised ? SEVERITY_CONFIG.critical.badge : SEVERITY_CONFIG.clean.badge}>
                          {meta?.compromised ? "COMPROMISED" : "CLEAN"}
                        </Pill>
                      </div>
                      {exec.risk_factors && exec.risk_factors !== "Minimal risk indicators" && (
                        <div className={`text-[12px] rounded-md p-3 border ${subtleBoxCls} ${mutedCls}`}>
                          <strong className={isDark ? "text-zinc-200" : "text-zinc-800"}>Risk Factors:</strong> {exec.risk_factors}
                        </div>
                      )}
                    </SectionCard>
                  )}

                  {subjectSection?.items?.length > 0 && (
                    <SectionCard title="Subject Profile" isDark={isDark}>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                        {subjectSection.items
                          .filter((i) => i.value && i.value !== "None" && i.value !== "Unknown")
                          .map((item, i) => (
                            <KV key={i} label={item.label} value={item.value} isDark={isDark} />
                          ))}
                      </div>
                    </SectionCard>
                  )}

                  {correlationSection?.items?.length > 0 && (
                    <SectionCard title="Correlation Summary" isDark={isDark}>
                      {correlationSection.items.map((item, i) => (
                        <p key={i} className={`text-[13px] leading-relaxed ${mutedCls}`}>{item.value}</p>
                      ))}
                    </SectionCard>
                  )}

                  {r?.ai_narrative && (
                    <SectionCard title="AI Intelligence Narrative" isDark={isDark}>
                      <p className={`text-[13px] leading-relaxed whitespace-pre-line ${mutedCls}`}>{r.ai_narrative}</p>
                    </SectionCard>
                  )}

                  {platforms.length > 0 && (
                    <SectionCard title={`Platform Presence (${platforms.length})`} isDark={isDark}>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        {platforms.map((p, i) => (
                          <div key={i} className={`rounded-md p-3.5 border ${subtleBoxCls}`}>
                            <div className="flex items-center justify-between gap-2 mb-1">
                              <span className="text-[12.5px] font-semibold capitalize">{p.platform}</span>
                              {safeHttpUrl(p.url) && (
                                <a href={safeHttpUrl(p.url)} target="_blank" rel="noopener noreferrer" className="text-[11px] font-mono text-blue-400 hover:underline truncate max-w-[160px]">
                                  {p.url.replace(/https?:\/\/(www\.)?/, "")}
                                </a>
                              )}
                            </div>
                            <div className="font-mono text-[12px]">@{p.username || "unknown"}</div>
                            {p.bio && <p className={`text-[11.5px] mt-1 line-clamp-2 ${mutedCls}`}>{p.bio}</p>}
                          </div>
                        ))}
                      </div>
                    </SectionCard>
                  )}

                  {r?.digital_footprint?.analysis && (
                    <SectionCard title="Digital Footprint" isDark={isDark}>
                      <p className={`text-[13px] leading-relaxed ${mutedCls}`}>{r.digital_footprint.analysis}</p>
                      <div className="flex gap-6 mt-3">
                        <KV label="Platforms Found" value={String(r.digital_footprint.platforms_found || 0)} isDark={isDark} />
                        <KV label="Accounts Identified" value={String(r.digital_footprint.accounts_identified || 0)} isDark={isDark} />
                      </div>
                    </SectionCard>
                  )}

                  {repos.length > 0 && (
                    <SectionCard title={`Repositories (${repos.length})`} isDark={isDark}>
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-[12px]">
                          <thead>
                            <tr className={`border-b text-[11px] ${borderCls} ${mutedCls}`}>
                              <th className="pb-2 pr-4">Repository</th>
                              <th className="pb-2 px-3 text-center">Stars</th>
                              <th className="pb-2 px-3 text-center">Forks</th>
                              <th className="pb-2 pl-3">Language</th>
                            </tr>
                          </thead>
                          <tbody className={`divide-y ${divideCls}`}>
                            {repos.map((repo, i) => (
                              <tr key={i}>
                                <td className="py-2 pr-4">
                                  <div className="font-medium">
                                    {safeHttpUrl(repo.url) ? (
                                      <a href={safeHttpUrl(repo.url)} target="_blank" rel="noopener noreferrer" className="text-blue-400 hover:underline">
                                        {repo.name}
                                      </a>
                                    ) : (
                                      repo.name
                                    )}
                                  </div>
                                  {repo.description && <p className={`text-[11px] mt-0.5 truncate max-w-sm ${mutedCls}`}>{repo.description}</p>}
                                </td>
                                <td className="py-2 px-3 text-center font-mono">{repo.stars || 0}</td>
                                <td className={`py-2 px-3 text-center font-mono ${mutedCls}`}>{repo.forks || 0}</td>
                                <td className={`py-2 pl-3 font-mono text-[11px] ${mutedCls}`}>{repo.language && repo.language !== "N/A" ? repo.language : "—"}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </SectionCard>
                  )}

                  {postSection?.items?.length > 0 && (
                    <SectionCard title="Content & Posts" isDark={isDark}>
                      <div className="space-y-3">
                        {postSection.items.map((item, i) => (
                          <KV key={i} label={item.label} value={item.value} isDark={isDark} />
                        ))}
                      </div>
                    </SectionCard>
                  )}

                  {behaviorSection?.items?.length > 0 && (
                    <SectionCard title="Behavior & Interests" isDark={isDark}>
                      <div className="space-y-3">
                        {behaviorSection.items.map((item, i) => (
                          <KV key={i} label={item.label} value={item.value} isDark={isDark} />
                        ))}
                      </div>
                    </SectionCard>
                  )}

                  {(r?.relationship_analysis?.connection_count > 0 || relationshipSection?.items?.length > 0) && (
                    <SectionCard title="Relationship Intelligence" isDark={isDark}>
                      {r?.relationship_analysis?.summary && <p className={`text-[13px] leading-relaxed mb-3 ${mutedCls}`}>{r.relationship_analysis.summary}</p>}
                      {relationshipSection?.items?.length > 0 && (
                        <div className={`divide-y ${divideCls}`}>
                          {relationshipSection.items.map((item, i) => (
                            <div key={i} className="py-2 flex justify-between gap-4 text-[12px]">
                              <span className={`font-medium shrink-0 ${mutedCls}`}>{item.label}</span>
                              <span className="text-right">{item.value}</span>
                            </div>
                          ))}
                        </div>
                      )}
                    </SectionCard>
                  )}

                  {timelineSection?.items?.length > 0 && (
                    <SectionCard title="Evidence & Timeline" isDark={isDark}>
                      <div className={`divide-y ${divideCls}`}>
                        {timelineSection.items.map((item, i) => (
                          <div key={i} className="py-2.5 text-[12px]">
                            <div className={`font-mono text-[11px] ${mutedCls}`}>{item.label}</div>
                            <p className="mt-0.5 break-all">{item.value}</p>
                          </div>
                        ))}
                      </div>
                    </SectionCard>
                  )}

                  {r?.attack_surface?.analysis && (
                    <SectionCard title="Attack Surface Assessment" isDark={isDark}>
                      <p className={`text-[13px] leading-relaxed ${mutedCls}`}>{r.attack_surface.analysis}</p>
                    </SectionCard>
                  )}

                  {r?.threat_analysis?.analysis && (
                    <SectionCard title="Threat Assessment" isDark={isDark}>
                      <p className={`text-[13px] leading-relaxed ${mutedCls}`}>{r.threat_analysis.analysis}</p>
                    </SectionCard>
                  )}

                  {(iocs.emails?.length > 0 || iocs.accounts?.length > 0 || iocs.platform_urls?.length > 0 || iocs.repository_urls?.length > 0) && (
                    <SectionCard title="Indicators of Compromise (IOCs)" isDark={isDark}>
                      <div className="space-y-4">
                        {[
                          { label: "Email Addresses", items: iocs.emails },
                          { label: "Accounts / Usernames", items: iocs.accounts },
                          { label: "Platform URLs", items: iocs.platform_urls },
                          { label: "Repository URLs", items: iocs.repository_urls },
                        ]
                          .filter((g) => g.items?.length > 0)
                          .map((group, gi) => (
                            <div key={gi}>
                              <div className={`text-[11px] font-medium mb-1.5 ${mutedCls}`}>{group.label}</div>
                              <div className={`rounded-md border divide-y ${borderCls} ${divideCls}`}>
                                {group.items.map((item, ii) => (
                                  <div key={ii} className="px-3 py-1.5 font-mono text-[12px] break-all">
                                    {item.startsWith?.("http") ? (
                                      <a href={item} target="_blank" rel="noopener noreferrer" className="text-blue-400 hover:underline">
                                        {item}
                                      </a>
                                    ) : (
                                      item
                                    )}
                                  </div>
                                ))}
                              </div>
                            </div>
                          ))}
                      </div>
                    </SectionCard>
                  )}

                  {tiFindings?.length > 0 && (
                    <SectionCard title="Recent Threat Intelligence Lookups" isDark={isDark}>
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-[12px]">
                          <thead>
                            <tr className={`border-b text-[11px] ${borderCls} ${mutedCls}`}>
                              <th className="pb-2 pr-4">IOC</th>
                              <th className="pb-2 px-3">Type</th>
                              <th className="pb-2 px-3 text-center">Score</th>
                              <th className="pb-2 pl-3 text-right">Severity</th>
                            </tr>
                          </thead>
                          <tbody className={`divide-y ${divideCls}`}>
                            {tiFindings.map((item, idx) => {
                              const sev = item.threat_score?.severity || "unknown";
                              const sc = SEVERITY_CONFIG[sev] || SEVERITY_CONFIG.unknown;
                              return (
                                <tr key={idx}>
                                  <td className="py-2 pr-4 font-mono break-all">{item.ioc}</td>
                                  <td className={`py-2 px-3 font-mono text-[11px] ${mutedCls}`}>{item.ioc_type}</td>
                                  <td className="py-2 px-3 text-center font-mono font-semibold">{item.threat_score?.score ?? "—"}</td>
                                  <td className="py-2 pl-3 text-right">
                                    <Pill className={sc.badge}>{sev.toUpperCase()}</Pill>
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    </SectionCard>
                  )}

                  {recs.length > 0 && (
                    <SectionCard title="Prioritized Recommendations" isDark={isDark}>
                      <div className="space-y-2.5">
                        {recs.map((rec, i) => (
                          <div key={i} className={`flex gap-3 items-start rounded-md p-3 border ${subtleBoxCls}`}>
                            <Pill className={getPriorityStyle(rec.priority)}>{rec.priority}</Pill>
                            <p className={`text-[13px] leading-relaxed flex-1 ${mutedCls}`}>{rec.action}</p>
                          </div>
                        ))}
                      </div>
                    </SectionCard>
                  )}

                  {pivots.length > 0 && (
                    <SectionCard title="Investigation Pivots" isDark={isDark}>
                      <div className="space-y-3">
                        {pivots.map((p, i) => (
                          <div key={i}>
                            <div className="text-[13px] font-semibold">{p.name}</div>
                            <p className={`text-[12.5px] mt-0.5 leading-relaxed ${mutedCls}`}>{p.description}</p>
                          </div>
                        ))}
                      </div>
                    </SectionCard>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

export default Report;

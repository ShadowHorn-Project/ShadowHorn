import React, { useState, useEffect, useContext, useRef } from "react";
import { useNavigate } from "react-router-dom";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";
import { ThemeContext } from "../contexts/ThemeContext";
import { authFetch } from "../utils/auth";

const platforms = [
  "Username Hunter",
  "Email Intel",
  "Domain Recon",
  "GitHub",
  "Reddit",
  "StackOverflow",
  "Compromise Check",
  "Medium",
  "Twitter",
  "Snapchat",
  "Search Engines",
  "BreachDirectory",
];

const PLATFORM_HINTS = {
  "Username Hunter": "Searches 454+ platforms (94 JSON APIs) for a username and mines bios, locations, websites & GitHub commit emails",
  "Email Intel": "Keyless email OSINT: MX/SPF/DMARC, Gravatar, OpenPGP keys, XposedOrNot breaches, HudsonRock stealers & GitHub lookup",
  "Domain Recon": "Keyless attack-surface recon: DoH DNS, multi-source subdomains, live HTTP tech stack, RDAP/ASN, TLS & InternetDB ports/CVEs",
  GitHub: "Deep GitHub profile, repos, and public commit metadata",
  Reddit: "Reddit profile activity, subreddits, and posting timezone",
  StackOverflow: "StackOverflow reputation, badges, and top tags",
  "Compromise Check": "Cross-checks email/handle against public breach & stealer feeds",
  Medium: "Medium author profile and published articles",
  Twitter: "Twitter / X profile metadata (requires optional API key)",
  Snapchat: "Public Snapchat profile check",
  "Search Engines": "Public DuckDuckGo search mentions for handle/name/keyword",
  BreachDirectory: "Optional paid RapidAPI BreachDirectory lookup",
};

const DataCollection = () => {
  const [tab, setTab] = useState("complete");
  const [formData, setFormData] = useState({ username: "", email: "", domain: "", fullname: "", keyword: "" });
  const [selectedPlatforms, setSelectedPlatforms] = useState(Object.fromEntries(platforms.map((p) => [p, false])));
  const [submittedData, setSubmittedData] = useState([]);
  const [outputs, setOutputs] = useState(
    platforms.map(() => ({ state: "idle", notice: "", payload: null }))
  );
  const [message, setMessage] = useState("");
  const [messageType, setMessageType] = useState("success");
  const [isProcessing, setIsProcessing] = useState(false);
  const [feedCollapsed, setFeedCollapsed] = useState(false);
  const [waitModal, setWaitModal] = useState({ show: false, platform: "", seconds: 0 });
  const [countdown, setCountdown] = useState(0);
  const [progressPercent, setProgressPercent] = useState(0);
  const [currentPlatform, setCurrentPlatform] = useState("");
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";
  const [overwriteModal, setOverwriteModal] = useState({ show: false, identifier: "", pendingAction: "", data: null });
  const [savedThisSession, setSavedThisSession] = useState(false);
  const [lastSavedIdent, setLastSavedIdent] = useState("");
  const [hunterResult, setHunterResult] = useState(null);
  const [emailIntelResult, setEmailIntelResult] = useState(null);
  const [domainReconResult, setDomainReconResult] = useState(null);
  const [hunterCategory, setHunterCategory] = useState("All");
  const cancelledRef = useRef(false);
  const pausedStateRef = useRef(null);
  const navigate = useNavigate();

  const handleChange = (e) => setFormData({ ...formData, [e.target.name]: e.target.value });
  const togglePlatform = (platform) => setSelectedPlatforms({ ...selectedPlatforms, [platform]: !selectedPlatforms[platform] });

  const hasFormInput = Object.values(formData).some((v) => v.trim() !== "");

  const buildPayloadFromForm = () => {
    const selected =
      tab === "complete"
        ? [...platforms]
        : Object.entries(selectedPlatforms)
            .filter(([, v]) => v)
            .map(([k]) => k);

    if (selected.length === 0) {
      setMessage("Please select at least one collector source.");
      setMessageType("error");
      return null;
    }

    const filteredData = Object.fromEntries(Object.entries(formData).filter(([, v]) => v.trim() !== ""));
    if (Object.keys(filteredData).length === 0) {
      setMessage("Please enter at least one target field (username, email, domain, name, or keyword).");
      setMessageType("error");
      return null;
    }

    return { ...filteredData, platforms: selected };
  };

  const recordCollectedIdent = (payload, serverIdentifier = "") => {
    try {
      const ident =
        serverIdentifier ||
        payload.email ||
        payload.domain ||
        payload.username ||
        payload.fullname ||
        payload.keyword ||
        "";
      if (ident) {
        localStorage.setItem("last_identifier", ident);
        const raw = localStorage.getItem("collected_profiles");
        const parsed = raw ? JSON.parse(raw) : {};
        const map = Array.isArray(parsed) ? Object.fromEntries(parsed.map((k) => [k, Date.now()])) : parsed;
        map[ident] = Date.now();
        localStorage.setItem("collected_profiles", JSON.stringify(map));
        setSavedThisSession(true);
        setLastSavedIdent(ident);
      }
    } catch {
      // ignore storage errors
    }
  };

  // Pressing Enter or clicking Start Collection runs immediately in 1 click
  const handleSubmit = (e) => {
    e.preventDefault();
    handleProcessing();
  };

  const performSave = (filteredData, selected) => {
    const payload = { ...filteredData, platforms: selected };
    setSubmittedData([payload]);
    recordCollectedIdent(payload);
    setMessage("Target queued. Click Start Collection to run.");
    setMessageType("success");
    setOutputs(platforms.map(() => ({ state: "idle", notice: "", payload: null })));
  };

  useEffect(() => {
    if (countdown <= 0) return;
    const timer = setInterval(() => setCountdown((prev) => prev - 1), 1000);
    return () => clearInterval(timer);
  }, [countdown]);

  const startCountdown = (platform, seconds) => {
    setWaitModal({ show: true, platform, seconds });
    setCountdown(seconds);
  };

  const handleProcessing = async () => {
    let data = submittedData[0];
    if (!data || hasFormInput) {
      const built = buildPayloadFromForm();
      if (!built) return;
      data = built;
      setSubmittedData([built]);
      setOutputs(platforms.map(() => ({ state: "idle", notice: "", payload: null })));
    }

    const ident = data.email || data.domain || data.username || data.fullname || data.keyword || "";
    try {
      const raw = localStorage.getItem("collected_profiles");
      const parsed = raw ? JSON.parse(raw) : {};
      const exists = Array.isArray(parsed)
        ? parsed.includes(ident)
        : ident && Object.prototype.hasOwnProperty.call(parsed, ident);
      if (exists && !(savedThisSession && lastSavedIdent === ident)) {
        setOverwriteModal({ show: true, identifier: ident, pendingAction: "process", data });
        return;
      }
    } catch {
      // ignore
    }
    recordCollectedIdent(data);
    startProcessingActual(data);
  };

  const startProcessingActual = async (explicitData, startIndex = 0, existingOutputs = null) => {
    const data = explicitData || submittedData[0];
    if (!data?.platforms || data.platforms.length === 0) {
      setMessage("No platforms selected.");
      setMessageType("error");
      return;
    }

    cancelledRef.current = false;
    pausedStateRef.current = null;
    setIsProcessing(true);
    if (startIndex === 0) {
      setHunterResult(null);
      setEmailIntelResult(null);
      setDomainReconResult(null);
      setMessage("Collection started...");
      setMessageType("success");
      setProgressPercent(0);
    }
    setCurrentPlatform("");

    const newOutputs = existingOutputs
      ? [...existingOutputs]
      : platforms.map(() => ({ state: "idle", notice: "", payload: null }));
    setOutputs([...newOutputs]);

    for (let i = startIndex; i < platforms.length; i++) {
      if (cancelledRef.current) {
        setIsProcessing(false);
        setCurrentPlatform("");
        return;
      }
      const platform = platforms[i];
      setCurrentPlatform(platform);
      if (!data.platforms.includes(platform)) {
        newOutputs[i] = { state: "skipped", notice: "Not selected in this run.", payload: null };
        setOutputs([...newOutputs]);
        setProgressPercent(Math.round(((i + 1) / platforms.length) * 100));
        continue;
      }

      newOutputs[i] = { state: "running", notice: "Querying source...", payload: null };
      setOutputs([...newOutputs]);

      try {
        const res = await authFetch("/api/collect-profile", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ...data, platforms: [platform] }),
        });
        const result = await res.json().catch(() => ({}));
        if (result.identifier) {
          recordCollectedIdent(data, result.identifier);
        }

        if (!res.ok) {
          newOutputs[i] = {
            state: "unavailable",
            notice: result.error || `Request failed (HTTP ${res.status}).`,
            payload: null,
          };
          setOutputs([...newOutputs]);
          setProgressPercent(Math.round(((i + 1) / platforms.length) * 100));
          continue;
        }

        const platformData = result.results?.[platform];
        if (platformData?.wait_seconds > 0 && platformData?.status === "rate_limited") {
          newOutputs[i] = {
            state: "rate_limited",
            notice: platformData.notice || `${platform} temporarily rate-limited.`,
            payload: platformData,
          };
          setOutputs([...newOutputs]);
          pausedStateRef.current = { data, nextIndex: i + 1, outputs: [...newOutputs] };
          setIsProcessing(false);
          startCountdown(platform, platformData.wait_seconds);
          return;
        }

        if (!platformData || Object.keys(platformData).length === 0) {
          newOutputs[i] = { state: "no_results", notice: "No data returned for this target.", payload: null };
        } else {
          const st = String(platformData.status || "").toLowerCase();
          if (st === "requires_api_key") {
            newOutputs[i] = { state: "requires_api_key", notice: platformData.notice || "Optional API key required.", payload: null };
          } else if (st === "skipped") {
            newOutputs[i] = { state: "skipped", notice: platformData.notice || "Input field not provided for this source.", payload: null };
          } else if (st === "rate_limited") {
            newOutputs[i] = { state: "rate_limited", notice: platformData.notice || "Source rate-limited this request.", payload: platformData };
          } else if (st === "not_found" || st === "no_results") {
            newOutputs[i] = { state: "no_results", notice: platformData.notice || "No matching public records found.", payload: platformData };
          } else if (st === "unavailable" || platformData.error) {
            newOutputs[i] = {
              state: "unavailable",
              notice: platformData.notice || platformData.error || "Source temporarily unavailable.",
              payload: null,
            };
          } else if (st === "partial") {
            newOutputs[i] = { state: "partial", notice: platformData.notice || "", payload: platformData };
          } else {
            newOutputs[i] = { state: "ok", notice: platformData.notice || "", payload: platformData };
          }

          if (platform === "Username Hunter" && !platformData.error && st !== "unavailable" && st !== "skipped") {
            setHunterResult(platformData);
            setHunterCategory("All");
          }
          if (platform === "Email Intel" && !platformData.error && st !== "unavailable" && st !== "skipped") {
            setEmailIntelResult(platformData);
          }
          if (platform === "Domain Recon" && !platformData.error && st !== "unavailable" && st !== "skipped") {
            setDomainReconResult(platformData);
          }
        }
        setOutputs([...newOutputs]);
      } catch {
        newOutputs[i] = {
          state: "unavailable",
          notice: "Could not reach ShadowHorn backend API.",
          payload: null,
        };
        setOutputs([...newOutputs]);
      }
      setProgressPercent(Math.round(((i + 1) / platforms.length) * 100));
    }

    setMessage("Collection completed.");
    setMessageType("success");
    setSubmittedData([]);
    setIsProcessing(false);
    setProgressPercent(100);
    setCurrentPlatform("");
  };

  const continueAfterWait = () => {
    setWaitModal({ show: false, platform: "", seconds: 0 });
    const paused = pausedStateRef.current;
    if (paused) {
      startProcessingActual(paused.data, paused.nextIndex, paused.outputs);
    }
  };

  const cancelProcessing = () => {
    cancelledRef.current = true;
    pausedStateRef.current = null;
    setWaitModal({ show: false, platform: "", seconds: 0 });
    setIsProcessing(false);
    setCurrentPlatform("");
    setMessage("Processing cancelled by user.");
    setMessageType("error");
    setIsProcessing(false);
  };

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
  const innerCardCls = isDark ? "bg-[#0e1015] border-[#20222b]" : "bg-zinc-50 border-zinc-200";

  return (
    <div className="flex h-screen overflow-hidden app-shell">
      <Sidebar />

      <div className="flex-1 flex flex-col px-6 py-4 overflow-auto relative min-h-0">
        <Topbar />

        <div className="max-w-[1360px] w-full mx-auto space-y-5 pb-8 flex-1 flex flex-col">
          {/* Header */}
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <h1 className="text-xl font-semibold tracking-tight">Collection</h1>
              <p className={`text-[13px] mt-0.5 ${mutedCls}`}>
                Batch-collect multi-platform OSINT records into MongoDB for AI correlation and reporting.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => navigate("/profiler")}
                className={`h-8 px-3 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}
              >
                Unified Profiler &rarr;
              </button>
              <button
                onClick={() => navigate("/datacorrelation")}
                className={`h-8 px-3 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}
              >
                Correlation &rarr;
              </button>
            </div>
          </div>

          {/* Underline Mode Tabs */}
          <div className={`flex gap-6 border-b ${borderCls}`}>
            {[
              { id: "complete", label: "Complete Profiling (All 12 Sources)" },
              { id: "selective", label: "Selective Sources" },
            ].map((t) => (
              <button
                key={t.id}
                onClick={() => setTab(t.id)}
                className={`pb-2.5 text-[13px] font-medium border-b-2 transition cursor-pointer -mb-px ${
                  tab === t.id
                    ? isDark
                      ? "border-zinc-100 text-zinc-100"
                      : "border-zinc-900 text-zinc-900"
                    : `border-transparent ${mutedCls}`
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          {/* Target Feed Form */}
          <div className="app-surface rounded-lg overflow-hidden">
            <div className={`px-4 py-3 border-b flex items-center justify-between ${borderCls}`}>
              <div className="flex items-center gap-2">
                <h2 className="text-[13px] font-semibold">Target Parameters</h2>
                {submittedData.length > 0 && (
                  <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
                    Queued ({submittedData[0].platforms?.length || 0} sources)
                  </span>
                )}
              </div>
              <button
                type="button"
                onClick={() => setFeedCollapsed(!feedCollapsed)}
                className={`text-[12px] cursor-pointer hover:underline ${mutedCls}`}
              >
                {feedCollapsed ? "Expand" : "Collapse"}
              </button>
            </div>

            {!feedCollapsed && (
              <form className="p-4 space-y-4" onSubmit={handleSubmit}>
                {tab === "selective" && (
                  <div className="space-y-2">
                    <div className={`text-[11px] font-medium ${mutedCls}`}>Select Collectors</div>
                    <div className="flex flex-wrap gap-2">
                      {platforms.map((p) => {
                        const active = !!selectedPlatforms[p];
                        return (
                          <button
                            key={p}
                            type="button"
                            title={PLATFORM_HINTS[p] || p}
                            onClick={() => togglePlatform(p)}
                            className={`h-7 px-2.5 rounded-md border text-[12px] transition cursor-pointer ${
                              active
                                ? isDark
                                  ? "bg-zinc-100 text-zinc-950 border-zinc-100 font-medium"
                                  : "bg-zinc-900 text-white border-zinc-900 font-medium"
                                : secondaryBtnCls
                            }`}
                          >
                            {p}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                  {[
                    {
                      name: "username",
                      label: "Username",
                      placeholder: "handle or per-site query: github=user1;reddit=user2",
                      hint: "Optional per-platform syntax: generic=main;github=ghuser;snapchat=scuser",
                    },
                    {
                      name: "email",
                      label: "Email Address",
                      placeholder: "target@domain.com",
                    },
                    {
                      name: "domain",
                      label: "Domain / IP",
                      placeholder: "example.com or 1.1.1.1",
                    },
                    {
                      name: "fullname",
                      label: "Full Name",
                      placeholder: "Optional full name",
                    },
                    {
                      name: "keyword",
                      label: "Keyword",
                      placeholder: "Optional search keyword",
                    },
                  ].map((field) => (
                    <div key={field.name} className={field.name === "username" ? "md:col-span-2" : ""}>
                      <label className={`block text-[12px] font-medium mb-1 ${mutedCls}`}>{field.label}</label>
                      <input
                        type="text"
                        name={field.name}
                        placeholder={field.placeholder}
                        value={formData[field.name]}
                        onChange={handleChange}
                        className={`w-full h-9 px-3 rounded-md border text-[13px] font-mono focus:outline-none ${inputCls}`}
                      />
                      {field.hint && <p className={`text-[11px] mt-1 ${mutedCls}`}>{field.hint}</p>}
                    </div>
                  ))}
                </div>

                {message && (
                  <div
                    className={`px-3.5 py-2 rounded-md border text-[12px] ${
                      messageType === "success"
                        ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                        : "border-red-500/30 bg-red-500/10 text-red-400"
                    }`}
                  >
                    {message}
                  </div>
                )}

                <div className="flex flex-wrap items-center gap-2.5 pt-1">
                  <button
                    type="submit"
                    disabled={isProcessing || (!hasFormInput && submittedData.length === 0)}
                    className={`h-9 px-4 rounded-md text-[13px] font-medium cursor-pointer transition ${primaryBtnCls}`}
                  >
                    {isProcessing ? "Collecting..." : "Start Collection"}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      const built = buildPayloadFromForm();
                      if (built) performSave(built, built.platforms);
                    }}
                    disabled={isProcessing || !hasFormInput}
                    className={`h-9 px-3.5 rounded-md border text-[12.5px] font-medium cursor-pointer transition ${secondaryBtnCls}`}
                  >
                    Queue Only
                  </button>
                  <span className={`text-[11.5px] ml-auto ${mutedCls}`}>
                    Configure optional API keys in{" "}
                    <button type="button" onClick={() => navigate("/settings")} className="underline cursor-pointer">
                      Settings
                    </button>
                  </span>
                </div>
              </form>
            )}
          </div>

          {/* Live Inline Collection Progress Bar */}
          {isProcessing && (
            <div className="app-surface rounded-lg overflow-hidden">
              <div className="h-[2px] bg-zinc-800">
                <div
                  className="h-full bg-blue-500 transition-all duration-300"
                  style={{ width: `${progressPercent}%` }}
                />
              </div>
              <div className="px-4 py-2.5 flex items-center justify-between text-[12px]">
                <span>
                  Collecting: <strong className="font-mono">{currentPlatform || "Preparing..."}</strong>
                </span>
                <span className="font-mono tabular-nums text-zinc-400">{progressPercent}%</span>
              </div>
            </div>
          )}

          {/* Structured Highlights (Username Hunter / Email Intel / Domain Recon) */}
          {hunterResult && (
            <div className="app-surface rounded-lg overflow-hidden">
              <div className={`px-4 py-3 border-b flex flex-wrap items-center justify-between gap-2 ${borderCls}`}>
                <div>
                  <h3 className="text-[13px] font-semibold">
                    Username Hunter &mdash; <span className="font-mono text-blue-400">@{hunterResult.username}</span>
                  </h3>
                  <p className={`text-[11.5px] mt-0.5 ${mutedCls}`}>
                    {hunterResult.total_found}/{hunterResult.total_checked} platforms ({hunterResult.high_confidence_found} high-confidence) in {hunterResult.elapsed_seconds}s
                  </p>
                </div>
                <div className="flex flex-wrap gap-1">
                  {["All", ...Object.keys(hunterResult.categories_breakdown || {})].map((cat) => (
                    <button
                      key={cat}
                      onClick={() => setHunterCategory(cat)}
                      className={`h-6 px-2 rounded border text-[11px] cursor-pointer transition ${
                        hunterCategory === cat
                          ? isDark
                            ? "bg-zinc-100 text-zinc-950 border-zinc-100 font-medium"
                            : "bg-zinc-900 text-white border-zinc-900 font-medium"
                          : secondaryBtnCls
                      }`}
                    >
                      {cat}
                      {cat !== "All" ? ` (${hunterResult.categories_breakdown[cat]})` : ""}
                    </button>
                  ))}
                </div>
              </div>
              <div className="p-4 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5 max-h-72 overflow-y-auto">
                {(hunterResult.found_profiles || [])
                  .filter((p) => hunterCategory === "All" || p.category === hunterCategory)
                  .map((p) => (
                    <a
                      key={`${p.site}-${p.url}`}
                      href={p.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className={`block p-3 rounded-md border transition hover:border-zinc-500 ${innerCardCls}`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-[12px] truncate">{p.site}</span>
                        <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono border ${borderCls} ${mutedCls}`}>
                          {p.category}
                        </span>
                      </div>
                      <p className="text-[11px] font-mono text-blue-400 truncate mt-1">{p.url}</p>
                    </a>
                  ))}
              </div>
            </div>
          )}

          {emailIntelResult && (
            <div className="app-surface rounded-lg p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-[13px] font-semibold">
                    Email Intelligence &mdash; <span className="font-mono text-blue-400">{emailIntelResult.email}</span>
                  </h3>
                  <p className={`text-[11.5px] mt-0.5 ${mutedCls}`}>
                    Provider: {emailIntelResult.dns_security?.mail_provider || emailIntelResult.domain_info?.provider} &bull; SPF:{" "}
                    {emailIntelResult.dns_security?.has_spf ? "Yes" : "No"} &bull; DMARC:{" "}
                    {emailIntelResult.dns_security?.dmarc_policy || "None"} &bull; Breaches:{" "}
                    {emailIntelResult.breaches?.breach_count || 0}
                  </p>
                </div>
                <span className={`px-2 py-0.5 rounded border text-[11px] font-mono ${borderCls}`}>
                  {emailIntelResult.risk_level} ({emailIntelResult.risk_score}/100)
                </span>
              </div>
            </div>
          )}

          {domainReconResult && (
            <div className="app-surface rounded-lg p-4 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-[13px] font-semibold">
                    Domain Recon &mdash; <span className="font-mono text-blue-400">{domainReconResult.target}</span>
                  </h3>
                  <p className={`text-[11.5px] mt-0.5 ${mutedCls}`}>
                    IPs: {(domainReconResult.summary?.resolved_ips || []).slice(0, 4).join(", ") || "None"} &bull; Subdomains:{" "}
                    {domainReconResult.summary?.subdomains_count || 0} &bull; Ports:{" "}
                    {(domainReconResult.summary?.open_ports || []).join(", ") || "None"}
                  </p>
                </div>
                <span className={`px-2 py-0.5 rounded border text-[11px] font-mono ${borderCls}`}>
                  Headers: {domainReconResult.summary?.http_security_grade || "N/A"}
                </span>
              </div>
            </div>
          )}

          {/* Raw Collector Output Grid */}
          <div>
            <div className={`text-[12px] font-semibold mb-2.5 ${mutedCls}`}>Collector Outputs ({platforms.length})</div>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
              {outputs.map((entry, idx) => {
                const st = entry?.state || "idle";
                const rawJson = entry?.payload ? JSON.stringify(entry.payload, null, 2) : "";
                const canExport = Boolean(rawJson) && (st === "ok" || st === "partial");
                const badgeMap = {
                  ok: { label: "collected", cls: "border-emerald-500/30 bg-emerald-500/10 text-emerald-400" },
                  partial: { label: "partial", cls: "border-blue-500/30 bg-blue-500/10 text-blue-400" },
                  running: { label: "running", cls: "border-blue-500/30 bg-blue-500/10 text-blue-400" },
                  requires_api_key: { label: "optional key", cls: "border-amber-500/30 bg-amber-500/10 text-amber-400" },
                  rate_limited: { label: "rate limited", cls: "border-amber-500/30 bg-amber-500/10 text-amber-400" },
                  no_results: { label: "no match", cls: `${borderCls} ${mutedCls}` },
                  skipped: { label: "skipped", cls: `${borderCls} ${mutedCls}` },
                  unavailable: { label: "unavailable", cls: "border-red-500/30 bg-red-500/10 text-red-400" },
                  idle: { label: "idle", cls: `${borderCls} ${mutedCls}` },
                };
                const badge = badgeMap[st] || badgeMap.idle;
                return (
                  <div key={idx} className="app-surface rounded-lg overflow-hidden flex flex-col h-48">
                    <div className={`px-3 py-2 border-b flex items-center justify-between gap-2 shrink-0 ${borderCls}`}>
                      <span className="text-[12px] font-medium truncate">{platforms[idx]}</span>
                      <div className="flex items-center gap-1.5">
                        <span className={`px-1.5 py-0.5 rounded border text-[10px] font-mono ${badge.cls}`}>
                          {badge.label}
                        </span>
                        {canExport && (
                          <>
                            <button
                              onClick={() => navigator.clipboard?.writeText(rawJson)}
                              className={`h-6 px-2 rounded border text-[10.5px] cursor-pointer ${secondaryBtnCls}`}
                            >
                              Copy
                            </button>
                            <button
                              onClick={() => {
                                const blob = new Blob([rawJson], { type: "application/json" });
                                const url = URL.createObjectURL(blob);
                                const a = document.createElement("a");
                                a.href = url;
                                a.download = `${platforms[idx]}_data.json`;
                                a.click();
                                URL.revokeObjectURL(url);
                              }}
                              className={`h-6 px-2 rounded border text-[10.5px] cursor-pointer ${secondaryBtnCls}`}
                            >
                              JSON
                            </button>
                          </>
                        )}
                      </div>
                    </div>
                    <div className="flex-1 overflow-auto flex flex-col">
                      {entry?.notice && (
                        <div
                          className={`px-3 py-2 text-[11.5px] border-b leading-snug ${
                            st === "unavailable"
                              ? "border-red-500/20 bg-red-500/10 text-red-400"
                              : st === "rate_limited" || st === "requires_api_key"
                                ? "border-amber-500/20 bg-amber-500/10 text-amber-300"
                                : st === "partial"
                                  ? "border-blue-500/20 bg-blue-500/10 text-blue-300"
                                  : `${borderCls} ${mutedCls}`
                          }`}
                        >
                          <span>{entry.notice}</span>
                          {st === "requires_api_key" && (
                            <button
                              type="button"
                              onClick={() => navigate("/settings")}
                              className="ml-1.5 underline font-medium cursor-pointer"
                            >
                              Open Settings
                            </button>
                          )}
                        </div>
                      )}
                      {rawJson ? (
                        <pre className={`p-3 text-[11px] font-mono overflow-auto flex-1 whitespace-pre-wrap break-words ${mutedCls}`}>
                          {rawJson}
                        </pre>
                      ) : !entry?.notice ? (
                        <div className={`p-3 text-[11.5px] font-mono ${mutedCls}`}>
                          {st === "idle" ? "Waiting..." : "No output"}
                        </div>
                      ) : null}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Footer Navigation */}
          <div className={`mt-auto pt-4 flex justify-between items-center border-t ${borderCls}`}>
            <button
              onClick={() => navigate("/dashboard")}
              className={`h-8 px-3 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}
            >
              &larr; Dashboard
            </button>
            <button
              onClick={() => navigate("/datacorrelation")}
              className={`h-8 px-3.5 rounded-md text-[12px] font-medium cursor-pointer ${primaryBtnCls}`}
            >
              Data Correlation &rarr;
            </button>
          </div>
        </div>

        {/* Rate-Limit Wait Modal */}
        {waitModal.show && (
          <div className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4">
            <div className="app-surface rounded-lg p-5 max-w-sm w-full space-y-4">
              <h3 className="text-[14px] font-semibold">Rate Limit on {waitModal.platform}</h3>
              <p className={`text-[12.5px] leading-relaxed ${mutedCls}`}>
                Waiting {countdown}s before retrying. You can continue immediately or cancel the batch.
              </p>
              <div className="flex justify-end gap-2">
                <button
                  onClick={cancelProcessing}
                  className="h-8 px-3 rounded-md border border-red-500/30 text-red-400 hover:bg-red-500/10 text-[12px] cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  onClick={continueAfterWait}
                  className={`h-8 px-3.5 rounded-md text-[12px] font-medium cursor-pointer ${primaryBtnCls}`}
                >
                  Continue
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Overwrite Confirmation Modal */}
        {overwriteModal.show && (
          <div className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4">
            <div className="app-surface rounded-lg p-5 max-w-sm w-full space-y-4">
              <h3 className="text-[14px] font-semibold">Overwrite Existing Collection?</h3>
              <p className={`text-[12.5px] leading-relaxed ${mutedCls}`}>
                Target <span className="font-mono font-medium">{overwriteModal.identifier}</span> already has collected records. Running again will overwrite previous platform outputs.
              </p>
              <div className="flex justify-end gap-2">
                <button
                  onClick={() => setOverwriteModal({ show: false, identifier: "", pendingAction: "", data: null })}
                  className={`h-8 px-3 rounded-md border text-[12px] cursor-pointer ${secondaryBtnCls}`}
                >
                  Cancel
                </button>
                <button
                  onClick={() => {
                    const action = overwriteModal.pendingAction;
                    const payload = overwriteModal.data;
                    setOverwriteModal({ show: false, identifier: "", pendingAction: "", data: null });
                    if (action === "save") performSave(payload.filteredData, payload.selected);
                    else if (action === "process") {
                      recordCollectedIdent(payload);
                      startProcessingActual(payload);
                    }
                  }}
                  className={`h-8 px-3.5 rounded-md text-[12px] font-medium cursor-pointer ${primaryBtnCls}`}
                >
                  Overwrite
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export default DataCollection;

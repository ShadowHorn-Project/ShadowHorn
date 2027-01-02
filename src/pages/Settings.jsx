import React, { useState, useEffect, useContext } from "react";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";
import { ThemeContext } from "../contexts/ThemeContext";
import { authFetch, setAuth, getUser } from "../utils/auth";

const AI_KEYS = [
  {
    key: "openRouter",
    label: "OpenRouter API Key",
    hint: "Recommended — one key unlocks Google Gemini, Anthropic Claude, GPT-4o, DeepSeek, and free models.",
    url: "https://openrouter.ai/keys",
  },
  {
    key: "gemini",
    label: "Google Gemini API Key",
    hint: "Optional — direct Google AI Studio key (used automatically for Gemini models when set).",
    url: "https://aistudio.google.com/apikey",
  },
  {
    key: "anthropic",
    label: "Anthropic Claude API Key",
    hint: "Optional — direct Anthropic API key (used automatically for Claude models when set).",
    url: "https://console.anthropic.com/settings/keys",
  },
  {
    key: "openai",
    label: "OpenAI API Key",
    hint: "Optional — direct OpenAI API key for GPT models.",
    url: "https://platform.openai.com/api-keys",
  },
];

const AI_MODEL_OPTIONS = [
  { id: "auto", label: "Auto (Gemini -> Claude -> GPT-4o Mini -> DeepSeek)" },
  { id: "google/gemini-2.5-flash-lite", label: "Google · Gemini 2.5 Flash Lite (Fast)" },
  { id: "google/gemini-3-flash-preview", label: "Google · Gemini 3 Flash (Balanced)" },
  { id: "anthropic/claude-haiku-5.5", label: "Anthropic · Claude Haiku 5.5 (Fast)" },
  { id: "anthropic/claude-sonnet-5.6", label: "Anthropic · Claude Sonnet 5.6 (Deep)" },
  { id: "openai/gpt-4o-mini", label: "OpenAI · GPT-4o Mini" },
  { id: "deepseek/deepseek-v4.1-flash", label: "DeepSeek · V4.1 Flash" },
  { id: "openrouter/free", label: "OpenRouter · Free Auto" },
];

const OSINT_KEYS = [
  { key: "github", label: "GitHub Token", hint: "Optional — raises GitHub API rate limit from 60 to 5,000 req/hr for commit & profile mining", url: "https://github.com/settings/tokens" },
  { key: "twitter", label: "Twitter / X API Key", hint: "Optional — legacy Twitter collector", url: "https://developer.x.com/" },
  { key: "breachDirectory", label: "BreachDirectory API Key", hint: "Optional — paid RapidAPI breach lookup (XposedOrNot works keyless)", url: "https://rapidapi.com/rohan-patra/api/breachdirectory" },
];

const CTI_KEYS = [
  { key: "virusTotal", label: "VirusTotal", hint: "Enriches Graph pivots, Profiler, and Threat Intel (500 lookups/day free)", url: "https://www.virustotal.com/gui/join-us" },
  { key: "shodan", label: "Shodan", hint: "Adds reverse hostnames, orgs, banners & vulns to Graph (InternetDB works keyless)", url: "https://account.shodan.io/register" },
  { key: "abuseIPDB", label: "AbuseIPDB", hint: "Adds ISP, Tor detection & abuse confidence to Graph pivots (1,000/day free)", url: "https://www.abuseipdb.com/pricing" },
  { key: "alienVaultOTX", label: "AlienVault OTX", hint: "Adds OTX threat pulses directly onto Entity Graph nodes (unlimited free)", url: "https://otx.alienvault.com/api" },
  { key: "abuseCH", label: "abuse.ch Auth-Key", hint: "Unlocks ThreatFox, URLhaus, and MalwareBazaar malware/C2 feeds (free key)", url: "https://auth.abuse.ch/" },
];

const Settings = () => {
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";

  const [aiModel, setAiModel] = useState("auto");
  const [maskedKeys, setMaskedKeys] = useState({});
  const [configuredKeys, setConfiguredKeys] = useState({});
  const [draftKeys, setDraftKeys] = useState({});
  const [clearedKeys, setClearedKeys] = useState({});

  const [isLocked, setIsLocked] = useState(true);
  const [revealKeys, setRevealKeys] = useState(false);
  const [message, setMessage] = useState("");
  const [messageType, setMessageType] = useState("success");
  const [testingAI, setTestingAI] = useState(false);
  const [aiTestResult, setAiTestResult] = useState(null);
  const [pwForm, setPwForm] = useState({ current: "", next: "", confirm: "" });
  const [pwBusy, setPwBusy] = useState(false);
  const [pwMsg, setPwMsg] = useState({ text: "", type: "success" });

  const handlePasswordChange = async (e) => {
    e.preventDefault();
    setPwMsg({ text: "", type: "success" });
    if (!pwForm.current || !pwForm.next) {
      setPwMsg({ text: "Enter both your current and new password.", type: "error" });
      return;
    }
    if (pwForm.next.length < 4) {
      setPwMsg({ text: "New password must be at least 4 characters.", type: "error" });
      return;
    }
    if (pwForm.next !== pwForm.confirm) {
      setPwMsg({ text: "New passwords do not match.", type: "error" });
      return;
    }
    setPwBusy(true);
    try {
      const res = await authFetch("/api/auth/change-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          current_password: pwForm.current,
          new_password: pwForm.next,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setPwMsg({ text: data.error || "Failed to update password.", type: "error" });
      } else {
        if (data.token) {
          setAuth(data.token, getUser() || "shadowhorn");
        }
        setPwForm({ current: "", next: "", confirm: "" });
        setPwMsg({ text: "Password updated. All other sessions have been revoked.", type: "success" });
      }
    } catch {
      setPwMsg({ text: "Unable to reach backend server.", type: "error" });
    } finally {
      setPwBusy(false);
    }
  };

  const loadKeys = () => {
    authFetch("/api/get-keys")
      .then((r) => r.json())
      .then((data) => {
        setMaskedKeys(data?.masked || {});
        setConfiguredKeys(data?.configured || {});
        setAiModel(data?.aiModel || "auto");
        setDraftKeys({});
        setClearedKeys({});
        setIsLocked(true);
      })
      .catch(() => {
        setMessage("Failed to load API key status.");
        setMessageType("error");
      });
  };

  useEffect(() => {
    loadKeys();
  }, []);

  const handleDraftChange = (e) => {
    const { name, value } = e.target;
    setDraftKeys((prev) => ({ ...prev, [name]: value }));
    if (value) {
      setClearedKeys((prev) => {
        const next = { ...prev };
        delete next[name];
        return next;
      });
    }
  };

  const handleMarkClear = (key) => {
    setClearedKeys((prev) => ({ ...prev, [key]: true }));
    setDraftKeys((prev) => {
      const next = { ...prev };
      delete next[key];
      return next;
    });
  };

  const handleSave = async () => {
    try {
      const payload = { aiModel: aiModel || "auto" };
      Object.entries(draftKeys).forEach(([k, v]) => {
        if (typeof v === "string" && v.trim() !== "") {
          payload[k] = v.trim();
        }
      });
      Object.keys(clearedKeys).forEach((k) => {
        if (clearedKeys[k]) payload[k] = "";
      });

      const res = await authFetch("/api/save-keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Failed to save API keys.");
      loadKeys();
      setMessage("Settings and API keys saved (encrypted at rest).");
      setMessageType("success");
      setTimeout(() => setMessage(""), 3500);
    } catch (err) {
      setMessage(err?.message || "Failed to save API keys.");
      setMessageType("error");
      setTimeout(() => setMessage(""), 3500);
    }
  };

  const handleTestAI = async () => {
    setTestingAI(true);
    setAiTestResult(null);
    try {
      const res = await authFetch("/api/ai/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ model: aiModel || "auto" }),
      });
      const data = await res.json();
      if (res.ok) {
        setAiTestResult({ ok: true, text: `Connected via ${data.provider} (${data.model}) — reply: "${data.reply}"` });
      } else {
        setAiTestResult({ ok: false, text: data.error || "AI test failed" });
      }
    } catch {
      setAiTestResult({ ok: false, text: "Unable to reach backend AI endpoint" });
    } finally {
      setTestingAI(false);
    }
  };

  const borderCls = isDark ? "border-[#20222b]" : "border-zinc-200";
  const divideCls = isDark ? "divide-[#20222b]" : "divide-zinc-200";
  const mutedCls = isDark ? "text-zinc-400" : "text-zinc-500";
  const inputCls = (locked) =>
    `w-full h-9 px-3 rounded-md border font-mono text-[12px] focus:outline-none transition ${
      isDark
        ? "bg-[#16181f] border-[#262934] text-zinc-100 placeholder-zinc-500 focus:border-zinc-500"
        : "bg-white border-zinc-300 text-zinc-900 placeholder-zinc-400 focus:border-zinc-500"
    } ${locked ? "opacity-55 cursor-not-allowed" : ""}`;
  const primaryBtnCls = isDark
    ? "h-8 px-3.5 rounded-md bg-zinc-100 text-zinc-950 hover:bg-white text-[12.5px] font-medium cursor-pointer transition disabled:opacity-40"
    : "h-8 px-3.5 rounded-md bg-zinc-900 text-white hover:bg-zinc-800 text-[12.5px] font-medium cursor-pointer transition disabled:opacity-40";
  const secondaryBtnCls = isDark
    ? "h-8 px-3 rounded-md border bg-[#111217] border-[#262934] text-zinc-200 hover:bg-[#1b1e27] text-[12.5px] font-medium cursor-pointer transition disabled:opacity-40"
    : "h-8 px-3 rounded-md border bg-white border-zinc-200 text-zinc-700 hover:bg-zinc-50 text-[12.5px] font-medium cursor-pointer transition disabled:opacity-40";

  return (
    <div className="flex h-screen overflow-hidden app-shell">
      <Sidebar />
      <div className="flex-1 flex flex-col px-6 py-4 overflow-auto min-h-0">
        <Topbar />

        <div className="max-w-4xl w-full mx-auto space-y-6 pb-10">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h1 className="text-xl font-semibold tracking-tight">Settings</h1>
              <p className={`text-[13px] mt-0.5 ${mutedCls}`}>
                Configure AI providers (Gemini, Claude, GPT, OpenRouter) and optional OSINT/CTI feeds. Keyless recon works with zero keys.
              </p>
            </div>
            <div className="flex items-center gap-2">
              {!isLocked && (
                <button onClick={() => setRevealKeys((r) => !r)} className={secondaryBtnCls}>
                  {revealKeys ? "Hide Typed Input" : "Show Typed Input"}
                </button>
              )}
              {!isLocked ? (
                <>
                  <button onClick={() => { setIsLocked(true); setDraftKeys({}); setClearedKeys({}); }} className={secondaryBtnCls}>
                    Cancel
                  </button>
                  <button onClick={handleSave} className={primaryBtnCls}>
                    Save Changes
                  </button>
                </>
              ) : (
                <button onClick={() => { setIsLocked(false); setMessage(""); }} className={primaryBtnCls}>
                  Edit Keys
                </button>
              )}
            </div>
          </div>

          {message && (
            <div
              className={`px-3.5 py-2.5 rounded-md border text-[13px] ${
                messageType === "success"
                  ? "bg-emerald-500/10 border-emerald-500/25 text-emerald-400"
                  : "bg-red-500/10 border-red-500/25 text-red-400"
              }`}
            >
              {message}
            </div>
          )}

          {/* AI Providers & Default Model */}
          <div className="app-surface rounded-lg overflow-hidden">
            <div className={`px-4 py-3 border-b flex flex-wrap items-center justify-between gap-2 ${borderCls}`}>
              <div>
                <h2 className="text-[14px] font-semibold">AI Intelligence Providers (Graph Analyst, Profiler &amp; Correlation)</h2>
                <p className={`text-[12px] mt-0.5 ${mutedCls}`}>
                  An OpenRouter key alone enables Gemini, Claude, GPT-4o Mini, and DeepSeek. Direct keys are also supported.
                </p>
              </div>
              <button onClick={handleTestAI} disabled={testingAI} className={secondaryBtnCls}>
                {testingAI ? "Testing..." : "Test AI Connection"}
              </button>
            </div>

            {aiTestResult && (
              <div
                className={`px-4 py-2.5 border-b text-[12px] font-mono ${borderCls} ${
                  aiTestResult.ok ? "bg-emerald-500/10 text-emerald-400" : "bg-red-500/10 text-red-400"
                }`}
              >
                {aiTestResult.text}
              </div>
            )}

            <div className={`divide-y ${divideCls}`}>
              {/* Default AI Model Selector */}
              <div className="p-4 grid grid-cols-1 md:grid-cols-12 gap-3 items-center">
                <div className="md:col-span-5">
                  <label className="text-[13px] font-medium">Default AI Model</label>
                  <p className={`text-[12px] mt-0.5 ${mutedCls}`}>
                    Used by Entity Graph AI Analyst, Target Profiler, and AI Correlation.
                  </p>
                </div>
                <div className="md:col-span-7">
                  <select
                    name="aiModel"
                    value={aiModel || "auto"}
                    onChange={(e) => setAiModel(e.target.value)}
                    disabled={isLocked}
                    className={inputCls(isLocked)}
                  >
                    {AI_MODEL_OPTIONS.map((m) => (
                      <option key={m.id} value={m.id}>
                        {m.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {AI_KEYS.map(({ key, label, hint, url }) => {
                const isSet = Boolean(configuredKeys[key]) && !clearedKeys[key];
                const placeholder = clearedKeys[key]
                  ? "Will be removed on save"
                  : isSet
                    ? `${maskedKeys[key] || "••••••••"} (configured — enter new key to replace)`
                    : "Not configured";
                return (
                <div key={key} className="p-4 grid grid-cols-1 md:grid-cols-12 gap-3 items-center">
                  <div className="md:col-span-5">
                    <div className="flex items-center gap-2">
                      <label className="text-[13px] font-medium">{label}</label>
                      {isSet && (
                        <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
                          configured
                        </span>
                      )}
                      {clearedKeys[key] && (
                        <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-red-500/15 text-red-400 border border-red-500/30">
                          clearing
                        </span>
                      )}
                      <a href={url} target="_blank" rel="noopener noreferrer" className="text-[11px] text-blue-400 hover:underline">
                        Get key &nearr;
                      </a>
                    </div>
                    <p className={`text-[12px] mt-0.5 ${mutedCls}`}>{hint}</p>
                  </div>
                  <div className="md:col-span-7 flex items-center gap-2">
                    <input
                      type={revealKeys ? "text" : "password"}
                      name={key}
                      value={draftKeys[key] || ""}
                      onChange={handleDraftChange}
                      disabled={isLocked}
                      autoComplete="off"
                      placeholder={placeholder}
                      className={inputCls(isLocked)}
                    />
                    {!isLocked && isSet && (
                      <button
                        type="button"
                        onClick={() => handleMarkClear(key)}
                        className="h-9 px-2.5 shrink-0 rounded-md border border-red-500/30 text-red-400 hover:bg-red-500/10 text-[11.5px] cursor-pointer"
                      >
                        Clear
                      </button>
                    )}
                  </div>
                </div>
                );
              })}
            </div>
          </div>

          {/* OSINT Connectors */}
          <div className="app-surface rounded-lg overflow-hidden">
            <div className={`px-4 py-3 border-b ${borderCls}`}>
              <h2 className="text-[14px] font-semibold">OSINT Connectors</h2>
            </div>
            <div className={`divide-y ${divideCls}`}>
              {OSINT_KEYS.map(({ key, label, hint, url }) => {
                const isSet = Boolean(configuredKeys[key]) && !clearedKeys[key];
                const placeholder = clearedKeys[key]
                  ? "Will be removed on save"
                  : isSet
                    ? `${maskedKeys[key] || "••••••••"} (configured — enter new key to replace)`
                    : "Not configured";
                return (
                <div key={key} className="p-4 grid grid-cols-1 md:grid-cols-12 gap-3 items-center">
                  <div className="md:col-span-5">
                    <div className="flex items-center gap-2">
                      <label className="text-[13px] font-medium">{label}</label>
                      {isSet && (
                        <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
                          configured
                        </span>
                      )}
                      {clearedKeys[key] && (
                        <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-red-500/15 text-red-400 border border-red-500/30">
                          clearing
                        </span>
                      )}
                      <a href={url} target="_blank" rel="noopener noreferrer" className="text-[11px] text-blue-400 hover:underline">
                        Get key &nearr;
                      </a>
                    </div>
                    <p className={`text-[12px] mt-0.5 ${mutedCls}`}>{hint}</p>
                  </div>
                  <div className="md:col-span-7 flex items-center gap-2">
                    <input
                      type={revealKeys ? "text" : "password"}
                      name={key}
                      value={draftKeys[key] || ""}
                      onChange={handleDraftChange}
                      disabled={isLocked}
                      autoComplete="off"
                      placeholder={placeholder}
                      className={inputCls(isLocked)}
                    />
                    {!isLocked && isSet && (
                      <button
                        type="button"
                        onClick={() => handleMarkClear(key)}
                        className="h-9 px-2.5 shrink-0 rounded-md border border-red-500/30 text-red-400 hover:bg-red-500/10 text-[11.5px] cursor-pointer"
                      >
                        Clear
                      </button>
                    )}
                  </div>
                </div>
                );
              })}
            </div>
          </div>

          {/* Threat Intelligence Connectors */}
          <div className="app-surface rounded-lg overflow-hidden">
            <div className={`px-4 py-3 border-b ${borderCls}`}>
              <h2 className="text-[14px] font-semibold">Threat Intelligence Feeds (Key-Powered Graph Enrichment)</h2>
              <p className={`text-[12px] mt-0.5 ${mutedCls}`}>
                Adding VirusTotal, Shodan, AbuseIPDB, or OTX keys automatically unlocks richer nodes during Graph Deep Enrich &amp; Profiler runs.
              </p>
            </div>
            <div className={`divide-y ${divideCls}`}>
              {CTI_KEYS.map(({ key, label, hint, url }) => {
                const isSet = Boolean(configuredKeys[key]) && !clearedKeys[key];
                const placeholder = clearedKeys[key]
                  ? "Will be removed on save"
                  : isSet
                    ? `${maskedKeys[key] || "••••••••"} (configured — enter new key to replace)`
                    : "Not configured";
                return (
                <div key={key} className="p-4 grid grid-cols-1 md:grid-cols-12 gap-3 items-center">
                  <div className="md:col-span-5">
                    <div className="flex items-center gap-2">
                      <label className="text-[13px] font-medium">{label}</label>
                      {isSet && (
                        <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
                          configured
                        </span>
                      )}
                      {clearedKeys[key] && (
                        <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-red-500/15 text-red-400 border border-red-500/30">
                          clearing
                        </span>
                      )}
                      <a href={url} target="_blank" rel="noopener noreferrer" className="text-[11px] text-blue-400 hover:underline">
                        Get key &nearr;
                      </a>
                    </div>
                    <p className={`text-[12px] mt-0.5 ${mutedCls}`}>{hint}</p>
                  </div>
                  <div className="md:col-span-7 flex items-center gap-2">
                    <input
                      type={revealKeys ? "text" : "password"}
                      name={key}
                      value={draftKeys[key] || ""}
                      onChange={handleDraftChange}
                      disabled={isLocked}
                      autoComplete="off"
                      placeholder={placeholder}
                      className={inputCls(isLocked)}
                    />
                    {!isLocked && isSet && (
                      <button
                        type="button"
                        onClick={() => handleMarkClear(key)}
                        className="h-9 px-2.5 shrink-0 rounded-md border border-red-500/30 text-red-400 hover:bg-red-500/10 text-[11.5px] cursor-pointer"
                      >
                        Clear
                      </button>
                    )}
                  </div>
                </div>
                );
              })}
            </div>
          </div>
          {/* Account Security — Change Password */}
          <div className="app-surface rounded-lg overflow-hidden">
            <div className={`px-4 py-3 border-b ${borderCls}`}>
              <h2 className="text-[14px] font-semibold">Account Security</h2>
              <p className={`text-[12px] mt-0.5 ${mutedCls}`}>
                Rotate your operator password. Changing your password immediately revokes all existing sessions and tokens.
              </p>
            </div>
            <form onSubmit={handlePasswordChange} className="p-4 space-y-3 max-w-xl" autoComplete="off">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div>
                  <label className={`block text-[12px] font-medium mb-1 ${mutedCls}`}>Current password</label>
                  <input
                    type="password"
                    value={pwForm.current}
                    onChange={(e) => setPwForm((p) => ({ ...p, current: e.target.value }))}
                    placeholder="Current password"
                    className={inputCls(false)}
                  />
                </div>
                <div>
                  <label className={`block text-[12px] font-medium mb-1 ${mutedCls}`}>New password</label>
                  <input
                    type="password"
                    value={pwForm.next}
                    onChange={(e) => setPwForm((p) => ({ ...p, next: e.target.value }))}
                    placeholder="Minimum 4 chars"
                    className={inputCls(false)}
                  />
                </div>
                <div>
                  <label className={`block text-[12px] font-medium mb-1 ${mutedCls}`}>Confirm new</label>
                  <input
                    type="password"
                    value={pwForm.confirm}
                    onChange={(e) => setPwForm((p) => ({ ...p, confirm: e.target.value }))}
                    placeholder="Re-enter password"
                    className={inputCls(false)}
                  />
                </div>
              </div>
              {pwMsg.text && (
                <p className={`text-[12px] ${pwMsg.type === "error" ? "text-red-400" : "text-emerald-400"}`}>
                  {pwMsg.text}
                </p>
              )}
              <button
                type="submit"
                disabled={pwBusy}
                className="px-3.5 h-8 rounded-md bg-blue-600 hover:bg-blue-500 text-white text-[12px] font-medium transition cursor-pointer disabled:opacity-40"
              >
                {pwBusy ? "Updating..." : "Update Password"}
              </button>
            </form>
          </div>
        </div>
      </div>
    </div>
  );
};

export default Settings;

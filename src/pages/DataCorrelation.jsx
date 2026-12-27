import React, { useState, useContext, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";
import { ThemeContext } from "../contexts/ThemeContext";
import { authFetch } from "../utils/auth";

const MODES = [
  { id: "fast", label: "Fast", desc: "Lightweight single-pass correlation across collected records." },
  { id: "deep", label: "Deep", desc: "Thorough multi-platform cross-referencing and risk synthesis." },
  { id: "deep_clean", label: "Deep Clean", desc: "Cleans each platform payload first via SSE before correlating." },
  { id: "self", label: "Custom Prompt", desc: "Run correlation with your own custom analyst instructions." },
];

const DataCorrelation = () => {
  const [mergedProfile, setMergedProfile] = useState(null);
  const [correlationMode, setCorrelationMode] = useState("fast");
  const [customPrompt, setCustomPrompt] = useState("");
  const [existingIdentifier, setExistingIdentifier] = useState("");
  const [savedIdentifiers, setSavedIdentifiers] = useState([]);
  const [loadingIdentifiers, setLoadingIdentifiers] = useState(false);
  const [backendChoice, setBackendChoice] = useState("auto");
  const [modelChoice, setModelChoice] = useState("auto");
  const [backendStatus, setBackendStatus] = useState(null);
  const [isProcessing, setIsProcessing] = useState(false);
  const [progressSteps, setProgressSteps] = useState([]);
  const [deepCleanProgress, setDeepCleanProgress] = useState([]);
  const [deepCleanAbortController, setDeepCleanAbortController] = useState(null);
  const [overwriteModal, setOverwriteModal] = useState({ show: false, identifier: "", existing_collected_at: null, payload: null });
  const [fallbackModal, setFallbackModal] = useState({ show: false, identifier: "", reason: "", payload: null });
  const [copied, setCopied] = useState(false);
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";
  const navigate = useNavigate();

  const steps = ["Loading collected records...", "Normalizing payloads...", "Running correlation engine...", "Finalizing profile..."];

  const loadSavedIdentifiers = () => {
    setLoadingIdentifiers(true);
    authFetch("/api/list-identifiers")
      .then((res) => res.json())
      .then((data) => {
        const list = (data.identifiers || [])
          .map((item) => (typeof item === "string" ? { identifier: item, platforms: [] } : item))
          .filter((item) => item && item.identifier);
        setSavedIdentifiers(list);
        setExistingIdentifier((prev) => {
          if (prev.trim()) return prev;
          const last = (localStorage.getItem("last_identifier") || "").trim();
          if (last && list.some((x) => x.identifier === last)) return last;
          return list[0]?.identifier || last || "";
        });
      })
      .catch(() => {})
      .finally(() => setLoadingIdentifiers(false));
  };

  useEffect(() => {
    authFetch("/api/correlation/backends")
      .then((res) => res.json())
      .then((data) => {
        setBackendStatus(data);
        if (data?.default_backend) setBackendChoice("auto");
      })
      .catch(() => {});
    loadSavedIdentifiers();
  }, []);

  const handleRunCorrelation = async () => {
    if (correlationMode === "deep_clean") {
      await handleDeepCleanCorrelation();
      return;
    }

    setIsProcessing(true);
    setMergedProfile(null);
    setProgressSteps([steps[0]]);
    setDeepCleanProgress([]);

    try {
      const identifier = (existingIdentifier && existingIdentifier.trim()) || localStorage.getItem("last_identifier") || "";
      if (!identifier) {
        setMergedProfile({ error: "No identifier found. Run Collection first or enter an existing identifier." });
        setIsProcessing(false);
        return;
      }

      setProgressSteps([steps[0], steps[1], steps[2]]);

      const payload = {
        identifier,
        mode: correlationMode,
        prompt: correlationMode === "self" ? customPrompt : "",
        backend: backendChoice,
        model: modelChoice === "auto" ? undefined : modelChoice,
      };

      const response = await authFetch("/api/run-correlation", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await response.json();

      if (data?.status === "exists") {
        setOverwriteModal({
          show: true,
          identifier: payload.identifier,
          existing_collected_at: data.existing_collected_at || null,
          payload,
        });
        return;
      }

      if (data?.status === "success" && data.result) {
        setMergedProfile(data.result);
      } else if (data?.status === "error") {
        setMergedProfile(data);
      } else if (data?.error) {
        setMergedProfile({ error: data.error });
      } else if (data?.result) {
        setMergedProfile(data.result);
      } else {
        setMergedProfile({ error: "Unknown response from server." });
      }
    } catch {
      setMergedProfile({ error: "Server error — check backend." });
    } finally {
      setProgressSteps(steps);
      setIsProcessing(false);
    }
  };

  const continueOverwrite = async () => {
    if (!overwriteModal.payload) return;
    const body = { ...overwriteModal.payload, overwrite: true };
    setOverwriteModal({ show: false, identifier: "", existing_collected_at: null, payload: null });
    setIsProcessing(true);
    setProgressSteps([steps[0], steps[2]]);
    try {
      const response = await authFetch("/api/run-correlation", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await response.json();
      if (data?.status === "success" && data.result) setMergedProfile(data.result);
      else if (data?.status === "error") setMergedProfile(data);
      else if (data?.error) setMergedProfile({ error: data.error });
      else setMergedProfile({ error: "Unknown response from server." });
    } catch {
      setMergedProfile({ error: "Server error — check backend." });
    } finally {
      setProgressSteps(steps);
      setIsProcessing(false);
    }
  };

  const cancelOverwrite = () => {
    setOverwriteModal({ show: false, identifier: "", existing_collected_at: null, payload: null });
    setMergedProfile({ info: "Correlation cancelled; existing record retained." });
    setIsProcessing(false);
  };

  const confirmFallbackToLocal = async () => {
    if (!fallbackModal.payload) {
      setFallbackModal({ show: false, identifier: "", reason: "", payload: null });
      return;
    }
    const body = { ...fallbackModal.payload, backend: "local_flan" };
    setFallbackModal({ show: false, identifier: "", reason: "", payload: null });
    setIsProcessing(true);
    try {
      const response = await authFetch("/api/run-correlation", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await response.json();
      if (data?.status === "success" && data.result) setMergedProfile(data.result);
      else if (data?.status === "error") setMergedProfile(data);
      else if (data?.error) setMergedProfile({ error: data.error });
      else setMergedProfile({ error: "Unknown response from server." });
    } catch {
      setMergedProfile({ error: "Server error — check backend." });
    } finally {
      setIsProcessing(false);
    }
  };

  const handleCancelDeepClean = () => {
    if (deepCleanAbortController) {
      deepCleanAbortController.abort();
      setDeepCleanAbortController(null);
    }
    setIsProcessing(false);
    setDeepCleanProgress((prev) => [
      ...prev,
      { step: "cancelled", platform: "", status: "Deep clean cancelled by user", timestamp: new Date().toISOString() },
    ]);
    setMergedProfile({ info: "Deep clean correlation was cancelled." });
  };

  const handleDeepCleanCorrelation = async () => {
    const identifier = (existingIdentifier && existingIdentifier.trim()) || localStorage.getItem("last_identifier") || "";
    if (!identifier) {
      setMergedProfile({ error: "No identifier found. Run Collection first or enter an existing identifier." });
      return;
    }

    const abortController = new AbortController();
    setDeepCleanAbortController(abortController);
    setIsProcessing(true);
    setMergedProfile(null);
    setProgressSteps([]);
    setDeepCleanProgress([]);

    try {
      const response = await authFetch("/api/run-deep-clean", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          identifier,
          model: modelChoice === "auto" ? undefined : modelChoice,
          overwrite: true,
        }),
        signal: abortController.signal,
      });

      if (!response.ok) {
        const errData = await response.json();
        setMergedProfile({ error: errData.error || "Failed to start deep clean" });
        setIsProcessing(false);
        setDeepCleanAbortController(null);
        return;
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split("\n\n");
        buffer = lines.pop() || "";

        for (const line of lines) {
          if (!line.startsWith("data: ")) continue;
          try {
            const data = JSON.parse(line.slice(6));
            if (data.type === "progress") {
              setDeepCleanProgress((prev) => [
                ...prev,
                { step: data.step, platform: data.platform, status: data.status, timestamp: new Date().toISOString() },
              ]);
            } else if (data.status === "success") {
              setMergedProfile(data.result);
              setDeepCleanProgress((prev) => [
                ...prev,
                { step: "complete", platform: "", status: "Deep clean correlation complete.", timestamp: new Date().toISOString() },
              ]);
            } else if (data.status === "error") {
              setMergedProfile({ error: data.error });
            }
          } catch {
            // ignore malformed chunk
          }
        }
      }
    } catch (err) {
      if (err.name === "AbortError") return;
      setMergedProfile({ error: "Server error — check backend." });
    } finally {
      setIsProcessing(false);
      setDeepCleanAbortController(null);
    }
  };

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
  const codeBoxCls = isDark ? "bg-[#0b0c10] border-[#20222b] text-zinc-200" : "bg-zinc-50 border-zinc-200 text-zinc-800";

  return (
    <div className="flex h-screen overflow-hidden app-shell">
      <Sidebar />

      <div className="flex-1 flex flex-col px-6 py-4 overflow-auto relative min-h-0">
        <Topbar />

        <div className="max-w-[1360px] w-full mx-auto space-y-5 pb-8 flex-1 flex flex-col">
          {/* Header */}
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <h1 className="text-xl font-semibold tracking-tight">Correlation</h1>
              <p className={`text-[13px] mt-0.5 ${mutedCls}`}>
                Correlate collected multi-platform records into a unified risk profile using local or OpenRouter models.
              </p>
            </div>
            {backendStatus && (
              <span className={`px-2.5 py-1 rounded-md border font-mono text-[11px] ${borderCls} ${mutedCls}`}>
                Local: {backendStatus.backends?.local_flan?.configured ? "ready" : "off"} · OpenRouter:{" "}
                {backendStatus.backends?.openrouter?.configured ? "ready" : "off"}
              </span>
            )}
          </div>

          {/* Mode Selector Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {MODES.map((m) => {
              const selected = correlationMode === m.id;
              return (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => setCorrelationMode(m.id)}
                  className={`app-surface rounded-lg p-4 text-left transition cursor-pointer ${
                    selected
                      ? isDark
                        ? "!border-zinc-300 bg-white/[0.04]"
                        : "!border-zinc-900 bg-zinc-50"
                      : isDark
                      ? "hover:border-[#2e313d]"
                      : "hover:border-zinc-300"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[13px] font-semibold">{m.label}</span>
                    {selected && <span className="w-2 h-2 rounded-full bg-blue-500" />}
                  </div>
                  <p className={`text-[12px] mt-1.5 leading-relaxed ${mutedCls}`}>{m.desc}</p>
                </button>
              );
            })}
          </div>

          {/* Configuration Panel */}
          <div className="app-surface rounded-lg p-4 space-y-4">
            {correlationMode === "self" && (
              <div>
                <label className={`block text-[12px] font-medium mb-1 ${mutedCls}`}>Custom Correlation Prompt</label>
                <textarea
                  value={customPrompt}
                  onChange={(e) => setCustomPrompt(e.target.value)}
                  placeholder="Specify how you want the model to correlate collected platform outputs..."
                  rows={3}
                  className={`w-full p-2.5 rounded-md border text-[12.5px] focus:outline-none ${inputCls}`}
                />
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <label className={`block text-[12px] font-medium ${mutedCls}`}>
                    Target Identifier{" "}
                    <span className="font-mono text-[11px] opacity-75">({savedIdentifiers.length} saved)</span>
                  </label>
                  <button
                    type="button"
                    onClick={loadSavedIdentifiers}
                    disabled={loadingIdentifiers}
                    className={`text-[11px] hover:underline cursor-pointer ${mutedCls}`}
                  >
                    {loadingIdentifiers ? "Refreshing..." : "Refresh"}
                  </button>
                </div>
                <select
                  value={savedIdentifiers.some((x) => x.identifier === existingIdentifier) ? existingIdentifier : ""}
                  onChange={(e) => {
                    if (e.target.value) setExistingIdentifier(e.target.value);
                  }}
                  className={`w-full h-9 px-2.5 rounded-md border text-[12px] font-mono focus:outline-none cursor-pointer ${inputCls}`}
                >
                  <option value="">
                    {savedIdentifiers.length > 0 ? "-- Select a collected target --" : "-- No collected targets yet --"}
                  </option>
                  {savedIdentifiers.map((item) => {
                    const count = Array.isArray(item.platforms) ? item.platforms.length : 0;
                    return (
                      <option key={item.identifier} value={item.identifier}>
                        {item.identifier}{count > 0 ? ` (${count} source${count > 1 ? "s" : ""})` : ""}
                      </option>
                    );
                  })}
                </select>
                <input
                  type="text"
                  value={existingIdentifier}
                  onChange={(e) => setExistingIdentifier(e.target.value)}
                  placeholder="Or type identifier manually (username / email)..."
                  className={`w-full h-8 px-2.5 rounded-md border text-[12px] font-mono focus:outline-none ${inputCls}`}
                />
              </div>

              <div>
                <label className={`block text-[12px] font-medium mb-1 ${mutedCls}`}>Correlation Engine</label>
                <div className="flex gap-1.5">
                  {[
                    { key: "auto", label: "Auto" },
                    { key: "local_flan", label: "Local FLAN" },
                    { key: "openrouter", label: "OpenRouter" },
                  ].map((opt) => (
                    <button
                      key={opt.key}
                      type="button"
                      onClick={() => setBackendChoice(opt.key)}
                      className={`flex-1 h-9 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer transition ${
                        backendChoice === opt.key
                          ? isDark
                            ? "bg-zinc-100 text-zinc-950 border-zinc-100"
                            : "bg-zinc-900 text-white border-zinc-900"
                          : secondaryBtnCls
                      }`}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label className={`block text-[12px] font-medium mb-1 ${mutedCls}`}>AI Model (Gemini · Claude · GPT · DeepSeek)</label>
                <select
                  value={modelChoice}
                  onChange={(e) => {
                    const value = e.target.value;
                    setModelChoice(value);
                    if (value !== "auto" && backendChoice === "auto") setBackendChoice("openrouter");
                  }}
                  className={`w-full h-9 px-2.5 rounded-md border text-[12px] focus:outline-none cursor-pointer ${inputCls}`}
                >
                  <option value="auto">Auto (Gemini -&gt; Claude -&gt; GPT-4o Mini -&gt; DeepSeek)</option>
                  <option value="google/gemini-2.5-flash-lite">Google · Gemini 2.5 Flash Lite</option>
                  <option value="google/gemini-3-flash-preview">Google · Gemini 3 Flash</option>
                  <option value="anthropic/claude-haiku-5.5">Anthropic · Claude Haiku 5.5</option>
                  <option value="anthropic/claude-sonnet-5.6">Anthropic · Claude Sonnet 5.6</option>
                  <option value="openai/gpt-4o-mini">OpenAI · GPT-4o Mini</option>
                  <option value="deepseek/deepseek-v4.1-flash">DeepSeek · V4.1 Flash</option>
                  <option value="openrouter/free">OpenRouter · Free Auto</option>
                </select>
              </div>
            </div>

            <div className="flex items-center gap-2.5 pt-1">
              <button
                onClick={handleRunCorrelation}
                disabled={isProcessing}
                className={`h-9 px-4 rounded-md text-[13px] font-medium cursor-pointer transition ${primaryBtnCls}`}
              >
                {isProcessing ? "Running Correlation..." : "Start Correlation"}
              </button>
              {isProcessing && correlationMode === "deep_clean" && (
                <button
                  onClick={handleCancelDeepClean}
                  className="h-9 px-3.5 rounded-md border border-red-500/30 text-red-400 hover:bg-red-500/10 text-[12px] font-medium cursor-pointer"
                >
                  Cancel Deep Clean
                </button>
              )}
            </div>
          </div>

          {/* Inline Progress Panel */}
          {isProcessing && (
            <div className="app-surface rounded-lg overflow-hidden">
              <div className="h-[2px] progress-indeterminate" />
              <div className="p-4 space-y-2">
                <div className="flex items-center justify-between text-[12.5px]">
                  <span className="font-medium">
                    {correlationMode === "deep_clean" ? "Deep Clean Correlation Running..." : progressSteps[progressSteps.length - 1] || "Running..."}
                  </span>
                  <span className={`font-mono text-[11px] ${mutedCls}`}>{correlationMode}</span>
                </div>
                {correlationMode === "deep_clean" && deepCleanProgress.length > 0 && (
                  <div className={`max-h-40 overflow-y-auto p-2.5 rounded-md border font-mono text-[11px] space-y-1 ${codeBoxCls}`}>
                    {deepCleanProgress.map((item, idx) => (
                      <div key={idx} className={item.step === "error" ? "text-red-400" : item.step === "cleaned" || item.step === "complete" ? "text-emerald-400" : mutedCls}>
                        [{item.step}] {item.status}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Output Panel */}
          {mergedProfile && (
            <div className="app-surface rounded-lg overflow-hidden">
              <div className={`px-4 py-2.5 border-b flex flex-wrap items-center justify-between gap-2 ${borderCls}`}>
                <div className="flex items-center gap-2.5">
                  <h2 className="text-[13px] font-semibold">
                    Correlation Result ({correlationMode === "deep_clean" ? "DEEP CLEAN" : correlationMode.toUpperCase()})
                  </h2>
                  {typeof mergedProfile === "object" && mergedProfile.backend_used && (
                    <span className={`px-2 py-0.5 rounded border text-[10.5px] font-mono ${borderCls} ${mutedCls}`}>
                      {mergedProfile.backend_used}
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-1.5">
                  <button
                    onClick={() => {
                      const text = typeof mergedProfile === "string" ? mergedProfile : JSON.stringify(mergedProfile, null, 2);
                      navigator.clipboard?.writeText(text);
                      setCopied(true);
                      setTimeout(() => setCopied(false), 1500);
                    }}
                    className={`h-7 px-2.5 rounded-md border text-[11.5px] cursor-pointer ${secondaryBtnCls}`}
                  >
                    {copied ? "Copied" : "Copy JSON"}
                  </button>
                  <button
                    onClick={() => {
                      const text = typeof mergedProfile === "string" ? mergedProfile : JSON.stringify(mergedProfile, null, 2);
                      const blob = new Blob([text], { type: "application/json" });
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement("a");
                      a.href = url;
                      a.download = `${existingIdentifier || "correlation"}_${correlationMode}_${Date.now()}.json`;
                      a.click();
                      URL.revokeObjectURL(url);
                    }}
                    className={`h-7 px-2.5 rounded-md border text-[11.5px] cursor-pointer ${secondaryBtnCls}`}
                  >
                    Download
                  </button>
                </div>
              </div>

              {correlationMode === "deep_clean" && mergedProfile._deep_clean_meta && (
                <div className={`px-4 py-2 border-b text-[11.5px] font-mono ${borderCls} ${mutedCls}`}>
                  Platforms processed: {mergedProfile._deep_clean_meta.platforms_processed?.join(", ") || "N/A"} · Cleaned:{" "}
                  {mergedProfile._deep_clean_meta.platforms_cleaned}
                </div>
              )}

              <div className="p-4">
                <pre className={`p-4 rounded-md border max-h-[540px] overflow-auto font-mono text-[12px] whitespace-pre-wrap break-words ${codeBoxCls}`}>
                  {typeof mergedProfile === "string" ? mergedProfile : JSON.stringify(mergedProfile, null, 2)}
                </pre>
              </div>
            </div>
          )}

          {/* Footer */}
          <div className={`mt-auto pt-4 flex justify-between items-center border-t ${borderCls}`}>
            <button
              onClick={() => navigate("/datacollection")}
              className={`h-8 px-3 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}
            >
              &larr; Collection
            </button>
            <button
              onClick={() => navigate("/data-preview")}
              className={`h-8 px-3.5 rounded-md text-[12px] font-medium cursor-pointer ${primaryBtnCls}`}
            >
              Data Preview &rarr;
            </button>
          </div>
        </div>

        {/* Overwrite Modal */}
        {overwriteModal.show && (
          <div className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4">
            <div className="app-surface rounded-lg p-5 max-w-sm w-full space-y-4">
              <h3 className="text-[14px] font-semibold">Overwrite Existing Correlation?</h3>
              <p className={`text-[12.5px] leading-relaxed ${mutedCls}`}>
                Correlation already exists for <span className="font-mono font-medium">{overwriteModal.identifier}</span>
                {overwriteModal.existing_collected_at
                  ? ` (collected ${new Date(overwriteModal.existing_collected_at).toLocaleString()})`
                  : ""}
                . Do you want to replace it?
              </p>
              <div className="flex justify-end gap-2">
                <button
                  onClick={cancelOverwrite}
                  className={`h-8 px-3 rounded-md border text-[12px] cursor-pointer ${secondaryBtnCls}`}
                >
                  Cancel
                </button>
                <button
                  onClick={continueOverwrite}
                  className={`h-8 px-3.5 rounded-md text-[12px] font-medium cursor-pointer ${primaryBtnCls}`}
                >
                  Overwrite
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Fallback Modal */}
        {fallbackModal.show && (
          <div className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4">
            <div className="app-surface rounded-lg p-5 max-w-sm w-full space-y-4">
              <h3 className="text-[14px] font-semibold">OpenRouter Unavailable</h3>
              <p className={`text-[12.5px] leading-relaxed ${mutedCls}`}>
                {fallbackModal.reason || "OpenRouter failed for this request."} Switch to the local FLAN engine instead?
              </p>
              <div className="flex justify-end gap-2">
                <button
                  onClick={() => setFallbackModal({ show: false, identifier: "", reason: "", payload: null })}
                  className={`h-8 px-3 rounded-md border text-[12px] cursor-pointer ${secondaryBtnCls}`}
                >
                  Cancel
                </button>
                <button
                  onClick={confirmFallbackToLocal}
                  className={`h-8 px-3.5 rounded-md text-[12px] font-medium cursor-pointer ${primaryBtnCls}`}
                >
                  Use Local Engine
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export default DataCorrelation;

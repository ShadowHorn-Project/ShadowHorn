import React, { useState, useEffect, useContext, useCallback, useMemo, useRef } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import CytoscapeComponent from "react-cytoscapejs";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";
import { ThemeContext } from "../contexts/ThemeContext";
import { authFetch } from "../utils/auth";
import { GRAPH_TYPE_META, buildGraphStylesheet, getNodeIconUri } from "../utils/graphIcons";
import { buildDisplayGraphElements, runGraphLayout } from "../utils/graphLayout";

const RISK_BADGE = {
  CRITICAL: "bg-red-500/15 text-red-400 border-red-500/30",
  HIGH: "bg-orange-500/15 text-orange-400 border-orange-500/30",
  MEDIUM: "bg-amber-500/15 text-amber-400 border-amber-500/30",
  LOW: "bg-blue-500/15 text-blue-400 border-blue-500/30",
  CLEAN: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
};

const SEV_BADGE = {
  critical: "bg-red-500/15 text-red-400 border-red-500/30",
  high: "bg-orange-500/15 text-orange-400 border-orange-500/30",
  medium: "bg-amber-500/15 text-amber-400 border-amber-500/30",
  low: "bg-blue-500/15 text-blue-400 border-blue-500/30",
  info: "bg-zinc-500/15 text-zinc-400 border-zinc-500/30",
};

const ARTIFACT_TYPES = [
  "note",
  "email",
  "domain",
  "ip",
  "username",
  "alias",
  "phone",
  "url",
  "location",
  "organization",
  "cve",
  "hash",
  "evidence",
];

const UnifiedProfiler = () => {
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const [targetInput, setTargetInput] = useState("");
  const [hintInput, setHintInput] = useState("");
  const [running, setRunning] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const [savedProfiles, setSavedProfiles] = useState([]);
  const [listSearch, setListSearch] = useState("");
  const [activeProfile, setActiveProfile] = useState(null);
  const [activeTab, setActiveTab] = useState("overview"); // overview | notes | graph
  const [apiStatus, setApiStatus] = useState(null);
  const [promoting, setPromoting] = useState(false);

  // Multi-provider AI assessment state (Gemini / Claude / GPT / DeepSeek)
  const [aiModels, setAiModels] = useState([]);
  const [selectedAiModel, setSelectedAiModel] = useState("auto");
  const [runningAi, setRunningAi] = useState(false);

  // Saved-profile update state (notes, tags, manual artifacts, live clue enrichment)
  const [notesDraft, setNotesDraft] = useState("");
  const [tagsDraft, setTagsDraft] = useState("");
  const [savingMeta, setSavingMeta] = useState(false);

  const [clueInput, setClueInput] = useState("");
  const [enriching, setEnriching] = useState(false);

  const [artifactType, setArtifactType] = useState("note");
  const [artifactValue, setArtifactValue] = useState("");
  const [artifactNote, setArtifactNote] = useState("");
  const [addingArtifact, setAddingArtifact] = useState(false);

  // Inline Entity Graph preview state
  const previewCyRef = useRef(null);
  const [graphLayout, setGraphLayout] = useState("tree-lr");
  const [groupedTree, setGroupedTree] = useState(true);
  const [collapsedIds, setCollapsedIds] = useState(() => new Set());
  const [expandedPages, setExpandedPages] = useState({});
  const [selectedGraphNode, setSelectedGraphNode] = useState(null);

  const syncDraftsFromProfile = useCallback((prof) => {
    if (!prof) return;
    setNotesDraft(prof.notes || "");
    setTagsDraft((prof.tags || []).join(", "));
    setSelectedGraphNode(null);
    setCollapsedIds(new Set());
  }, []);

  const searchAbortRef = useRef(null);
  const searchDebounceRef = useRef(null);

  const loadProfilesList = useCallback((q = "") => {
    if (searchAbortRef.current) searchAbortRef.current.abort();
    const controller = new AbortController();
    searchAbortRef.current = controller;
    const qs = q.trim() ? `?q=${encodeURIComponent(q.trim())}` : "";
    authFetch(`/api/profiler/profiles${qs}`, { signal: controller.signal })
      .then((r) => r.json())
      .then((d) => {
        if (!controller.signal.aborted) setSavedProfiles(d.profiles || []);
      })
      .catch(() => {});
  }, []);

  const loadProfileById = useCallback(
    async (id) => {
      setError("");
      setNotice("");
      try {
        const res = await authFetch(`/api/profiler/profiles/${encodeURIComponent(id)}`);
        const data = await res.json();
        if (res.ok && data.profile) {
          setActiveProfile(data.profile);
          syncDraftsFromProfile(data.profile);
          setSearchParams({ id }, { replace: true });
        } else {
          setError(data.error || `Profile "${id}" was not found (HTTP ${res.status}).`);
        }
      } catch {
        setError("Failed to load saved profile");
      }
    },
    [setSearchParams, syncDraftsFromProfile]
  );

  useEffect(() => {
    loadProfilesList();
    authFetch("/api/status")
      .then((r) => r.json())
      .then(setApiStatus)
      .catch(() => {});
    authFetch("/api/ai/models")
      .then((r) => r.json())
      .then((d) => {
        if (Array.isArray(d?.models)) setAiModels(d.models);
        if (d?.default_model) setSelectedAiModel(d.default_model);
      })
      .catch(() => {});
  }, [loadProfilesList]);

  useEffect(() => {
    const pid = searchParams.get("id");
    if (pid && activeProfile?.id !== pid) {
      loadProfileById(pid);
    }
  }, [searchParams, activeProfile?.id, loadProfileById]);

  useEffect(() => {
    if (!running && !enriching) return;
    setElapsed(0);
    const id = setInterval(() => setElapsed((e) => +(e + 0.1).toFixed(1)), 100);
    return () => clearInterval(id);
  }, [running, enriching]);

  const runProfile = async (overrideTarget) => {
    const tgt = (overrideTarget ?? targetInput).trim();
    if (!tgt) return;
    setTargetInput(tgt);
    setRunning(true);
    setError("");
    setNotice("");
    try {
      const res = await authFetch("/api/profiler/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: tgt, secondary_hint: hintInput.trim() }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || "Profile build failed");
      } else {
        setActiveProfile(data.profile);
        syncDraftsFromProfile(data.profile);
        setActiveTab("overview");
        setSearchParams({ id: data.profile.id }, { replace: true });
        loadProfilesList(listSearch);
      }
    } catch {
      setError("Unable to reach backend profiler engine");
    } finally {
      setRunning(false);
    }
  };

  // Save updated notes & tags onto the currently selected saved profile
  const saveProfileNotesAndTags = async () => {
    if (!activeProfile) return;
    setSavingMeta(true);
    setError("");
    setNotice("");
    try {
      const res = await authFetch(`/api/profiler/profiles/${encodeURIComponent(activeProfile.id)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ notes: notesDraft, tags: tagsDraft }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || "Failed to save notes");
      } else {
        setActiveProfile(data.profile);
        syncDraftsFromProfile(data.profile);
        setNotice("Notes & tags saved to profile.");
        loadProfilesList(listSearch);
      }
    } catch {
      setError("Unable to save notes");
    } finally {
      setSavingMeta(false);
    }
  };

  // Add a manual artifact/clue onto an existing profile (also adds it to the graph)
  const addManualArtifact = async (e) => {
    e.preventDefault();
    if (!activeProfile || !artifactValue.trim()) return;
    setAddingArtifact(true);
    setError("");
    setNotice("");
    try {
      const res = await authFetch(`/api/profiler/profiles/${encodeURIComponent(activeProfile.id)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          add_artifact: {
            type: artifactType,
            value: artifactValue.trim(),
            note: artifactNote.trim(),
          },
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || "Failed to add artifact");
      } else {
        setActiveProfile(data.profile);
        setArtifactValue("");
        setArtifactNote("");
        setNotice("Artifact saved to profile & synced to graph.");
        loadProfilesList(listSearch);
      }
    } catch {
      setError("Unable to add artifact");
    } finally {
      setAddingArtifact(false);
    }
  };

  const removeManualArtifact = async (artifactId) => {
    if (!activeProfile) return;
    setError("");
    try {
      const res = await authFetch(`/api/profiler/profiles/${encodeURIComponent(activeProfile.id)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ remove_artifact_id: artifactId }),
      });
      const data = await res.json();
      if (res.ok && data.profile) {
        setActiveProfile(data.profile);
        loadProfilesList(listSearch);
      }
    } catch {
      setError("Failed to remove artifact");
    }
  };

  // Run live OSINT/recon/CTI on a new clue and merge into the existing saved profile
  const enrichExistingProfile = async (e) => {
    e.preventDefault();
    if (!activeProfile || !clueInput.trim()) return;
    setEnriching(true);
    setError("");
    setNotice("");
    try {
      const res = await authFetch(`/api/profiler/profiles/${encodeURIComponent(activeProfile.id)}/enrich`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ clue: clueInput.trim() }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || "Live enrichment failed");
      } else {
        setActiveProfile(data.profile);
        setClueInput("");
        const st = data.stage;
        setNotice(
          st
            ? `Merged ${st.stage} (${st.target}): ${st.summary}. Graph now has ${data.profile.graph?.node_count || 0} nodes.`
            : "New clue merged into profile."
        );
        loadProfilesList(listSearch);
      }
    } catch {
      setError("Unable to reach backend enrichment engine");
    } finally {
      setEnriching(false);
    }
  };

  const runProfileAiAssessment = async () => {
    if (!activeProfile) return;
    setRunningAi(true);
    setError("");
    setNotice("");
    try {
      const res = await authFetch(`/api/profiler/profiles/${encodeURIComponent(activeProfile.id)}/ai-analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ model: selectedAiModel }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || "AI assessment failed");
      } else {
        setActiveProfile(data.profile);
        setNotice(`AI assessment generated via ${data.ai?.provider} (${data.ai?.model}).`);
      }
    } catch {
      setError("Unable to reach AI assessment endpoint");
    } finally {
      setRunningAi(false);
    }
  };

  const openInGraphCase = async () => {
    if (!activeProfile) return;
    setPromoting(true);
    setError("");
    try {
      const res = await authFetch(`/api/profiler/profiles/${encodeURIComponent(activeProfile.id)}/create-case`, {
        method: "POST",
      });
      const data = await res.json();
      if (res.ok && data.case?.id) {
        setActiveProfile((prev) => (prev ? { ...prev, linked_case_id: data.case.id } : prev));
        navigate(`/node-visualization?case=${encodeURIComponent(data.case.id)}`);
      } else {
        setError(data.error || "Could not open graph case");
      }
    } catch {
      setError("Unable to open graph case");
    } finally {
      setPromoting(false);
    }
  };

  const openHtmlDossier = async () => {
    if (!activeProfile) return;
    try {
      const res = await authFetch(
        `/api/profiler/profiles/${encodeURIComponent(activeProfile.id)}/report?theme=${encodeURIComponent(theme || "dark")}`
      );
      if (!res.ok) {
        setError("Could not generate HTML dossier.");
        return;
      }
      const htmlText = await res.text();
      const blob = new Blob([htmlText], { type: "text/html;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      window.open(url, "_blank", "noopener,noreferrer");
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    } catch {
      setError("Failed to open HTML dossier.");
    }
  };

  const deleteActiveProfile = async () => {
    if (!activeProfile) return;
    if (!window.confirm(`Delete saved profile for "${activeProfile.target}"?`)) return;
    const res = await authFetch(`/api/profiler/profiles/${encodeURIComponent(activeProfile.id)}`, { method: "DELETE" });
    if (res.ok) {
      setActiveProfile(null);
      setSearchParams({}, { replace: true });
      loadProfilesList(listSearch);
    }
  };

  const downloadJson = () => {
    if (!activeProfile) return;
    const blob = new Blob([JSON.stringify(activeProfile, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `shadowhorn_profile_${activeProfile.target}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  // Reset graph pagination/collapse when switching active profile
  useEffect(() => {
    setCollapsedIds(new Set());
    setExpandedPages({});
  }, [activeProfile?.id]);

  // Inline Graph elements & stylesheet (shared vector logos + tidy sub-tree grouping)
  const previewElements = useMemo(() => {
    const g = activeProfile?.graph;
    if (!g) return [];
    const raw = [
      ...(g.nodes || []).map((n) => ({ data: n })),
      ...(g.edges || []).map((e) => ({ data: e })),
    ];
    return buildDisplayGraphElements(raw, isDark, {
      groupedTree,
      collapsedIds,
      expandedPages,
      pageSize: 12,
      paginateLargeGroups: true,
    });
  }, [activeProfile?.graph, isDark, groupedTree, collapsedIds, expandedPages]);

  const isPreviewTree = graphLayout === "tree-lr" || graphLayout === "tree-tb";
  const previewStylesheet = useMemo(
    () => buildGraphStylesheet(isDark, isPreviewTree),
    [isDark, isPreviewTree]
  );

  const runPreviewLayout = useCallback((layoutName) => {
    const cy = previewCyRef.current;
    if (!cy || cy.destroyed() || cy.nodes().length === 0) return;
    try {
      cy.resize();
      runGraphLayout(cy, layoutName);
    } catch {
      // ignore
    }
  }, []);

  // Re-run inline graph layout cleanly whenever Graph tab opens or graph elements update
  useEffect(() => {
    if (activeTab !== "graph") {
      previewCyRef.current = null;
      return;
    }
    if (previewElements.length === 0) return;
    let cancelled = false;
    let tries = 0;
    const tick = () => {
      if (cancelled) return;
      const cy = previewCyRef.current;
      if (cy && !cy.destroyed() && cy.nodes().length > 0) {
        runPreviewLayout(graphLayout);
        return;
      }
      tries += 1;
      if (tries < 20) setTimeout(() => requestAnimationFrame(tick), 35);
    };
    const raf = requestAnimationFrame(tick);
    return () => {
      cancelled = true;
      cancelAnimationFrame(raf);
    };
  }, [activeTab, previewElements, graphLayout, runPreviewLayout]);

  const handlePreviewCyInit = useCallback((cy) => {
    if (previewCyRef.current === cy) return;
    previewCyRef.current = cy;
    let moreTapTimer = null;
    cy.on("tap", "node", (evt) => {
      const node = evt.target;
      if (node.data("isMoreNode")) {
        const gid = node.data("groupId");
        const nextLimit = node.data("nextLimit");
        clearTimeout(moreTapTimer);
        moreTapTimer = setTimeout(() => {
          setExpandedPages((prev) => ({ ...prev, [gid]: nextLimit }));
        }, 200);
        return;
      }
      setSelectedGraphNode(node.data());
      cy.elements().removeClass("dimmed highlighted");
      const hood = node.closedNeighborhood();
      cy.elements().not(hood).addClass("dimmed");
      hood.addClass("highlighted");
    });
    cy.on("dbltap", "node", (evt) => {
      const node = evt.target;
      if (node.data("isMoreNode")) {
        clearTimeout(moreTapTimer);
        const gid = node.data("groupId");
        setExpandedPages((prev) => ({ ...prev, [gid]: Infinity }));
        return;
      }
      if (node.data("hasChildren") || node.data("collapsed")) {
        setCollapsedIds((prev) => {
          const next = new Set(prev);
          if (next.has(node.id())) next.delete(node.id());
          else next.add(node.id());
          return next;
        });
      }
    });
    cy.on("tap", (evt) => {
      if (evt.target === cy) {
        setSelectedGraphNode(null);
        cy.elements().removeClass("dimmed highlighted");
      }
    });
  }, []);

  const activeKeyNames = apiStatus?.apis
    ? Object.entries(apiStatus.apis)
        .filter(([, ok]) => !!ok)
        .map(([k]) => k)
    : [];

  const corr = activeProfile?.correlation || {};
  const ent = corr.entities || {};
  const srcMode = corr.sources_mode || {};
  const manualArtifacts = activeProfile?.manual_artifacts || [];
  const graphNodeCount = activeProfile?.graph?.node_count || (activeProfile?.graph?.nodes || []).length;
  const graphEdgeCount = activeProfile?.graph?.edge_count || (activeProfile?.graph?.edges || []).length;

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
    ? "bg-[#111217] border-[#262934] text-zinc-300 hover:bg-[#1b1e27]"
    : "bg-white border-zinc-200 text-zinc-700 hover:bg-zinc-50";
  const rowHoverCls = isDark ? "hover:bg-white/[0.025]" : "hover:bg-zinc-50";

  return (
    <div className="flex h-screen overflow-hidden app-shell">
      <Sidebar />

      <div className="flex-1 flex flex-col px-6 py-4 overflow-auto min-h-0">
        <Topbar />

        <div className="max-w-[1360px] w-full mx-auto space-y-5 pb-10">
          {/* Header */}
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <h1 className="text-xl font-semibold tracking-tight">Unified Target Profiler</h1>
              <p className={`text-[13px] mt-0.5 ${mutedCls}`}>
                Build a correlated target dossier, append new clues or analyst notes later, and visualize every entity live.
              </p>
            </div>
            <div className="flex items-center gap-2 text-[12px]">
              <span className={`px-2.5 py-1 rounded-md border font-mono text-[11px] ${borderCls} ${mutedCls}`}>
                {activeKeyNames.length > 0
                  ? `Hybrid Mode · Keyless + ${activeKeyNames.length} API key(s)`
                  : "Keyless Mode · 15 Free Feeds Active"}
              </span>
              <button
                onClick={() => navigate("/settings")}
                className={`h-7 px-2.5 rounded-md border text-[12px] cursor-pointer ${secondaryBtnCls}`}
              >
                API Keys
              </button>
            </div>
          </div>

          {/* Target Input Bar */}
          <div className="app-surface rounded-lg p-4 space-y-3">
            <div className="flex flex-wrap gap-2">
              <input
                type="text"
                value={targetInput}
                onChange={(e) => setTargetInput(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && runProfile()}
                placeholder="New profile target: @username, email, domain, or public IP..."
                className={`flex-[2] min-w-[240px] h-9 px-3 rounded-md border text-[13px] font-mono focus:outline-none ${inputCls}`}
              />
              <input
                type="text"
                value={hintInput}
                onChange={(e) => setHintInput(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && runProfile()}
                placeholder="Optional 2nd clue (email or domain)..."
                className={`flex-1 min-w-[200px] h-9 px-3 rounded-md border text-[13px] font-mono focus:outline-none ${inputCls}`}
              />
              <button
                onClick={() => runProfile()}
                disabled={running || !targetInput.trim()}
                className={`h-9 px-4 rounded-md text-[13px] font-medium cursor-pointer transition shrink-0 ${primaryBtnCls}`}
              >
                {running ? "Profiling..." : "Build Unified Profile"}
              </button>
            </div>
            <div className={`flex flex-wrap items-center gap-2 text-[12px] ${mutedCls}`}>
              <span>Examples:</span>
              {["torvalds", "torvalds@linux-foundation.org", "nmap.org"].map((s) => (
                <button
                  key={s}
                  onClick={() => runProfile(s)}
                  disabled={running}
                  className={`font-mono hover:underline cursor-pointer ${isDark ? "text-zinc-300" : "text-zinc-700"}`}
                >
                  {s}
                </button>
              ))}
            </div>
          </div>

          {(running || enriching) && (
            <div className="app-surface rounded-lg overflow-hidden">
              <div className="h-[2px] progress-indeterminate" />
              <div className="px-4 py-3 flex items-center justify-between text-[13px]">
                <span>
                  {enriching
                    ? `Enriching "${activeProfile?.target}" with new clue "${clueInput}" and re-correlating...`
                    : `Running multi-stage profiling, cross-domain pivoting, and correlation for "${targetInput}"...`}
                </span>
                <span className="font-mono tabular-nums text-[12px] text-zinc-500">{elapsed.toFixed(1)}s</span>
              </div>
            </div>
          )}

          {error && (
            <div className="p-3.5 rounded-lg border border-red-500/30 bg-red-500/10 text-red-400 text-[13px] flex items-center justify-between">
              <span>{error}</span>
              <button onClick={() => setError("")} className="text-[12px] hover:underline cursor-pointer ml-3">
                Dismiss
              </button>
            </div>
          )}

          {notice && (
            <div className="p-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-400 text-[13px] flex items-center justify-between">
              <span>{notice}</span>
              <button onClick={() => setNotice("")} className="text-[12px] hover:underline cursor-pointer ml-3">
                Dismiss
              </button>
            </div>
          )}

          {/* Main Split: Left Saved Profiles Index | Right Unified Dossier */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            {/* Saved Profiles Directory */}
            <div className="lg:col-span-4 app-surface rounded-lg overflow-hidden">
              <div className={`px-3.5 py-2.5 border-b flex items-center justify-between gap-2 ${borderCls}`}>
                <span className="text-[13px] font-semibold">
                  Saved Profiles <span className={`font-mono font-normal ${mutedCls}`}>({savedProfiles.length})</span>
                </span>
                <input
                  type="text"
                  value={listSearch}
                  onChange={(e) => {
                    const val = e.target.value;
                    setListSearch(val);
                    clearTimeout(searchDebounceRef.current);
                    searchDebounceRef.current = setTimeout(() => loadProfilesList(val), 250);
                  }}
                  placeholder="Search..."
                  className={`h-7 px-2 rounded-md border text-[12px] w-32 focus:outline-none ${inputCls}`}
                />
              </div>
              <div className={`divide-y max-h-[680px] overflow-y-auto ${divideCls}`}>
                {savedProfiles.length > 0 ? (
                  savedProfiles.map((p) => {
                    const selected = activeProfile?.id === p.id;
                    const rl = p.correlation?.risk_level || "CLEAN";
                    const rs = p.correlation?.risk_score ?? 0;
                    return (
                      <button
                        key={p.id}
                        onClick={() => loadProfileById(p.id)}
                        className={`w-full px-3.5 py-2.5 text-left transition cursor-pointer ${
                          selected
                            ? isDark
                              ? "bg-white/[0.07]"
                              : "bg-zinc-100"
                            : rowHoverCls
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-[12px] font-medium truncate">{p.target}</span>
                          <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono border shrink-0 ${RISK_BADGE[rl] || RISK_BADGE.LOW}`}>
                            {rl} {rs}
                          </span>
                        </div>
                        <div className={`flex items-center justify-between gap-2 text-[11px] mt-1 ${mutedCls}`}>
                          <span className="capitalize">
                            {p.target_type} · {p.graph?.node_count || 0} nodes
                            {p.artifacts_count > 0 ? ` · ${p.artifacts_count} saved` : ""}
                          </span>
                          <span className="font-mono">{(p.updated_at || p.created_at || "").slice(0, 10)}</span>
                        </div>
                      </button>
                    );
                  })
                ) : (
                  <div className={`p-6 text-center text-[12px] ${mutedCls}`}>
                    No unified profiles built yet. Enter any target above to create your first correlated dossier.
                  </div>
                )}
              </div>
            </div>

            {/* Active Unified Dossier */}
            <div className="lg:col-span-8 space-y-4">
              {activeProfile ? (
                <>
                  {/* Executive Dossier Header + Sub-Tabs */}
                  <div className="app-surface rounded-lg overflow-hidden">
                    <div className="p-4 space-y-3">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div>
                          <div className="flex flex-wrap items-center gap-2">
                            <h2 className="font-mono text-lg font-semibold">{activeProfile.target}</h2>
                            <span className={`px-2 py-0.5 rounded text-[11px] font-mono uppercase border ${borderCls} ${mutedCls}`}>
                              {activeProfile.target_type}
                            </span>
                            <span className={`px-2 py-0.5 rounded text-[11px] font-medium border ${RISK_BADGE[corr.risk_level] || RISK_BADGE.LOW}`}>
                              {corr.risk_level} · {corr.risk_score}/100
                            </span>
                          </div>
                          <p className={`text-[12px] mt-1 ${mutedCls}`}>
                            Updated {(activeProfile.updated_at || activeProfile.created_at || "").replace("T", " ").slice(0, 19)} UTC &bull;{" "}
                            {srcMode.api_keys_active?.length
                              ? `Enriched with: ${srcMode.api_keys_active.join(", ")}`
                              : "Keyless mode"}
                          </p>
                          {(activeProfile.tags || []).length > 0 && (
                            <div className="flex flex-wrap gap-1.5 mt-2">
                              {activeProfile.tags.map((tg) => (
                                <span
                                  key={tg}
                                  className={`px-2 py-0.5 rounded text-[10.5px] font-mono border ${borderCls} ${mutedCls}`}
                                >
                                  #{tg}
                                </span>
                              ))}
                            </div>
                          )}
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <button
                            onClick={openInGraphCase}
                            disabled={promoting}
                            className={`h-8 px-3 rounded-md text-[12px] font-medium cursor-pointer transition ${primaryBtnCls}`}
                          >
                            {promoting
                              ? "Opening..."
                              : activeProfile.linked_case_id
                              ? "Open Linked Graph Case →"
                              : "Open in Graph Case →"}
                          </button>
                          <button onClick={openHtmlDossier} className={`h-8 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}>
                            PDF / HTML
                          </button>
                          <button onClick={downloadJson} className={`h-8 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}>
                            JSON
                          </button>
                          <button
                            onClick={deleteActiveProfile}
                            className="h-8 px-2 rounded-md border border-red-500/25 text-red-400 hover:bg-red-500/10 text-[12px] cursor-pointer"
                          >
                            Delete
                          </button>
                        </div>
                      </div>
                    </div>

                    {/* Profile Workspace Tabs */}
                    <div className={`px-4 border-t flex items-center gap-5 text-[12px] ${borderCls}`}>
                      {[
                        { id: "overview", label: "Overview" },
                        {
                          id: "notes",
                          label: `Notes & Add Intel (${manualArtifacts.length + (activeProfile.notes?.trim() ? 1 : 0)})`,
                        },
                        {
                          id: "graph",
                          label: `Entity Graph (${graphNodeCount} nodes)`,
                        },
                      ].map((t) => (
                        <button
                          key={t.id}
                          onClick={() => setActiveTab(t.id)}
                          className={`py-2.5 font-medium border-b-2 transition cursor-pointer ${
                            activeTab === t.id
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
                  </div>

                  {/* TAB 1: OVERVIEW */}
                  {activeTab === "overview" && (
                    <>
                      {/* 5-Column Divided KPI Bar */}
                      <div className={`app-surface rounded-lg grid grid-cols-2 sm:grid-cols-5 divide-y sm:divide-y-0 sm:divide-x ${divideCls}`}>
                        <div className="p-3.5">
                          <div className={`text-[11px] font-medium ${mutedCls}`}>Risk Score</div>
                          <div className="text-xl font-semibold tabular-nums mt-1">{corr.risk_score ?? 0}/100</div>
                        </div>
                        <div className="p-3.5">
                          <div className={`text-[11px] font-medium ${mutedCls}`}>Accounts</div>
                          <div className="text-xl font-semibold tabular-nums mt-1">{ent.accounts_total || 0}</div>
                        </div>
                        <div className="p-3.5">
                          <div className={`text-[11px] font-medium ${mutedCls}`}>Domains / IPs</div>
                          <div className="text-xl font-semibold tabular-nums mt-1">
                            {(ent.domains || []).length} / {(ent.ips || []).length}
                          </div>
                        </div>
                        <div className="p-3.5">
                          <div className={`text-[11px] font-medium ${mutedCls}`}>Ports / CVEs</div>
                          <div className={`text-xl font-semibold tabular-nums mt-1 ${(ent.cves_total || 0) > 0 ? "text-red-400" : ""}`}>
                            {(ent.open_ports || []).length} / {ent.cves_total || 0}
                          </div>
                        </div>
                        <div className="p-3.5">
                          <div className={`text-[11px] font-medium ${mutedCls}`}>Graph Nodes</div>
                          <div className="text-xl font-semibold tabular-nums mt-1">{graphNodeCount}</div>
                        </div>
                      </div>

                      {/* Multi-Provider AI Analyst Assessment (Gemini / Claude / GPT / DeepSeek) */}
                      <div className="app-surface rounded-lg p-4 space-y-2.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className="text-[12.5px] font-semibold">AI Analyst Assessment</span>
                            {activeProfile.ai_model_used && (
                              <span className={`px-2 py-0.5 rounded border font-mono text-[10px] ${borderCls} ${mutedCls}`}>
                                {activeProfile.ai_model_used}
                              </span>
                            )}
                          </div>
                          <div className="flex items-center gap-1.5">
                            <select
                              value={selectedAiModel}
                              onChange={(e) => setSelectedAiModel(e.target.value)}
                              className={`h-7 px-2 rounded-md border text-[11px] focus:outline-none cursor-pointer ${inputCls}`}
                            >
                              <option value="auto">Auto (Best AI)</option>
                              {aiModels.map((m) => (
                                <option key={m.id} value={m.id} disabled={!m.available}>
                                  {m.label}{m.available ? "" : " (no key)"}
                                </option>
                              ))}
                            </select>
                            <button
                              onClick={runProfileAiAssessment}
                              disabled={runningAi}
                              className={`h-7 px-2.5 rounded-md border text-[11px] font-medium cursor-pointer ${secondaryBtnCls}`}
                            >
                              {runningAi ? "Running..." : activeProfile.ai_assessment ? "Refresh AI" : "Generate AI Brief"}
                            </button>
                          </div>
                        </div>
                        {activeProfile.ai_assessment ? (
                          <p className={`text-[13px] leading-relaxed ${mutedCls}`}>{activeProfile.ai_assessment}</p>
                        ) : (
                          <p className={`text-[12px] ${mutedCls}`}>
                            Select Gemini, Claude, GPT-4o Mini, or DeepSeek and click Generate AI Brief to synthesize all correlated telemetry, notes, and manual artifacts.
                          </p>
                        )}
                      </div>

                      {/* Risk Findings & Recommendations */}
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-[13px]">
                        <div className="app-surface rounded-lg">
                          <div className={`px-4 py-2.5 border-b font-semibold text-[13px] ${borderCls}`}>
                            Correlated Risk Findings ({(corr.risk_factors || []).length})
                          </div>
                          <div className={`divide-y ${divideCls}`}>
                            {(corr.risk_factors || []).length > 0 ? (
                              corr.risk_factors.map((rf, i) => (
                                <div key={i} className="p-3.5 space-y-1">
                                  <div className="flex items-center gap-2">
                                    <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono uppercase border ${SEV_BADGE[rf.severity] || SEV_BADGE.info}`}>
                                      {rf.severity}
                                    </span>
                                    <span className="font-medium text-[12px]">{rf.title}</span>
                                  </div>
                                  <p className={`text-[12px] ${mutedCls}`}>{rf.detail}</p>
                                </div>
                              ))
                            ) : (
                              <div className={`p-4 text-[12px] ${mutedCls}`}>No elevated exposures detected.</div>
                            )}
                          </div>
                        </div>

                        <div className="app-surface rounded-lg">
                          <div className={`px-4 py-2.5 border-b font-semibold text-[13px] ${borderCls}`}>
                            Recommended Actions &amp; Stages
                          </div>
                          <div className="p-4 space-y-4 text-[12px]">
                            <ul className="list-disc pl-4 space-y-1.5">
                              {(corr.recommendations || []).map((rec, i) => (
                                <li key={i} className="leading-relaxed">{rec}</li>
                              ))}
                            </ul>
                            {(activeProfile.stages || []).length > 0 && (
                              <div className={`pt-3 border-t space-y-1.5 ${borderCls}`}>
                                <div className={`text-[11px] font-medium ${mutedCls}`}>Execution Pipeline</div>
                                {activeProfile.stages.map((st, idx) => (
                                  <div key={idx} className="flex items-center justify-between gap-2">
                                    <span className="truncate">
                                      <strong>{st.stage}</strong> <span className={`font-mono ${mutedCls}`}>({st.target})</span>
                                    </span>
                                    <span className={`font-mono text-[11px] shrink-0 ${mutedCls}`}>{st.summary}</span>
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        </div>
                      </div>

                      {/* Correlated Entity Summary */}
                      <div className="app-surface rounded-lg">
                        <div className={`px-4 py-2.5 border-b font-semibold text-[13px] ${borderCls}`}>
                          Correlated Entities &amp; Attack Surface
                        </div>
                        <div className={`divide-y text-[12px] ${divideCls}`}>
                          {[
                            ["Handles", ent.handles],
                            ["Names", ent.names],
                            ["Locations", ent.locations],
                            ["Emails", ent.emails],
                            ["Domains", ent.domains],
                            ["IP Addresses", ent.ips],
                            ["Open Ports", (ent.open_ports || []).map((p) => `TCP/${p}`)],
                            ["Technologies", ent.technologies],
                            ["Breaches", ent.breaches],
                            ["CISA KEV CVEs", ent.kev_cves],
                            ["Associated CVEs", (ent.cves || []).slice(0, 18)],
                          ]
                            .filter(([, arr]) => Array.isArray(arr) && arr.length > 0)
                            .map(([label, arr]) => (
                              <div key={label} className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-start gap-2">
                                <span className={`w-36 shrink-0 font-medium ${mutedCls}`}>{label}</span>
                                <div className="flex flex-wrap gap-1.5">
                                  {arr.map((item) => (
                                    <span
                                      key={item}
                                      className={`px-2 py-0.5 rounded font-mono text-[11px] border ${
                                        label.includes("CVE") || label === "Breaches"
                                          ? "bg-red-500/10 text-red-400 border-red-500/25"
                                          : isDark
                                          ? "bg-[#16181f] border-[#262934] text-zinc-200"
                                          : "bg-zinc-50 border-zinc-200 text-zinc-800"
                                      }`}
                                    >
                                      {item}
                                    </span>
                                  ))}
                                </div>
                              </div>
                            ))}
                        </div>
                      </div>

                      {/* Discovered Accounts Table */}
                      {(corr.accounts || []).length > 0 && (
                        <div className="app-surface rounded-lg overflow-hidden">
                          <div className={`px-4 py-2.5 border-b font-semibold text-[13px] ${borderCls}`}>
                            Discovered Accounts ({corr.accounts.length})
                          </div>
                          <div className="overflow-x-auto max-h-72 overflow-y-auto">
                            <table className="w-full text-left text-[12px]">
                              <thead>
                                <tr className={`border-b text-[11px] font-medium ${borderCls} ${mutedCls}`}>
                                  <th className="py-2 px-4">Platform</th>
                                  <th className="py-2 px-3">Category</th>
                                  <th className="py-2 px-3">Details</th>
                                  <th className="py-2 px-4">URL</th>
                                </tr>
                              </thead>
                              <tbody className={`divide-y ${divideCls}`}>
                                {corr.accounts.map((a, i) => (
                                  <tr key={`${a.site}-${i}`} className={rowHoverCls}>
                                    <td className="py-2 px-4 font-medium whitespace-nowrap">{a.site}</td>
                                    <td className={`py-2 px-3 ${mutedCls}`}>{a.category}</td>
                                    <td className={`py-2 px-3 max-w-[200px] truncate ${mutedCls}`}>{a.display_name || a.bio || "—"}</td>
                                    <td className="py-2 px-4 max-w-[240px] truncate">
                                      <a href={a.url} target="_blank" rel="noopener noreferrer" className="font-mono text-blue-400 hover:underline">
                                        {(a.url || "").replace(/^https?:\/\//, "")}
                                      </a>
                                    </td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      )}
                    </>
                  )}

                  {/* TAB 2: NOTES, LIVE ENRICHMENT & MANUAL ARTIFACTS */}
                  {activeTab === "notes" && (
                    <div className="space-y-4">
                      {/* Live Clue Enrichment into Existing Profile */}
                      <div className="app-surface rounded-lg p-4 space-y-2.5">
                        <div>
                          <h3 className="text-[13px] font-semibold">Enrich Existing Profile with a New Live Clue</h3>
                          <p className={`text-[12px] mt-0.5 ${mutedCls}`}>
                            Found a new email, handle, domain, IP, CVE, or hash later? Run live collection and merge it directly into this profile (updates correlation, graph, and linked case).
                          </p>
                        </div>
                        <form onSubmit={enrichExistingProfile} className="flex flex-wrap gap-2">
                          <input
                            type="text"
                            value={clueInput}
                            onChange={(e) => setClueInput(e.target.value)}
                            placeholder="e.g. new-email@corp.com, @alt_handle, sub.domain.org, 1.2.3.4, CVE-2024-..."
                            className={`flex-1 min-w-[240px] h-9 px-3 rounded-md border text-[12px] font-mono focus:outline-none ${inputCls}`}
                          />
                          <button
                            type="submit"
                            disabled={enriching || !clueInput.trim()}
                            className={`h-9 px-4 rounded-md text-[12px] font-medium cursor-pointer transition ${primaryBtnCls}`}
                          >
                            {enriching ? "Enriching..." : "Run & Merge into Profile"}
                          </button>
                        </form>
                      </div>

                      {/* Manual Artifact / Evidence Saver */}
                      <div className="app-surface rounded-lg p-4 space-y-3">
                        <div>
                          <h3 className="text-[13px] font-semibold">Save Manual Artifact or Evidence</h3>
                          <p className={`text-[12px] mt-0.5 ${mutedCls}`}>
                            Attach offline findings (phone, alias, address, URL, org, or observation) to this profile. Saved artifacts automatically appear in the dossier report and Entity Graph.
                          </p>
                        </div>
                        <form onSubmit={addManualArtifact} className="grid grid-cols-1 sm:grid-cols-12 gap-2">
                          <select
                            value={artifactType}
                            onChange={(e) => setArtifactType(e.target.value)}
                            className={`sm:col-span-3 h-8 px-2 rounded-md border text-[12px] capitalize focus:outline-none ${inputCls}`}
                          >
                            {ARTIFACT_TYPES.map((t) => (
                              <option key={t} value={t}>
                                {t}
                              </option>
                            ))}
                          </select>
                          <input
                            type="text"
                            value={artifactValue}
                            onChange={(e) => setArtifactValue(e.target.value)}
                            placeholder="Value (e.g. +1-555-..., alias, URL, evidence)..."
                            className={`sm:col-span-5 h-8 px-2.5 rounded-md border text-[12px] font-mono focus:outline-none ${inputCls}`}
                          />
                          <input
                            type="text"
                            value={artifactNote}
                            onChange={(e) => setArtifactNote(e.target.value)}
                            placeholder="Context / source note..."
                            className={`sm:col-span-4 h-8 px-2.5 rounded-md border text-[12px] focus:outline-none ${inputCls}`}
                          />
                          <div className="sm:col-span-12 flex justify-end">
                            <button
                              type="submit"
                              disabled={addingArtifact || !artifactValue.trim()}
                              className={`h-8 px-3.5 rounded-md text-[12px] font-medium cursor-pointer transition ${primaryBtnCls}`}
                            >
                              {addingArtifact ? "Saving..." : "Save Artifact to Profile"}
                            </button>
                          </div>
                        </form>

                        {manualArtifacts.length > 0 && (
                          <div className={`border-t pt-3 divide-y text-[12px] ${borderCls} ${divideCls}`}>
                            {manualArtifacts.map((a) => (
                              <div key={a.id} className="py-2 flex items-start justify-between gap-3">
                                <div className="min-w-0">
                                  <div className="flex items-center gap-2">
                                    <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono uppercase border ${borderCls} ${mutedCls}`}>
                                      {a.type}
                                    </span>
                                    <span className="font-mono font-medium break-all">{a.value}</span>
                                  </div>
                                  {a.note && <p className={`text-[11.5px] mt-0.5 ${mutedCls}`}>{a.note}</p>}
                                </div>
                                <div className="flex items-center gap-2 shrink-0">
                                  <span className={`font-mono text-[10.5px] ${mutedCls}`}>{(a.added_at || "").slice(0, 10)}</span>
                                  <button
                                    onClick={() => removeManualArtifact(a.id)}
                                    className="text-red-400 hover:underline text-[11px] cursor-pointer"
                                  >
                                    Remove
                                  </button>
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>

                      {/* Persistent Analyst Notes & Tags */}
                      <div className="app-surface rounded-lg p-4 space-y-3">
                        <h3 className="text-[13px] font-semibold">Analyst Notes &amp; Tags</h3>
                        <div>
                          <label className={`block text-[11px] font-medium mb-1 ${mutedCls}`}>Tags (comma-separated)</label>
                          <input
                            type="text"
                            value={tagsDraft}
                            onChange={(e) => setTagsDraft(e.target.value)}
                            placeholder="threat-actor, osint, high-priority"
                            className={`w-full h-8 px-2.5 rounded-md border text-[12px] font-mono focus:outline-none ${inputCls}`}
                          />
                        </div>
                        <div>
                          <label className={`block text-[11px] font-medium mb-1 ${mutedCls}`}>Investigation Notes</label>
                          <textarea
                            rows={6}
                            value={notesDraft}
                            onChange={(e) => setNotesDraft(e.target.value)}
                            placeholder="Record attribution notes, hypotheses, follow-up tasks, or external evidence links..."
                            className={`w-full p-2.5 rounded-md border font-mono text-[12px] focus:outline-none ${inputCls}`}
                          />
                        </div>
                        <div className="flex justify-end">
                          <button
                            onClick={saveProfileNotesAndTags}
                            disabled={savingMeta}
                            className={`h-8 px-4 rounded-md text-[12px] font-medium cursor-pointer transition ${primaryBtnCls}`}
                          >
                            {savingMeta ? "Saving..." : "Save Notes & Tags"}
                          </button>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* TAB 3: EMBEDDED INTERACTIVE ENTITY GRAPH */}
                  {activeTab === "graph" && (
                    <div className="app-surface rounded-lg overflow-hidden">
                      <div className={`px-4 py-2.5 border-b flex flex-wrap items-center justify-between gap-2 ${borderCls}`}>
                        <div className="text-[12px]">
                          <span className="font-semibold">Profile Entity Graph</span>{" "}
                          <span className={`font-mono ${mutedCls}`}>
                            ({graphNodeCount} nodes · {graphEdgeCount} links)
                          </span>
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <select
                            value={graphLayout}
                            onChange={(e) => setGraphLayout(e.target.value)}
                            className={`h-7 px-2 rounded-md border text-[11px] focus:outline-none cursor-pointer ${inputCls}`}
                          >
                            <option value="tree-lr">Tree: Left &rarr; Right</option>
                            <option value="tree-tb">Tree: Top &rarr; Down</option>
                            <option value="concentric">Radial Tree</option>
                            <option value="cose">Force</option>
                          </select>
                          <button
                            onClick={() => {
                              setGroupedTree((g) => !g);
                              setCollapsedIds(new Set());
                            }}
                            className={`h-7 px-2 rounded-md border text-[11px] font-medium cursor-pointer ${secondaryBtnCls}`}
                            title="Group leaf nodes into collapsible category sub-trees"
                          >
                            Sub-Trees: {groupedTree ? "On" : "Off"}
                          </button>
                          <button
                            onClick={() => previewCyRef.current?.fit(undefined, 35)}
                            className={`h-7 px-2.5 rounded-md border text-[11px] font-medium cursor-pointer ${secondaryBtnCls}`}
                          >
                            Fit
                          </button>
                          <button
                            onClick={openInGraphCase}
                            disabled={promoting}
                            className={`h-7 px-2.5 rounded-md text-[11px] font-medium cursor-pointer ${primaryBtnCls}`}
                          >
                            {activeProfile.linked_case_id ? "Open Full Linked Case →" : "Promote to Full Case →"}
                          </button>
                        </div>
                      </div>

                      <div className={`relative h-[460px] ${isDark ? "bg-[#0b0c10]" : "bg-[#f8f8fa]"}`}>
                        {previewElements.length > 0 ? (
                          <CytoscapeComponent
                            elements={previewElements}
                            stylesheet={previewStylesheet}
                            style={{ width: "100%", height: "100%" }}
                            cy={handlePreviewCyInit}
                            wheelSensitivity={0.25}
                          />
                        ) : (
                          <div className={`h-full flex items-center justify-center text-[12px] ${mutedCls}`}>
                            No graph entities available for this profile yet.
                          </div>
                        )}
                      </div>

                      {selectedGraphNode && (
                        <div className={`px-4 py-3 border-t text-[12px] flex flex-wrap items-center justify-between gap-3 ${borderCls}`}>
                          <div className="min-w-0 flex items-center gap-2.5">
                            <img
                              src={selectedGraphNode.iconUri || getNodeIconUri(selectedGraphNode, isDark)}
                              alt=""
                              className="w-4 h-4 object-contain shrink-0"
                            />
                            <span className={`text-[10.5px] font-mono uppercase ${mutedCls}`}>
                              {GRAPH_TYPE_META[selectedGraphNode.effType]?.label || selectedGraphNode.type}
                            </span>
                            <span className="font-mono font-semibold break-all">
                              {selectedGraphNode.fullIoc || selectedGraphNode.rawLabel || selectedGraphNode.label}
                            </span>
                            {selectedGraphNode.description && (
                              <span className={`truncate ${mutedCls}`}>— {selectedGraphNode.description}</span>
                            )}
                          </div>
                          {selectedGraphNode.url && (
                            <a
                              href={selectedGraphNode.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="text-blue-400 font-mono text-[11px] hover:underline shrink-0"
                            >
                              Open URL ↗
                            </a>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </>
              ) : (
                <div className="app-surface rounded-lg p-10 text-center space-y-2">
                  <h2 className="text-[15px] font-semibold">Single-Target Unified Profiling</h2>
                  <p className={`text-[13px] max-w-lg mx-auto leading-relaxed ${mutedCls}`}>
                    Enter any username, email, domain, or IP above. ShadowHorn automatically chains keyless reconnaissance + configured API keys, correlates entities into a saved dossier, lets you append new clues or notes later, and visualizes the full entity graph inline or in a linked Graph Case.
                  </p>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default UnifiedProfiler;

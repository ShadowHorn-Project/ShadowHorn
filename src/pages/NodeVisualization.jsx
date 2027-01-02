import React, { useState, useEffect, useRef, useContext, useMemo, useCallback } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import CytoscapeComponent from "react-cytoscapejs";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";
import { transformCorrelationToGraph } from "../utils/graphDataTransformer";
import {
  GRAPH_TYPE_META as TYPE_META,
  buildGraphStylesheet,
  getEffectiveNodeType,
  getNodeIconUri,
} from "../utils/graphIcons";
import { applyZoomLOD, buildDisplayGraphElements, runGraphLayout } from "../utils/graphLayout";
import { ThemeContext } from "../contexts/ThemeContext";
import { authFetch } from "../utils/auth";

function classifySeedInput(raw) {
  const cleaned = (raw || "")
    .trim()
    .replace(/^hxxps/i, "https")
    .replace(/^hxxp/i, "http")
    .replace(/\[\.\]/g, ".")
    .replace(/\(\.\)/g, ".")
    .replace(/\[:\]/g, ":");

  if (!cleaned) return null;
  if (/^CVE-\d{4}-\d{4,}$/i.test(cleaned)) {
    return {
      value: cleaned.toUpperCase(),
      transform: "cti_lookup",
      nodeType: "threat_intel",
      ioc_type: "cve",
      label: cleaned.toUpperCase(),
    };
  }
  if (/^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$/.test(cleaned)) {
    return {
      value: cleaned,
      transform: "cti_lookup",
      nodeType: "threat_intel",
      ioc_type: "hash",
      label: cleaned.slice(0, 16) + "...",
    };
  }
  if (/^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/.test(cleaned)) {
    return {
      value: cleaned,
      transform: "domain_recon",
      nodeType: "threat_intel",
      ioc_type: "ip",
      label: cleaned,
    };
  }
  const bareV6 = cleaned.replace(/^\[|\]$/g, "");
  if (bareV6.includes(":") && !bareV6.includes("://") && /^[0-9a-fA-F:]+$/.test(bareV6) && bareV6.split(":").length >= 3) {
    return {
      value: bareV6,
      transform: "domain_recon",
      nodeType: "threat_intel",
      ioc_type: "ip",
      label: bareV6,
    };
  }
  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(cleaned) && !/^https?:\/\//i.test(cleaned)) {
    return {
      value: cleaned,
      transform: "email_intel",
      nodeType: "email",
      label: cleaned,
    };
  }
  if (
    /^https?:\/\//i.test(cleaned) ||
    /^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}$/.test(cleaned)
  ) {
    let dom = cleaned.replace(/^https?:\/\//i, "").split("/")[0];
    try {
      const parsed = new URL(/^https?:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`);
      if (parsed.hostname) dom = parsed.hostname.replace(/^\[|\]$/g, "");
    } catch {
      dom = dom.replace(/:\d+$/, "");
    }
    return {
      value: dom,
      transform: "domain_recon",
      nodeType: "threat_intel",
      ioc_type: "domain",
      label: dom,
    };
  }
  const handle = cleaned.replace(/^@/, "");
  return {
    value: handle,
    transform: "username_hunt",
    nodeType: "username",
    label: `@${handle}`,
  };
}

function getEffectiveType(nodeData) {
  return getEffectiveNodeType(nodeData);
}

function getNodePivotActions(node) {
  if (!node) return [];
  const actions = [];
  const rawVal = (node.fullIoc || node.label || "").trim();
  const cleanHandle = rawVal.replace(/^@/, "");
  const eff = getEffectiveType(node);

  if (eff === "email" || /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(rawVal)) {
    actions.push({
      id: "deep_enrich_email",
      label: "Deep Enrich (All Feeds + Keys)",
      detail: "Email OSINT + corp domain recon",
      transform: "deep_enrich",
      value: rawVal,
    });
    actions.push({
      id: "email_intel",
      label: "Run Email Intel",
      detail: "DNS, PGP, breaches, stealers",
      transform: "email_intel",
      value: rawVal,
    });
    const dom = rawVal.split("@")[1];
    if (dom) {
      actions.push({
        id: "domain_recon",
        label: `Scan ${dom}`,
        detail: "Subdomains, ports, TLS",
        transform: "domain_recon",
        value: dom,
      });
    }
  }

  if (
    eff === "domain" ||
    node.ioc_type === "domain" ||
    (/^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}$/.test(rawVal) && !rawVal.includes("@"))
  ) {
    actions.push({
      id: "deep_enrich_domain",
      label: "Deep Enrich (Recon + VT/Shodan/OTX)",
      detail: "Chains keyless recon + active API keys",
      transform: "deep_enrich",
      value: rawVal,
    });
    actions.push({
      id: "domain_recon",
      label: "Scan Infrastructure",
      detail: "DNS, crt.sh, ports, CVEs, TLS",
      transform: "domain_recon",
      value: rawVal,
    });
    actions.push({
      id: "cti_lookup",
      label: "Enrich Threat Intel",
      detail: "Reputation & threat feeds",
      transform: "cti_lookup",
      value: rawVal,
    });
  }

  if (eff === "ip" || node.ioc_type === "ip") {
    actions.push({
      id: "deep_enrich_ip",
      label: "Deep Enrich (Shodan/VT/AbuseIPDB/OTX)",
      detail: "Ports, CVEs, hostnames, ISP, pulses",
      transform: "deep_enrich",
      value: rawVal,
    });
    actions.push({
      id: "cti_lookup",
      label: "Enrich IP Reputation",
      detail: "InternetDB, AbuseIPDB, VT",
      transform: "cti_lookup",
      value: rawVal,
    });
    actions.push({
      id: "domain_recon",
      label: "Scan Ports & RDAP",
      detail: "Open services, CPEs, CVEs",
      transform: "domain_recon",
      value: rawVal,
    });
  }

  if (eff === "cve" || /^CVE-\d{4}-\d{4,}$/i.test(rawVal) || node.ioc_type === "hash") {
    if (/^CVE-\d{4}-\d{4,}$/i.test(rawVal) || node.ioc_type === "hash") {
      actions.push({
        id: "cti_lookup",
        label: "Enrich NVD / KEV / EPSS",
        detail: "Exploitability & CISA KEV",
        transform: "cti_lookup",
        value: rawVal,
      });
    }
  }

  const isHashVal = /^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$/.test(rawVal);
  const isIPv6Val = rawVal.includes(":") && /^[0-9a-fA-F:\[\]]+$/.test(rawVal);
  const isIPv4Val = /^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/.test(rawVal);
  const isRootUsername =
    eff === "root" &&
    !isHashVal &&
    !isIPv6Val &&
    !isIPv4Val &&
    node.ioc_type !== "domain" &&
    node.ioc_type !== "ip" &&
    node.ioc_type !== "hash" &&
    node.ioc_type !== "cve" &&
    !rawVal.includes("@") &&
    !/^CVE-/i.test(rawVal) &&
    (node.type === "username" || node.type === "user" || !rawVal.includes("."));

  if (eff === "username" || isRootUsername) {
    actions.push({
      id: "deep_enrich_user",
      label: "Deep Enrich (450+ Sites + Mined Email)",
      detail: "Username hunt + auto-pivot mined email",
      transform: "deep_enrich",
      value: cleanHandle,
    });
    actions.push({
      id: "username_hunt",
      label: "Search 450+ Platforms",
      detail: "Find linked public accounts",
      transform: "username_hunt",
      value: cleanHandle,
    });
  }

  const seen = new Set();
  return actions.filter((a) => {
    const k = `${a.transform}:${a.value}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

function getLayoutConfig(name) {
  if (name === "preset") {
    return { name: "preset", animate: false, fit: true, padding: 45 };
  }
  if (name === "concentric") {
    return {
      name: "concentric",
      animate: true,
      animationDuration: 350,
      padding: 45,
      minNodeSpacing: 42,
      concentric: (node) => (node.data("isRoot") ? 10 : node.degree() || 1),
      levelWidth: () => 2,
    };
  }
  if (name === "breadthfirst") {
    return {
      name: "breadthfirst",
      directed: true,
      animate: true,
      animationDuration: 350,
      padding: 45,
      spacingFactor: 1.35,
    };
  }
  if (name === "grid") {
    return {
      name: "grid",
      animate: true,
      animationDuration: 300,
      padding: 40,
      avoidOverlap: true,
    };
  }
  return {
    name: "cose",
    animate: true,
    animationDuration: 450,
    padding: 50,
    nodeRepulsion: 6500,
    idealEdgeLength: 105,
    edgeElasticity: 90,
    gravity: 0.28,
    numIter: 600,
  };
}

const NodeVisualization = () => {
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const cyRef = useRef(null);
  const elementsRef = useRef([]);
  const pendingLayoutRef = useRef(null);
  const lastDeepLinkRef = useRef("");
  const manualPositionsRef = useRef(new Map());
  const autoLodRef = useRef(true);

  // Graph state
  const [elements, setElements] = useState([]);
  const [layoutName, setLayoutName] = useState("tree-lr");
  const [groupedTree, setGroupedTree] = useState(true);
  const [collapsedIds, setCollapsedIds] = useState(() => new Set());
  const [expandedPages, setExpandedPages] = useState({});
  const [autoLod, setAutoLod] = useState(true);
  const [focusMode, setFocusMode] = useState(null); // null | { nodeId, hops: 1 | 2, label }
  const [riskFilter, setRiskFilter] = useState("all"); // all | high | medium | ai
  const [matchCount, setMatchCount] = useState(0);
  const [layoutSeq, setLayoutSeq] = useState(0);
  const [selectedNode, setSelectedNode] = useState(null);
  const [inspectorTab, setInspectorTab] = useState("entity");
  const [nodeSearch, setNodeSearch] = useState("");
  const [hiddenTypes, setHiddenTypes] = useState(new Set());

  // Persistent Case state
  const [activeCaseId, setActiveCaseId] = useState(null);
  const [sourceProfileId, setSourceProfileId] = useState(null);
  const [caseTitle, setCaseTitle] = useState("Untitled Investigation");
  const [caseDescription, setCaseDescription] = useState("");
  const [caseStatus, setCaseStatus] = useState("open");
  const [caseSeverity, setCaseSeverity] = useState("medium");
  const [caseTagsText, setCaseTagsText] = useState("");
  const [caseNotes, setCaseNotes] = useState("");
  const [saveState, setSaveState] = useState("idle"); // idle | dirty | saving | saved
  const [savedCases, setSavedCases] = useState([]);

  // Seed & source lists
  const [seedInput, setSeedInput] = useState("");
  const [recentRecon, setRecentRecon] = useState([]);
  const [ctiInvestigations, setCtiInvestigations] = useState([]);
  const [correlations, setCorrelations] = useState([]);

  // Execution state
  const [busyMessage, setBusyMessage] = useState("");
  const [errorMsg, setErrorMsg] = useState("");
  const [trail, setTrail] = useState([]);

  // AI Graph Analyst & Capabilities state
  const [aiCatalog, setAiCatalog] = useState({ configured: false, models: [], default_model: "auto" });
  const [selectedAiModel, setSelectedAiModel] = useState("auto");
  const [aiAnalyzing, setAiAnalyzing] = useState(false);
  const [aiAnalysis, setAiAnalysis] = useState(null);
  const [activeKeyCount, setActiveKeyCount] = useState(0);

  // Quick Manual Node adder
  const [showAddNode, setShowAddNode] = useState(false);
  const [customNodeType, setCustomNodeType] = useState("domain");
  const [customNodeVal, setCustomNodeVal] = useState("");
  const [customEdgeRel, setCustomEdgeRel] = useState("linked to");

  const refreshSavedCases = useCallback(() => {
    authFetch("/api/cases?limit=40")
      .then((r) => r.json())
      .then((d) => setSavedCases(d.cases || []))
      .catch(() => {});
  }, []);

  const pushTrail = useCallback((entry) => {
    const stamped = {
      ...entry,
      time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
    };
    setTrail((prev) => [stamped, ...prev].slice(0, 60));
    return stamped;
  }, []);

  const isFilteringActive = Boolean(nodeSearch.trim()) || riskFilter !== "all";
  const displayElements = useMemo(
    () =>
      buildDisplayGraphElements(elements, isDark, {
        groupedTree,
        collapsedIds,
        expandedPages,
        pageSize: 12,
        paginateLargeGroups: !isFilteringActive,
      }),
    [elements, isDark, groupedTree, collapsedIds, expandedPages, isFilteringActive]
  );

  // Keep selectedNode metadata (collapsed/hasChildren) synchronized after display rebuilds
  useEffect(() => {
    setSelectedNode((prev) => {
      if (!prev) return prev;
      const found = displayElements.find((el) => !el.data?.source && el.data?.id === prev.id);
      if (!found) return prev;
      if (
        found.data.collapsed === prev.collapsed &&
        found.data.hasChildren === prev.hasChildren &&
        found.data.label === prev.label
      ) {
        return prev;
      }
      return { ...prev, ...found.data };
    });
  }, [displayElements]);

  const expandMorePage = useCallback(
    (groupId, nextLimit) => {
      if (!groupId) return;
      setExpandedPages((prev) => ({ ...prev, [groupId]: nextLimit }));
      pendingLayoutRef.current = { name: layoutName, preserveManual: true, fit: false };
      setLayoutSeq((s) => s + 1);
    },
    [layoutName]
  );

  const toggleSubtreeCollapse = useCallback(
    (nodeId) => {
      if (!nodeId) return;
      setCollapsedIds((prev) => {
        const next = new Set(prev);
        if (next.has(nodeId)) next.delete(nodeId);
        else next.add(nodeId);
        return next;
      });
      pendingLayoutRef.current = { name: layoutName, preserveManual: true, fit: false };
      setLayoutSeq((s) => s + 1);
    },
    [layoutName]
  );

  const runLayout = useCallback((name, opts = {}) => {
    if (!opts.preserveManual) {
      manualPositionsRef.current.clear();
    }
    pendingLayoutRef.current = { name, preserveManual: !!opts.preserveManual, fit: opts.fit !== false };
    setLayoutSeq((s) => s + 1);
  }, []);

  // Run pending Cytoscape layout reliably AFTER React commits new elements to CytoscapeComponent
  useEffect(() => {
    const requested = pendingLayoutRef.current;
    if (!requested) return;
    if (displayElements.length === 0) return;

    let cancelled = false;
    let attempts = 0;
    const tryRun = () => {
      if (cancelled) return;
      const cy = cyRef.current;
      if (cy && !cy.destroyed() && cy.nodes().length > 0) {
        pendingLayoutRef.current = null;
        try {
          cy.resize();
          const reqName = typeof requested === "string" ? requested : requested.name;
          const preserveManual = typeof requested === "object" && requested.preserveManual;
          const shouldFit = typeof requested === "object" ? requested.fit !== false : true;
          runGraphLayout(cy, reqName, {
            pinnedPositions: preserveManual ? manualPositionsRef.current : null,
            fit: shouldFit,
          });
          setTimeout(() => {
            if (!cy.destroyed()) applyZoomLOD(cy, autoLodRef.current);
          }, 340);
        } catch {
          // ignore
        }
        return;
      }
      attempts += 1;
      if (attempts < 20) {
        setTimeout(() => requestAnimationFrame(tryRun), 35);
      }
    };

    const rafId = requestAnimationFrame(tryRun);
    return () => {
      cancelled = true;
      cancelAnimationFrame(rafId);
    };
  }, [displayElements, layoutSeq]);

  // Clear cyRef when graph empties and CytoscapeComponent unmounts
  useEffect(() => {
    const hasNodes = elements.some((e) => !e.data?.source);
    if (!hasNodes && !busyMessage) {
      cyRef.current = null;
    }
  }, [elements, busyMessage]);

  // Serialize current Cytoscape elements (including x/y node positions)
  const snapshotGraph = useCallback(
    (overrideElements) => {
      const source = overrideElements || elements;
      const cy = cyRef.current;
      const posMap = new Map();
      if (cy) {
        cy.nodes().forEach((n) => {
          const p = n.position();
          if (p && Number.isFinite(p.x) && Number.isFinite(p.y)) {
            posMap.set(n.id(), { x: Math.round(p.x), y: Math.round(p.y) });
          }
        });
      }
      const nodes = [];
      const edges = [];
      for (const el of source) {
        if (el.data?.source) {
          edges.push({ data: el.data });
        } else if (el.data?.id) {
          const pos = posMap.get(el.data.id) || el.position;
          nodes.push(pos ? { data: el.data, position: pos } : { data: el.data });
        }
      }
      return { nodes, edges };
    },
    [elements]
  );

  // Persist active case (create or update)
  const saveActiveCase = useCallback(
    async (overrides = {}) => {
      const titleToUse = (overrides.title ?? caseTitle).trim() || "Untitled Investigation";
      const { nodes, edges } = snapshotGraph(overrides.elements);
      const payload = {
        title: titleToUse,
        description: overrides.description ?? caseDescription,
        status: overrides.status ?? caseStatus,
        severity: overrides.severity ?? caseSeverity,
        tags: (overrides.tagsText ?? caseTagsText)
          .split(",")
          .map((t) => t.trim())
          .filter(Boolean),
        notes: overrides.notes ?? caseNotes,
        nodes,
        edges,
        trail: overrides.trail ?? trail,
      };

      setSaveState("saving");
      setErrorMsg("");
      try {
        const targetCaseId = overrides.caseId !== undefined ? overrides.caseId : activeCaseId;
        const url = targetCaseId ? `/api/cases/${encodeURIComponent(targetCaseId)}` : "/api/cases";
        const method = targetCaseId ? "PATCH" : "POST";
        const res = await authFetch(url, {
          method,
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        if (!res.ok) {
          setErrorMsg(data.error || "Failed to save case");
          setSaveState("dirty");
          return null;
        }
        const saved = data.case;
        setActiveCaseId(saved.id);
        setCaseTitle(saved.title);
        setSaveState("saved");
        refreshSavedCases();
        if (!targetCaseId) {
          lastDeepLinkRef.current = `case::${saved.id}`;
          setSearchParams({ case: saved.id }, { replace: true });
        }
        return saved;
      } catch {
        setErrorMsg("Unable to reach backend to save case");
        setSaveState("dirty");
        return null;
      }
    },
    [
      activeCaseId,
      caseTitle,
      caseDescription,
      caseStatus,
      caseSeverity,
      caseTagsText,
      caseNotes,
      trail,
      snapshotGraph,
      refreshSavedCases,
      setSearchParams,
    ]
  );

  // Load saved sources lists on mount
  useEffect(() => {
    refreshSavedCases();

    authFetch("/api/osint/recent?limit=25")
      .then((r) => r.json())
      .then((d) => setRecentRecon(d.runs || []))
      .catch(() => {});

    authFetch("/api/investigations")
      .then((r) => r.json())
      .then((d) => setCtiInvestigations(d.investigations || []))
      .catch(() => {});

    authFetch("/api/list-identifiers")
      .then((r) => r.json())
      .then((d) => {
        const list = (d.identifiers || [])
          .map((item) => (typeof item === "string" ? { identifier: item, platforms: [] } : item))
          .filter((item) => item && item.identifier);
        setCorrelations(list);
      })
      .catch(() => {});

    authFetch("/api/ai/models")
      .then((r) => r.json())
      .then((d) => {
        if (d && Array.isArray(d.models)) {
          setAiCatalog(d);
          if (d.default_model) setSelectedAiModel(d.default_model);
        }
      })
      .catch(() => {});

    authFetch("/api/status")
      .then((r) => r.json())
      .then((d) => {
        const cnt = Object.values(d?.apis || {}).filter(Boolean).length;
        setActiveKeyCount(cnt);
      })
      .catch(() => {});
  }, [refreshSavedCases]);

  // Generation counter + pending autosave timer to prevent stale async pivots from corrupting a switched case
  const caseGenRef = useRef(0);
  const pendingSaveTimerRef = useRef(null);

  const resetViewFilters = useCallback(() => {
    if (pendingSaveTimerRef.current) {
      clearTimeout(pendingSaveTimerRef.current);
      pendingSaveTimerRef.current = null;
    }
    caseGenRef.current += 1;
    setAiAnalysis(null);
    setExpandedPages({});
    setCollapsedIds(new Set());
    setFocusMode(null);
    setHiddenTypes(new Set());
    setNodeSearch("");
    setRiskFilter("all");
  }, []);

  // Load a persisted Case from MongoDB
  const loadSavedCase = useCallback(
    async (caseId) => {
      resetViewFilters();
      const myGen = caseGenRef.current;
      setBusyMessage("Loading saved investigation case...");
      setErrorMsg("");
      try {
        const res = await authFetch(`/api/cases/${encodeURIComponent(caseId)}`);
        const data = await res.json();
        if (caseGenRef.current !== myGen) return;
        if (!res.ok || !data.case) {
          setErrorMsg(data.error || "Case not found");
          return;
        }
        const c = data.case;
        setActiveCaseId(c.id);
        setSourceProfileId(c.source_profile_id || null);
        setCaseTitle(c.title || "Untitled Investigation");
        setCaseDescription(c.description || "");
        setCaseStatus(c.status || "open");
        setCaseSeverity(c.severity || "medium");
        setCaseTagsText((c.tags || []).join(", "));
        setCaseNotes(c.notes || "");
        setTrail(c.trail || []);
        setSelectedNode(null);

        manualPositionsRef.current.clear();
        const restoredNodes = (c.nodes || []).map((n) => {
          const d = n.data || n;
          const obj = { data: { ...d, effType: d.effType || getEffectiveType(d) } };
          if (n.position && Number.isFinite(n.position.x) && Number.isFinite(n.position.y)) {
            obj.position = n.position;
          }
          return obj;
        });
        const restoredEdges = (c.edges || []).map((e) => ({ data: e.data || e }));
        const positionedNodes = restoredNodes.filter((n) => !!n.position);
        const hasNonZeroPositions =
          positionedNodes.length > 0 &&
          (positionedNodes.length === 1 ||
            positionedNodes.some((n) => n.position.x !== 0 || n.position.y !== 0));
        if (hasNonZeroPositions) {
          positionedNodes.forEach((n) => {
            manualPositionsRef.current.set(n.data.id, n.position);
          });
        }
        const allPositioned = hasNonZeroPositions && positionedNodes.length === restoredNodes.length;

        const combined = [...restoredNodes, ...restoredEdges];
        elementsRef.current = combined;
        setElements(combined);
        setSaveState("saved");
        if (allPositioned && !groupedTree) {
          runLayout("preset", { preserveManual: true });
        } else {
          runLayout(layoutName, { preserveManual: hasNonZeroPositions });
        }
        lastDeepLinkRef.current = `case::${c.id}`;
        setSearchParams({ case: c.id }, { replace: true });
      } catch {
        setErrorMsg("Failed to load saved case");
      } finally {
        setBusyMessage("");
      }
    },
    [groupedTree, layoutName, resetViewFilters, runLayout, setSearchParams]
  );

  // Delete active Case
  const handleDeleteCase = async () => {
    if (!activeCaseId) return;
    if (!window.confirm(`Delete case "${caseTitle}" permanently?`)) return;
    try {
      const res = await authFetch(`/api/cases/${encodeURIComponent(activeCaseId)}`, { method: "DELETE" });
      if (res.ok) {
        resetViewFilters();
        setActiveCaseId(null);
        setSourceProfileId(null);
        setCaseTitle("Untitled Investigation");
        setCaseDescription("");
        setCaseStatus("open");
        setCaseSeverity("medium");
        setCaseTagsText("");
        setCaseNotes("");
        elementsRef.current = [];
        setElements([]);
        setTrail([]);
        setSelectedNode(null);
        setSaveState("idle");
        setSearchParams({}, { replace: true });
        refreshSavedCases();
      }
    } catch {
      setErrorMsg("Failed to delete case");
    }
  };

  // Merge new nodes/edges into graph deduplicated and return merged array synchronously
  const mergeGraphElements = useCallback(
    (newNodes, newEdges, replace = false) => {
      const base = replace ? [] : elementsRef.current;
      const existingNodeIds = new Set(base.filter((e) => !e.data?.source).map((e) => e.data.id));
      const existingEdgeIds = new Set(base.filter((e) => e.data?.source).map((e) => e.data.id));

      const additions = [];
      for (const n of newNodes || []) {
        if (!existingNodeIds.has(n.id)) {
          existingNodeIds.add(n.id);
          additions.push({ data: { ...n, effType: getEffectiveType(n) } });
        }
      }
      for (const ed of newEdges || []) {
        if (!existingEdgeIds.has(ed.id)) {
          existingEdgeIds.add(ed.id);
          additions.push({ data: { ...ed } });
        }
      }
      const mergedResult = [...base, ...additions];
      elementsRef.current = mergedResult;
      setElements(mergedResult);
      setSaveState((s) => (s === "saving" ? s : "dirty"));
      runLayout(layoutName, { preserveManual: !replace && manualPositionsRef.current.size > 0 });
      return mergedResult;
    },
    [layoutName, runLayout]
  );

  // Execute live pivot on a node (auto-saves if a Case is active, guarded against case switches!)
  const executePivot = useCallback(
    async (transform, value, sourceNodeId) => {
      const pivotGen = caseGenRef.current;
      const pivotCaseId = activeCaseId;
      setBusyMessage(`Running ${transform.replace("_", " ")} on ${value}...`);
      setErrorMsg("");
      try {
        const res = await authFetch("/api/graph/pivot", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ transform, value, source_node_id: sourceNodeId }),
        });
        const data = await res.json();
        if (caseGenRef.current !== pivotGen) return false;
        if (!res.ok) {
          setErrorMsg(data.error || "Pivot failed");
          return false;
        }
        const merged = mergeGraphElements(data.nodes || [], data.edges || [], false);
        const step = pushTrail({ action: transform.replace("_", " "), target: value, summary: data.summary });
        if (pivotCaseId) {
          if (pendingSaveTimerRef.current) clearTimeout(pendingSaveTimerRef.current);
          pendingSaveTimerRef.current = setTimeout(() => {
            if (caseGenRef.current !== pivotGen) return;
            saveActiveCase({ elements: merged, trail: [step, ...trail].slice(0, 60) });
          }, 550);
        }
        return true;
      } catch {
        if (caseGenRef.current === pivotGen) {
          setErrorMsg("Unable to reach backend pivot engine");
        }
        return false;
      } finally {
        if (caseGenRef.current === pivotGen) {
          setBusyMessage("");
        }
      }
    },
    [activeCaseId, mergeGraphElements, pushTrail, saveActiveCase, trail]
  );

  // Seed a brand new target directly onto the graph
  const seedTarget = useCallback(
    async (rawInput, replace = true) => {
      const spec = classifySeedInput(rawInput);
      if (!spec) return;
      if (replace) {
        resetViewFilters();
      }
      const rootId = `root-${spec.transform}-${spec.value.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
      const rootNode = {
        id: rootId,
        label: spec.label,
        type: spec.nodeType,
        ioc_type: spec.ioc_type,
        fullIoc: spec.value,
        isRoot: true,
      };
      if (replace) {
        setActiveCaseId(null);
        setSourceProfileId(null);
        setCaseTitle(`Investigation: ${spec.label}`);
        setCaseNotes("");
        setCaseDescription("");
        setCaseTagsText("");
        setTrail([]);
        setSearchParams({}, { replace: true });
      }
      setSelectedNode({ ...rootNode, effType: getEffectiveType(rootNode) });
      setInspectorTab("entity");
      mergeGraphElements([rootNode], [], replace);
      await executePivot(spec.transform, spec.value, rootId);
      authFetch("/api/osint/recent?limit=25")
        .then((r) => r.json())
        .then((d) => setRecentRecon(d.runs || []))
        .catch(() => {});
    },
    [executePivot, mergeGraphElements, setSearchParams]
  );

  // Load saved Recon run directly from MongoDB
  const loadSavedRecon = useCallback(
    async (kind, identifier) => {
      setBusyMessage(`Loading saved ${kind} graph for ${identifier}...`);
      setErrorMsg("");
      try {
        const res = await authFetch(`/api/graph/from-recon/${encodeURIComponent(kind)}/${encodeURIComponent(identifier)}`);
        const data = await res.json();
        if (!res.ok) {
          await seedTarget(identifier, true);
          return;
        }
        setActiveCaseId(null);
        setSourceProfileId(null);
        setCaseTitle(`Investigation: ${data.target}`);
        setCaseDescription(`Seeded from saved ${kind} recon`);
        setCaseNotes("");
        setCaseTagsText(kind);
        setTrail([]);
        setSelectedNode({ ...data.root, effType: getEffectiveType(data.root) });
        setInspectorTab("entity");
        mergeGraphElements(data.nodes || [], data.edges || [], true);
        pushTrail({ action: `loaded ${kind}`, target: data.target, summary: data.summary });
      } catch {
        setErrorMsg("Failed to load saved recon graph");
      } finally {
        setBusyMessage("");
      }
    },
    [mergeGraphElements, pushTrail, seedTarget]
  );

  const loadCtiInvestigation = useCallback(
    async (invId, invName) => {
      setBusyMessage("Loading threat intel investigation...");
      setErrorMsg("");
      try {
        const url = invId ? `/api/threat-intel/history?limit=40&investigation_id=${encodeURIComponent(invId)}` : "/api/threat-intel/history?limit=30";
        const res = await authFetch(url);
        const data = await res.json();
        const items = data.history || [];
        if (!items.length) {
          setErrorMsg("No indicators found in this investigation.");
          return;
        }
        const rootId = `cti-root-${invId || "all"}`;
        const nodes = [{ id: rootId, label: invName || "Threat Intel", type: "entity", isRoot: true }];
        const edges = [];
        items.forEach((item, idx) => {
          const nid = `ioc-${idx}-${item.ioc}`;
          nodes.push({
            id: nid,
            label: item.ioc.length > 34 ? item.ioc.slice(0, 34) + "..." : item.ioc,
            type: "threat_intel",
            ioc_type: item.ioc_type,
            fullIoc: item.ioc,
            severity: item.threat_score?.severity,
            threat_score: item.threat_score?.score,
          });
          edges.push({ id: `e-${rootId}-${nid}`, source: rootId, target: nid, relationship: item.ioc_type || "ioc" });
        });
        setActiveCaseId(null);
        setSourceProfileId(null);
        setCaseTitle(`CTI: ${invName || "Recent"}`);
        setSelectedNode(null);
        mergeGraphElements(nodes, edges, true);
        pushTrail({ action: "loaded CTI", target: invName || "All IOCs", summary: `${items.length} indicators` });
      } catch {
        setErrorMsg("Failed to load threat intel graph");
      } finally {
        setBusyMessage("");
      }
    },
    [mergeGraphElements, pushTrail]
  );

  const loadCorrelation = useCallback(
    async (identifier) => {
      setBusyMessage(`Loading correlation for ${identifier}...`);
      setErrorMsg("");
      try {
        const res = await authFetch(`/api/get-correlation/${encodeURIComponent(identifier)}`);
        const data = await res.json();
        if (!res.ok || data.error) {
          setErrorMsg(data.error || "Correlation not found");
          return;
        }
        const g = transformCorrelationToGraph(data);
        const nodes = (g.nodes || []).map((n) => ({
          ...n,
          isRoot: Boolean(n.isRoot || n.type === "entity" || n.type === "user"),
        }));
        const edges = (g.links || []).map((l, idx) => ({
          id: `corr-${idx}-${l.source}-${l.target}`,
          source: l.source,
          target: l.target,
          relationship: l.relationship || "linked",
        }));
        setActiveCaseId(null);
        setSourceProfileId(null);
        setCaseTitle(`Correlation: ${identifier}`);
        setSelectedNode(null);
        mergeGraphElements(nodes, edges, true);
        pushTrail({ action: "loaded correlation", target: identifier, summary: `${nodes.length} nodes` });
      } catch {
        setErrorMsg("Failed to load correlation");
      } finally {
        setBusyMessage("");
      }
    },
    [mergeGraphElements, pushTrail]
  );

  // Open server-rendered HTML/PDF report (auto-saves case first so report always matches current canvas!)
  const openCaseHtmlReport = async () => {
    let cid = activeCaseId;
    if (!cid || saveState === "dirty") {
      const saved = await saveActiveCase();
      if (!saved) return;
      cid = saved.id;
    }
    try {
      const res = await authFetch(`/api/cases/${encodeURIComponent(cid)}/report?format=html`);
      if (!res.ok) {
        setErrorMsg("Failed to render HTML report");
        return;
      }
      const htmlText = await res.text();
      const blob = new Blob([htmlText], { type: "text/html;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      window.open(url, "_blank", "noopener,noreferrer");
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    } catch {
      setErrorMsg("Failed to open case report");
    }
  };

  // URL Deep-links: ?case=<id> | ?recon=<kind>&target=<id> | ?seed=<val> | ?ioc=<val>
  useEffect(() => {
    const cid = searchParams.get("case");
    const reconKind = searchParams.get("recon");
    const target = searchParams.get("target");
    const seed = searchParams.get("seed") || searchParams.get("ioc");
    const key = cid ? `case::${cid}` : `${reconKind || ""}::${target || ""}::${seed || ""}`;
    if (!key.replace(/:/g, "") || lastDeepLinkRef.current === key) return;
    lastDeepLinkRef.current = key;

    if (cid) {
      loadSavedCase(cid);
    } else if (reconKind && target) {
      loadSavedRecon(reconKind, target);
    } else if (seed) {
      setSeedInput(seed);
      seedTarget(seed, true);
    }
  }, [searchParams, loadSavedCase, loadSavedRecon, seedTarget]);

  // Cytoscape style with vector logos/icons & orthogonal tree connectors
  const isTreeMode = layoutName === "tree-lr" || layoutName === "tree-tb";
  const stylesheet = useMemo(() => buildGraphStylesheet(isDark, isTreeMode), [isDark, isTreeMode]);

  useEffect(() => {
    autoLodRef.current = autoLod;
    const cy = cyRef.current;
    if (cy && !cy.destroyed()) {
      applyZoomLOD(cy, autoLod);
    }
  }, [autoLod, displayElements]);

  const applyFocusNeighborhood = useCallback((nodeId, hops, label) => {
    const cy = cyRef.current;
    if (!cy || cy.destroyed()) return;
    const el = cy.getElementById(nodeId);
    if (!el || !el.length) return;

    let hood = el.closedNeighborhood();
    if (hops >= 2) {
      hood = hood.closedNeighborhood();
    }
    cy.batch(() => {
      cy.elements().removeClass("dimmed highlighted focus-dimmed");
      cy.elements().not(hood).addClass("focus-dimmed");
      hood.addClass("highlighted");
    });
    cy.animate({ fit: { eles: hood, padding: 60 }, duration: 280 });
    setFocusMode({ nodeId, hops, label: label || el.data("rawLabel") || el.data("label") || nodeId });
  }, []);

  const clearFocusNeighborhood = useCallback(() => {
    setFocusMode(null);
    const cy = cyRef.current;
    if (!cy || cy.destroyed()) return;
    cy.batch(() => {
      cy.elements().removeClass("dimmed highlighted focus-dimmed");
    });
    cy.animate({ fit: { eles: cy.elements(":visible"), padding: 48 }, duration: 260 });
  }, []);

  const fitMatchedNodes = useCallback(() => {
    const cy = cyRef.current;
    if (!cy || cy.destroyed()) return;
    const highlighted = cy.nodes(".highlighted:visible");
    if (highlighted.length > 0) {
      cy.animate({ fit: { eles: highlighted.closedNeighborhood(), padding: 65 }, duration: 280 });
    }
  }, []);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy || cy.destroyed()) return;

    const matchesRisk = (n) => {
      if (riskFilter === "all") return true;
      const sev = String(n.data("severity") || "").toLowerCase();
      const score = Number(n.data("threat_score") || 0);
      const eff = n.data("effType");
      if (riskFilter === "high") {
        return sev === "critical" || sev === "high" || score >= 60 || eff === "cve";
      }
      if (riskFilter === "medium") {
        return sev === "critical" || sev === "high" || sev === "medium" || score >= 30 || eff === "cve" || eff === "threat_intel";
      }
      if (riskFilter === "ai") {
        return n.connectedEdges("[?aiInferred]").length > 0 || !!n.data("aiInferred");
      }
      return true;
    };

    let matched = 0;
    cy.batch(() => {
      cy.nodes().forEach((n) => {
        const eff = n.data("effType");
        const hidden =
          hiddenTypes.has(eff) ||
          ((eff === "group" || eff === "more") && hiddenTypes.has(n.data("groupCategory")));
        n.style("display", hidden ? "none" : "element");
      });

      if (focusMode) {
        const el = cy.getElementById(focusMode.nodeId);
        if (el && el.length) {
          let hood = el.closedNeighborhood();
          if (focusMode.hops >= 2) hood = hood.closedNeighborhood();
          cy.elements().removeClass("dimmed highlighted focus-dimmed");
          cy.elements().not(hood).addClass("focus-dimmed");
          hood.addClass("highlighted");
          return;
        }
      }

      cy.elements().removeClass("dimmed highlighted focus-dimmed");
      const needle = nodeSearch.trim().toLowerCase();
      const filtering = Boolean(needle) || riskFilter !== "all";
      if (filtering) {
        const matches = cy.nodes(":visible").filter((n) => {
          if (n.data("isMoreNode")) return false;
          if (!matchesRisk(n)) return false;
          if (!needle) return true;
          const hay = `${n.data("rawLabel") || n.data("label") || ""} ${n.data("fullIoc") || ""} ${n.data("url") || ""} ${n.data("platform") || ""} ${n.data("description") || ""}`.toLowerCase();
          return hay.includes(needle);
        });
        matched = matches.length;
        if (matches.length > 0) {
          cy.elements().addClass("focus-dimmed");
          matches.removeClass("focus-dimmed").addClass("highlighted");
          matches.connectedEdges().removeClass("focus-dimmed").addClass("highlighted");
          matches.neighborhood("node").removeClass("focus-dimmed");
        } else {
          cy.elements().addClass("dimmed");
        }
      }
    });
    setMatchCount(matched);
    applyZoomLOD(cy, autoLodRef.current);
  }, [hiddenTypes, nodeSearch, riskFilter, focusMode, displayElements]);

  const toggleCollapseRef = useRef(toggleSubtreeCollapse);
  useEffect(() => {
    toggleCollapseRef.current = toggleSubtreeCollapse;
  }, [toggleSubtreeCollapse]);

  const expandMoreRef = useRef(expandMorePage);
  useEffect(() => {
    expandMoreRef.current = expandMorePage;
  }, [expandMorePage]);

  const handleCyInit = useCallback((cy) => {
    if (cyRef.current === cy) return;
    cyRef.current = cy;
    let moreTapTimer = null;

    cy.on("tap", "node", (evt) => {
      const node = evt.target;
      if (node.data("isMoreNode")) {
        const gid = node.data("groupId");
        const nextLimit = node.data("nextLimit");
        clearTimeout(moreTapTimer);
        moreTapTimer = setTimeout(() => {
          expandMoreRef.current(gid, nextLimit);
        }, 200);
        return;
      }
      setSelectedNode(node.data());
      setInspectorTab("entity");
      setFocusMode(null);
      cy.elements().removeClass("dimmed highlighted focus-dimmed");
      const hood = node.closedNeighborhood();
      cy.elements().not(hood).addClass("dimmed");
      hood.addClass("highlighted");
    });

    cy.on("dbltap", "node", (evt) => {
      const node = evt.target;
      if (node.data("isMoreNode")) {
        clearTimeout(moreTapTimer);
        expandMoreRef.current(node.data("groupId"), Infinity);
        return;
      }
      if (node.data("hasChildren") || node.data("collapsed")) {
        toggleCollapseRef.current(node.id());
      }
    });

    cy.on("mouseover", "node", (evt) => {
      evt.target.addClass("hovered");
    });

    cy.on("mouseout", "node", (evt) => {
      evt.target.removeClass("hovered");
    });

    cy.on("zoom", () => {
      applyZoomLOD(cy, autoLodRef.current);
    });

    cy.on("tap", (evt) => {
      if (evt.target === cy) {
        setSelectedNode(null);
        setFocusMode(null);
        cy.elements().removeClass("dimmed highlighted focus-dimmed");
      }
    });

    cy.on("dragfree", "node", (evt) => {
      const n = evt.target;
      const p = n.position();
      if (p && Number.isFinite(p.x) && Number.isFinite(p.y)) {
        manualPositionsRef.current.set(n.id(), { x: p.x, y: p.y });
      }
      setSaveState((s) => (s === "saved" ? "dirty" : s));
    });

    if (pendingLayoutRef.current && cy.nodes().length > 0) {
      const req = pendingLayoutRef.current;
      pendingLayoutRef.current = null;
      requestAnimationFrame(() => {
        if (!cy.destroyed() && cy.nodes().length > 0) {
          try {
            cy.resize();
            const reqName = typeof req === "string" ? req : req.name;
            const preserveManual = typeof req === "object" && req.preserveManual;
            const shouldFit = typeof req === "object" ? req.fit !== false : true;
            runGraphLayout(cy, reqName, {
              pinnedPositions: preserveManual ? manualPositionsRef.current : null,
              fit: shouldFit,
            });
            setTimeout(() => {
              if (!cy.destroyed()) applyZoomLOD(cy, autoLodRef.current);
            }, 340);
          } catch {
            // ignore
          }
        }
      });
    }
  }, []);

  const nodeCount = useMemo(() => elements.filter((e) => !e.data?.source).length, [elements]);
  const edgeCount = useMemo(() => elements.filter((e) => !!e.data?.source).length, [elements]);

  const presentTypes = useMemo(() => {
    const counts = {};
    elements.forEach((e) => {
      if (!e.data?.source) {
        const t = e.data.effType || "activity";
        counts[t] = (counts[t] || 0) + 1;
      }
    });
    return counts;
  }, [elements]);

  const selectedNeighbors = useMemo(() => {
    if (!selectedNode) return [];
    const nodeMap = new Map(elements.filter((e) => !e.data?.source).map((e) => [e.data.id, e.data]));
    const out = [];
    elements.forEach((e) => {
      if (!e.data?.source) return;
      if (e.data.source === selectedNode.id && nodeMap.has(e.data.target)) {
        out.push({ rel: e.data.relationship, node: nodeMap.get(e.data.target) });
      } else if (e.data.target === selectedNode.id && nodeMap.has(e.data.source)) {
        out.push({ rel: e.data.relationship, node: nodeMap.get(e.data.source) });
      }
    });
    return out;
  }, [elements, selectedNode]);

  const exportPng = () => {
    const cy = cyRef.current;
    if (!cy) return;
    const png = cy.png({ bg: isDark ? "#0b0c10" : "#ffffff", full: true, scale: 2 });
    const a = document.createElement("a");
    a.href = png;
    a.download = `shadowhorn_graph_${Date.now()}.png`;
    a.click();
  };

  const exportMarkdownDossier = () => {
    const { nodes, edges } = snapshotGraph();
    const byType = {};
    nodes.forEach(({ data: n }) => {
      const k = TYPE_META[n.effType]?.label || n.effType || "Entity";
      if (!byType[k]) byType[k] = [];
      byType[k].push(n);
    });
    const lines = [
      `# ShadowHorn Case Dossier: ${caseTitle}`,
      ``,
      `- **Status:** ${caseStatus} | **Severity:** ${caseSeverity}`,
      `- **Entities:** ${nodes.length} nodes, ${edges.length} relationships`,
      `- **Exported:** ${new Date().toISOString()}`,
      ``,
    ];
    if (caseNotes.trim()) {
      lines.push(`## Analyst Notes`, ``, caseNotes.trim(), ``);
    }
    if (trail.length > 0) {
      lines.push(`## Investigation Trail`, ``);
      [...trail].reverse().forEach((t) => {
        lines.push(`- \`${t.time}\` — **${t.action}** on \`${t.target}\`: ${t.summary}`);
      });
      lines.push(``);
    }
    lines.push(`## Discovered Entities`, ``);
    Object.entries(byType).forEach(([group, list]) => {
      lines.push(`### ${group} (${list.length})`, ``);
      list.forEach((n) => {
        const extra = [n.url, n.description, n.severity ? `severity: ${n.severity}` : ""].filter(Boolean).join(" — ");
        lines.push(`- \`${n.fullIoc || n.label}\`${extra ? ` — ${extra}` : ""}`);
      });
      lines.push(``);
    });
    const blob = new Blob([lines.join("\n")], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `shadowhorn_case_${activeCaseId || Date.now()}.md`;
    a.click();
    URL.revokeObjectURL(url);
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
    ? "bg-[#111217] border-[#262934] text-zinc-300 hover:bg-[#1b1e27]"
    : "bg-white border-zinc-200 text-zinc-700 hover:bg-zinc-50";

  const pivotActions = useMemo(() => getNodePivotActions(selectedNode), [selectedNode]);

  // Run AI Graph Analyst (Gemini / Claude / GPT / DeepSeek)
  const runAiGraphAnalysis = async () => {
    const { nodes, edges } = snapshotGraph();
    if (nodes.length === 0) return;
    setAiAnalyzing(true);
    setErrorMsg("");
    setInspectorTab("ai");
    try {
      const res = await authFetch("/api/graph/ai-analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          nodes,
          edges,
          case_title: caseTitle,
          notes: caseNotes,
          model: selectedAiModel,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data.error || "AI graph analysis failed");
      } else {
        setAiAnalysis(data.analysis);
        pushTrail({
          action: `AI analysis (${data.analysis.model_used})`,
          target: `${nodes.length} nodes`,
          summary: `${data.analysis.threat_level} · ${data.analysis.inferred_connections?.length || 0} inferred links`,
        });
      }
    } catch {
      setErrorMsg("Unable to reach backend AI analyst");
    } finally {
      setAiAnalyzing(false);
    }
  };

  // Apply AI-inferred connections onto the live Cytoscape canvas as dashed violet edges
  const applyAiInferredLinks = () => {
    if (!aiAnalysis?.inferred_connections?.length) return;
    const newEdges = aiAnalysis.inferred_connections.map((c, idx) => ({
      id: `ai-edge-${c.source_id}-${c.target_id}-${idx}`,
      source: c.source_id,
      target: c.target_id,
      relationship: c.relationship,
      aiInferred: true,
    }));
    const merged = mergeGraphElements([], newEdges, false);
    const step = pushTrail({
      action: "applied AI links",
      target: `${newEdges.length} inferred edges`,
      summary: aiAnalysis.model_used || "AI",
    });
    if (activeCaseId) {
      setTimeout(() => {
        saveActiveCase({ elements: merged, trail: [step, ...trail].slice(0, 60) });
      }, 300);
    }
  };

  // Highlight an AI-detected attack path on the Cytoscape canvas
  const highlightNodeIds = (ids) => {
    const cy = cyRef.current;
    if (!cy || !ids?.length) return;
    const idSet = new Set(ids);
    const matched = cy.nodes().filter((n) => idSet.has(n.id()));
    if (matched.length === 0) return;
    cy.elements().removeClass("dimmed highlighted");
    cy.elements().addClass("dimmed");
    matched.removeClass("dimmed").addClass("highlighted");
    matched.edgesWith(matched).removeClass("dimmed").addClass("highlighted");
    cy.animate({ fit: { eles: matched, padding: 65 }, duration: 300 });
  };

  // Manually add a custom entity node (optionally linked to the selected node or root)
  const handleAddCustomNode = (e) => {
    e.preventDefault();
    const val = customNodeVal.trim();
    if (!val) return;
    const nid = `manual-${customNodeType}-${Date.now().toString(36)}`;
    const isIoc = ["domain", "ip", "cve"].includes(customNodeType);
    const newNode = {
      id: nid,
      label: customNodeType === "username" ? `@${val.replace(/^@/, "")}` : val,
      type: isIoc ? "threat_intel" : customNodeType,
      ...(isIoc ? { ioc_type: customNodeType } : {}),
      fullIoc: val.replace(/^@/, ""),
      description: `Analyst-added ${customNodeType}`,
    };
    // Resolve synthetic group/more nodes back to their real parent entity ID so we never persist dangling edges
    const resolveRealAnchor = (sel) => {
      if (!sel?.id) return null;
      let rawId = sel.id;
      if (rawId.startsWith("more::")) rawId = rawId.slice("more::".length);
      if (rawId.startsWith("grp::")) {
        const parts = rawId.split("::");
        if (parts.length >= 3) {
          const parentId = parts.slice(1, -1).join("::");
          if (elementsRef.current.some((el) => !el.data?.source && el.data?.id === parentId)) {
            return parentId;
          }
        }
        return null;
      }
      return rawId;
    };
    const anchor =
      resolveRealAnchor(selectedNode) ||
      elementsRef.current.find((el) => !el.data?.source && el.data?.isRoot)?.data?.id ||
      elementsRef.current.find((el) => !el.data?.source)?.data?.id;
    const newEdges = anchor
      ? [{ id: `manual-edge-${anchor}-${nid}`, source: anchor, target: nid, relationship: customEdgeRel.trim() || "linked to" }]
      : [];
    const merged = mergeGraphElements([newNode], newEdges, false);
    const step = pushTrail({ action: "added manual node", target: val, summary: customNodeType });
    setCustomNodeVal("");
    setShowAddNode(false);
    setSelectedNode({ ...newNode, effType: getEffectiveType(newNode) });
    if (activeCaseId) {
      setTimeout(() => {
        saveActiveCase({ elements: merged, trail: [step, ...trail].slice(0, 60) });
      }, 300);
    }
  };

  return (
    <div className="flex h-screen overflow-hidden app-shell">
      <Sidebar />

      <div className="flex-1 flex flex-col px-6 py-4 overflow-hidden min-h-0">
        <Topbar />

        {/* Persistent Case Metadata Bar */}
        <div className={`app-surface rounded-lg px-3.5 py-2 mb-3 flex flex-wrap items-center justify-between gap-2.5 shrink-0`}>
          <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[240px]">
            <input
              type="text"
              value={caseTitle}
              onChange={(e) => {
                setCaseTitle(e.target.value);
                setSaveState("dirty");
              }}
              placeholder="Case title..."
              className={`h-7 px-2 rounded border border-transparent hover:border-zinc-700/60 focus:border-zinc-500 bg-transparent text-[13px] font-semibold min-w-[200px] flex-1 max-w-sm focus:outline-none`}
            />

            <select
              value={caseStatus}
              onChange={(e) => {
                setCaseStatus(e.target.value);
                setSaveState("dirty");
              }}
              className={`h-7 px-2 rounded-md border text-[11px] font-medium focus:outline-none cursor-pointer ${inputCls}`}
            >
              <option value="open">Status: Open</option>
              <option value="in_progress">Status: In Progress</option>
              <option value="closed">Status: Closed</option>
            </select>

            <select
              value={caseSeverity}
              onChange={(e) => {
                setCaseSeverity(e.target.value);
                setSaveState("dirty");
              }}
              className={`h-7 px-2 rounded-md border text-[11px] font-medium focus:outline-none cursor-pointer ${inputCls}`}
            >
              <option value="info">Severity: Info</option>
              <option value="low">Severity: Low</option>
              <option value="medium">Severity: Medium</option>
              <option value="high">Severity: High</option>
              <option value="critical">Severity: Critical</option>
            </select>

            {activeCaseId && (
              <span className={`text-[11px] font-mono hidden xl:inline ${mutedCls}`}>{activeCaseId}</span>
            )}
            {sourceProfileId && (
              <button
                onClick={() => navigate(`/profiler?id=${encodeURIComponent(sourceProfileId)}`)}
                className={`h-7 px-2 rounded-md border text-[11px] font-medium cursor-pointer ${secondaryBtnCls}`}
                title="Jump back to the linked Unified Target Profile"
              >
                &larr; Source Profile
              </button>
            )}
          </div>

          <div className="flex items-center gap-2">
            {saveState !== "idle" && (
              <span className={`text-[11px] flex items-center gap-1.5 ${mutedCls}`}>
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    saveState === "saved"
                      ? "bg-emerald-500"
                      : saveState === "saving"
                      ? "bg-blue-400"
                      : "bg-amber-400"
                  }`}
                />
                {saveState === "saved" ? "Saved" : saveState === "saving" ? "Saving..." : "Unsaved"}
              </span>
            )}

            <button
              onClick={() => saveActiveCase()}
              disabled={nodeCount === 0 || saveState === "saving"}
              className={`h-7 px-3 rounded-md text-[12px] font-medium cursor-pointer transition ${primaryBtnCls}`}
            >
              {activeCaseId ? "Save Case" : "Save as Case"}
            </button>

            <button
              onClick={openCaseHtmlReport}
              disabled={nodeCount === 0}
              className={`h-7 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer disabled:opacity-40 ${secondaryBtnCls}`}
              title="Open print-ready HTML / PDF intelligence case report"
            >
              PDF / HTML Report
            </button>

            <button
              onClick={exportMarkdownDossier}
              disabled={nodeCount === 0}
              className={`h-7 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer disabled:opacity-40 ${secondaryBtnCls}`}
            >
              .md
            </button>

            <button
              onClick={exportPng}
              disabled={nodeCount === 0}
              className={`h-7 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer disabled:opacity-40 ${secondaryBtnCls}`}
            >
              PNG
            </button>

            {activeCaseId && (
              <button
                onClick={handleDeleteCase}
                className="h-7 px-2 rounded-md border border-red-500/25 text-red-400 hover:bg-red-500/10 text-[12px] cursor-pointer"
                title="Delete saved case"
              >
                Delete
              </button>
            )}
          </div>
        </div>

        {/* Seed & Source Toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-2.5 mb-3 shrink-0">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (seedInput.trim()) seedTarget(seedInput.trim(), elements.length === 0);
            }}
            className="flex items-center gap-2 flex-1 min-w-[260px] max-w-lg"
          >
            <input
              type="text"
              value={seedInput}
              onChange={(e) => setSeedInput(e.target.value)}
              placeholder="Seed target: @handle, email, domain, IP, or CVE..."
              className={`flex-1 h-8 px-3 rounded-md border text-[12px] font-mono focus:outline-none ${inputCls}`}
            />
            <button
              type="submit"
              disabled={!seedInput.trim() || !!busyMessage}
              className={`h-8 px-3.5 rounded-md text-[12px] font-medium cursor-pointer transition shrink-0 ${primaryBtnCls}`}
            >
              {elements.length > 0 ? "Add & Pivot" : "Investigate"}
            </button>
          </form>

          <div className="flex flex-wrap items-center gap-2">
            <select
              value=""
              onChange={(e) => {
                const val = e.target.value;
                if (!val) return;
                const [srcType, a, b] = val.split("::");
                if (srcType === "case") loadSavedCase(a);
                else if (srcType === "recon") loadSavedRecon(a, b);
                else if (srcType === "cti") loadCtiInvestigation(a, b);
                else if (srcType === "corr") loadCorrelation(a);
              }}
              className={`h-8 px-2.5 rounded-md border text-[12px] max-w-[240px] focus:outline-none cursor-pointer ${inputCls}`}
            >
              <option value="">Open saved case or recon...</option>
              {savedCases.length > 0 && (
                <optgroup label="Saved Cases">
                  {savedCases.map((c) => (
                    <option key={`case-${c.id}`} value={`case::${c.id}::`}>
                      [Case] {c.title} ({c.node_count} nodes)
                    </option>
                  ))}
                </optgroup>
              )}
              {recentRecon.length > 0 && (
                <optgroup label="Saved Recon Runs">
                  {recentRecon.map((r) => (
                    <option key={`recon-${r.kind}-${r.identifier}`} value={`recon::${r.kind}::${r.identifier}`}>
                      [{r.kind}] {r.target} ({r.summary})
                    </option>
                  ))}
                </optgroup>
              )}
              {ctiInvestigations.length > 0 && (
                <optgroup label="Threat Intel Investigations">
                  {ctiInvestigations.map((inv) => (
                    <option key={`cti-${inv.id}`} value={`cti::${inv.id}::${inv.name}`}>
                      [CTI] {inv.name}
                    </option>
                  ))}
                </optgroup>
              )}
              {correlations.length > 0 && (
                <optgroup label="Correlations">
                  {correlations.map((item) => {
                    const ident = typeof item === "string" ? item : item.identifier;
                    const plats = Array.isArray(item?.platforms) && item.platforms.length ? ` (${item.platforms.length} sources)` : "";
                    return (
                      <option key={`corr-${ident}`} value={`corr::${ident}::`}>
                        [Correlation] {ident}{plats}
                      </option>
                    );
                  })}
                </optgroup>
              )}
            </select>

            <select
              value={layoutName}
              onChange={(e) => {
                setLayoutName(e.target.value);
                runLayout(e.target.value);
              }}
              className={`h-8 px-2 rounded-md border text-[12px] focus:outline-none cursor-pointer ${inputCls}`}
            >
              <option value="tree-lr">Tree: Left &rarr; Right</option>
              <option value="tree-tb">Tree: Top &rarr; Down</option>
              <option value="concentric">Radial Tree</option>
              <option value="cose">Force Cluster</option>
              <option value="grid">Grid</option>
            </select>

            <button
              onClick={() => {
                setGroupedTree((g) => !g);
                setCollapsedIds(new Set());
                setExpandedPages({});
                runLayout(layoutName);
              }}
              className={`h-8 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer ${
                groupedTree
                  ? isDark
                    ? "bg-white/[0.08] border-zinc-500 text-zinc-100"
                    : "bg-zinc-900 border-zinc-900 text-white"
                  : secondaryBtnCls
              }`}
              title="Group large leaf fans (accounts, subdomains, ports, CVEs) into clean collapsible sub-tree branches"
            >
              Sub-Trees: {groupedTree ? "On" : "Off"}
            </button>

            <button
              onClick={() => setAutoLod((v) => !v)}
              className={`h-8 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer ${
                autoLod
                  ? isDark
                    ? "bg-white/[0.08] border-zinc-500 text-zinc-100"
                    : "bg-zinc-900 border-zinc-900 text-white"
                  : secondaryBtnCls
              }`}
              title="Zoom-adaptive label visibility (fades secondary labels when zoomed out, reveals on zoom-in or hover)"
            >
              LOD: {autoLod ? "Auto" : "All"}
            </button>

            {collapsedIds.size > 0 && (
              <button
                onClick={() => {
                  setCollapsedIds(new Set());
                  runLayout(layoutName);
                }}
                className={`h-8 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}
              >
                Expand All ({collapsedIds.size})
              </button>
            )}

            <button
              onClick={() => setShowAddNode((v) => !v)}
              className={`h-8 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}
              title="Manually add an entity node to the graph"
            >
              + Node
            </button>

            <button
              onClick={runAiGraphAnalysis}
              disabled={nodeCount === 0 || aiAnalyzing}
              className={`h-8 px-3 rounded-md text-[12px] font-medium cursor-pointer transition disabled:opacity-40 ${
                isDark
                  ? "bg-violet-500/20 border border-violet-500/40 text-violet-300 hover:bg-violet-500/30"
                  : "bg-violet-600 text-white hover:bg-violet-500"
              }`}
              title="Analyze graph entities, infer hidden links, and suggest pivots using Gemini / Claude / GPT"
            >
              {aiAnalyzing ? "Analyzing..." : "AI Analyze"}
            </button>

            <button
              onClick={() => navigate("/settings")}
              className={`h-8 px-2.5 rounded-md border text-[11px] font-mono cursor-pointer ${secondaryBtnCls}`}
              title="Configure API keys for deeper graph enrichment & AI models"
            >
              {aiCatalog.configured ? `AI Ready · ${activeKeyCount} key(s)` : `Keyless · ${activeKeyCount} key(s)`}
            </button>

            <button
              onClick={() => cyRef.current?.fit(undefined, 40)}
              disabled={nodeCount === 0}
              className={`h-8 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer disabled:opacity-40 ${secondaryBtnCls}`}
            >
              Fit
            </button>

            {nodeCount > 0 && (
              <button
                onClick={() => {
                  elementsRef.current = [];
                  manualPositionsRef.current.clear();
                  setElements([]);
                  setSelectedNode(null);
                  setFocusMode(null);
                  setExpandedPages({});
                  setCollapsedIds(new Set());
                  setRiskFilter("all");
                  setNodeSearch("");
                  setTrail([]);
                  setActiveCaseId(null);
                  setSourceProfileId(null);
                  setCaseTitle("Untitled Investigation");
                  setCaseNotes("");
                  setCaseDescription("");
                  setCaseTagsText("");
                  setSaveState("idle");
                  setErrorMsg("");
                  setSearchParams({}, { replace: true });
                }}
                className={`h-8 px-2.5 rounded-md border text-[12px] font-medium cursor-pointer ${secondaryBtnCls}`}
              >
                New Blank
              </button>
            )}
          </div>
        </div>

        {/* Manual Node Quick Adder */}
        {showAddNode && (
          <form onSubmit={handleAddCustomNode} className="app-surface rounded-lg p-3 mb-3 flex flex-wrap items-center gap-2 shrink-0">
            <select
              value={customNodeType}
              onChange={(e) => setCustomNodeType(e.target.value)}
              className={`h-8 px-2 rounded-md border text-[12px] focus:outline-none ${inputCls}`}
            >
              <option value="domain">Domain</option>
              <option value="ip">IP Address</option>
              <option value="email">Email</option>
              <option value="username">Username</option>
              <option value="cve">CVE</option>
              <option value="connection">Organization</option>
              <option value="location">Location</option>
              <option value="activity">Service / Artifact</option>
            </select>
            <input
              type="text"
              value={customNodeVal}
              onChange={(e) => setCustomNodeVal(e.target.value)}
              placeholder="Entity value (e.g. corp.io, 8.8.8.8, alice@corp.io)..."
              className={`flex-1 min-w-[200px] h-8 px-2.5 rounded-md border text-[12px] font-mono focus:outline-none ${inputCls}`}
              autoFocus
            />
            <input
              type="text"
              value={customEdgeRel}
              onChange={(e) => setCustomEdgeRel(e.target.value)}
              placeholder="Link label (e.g. owns, resolves to)"
              className={`w-44 h-8 px-2.5 rounded-md border text-[12px] focus:outline-none ${inputCls}`}
            />
            <button type="submit" disabled={!customNodeVal.trim()} className={`h-8 px-3 rounded-md text-[12px] font-medium cursor-pointer ${primaryBtnCls}`}>
              Add to Graph
            </button>
            <button type="button" onClick={() => setShowAddNode(false)} className={`h-8 px-2.5 rounded-md border text-[12px] cursor-pointer ${secondaryBtnCls}`}>
              Cancel
            </button>
          </form>
        )}

        {/* Status / Progress strip */}
        {busyMessage && (
          <div className="app-surface rounded-md overflow-hidden mb-3 shrink-0">
            <div className="h-[2px] progress-indeterminate" />
            <div className="px-3 py-1.5 text-[12px] flex items-center justify-between">
              <span>{busyMessage}</span>
              <span className={`font-mono text-[11px] ${mutedCls}`}>Live transform</span>
            </div>
          </div>
        )}

        {errorMsg && (
          <div className="mb-3 px-3.5 py-2 rounded-md border border-red-500/30 bg-red-500/10 text-red-400 text-[12px] flex items-center justify-between shrink-0">
            <span>{errorMsg}</span>
            <button onClick={() => setErrorMsg("")} className="cursor-pointer ml-3 hover:underline">
              Dismiss
            </button>
          </div>
        )}

        {/* Main Workspace Split */}
        <div className="flex-1 flex gap-4 min-h-0 overflow-hidden">
          {/* Graph Canvas */}
          <div
            className={`flex-1 relative rounded-lg border overflow-hidden min-w-0 ${borderCls} ${
              isDark ? "bg-[#0b0c10]" : "bg-[#f8f8fa]"
            }`}
          >
            {nodeCount > 0 && (
              <div className="absolute top-3 left-3 right-3 z-10 flex flex-wrap items-center justify-between gap-2 pointer-events-none">
                <div className="flex flex-wrap items-center gap-1.5 pointer-events-auto">
                  <input
                    type="text"
                    value={nodeSearch}
                    onChange={(e) => setNodeSearch(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") fitMatchedNodes();
                    }}
                    placeholder="Find node... (Enter to fit)"
                    className={`h-7 px-2.5 rounded-md border text-[12px] w-44 focus:outline-none ${inputCls}`}
                  />
                  <select
                    value={riskFilter}
                    onChange={(e) => setRiskFilter(e.target.value)}
                    className={`h-7 px-2 rounded-md border text-[11px] focus:outline-none cursor-pointer ${inputCls}`}
                    title="Filter nodes by severity / risk signal"
                  >
                    <option value="all">All Risk</option>
                    <option value="high">Critical / High</option>
                    <option value="medium">Medium+</option>
                    <option value="ai">AI Inferred</option>
                  </select>
                  {(nodeSearch.trim() || riskFilter !== "all") && matchCount > 0 && (
                    <button
                      onClick={fitMatchedNodes}
                      className={`h-7 px-2 rounded-md border text-[11px] font-medium cursor-pointer ${
                        isDark
                          ? "bg-blue-500/20 border-blue-500/40 text-blue-300 hover:bg-blue-500/30"
                          : "bg-blue-50 border-blue-300 text-blue-700 hover:bg-blue-100"
                      }`}
                    >
                      Fit matches ({matchCount})
                    </button>
                  )}
                  {focusMode && (
                    <button
                      onClick={clearFocusNeighborhood}
                      className={`h-7 px-2.5 rounded-md border text-[11px] font-medium cursor-pointer flex items-center gap-1.5 ${
                        isDark
                          ? "bg-violet-500/20 border-violet-500/40 text-violet-200 hover:bg-violet-500/30"
                          : "bg-violet-50 border-violet-300 text-violet-800 hover:bg-violet-100"
                      }`}
                    >
                      <span>Focus {focusMode.hops}-hop: {focusMode.label}</span>
                      <span className="opacity-70">&times;</span>
                    </button>
                  )}
                  <span
                    className={`px-2 py-1 rounded-md border text-[11px] font-mono tabular-nums ${
                      isDark ? "bg-[#111217]/95 border-[#20222b] text-zinc-400" : "bg-white/95 border-zinc-200 text-zinc-600"
                    }`}
                  >
                    {nodeCount} nodes · {edgeCount} links
                  </span>
                </div>

                <div className="flex flex-wrap gap-1 pointer-events-auto">
                  {Object.entries(presentTypes).map(([t, count]) => {
                    const meta = TYPE_META[t] || TYPE_META.activity;
                    const hidden = hiddenTypes.has(t);
                    return (
                      <button
                        key={t}
                        onClick={() =>
                          setHiddenTypes((prev) => {
                            const next = new Set(prev);
                            if (next.has(t)) next.delete(t);
                            else next.add(t);
                            return next;
                          })
                        }
                        className={`flex items-center gap-1.5 px-2 py-0.5 rounded-md border text-[11px] cursor-pointer transition ${
                          hidden ? "opacity-40 line-through" : ""
                        } ${isDark ? "bg-[#111217]/95 border-[#20222b] text-zinc-300" : "bg-white/95 border-zinc-200 text-zinc-700"}`}
                      >
                        <span
                          className="w-2 h-2 rounded-full"
                          style={{ backgroundColor: isDark ? meta.color : meta.lightColor }}
                        />
                        <span>{meta.label}</span>
                        <span className="font-mono text-[10px] opacity-60">{count}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            {nodeCount === 0 && !busyMessage ? (
              <div className="absolute inset-0 flex items-center justify-center p-6 overflow-auto">
                <div className="max-w-xl w-full space-y-5">
                  <div className="text-center space-y-1.5">
                    <h2 className="text-base font-semibold">Investigation Graph</h2>
                    <p className={`text-[13px] leading-relaxed ${mutedCls}`}>
                      Seed any username, email, domain, IP, or CVE to expand connected entities live — then save your graph, notes, and trail as a persistent Case.
                    </p>
                  </div>

                  {savedCases.length > 0 && (
                    <div className="space-y-2">
                      <div className={`text-[11px] font-medium ${mutedCls}`}>Resume a Saved Case</div>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                        {savedCases.slice(0, 4).map((c) => (
                          <button
                            key={c.id}
                            onClick={() => loadSavedCase(c.id)}
                            className={`p-3 rounded-lg border text-left transition cursor-pointer ${
                              isDark
                                ? "bg-[#111217] border-[#20222b] hover:border-[#2e313d]"
                                : "bg-white border-zinc-200 hover:border-zinc-300"
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="text-[13px] font-medium truncate">{c.title}</span>
                              <span className={`text-[10px] font-mono uppercase ${mutedCls}`}>{c.severity}</span>
                            </div>
                            <div className={`text-[11px] font-mono mt-1 ${mutedCls}`}>
                              {c.node_count} nodes · {c.edge_count} links · {c.status}
                            </div>
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  <div className="space-y-2">
                    <div className={`text-[11px] font-medium ${mutedCls}`}>Start a Live Investigation</div>
                    <div className="grid grid-cols-2 gap-2 text-left">
                      {[
                        { label: "@torvalds", desc: "Username → 450+ sites & email", val: "torvalds" },
                        { label: "scanme.nmap.org", desc: "Domain → IPs, ports, CVEs, TLS", val: "scanme.nmap.org" },
                        { label: "torvalds@linux-foundation.org", desc: "Email → DNS, PGP, breaches", val: "torvalds@linux-foundation.org" },
                        { label: "CVE-2021-44228", desc: "CVE → CISA KEV & FIRST EPSS", val: "CVE-2021-44228" },
                      ].map((sample) => (
                        <button
                          key={sample.val}
                          onClick={() => {
                            setSeedInput(sample.val);
                            seedTarget(sample.val, true);
                          }}
                          className={`p-3 rounded-lg border text-left transition cursor-pointer ${
                            isDark
                              ? "bg-[#111217] border-[#20222b] hover:border-[#2e313d]"
                              : "bg-white border-zinc-200 hover:border-zinc-300"
                          }`}
                        >
                          <div className="font-mono text-[12px] font-medium truncate">{sample.label}</div>
                          <div className={`text-[11px] mt-0.5 ${mutedCls}`}>{sample.desc}</div>
                        </button>
                      ))}
                    </div>
                  </div>
                </div>
              </div>
            ) : (
              <CytoscapeComponent
                elements={displayElements}
                stylesheet={stylesheet}
                style={{ width: "100%", height: "100%" }}
                cy={handleCyInit}
                wheelSensitivity={0.25}
              />
            )}
          </div>

          {/* Right Inspector: Entity | Notes | Trail */}
          <aside className="w-[340px] shrink-0 app-surface rounded-lg flex flex-col overflow-hidden">
            {/* Inspector Tabs */}
            <div className={`px-3 pt-2 border-b flex items-center gap-3.5 ${borderCls}`}>
              {[
                { id: "entity", label: "Entity" },
                { id: "ai", label: "AI Analyst" },
                { id: "notes", label: "Notes" },
                { id: "trail", label: `Trail (${trail.length})` },
              ].map((t) => (
                <button
                  key={t.id}
                  onClick={() => setInspectorTab(t.id)}
                  className={`pb-2 text-[12px] font-medium border-b-2 transition cursor-pointer ${
                    inspectorTab === t.id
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

            {/* TAB: ENTITY */}
            {inspectorTab === "entity" && (
              <div className="flex-1 overflow-y-auto p-4 space-y-5 text-[12px]">
                {selectedNode ? (
                  <>
                    <div className="flex items-start gap-2.5">
                      <div
                        className="w-9 h-9 rounded-lg border flex items-center justify-center shrink-0"
                        style={{
                          borderColor:
                            (isDark
                              ? TYPE_META[selectedNode.effType]?.color
                              : TYPE_META[selectedNode.effType]?.lightColor) || "#52525b",
                          backgroundColor:
                            (isDark
                              ? TYPE_META[selectedNode.effType]?.bgDark
                              : TYPE_META[selectedNode.effType]?.bgLight) || "transparent",
                        }}
                      >
                        <img
                          src={selectedNode.iconUri || getNodeIconUri(selectedNode, isDark)}
                          alt=""
                          className="w-5 h-5 object-contain"
                        />
                      </div>
                      <div className="min-w-0 flex-1">
                        <span className={`text-[11px] font-medium ${mutedCls}`}>
                          {TYPE_META[selectedNode.effType]?.label || "Entity"}
                        </span>
                        <h3 className="font-mono text-[13px] font-semibold break-all">
                          {selectedNode.fullIoc || selectedNode.rawLabel || selectedNode.label}
                        </h3>
                      </div>
                    </div>

                    {/* Focus Neighborhood / Isolate Mode */}
                    <div className="grid grid-cols-3 gap-1.5">
                      <button
                        onClick={() =>
                          applyFocusNeighborhood(
                            selectedNode.id,
                            1,
                            selectedNode.rawLabel || selectedNode.label
                          )
                        }
                        className={`h-7 rounded-md border text-[11px] font-medium cursor-pointer transition ${
                          focusMode?.nodeId === selectedNode.id && focusMode?.hops === 1
                            ? isDark
                              ? "bg-blue-500/20 border-blue-500/50 text-blue-200"
                              : "bg-blue-600 border-blue-600 text-white"
                            : secondaryBtnCls
                        }`}
                        title="Isolate 1-hop immediate neighbors and dim the rest"
                      >
                        1-Hop Focus
                      </button>
                      <button
                        onClick={() =>
                          applyFocusNeighborhood(
                            selectedNode.id,
                            2,
                            selectedNode.rawLabel || selectedNode.label
                          )
                        }
                        className={`h-7 rounded-md border text-[11px] font-medium cursor-pointer transition ${
                          focusMode?.nodeId === selectedNode.id && focusMode?.hops === 2
                            ? isDark
                              ? "bg-blue-500/20 border-blue-500/50 text-blue-200"
                              : "bg-blue-600 border-blue-600 text-white"
                            : secondaryBtnCls
                        }`}
                        title="Isolate 2-hop extended neighborhood and dim the rest"
                      >
                        2-Hop Focus
                      </button>
                      <button
                        onClick={clearFocusNeighborhood}
                        disabled={!focusMode}
                        className={`h-7 rounded-md border text-[11px] font-medium cursor-pointer transition disabled:opacity-35 ${secondaryBtnCls}`}
                        title="Reset focus back to full graph view"
                      >
                        Full View
                      </button>
                    </div>

                    {(selectedNode.hasChildren || selectedNode.collapsed) && (
                      <button
                        onClick={() => toggleSubtreeCollapse(selectedNode.id)}
                        className={`w-full h-8 rounded-md border text-[12px] font-medium cursor-pointer transition ${secondaryBtnCls}`}
                      >
                        {selectedNode.collapsed
                          ? "Expand Sub-Tree Branch"
                          : `Collapse Sub-Tree (${selectedNode.childCount || 0} children)`}
                      </button>
                    )}

                    {pivotActions.length > 0 && (
                      <div className="space-y-2">
                        <div className={`text-[11px] font-medium ${mutedCls}`}>Live Graph Pivots</div>
                        <div className="space-y-1.5">
                          {pivotActions.map((act) => (
                            <button
                              key={act.id}
                              disabled={!!busyMessage}
                              onClick={() => executePivot(act.transform, act.value, selectedNode.id)}
                              className={`w-full px-3 py-2 rounded-md border text-left transition cursor-pointer disabled:opacity-40 flex items-center justify-between gap-2 ${
                                isDark
                                  ? "bg-[#16181f] border-[#262934] hover:border-zinc-500 text-zinc-100"
                                  : "bg-zinc-50 border-zinc-200 hover:border-zinc-400 text-zinc-900"
                              }`}
                            >
                              <div className="min-w-0">
                                <div className="font-medium text-[12px]">{act.label}</div>
                                <div className={`text-[11px] ${mutedCls}`}>{act.detail}</div>
                              </div>
                              <span className={mutedCls}>&rarr;</span>
                            </button>
                          ))}
                        </div>
                      </div>
                    )}

                    <div className="flex flex-wrap gap-1.5">
                      {selectedNode.url && (
                        <a
                          href={selectedNode.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className={`px-2.5 py-1 rounded-md border text-[11px] font-medium ${secondaryBtnCls}`}
                        >
                          Open URL &nearr;
                        </a>
                      )}
                      {(selectedNode.ioc_type === "cve" || selectedNode.ioc_type === "ip" || selectedNode.ioc_type === "hash") && (
                        <button
                          onClick={() => navigate(`/intelligence?ioc=${encodeURIComponent(selectedNode.fullIoc || selectedNode.label)}`)}
                          className={`px-2.5 py-1 rounded-md border text-[11px] font-medium cursor-pointer ${secondaryBtnCls}`}
                        >
                          Threat Intel &rarr;
                        </button>
                      )}
                      <button
                        onClick={() => navigator.clipboard?.writeText(selectedNode.fullIoc || selectedNode.label || "")}
                        className={`px-2.5 py-1 rounded-md border text-[11px] font-medium cursor-pointer ${secondaryBtnCls}`}
                      >
                        Copy Value
                      </button>
                    </div>

                    <div className={`pt-3 border-t space-y-2 ${borderCls}`}>
                      <div className={`text-[11px] font-medium ${mutedCls}`}>Properties</div>
                      {selectedNode.platform && (
                        <div className="flex justify-between gap-2">
                          <span className={mutedCls}>Platform</span>
                          <span className="font-mono">{selectedNode.platform}</span>
                        </div>
                      )}
                      {selectedNode.severity && (
                        <div className="flex justify-between gap-2">
                          <span className={mutedCls}>Severity</span>
                          <span className="font-mono uppercase text-red-400">{selectedNode.severity}</span>
                        </div>
                      )}
                      {selectedNode.threat_score != null && (
                        <div className="flex justify-between gap-2">
                          <span className={mutedCls}>Threat Score</span>
                          <span className="font-mono">{selectedNode.threat_score}/100</span>
                        </div>
                      )}
                      {selectedNode.location && (
                        <div className="flex justify-between gap-2">
                          <span className={mutedCls}>Location</span>
                          <span>{selectedNode.location}</span>
                        </div>
                      )}
                      {selectedNode.description && (
                        <div>
                          <div className={`${mutedCls} mb-0.5`}>Details</div>
                          <p className="leading-relaxed">{selectedNode.description}</p>
                        </div>
                      )}
                      {selectedNode.bio && (
                        <div>
                          <div className={`${mutedCls} mb-0.5`}>Bio</div>
                          <p className="leading-relaxed">{selectedNode.bio}</p>
                        </div>
                      )}
                    </div>

                    {selectedNeighbors.length > 0 && (
                      <div className={`pt-3 border-t space-y-1.5 ${borderCls}`}>
                        <div className={`text-[11px] font-medium ${mutedCls}`}>
                          Connected Entities ({selectedNeighbors.length})
                        </div>
                        <div className="space-y-1 max-h-44 overflow-y-auto">
                          {selectedNeighbors.slice(0, 25).map(({ rel, node }, idx) => (
                            <button
                              key={`${node.id}-${idx}`}
                              onClick={() => {
                                setSelectedNode(node);
                                const cy = cyRef.current;
                                if (cy) {
                                  const el = cy.getElementById(node.id);
                                  if (el && el.length) {
                                    cy.animate({ center: { eles: el }, duration: 250 });
                                    cy.elements().removeClass("dimmed highlighted");
                                    const hood = el.closedNeighborhood();
                                    cy.elements().not(hood).addClass("dimmed");
                                    hood.addClass("highlighted");
                                  }
                                }
                              }}
                              className={`w-full px-2 py-1.5 rounded text-left flex items-center justify-between gap-2 cursor-pointer transition ${
                                isDark ? "hover:bg-white/[0.04]" : "hover:bg-zinc-100"
                              }`}
                            >
                              <span className="font-mono text-[11px] truncate">{node.label}</span>
                              <span className={`text-[10px] shrink-0 ${mutedCls}`}>{rel}</span>
                            </button>
                          ))}
                        </div>
                      </div>
                    )}
                  </>
                ) : (
                  <div className={`space-y-2 ${mutedCls}`}>
                    <p className="leading-relaxed">
                      Click any node on the canvas to inspect its metadata and launch live pivots.
                    </p>
                    <p className="leading-relaxed">
                      Click <strong className={isDark ? "text-zinc-200" : "text-zinc-800"}>Save as Case</strong> to persist your graph layout, pivot trail, and analyst notes to MongoDB so you can resume anytime or generate a print-ready PDF/HTML Case Report.
                    </p>
                  </div>
                )}
              </div>
            )}

            {/* TAB: AI ANALYST */}
            {inspectorTab === "ai" && (
              <div className="flex-1 overflow-y-auto p-4 space-y-4 text-[12px]">
                <div className="space-y-2">
                  <label className={`block text-[11px] font-medium ${mutedCls}`}>AI Model (Gemini · Claude · GPT · DeepSeek)</label>
                  <select
                    value={selectedAiModel}
                    onChange={(e) => setSelectedAiModel(e.target.value)}
                    className={`w-full h-8 px-2 rounded-md border text-[11.5px] focus:outline-none cursor-pointer ${inputCls}`}
                  >
                    <option value="auto">Auto (Best Configured)</option>
                    {(aiCatalog.models || []).map((m) => (
                      <option key={m.id} value={m.id} disabled={!m.available}>
                        {m.label}{m.available ? ` (${m.route})` : " — add key in Settings"}
                      </option>
                    ))}
                  </select>
                  <button
                    onClick={runAiGraphAnalysis}
                    disabled={nodeCount === 0 || aiAnalyzing}
                    className={`w-full h-8 rounded-md text-[12px] font-medium cursor-pointer transition ${primaryBtnCls}`}
                  >
                    {aiAnalyzing ? "Analyzing Graph..." : "Run AI Graph Analysis"}
                  </button>
                  {!aiCatalog.configured && (
                    <p className={`text-[11px] ${mutedCls}`}>
                      Add an OpenRouter, Gemini, or Claude key in{" "}
                      <button onClick={() => navigate("/settings")} className="text-blue-400 underline cursor-pointer">
                        Settings
                      </button>{" "}
                      to enable AI graph analysis.
                    </p>
                  )}
                </div>

                {aiAnalysis && (
                  <div className={`pt-3 border-t space-y-4 ${borderCls}`}>
                    <div className="flex items-center justify-between gap-2">
                      <span className="px-2 py-0.5 rounded border text-[10.5px] font-mono uppercase bg-violet-500/15 text-violet-300 border-violet-500/30">
                        {aiAnalysis.threat_level}
                      </span>
                      <span className={`font-mono text-[10.5px] truncate ${mutedCls}`}>
                        {aiAnalysis.provider_used}: {aiAnalysis.model_used}
                      </span>
                    </div>

                    {aiAnalysis.executive_brief && (
                      <div className="space-y-1">
                        <div className={`text-[11px] font-medium ${mutedCls}`}>Executive Brief</div>
                        <p className="leading-relaxed">{aiAnalysis.executive_brief}</p>
                      </div>
                    )}

                    {(aiAnalysis.key_findings || []).length > 0 && (
                      <div className="space-y-1.5">
                        <div className={`text-[11px] font-medium ${mutedCls}`}>Key Findings</div>
                        <ul className="list-disc pl-4 space-y-1 leading-relaxed">
                          {aiAnalysis.key_findings.map((f, i) => (
                            <li key={i}>{f}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {(aiAnalysis.inferred_connections || []).length > 0 && (
                      <div className={`pt-3 border-t space-y-2 ${borderCls}`}>
                        <div className="flex items-center justify-between gap-2">
                          <span className={`text-[11px] font-medium ${mutedCls}`}>
                            Inferred Hidden Links ({aiAnalysis.inferred_connections.length})
                          </span>
                          <button
                            onClick={applyAiInferredLinks}
                            className="px-2 py-0.5 rounded text-[11px] font-medium bg-violet-500/20 text-violet-300 border border-violet-500/35 hover:bg-violet-500/30 cursor-pointer"
                          >
                            Apply to Graph
                          </button>
                        </div>
                        <div className="space-y-1.5">
                          {aiAnalysis.inferred_connections.map((c, idx) => (
                            <div key={idx} className={`p-2 rounded-md border ${borderCls} ${isDark ? "bg-[#0d0e12]" : "bg-zinc-50"}`}>
                              <div className="font-mono text-[11px] text-violet-400">{c.relationship} ({c.confidence})</div>
                              <p className={`text-[11px] mt-0.5 ${mutedCls}`}>{c.rationale}</p>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {(aiAnalysis.attack_paths || []).length > 0 && (
                      <div className={`pt-3 border-t space-y-2 ${borderCls}`}>
                        <div className={`text-[11px] font-medium ${mutedCls}`}>Exposure / Attack Paths</div>
                        {aiAnalysis.attack_paths.map((ap, idx) => (
                          <button
                            key={idx}
                            onClick={() => highlightNodeIds(ap.node_ids)}
                            className={`w-full p-2.5 rounded-md border text-left transition cursor-pointer ${borderCls} ${
                              isDark ? "bg-[#0d0e12] hover:border-zinc-500" : "bg-zinc-50 hover:border-zinc-400"
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-medium text-[11.5px]">{ap.title}</span>
                              <span className="text-[10px] font-mono uppercase text-red-400">{ap.severity}</span>
                            </div>
                            <p className={`text-[11px] mt-0.5 ${mutedCls}`}>{ap.summary}</p>
                            <div className="text-[10px] text-blue-400 mt-1">Click to highlight {ap.node_ids.length} nodes on canvas &rarr;</div>
                          </button>
                        ))}
                      </div>
                    )}

                    {(aiAnalysis.recommended_pivots || []).length > 0 && (
                      <div className={`pt-3 border-t space-y-2 ${borderCls}`}>
                        <div className={`text-[11px] font-medium ${mutedCls}`}>AI-Recommended Next Pivots</div>
                        {aiAnalysis.recommended_pivots.map((pv, idx) => (
                          <div key={idx} className={`p-2.5 rounded-md border space-y-1.5 ${borderCls} ${isDark ? "bg-[#0d0e12]" : "bg-zinc-50"}`}>
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono text-[11px] font-medium truncate">{pv.value}</span>
                              <button
                                disabled={!!busyMessage}
                                onClick={() => executePivot(pv.transform, pv.value, pv.node_id)}
                                className={`px-2 py-0.5 rounded text-[10.5px] font-medium cursor-pointer shrink-0 ${primaryBtnCls}`}
                              >
                                Run &rarr;
                              </button>
                            </div>
                            <p className={`text-[11px] ${mutedCls}`}>{pv.reason}</p>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            {/* TAB: CASE NOTES */}
            {inspectorTab === "notes" && (
              <div className="flex-1 flex flex-col p-4 space-y-3 text-[12px] overflow-y-auto">
                <div>
                  <label className={`block text-[11px] font-medium mb-1 ${mutedCls}`}>Summary</label>
                  <input
                    type="text"
                    value={caseDescription}
                    onChange={(e) => {
                      setCaseDescription(e.target.value);
                      setSaveState("dirty");
                    }}
                    placeholder="Short executive summary for the report..."
                    className={`w-full h-8 px-2.5 rounded-md border text-[12px] focus:outline-none ${inputCls}`}
                  />
                </div>
                <div>
                  <label className={`block text-[11px] font-medium mb-1 ${mutedCls}`}>Tags (comma-separated)</label>
                  <input
                    type="text"
                    value={caseTagsText}
                    onChange={(e) => {
                      setCaseTagsText(e.target.value);
                      setSaveState("dirty");
                    }}
                    placeholder="osint, external-surface, threat-hunt"
                    className={`w-full h-8 px-2.5 rounded-md border text-[12px] font-mono focus:outline-none ${inputCls}`}
                  />
                </div>
                <div className="flex-1 flex flex-col min-h-[180px]">
                  <label className={`block text-[11px] font-medium mb-1 ${mutedCls}`}>Analyst Notes</label>
                  <textarea
                    value={caseNotes}
                    onChange={(e) => {
                      setCaseNotes(e.target.value);
                      setSaveState("dirty");
                    }}
                    placeholder="Document findings, hypotheses, attribution evidence, or remediation steps..."
                    className={`flex-1 w-full p-2.5 rounded-md border font-mono text-[12px] resize-none focus:outline-none ${inputCls}`}
                  />
                </div>
                <button
                  onClick={() => saveActiveCase()}
                  disabled={nodeCount === 0 || saveState === "saving"}
                  className={`h-8 rounded-md text-[12px] font-medium cursor-pointer transition ${primaryBtnCls}`}
                >
                  {saveState === "saving" ? "Saving..." : "Save Case & Notes"}
                </button>
              </div>
            )}

            {/* TAB: TRAIL */}
            {inspectorTab === "trail" && (
              <div className="flex-1 overflow-y-auto p-4 space-y-2 text-[12px]">
                {trail.length > 0 ? (
                  trail.map((item, idx) => (
                    <div key={idx} className={`p-2.5 rounded-md border ${borderCls} ${isDark ? "bg-[#0d0e12]" : "bg-zinc-50"}`}>
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[11px] font-medium truncate">{item.target}</span>
                        <span className={`font-mono text-[10px] shrink-0 ${mutedCls}`}>{item.time}</span>
                      </div>
                      <div className={`text-[11px] mt-0.5 ${mutedCls}`}>
                        {item.action} &middot; {item.summary}
                      </div>
                    </div>
                  ))
                ) : (
                  <p className={mutedCls}>No pivot transforms recorded yet in this session.</p>
                )}
              </div>
            )}
          </aside>
        </div>
      </div>
    </div>
  );
};

export default NodeVisualization;

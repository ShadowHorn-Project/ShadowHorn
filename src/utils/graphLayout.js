/**
 * ShadowHorn Tidy Tree & Sub-Tree Graph Engine
 * - Optional automatic category sub-tree grouping (converts 20+ flat leaf spokes
 *   into clean collapsible sub-tree branches like "Accounts (18)", "Subdomains (12)").
 * - Interactive sub-tree collapse/expand (double-click any branch or parent node).
 * - Non-overlapping DFS tidy tree layouts (Left -> Right and Top -> Down) plus
 *   Radial Tree, Force Cluster, Grid, and Preset layouts.
 */

import { GRAPH_TYPE_META, detectBrandKey, getEffectiveNodeType, getNodeIconUri } from "./graphIcons";

const GROUP_LABELS = {
  source: "Accounts",
  domain: "Subdomains & Domains",
  ip: "IP Addresses",
  cve: "Vulnerabilities (CVEs)",
  threat_intel: "Threat Intel",
  activity: "Ports & Services",
  email: "Emails",
  location: "Locations",
  connection: "Orgs & ASNs",
  username: "Handles",
};

const SEVERITY_WEIGHT = {
  critical: 120,
  high: 90,
  medium: 50,
  low: 20,
};

/**
 * Score a node by investigative signal so paginated category sub-trees surface
 * critical CVEs, high-risk IOCs, and rich verified profiles first.
 */
export function computeNodeSignalScore(nodeData) {
  if (!nodeData) return 0;
  let score = 0;
  const sev = String(nodeData.severity || "").toLowerCase();
  if (SEVERITY_WEIGHT[sev]) score += SEVERITY_WEIGHT[sev];
  if (typeof nodeData.threat_score === "number") score += nodeData.threat_score;
  if (nodeData.effType === "cve") score += 45;
  else if (nodeData.effType === "threat_intel") score += 35;
  else if (nodeData.effType === "email") score += 28;
  else if (nodeData.effType === "ip") score += 20;
  if (detectBrandKey(nodeData)) score += 18;
  if (nodeData.bio || nodeData.description) score += 10;
  if (nodeData.url) score += 6;
  return score;
}

/**
 * Transform raw graph elements into display elements with:
 *   - Brand/type SVG iconUri on every node
 *   - Optional category sub-tree grouping for large leaf fans (>= minGroupSize)
 *   - Smart sub-tree pagination (highest-signal nodes first + inline "+N more" node)
 *   - Sub-tree folding for any node ID in collapsedIds
 *   - Cross-link tagging so dense cross-links curve cleanly around orthogonal branches
 */
export function buildDisplayGraphElements(
  rawElements,
  isDark,
  {
    groupedTree = true,
    collapsedIds = new Set(),
    minGroupSize = 4,
    pageSize = 12,
    expandedPages = {},
    paginateLargeGroups = true,
  } = {}
) {
  const rawNodes = [];
  const rawEdges = [];
  for (const el of rawElements || []) {
    if (!el?.data) continue;
    if (el.data.source && el.data.target) rawEdges.push(el);
    else if (el.data.id) rawNodes.push(el);
  }

  const nodeMap = new Map();
  for (const n of rawNodes) {
    const effType = n.data.effType || getEffectiveNodeType(n.data);
    const data = {
      ...n.data,
      effType,
      iconUri: getNodeIconUri({ ...n.data, effType }, isDark),
    };
    nodeMap.set(data.id, n.position ? { data, position: n.position } : { data });
  }

  // Build adjacency for grouping & collapse calculations
  const outEdges = new Map();
  const inDegree = new Map();
  const dedupedEdges = [];
  const seenEdgePair = new Map();
  for (const e of rawEdges) {
    const s = e.data.source;
    const t = e.data.target;
    if (!nodeMap.has(s) || !nodeMap.has(t) || s === t) continue;
    const pairKey = `${s}=>${t}`;
    if (seenEdgePair.has(pairKey)) {
      const prev = seenEdgePair.get(pairKey);
      const rel = e.data.relationship;
      const curRel = prev.data.relationship || "";
      if (rel && !curRel.includes(rel)) {
        prev.data = { ...prev.data, relationship: curRel ? `${curRel} · ${rel}` : rel };
      }
      continue;
    }
    const edgeCopy = { ...e, data: { ...e.data } };
    seenEdgePair.set(pairKey, edgeCopy);
    dedupedEdges.push(edgeCopy);
    if (!outEdges.has(s)) outEdges.set(s, []);
    outEdges.get(s).push(edgeCopy);
    inDegree.set(t, (inDegree.get(t) || 0) + 1);
  }

  let workingNodes = new Map(nodeMap);
  let workingEdges = dedupedEdges;

  // Category sub-tree grouping: group leaf fans (>= minGroupSize of same effType under one parent)
  if (groupedTree) {
    const replacedEdgeIds = new Set();
    const addedGroupNodes = [];
    const addedGroupEdges = [];

    for (const [parentId, edges] of outEdges.entries()) {
      // Bucket pure leaf children (out-degree 0 and single incoming edge) by effType
      const buckets = new Map();
      for (const edge of edges) {
        const childId = edge.data.target;
        const childOut = outEdges.get(childId) || [];
        const childIn = inDegree.get(childId) || 0;
        const childNode = nodeMap.get(childId);
        if (!childNode || childNode.data.isRoot || childOut.length > 0 || childIn > 1 || edge.data.aiInferred) {
          continue;
        }
        const t = childNode.data.effType || "activity";
        if (!buckets.has(t)) buckets.set(t, []);
        buckets.get(t).push(edge);
      }

      for (const [effType, bucketEdges] of buckets.entries()) {
        if (bucketEdges.length < minGroupSize) continue;
        const groupId = `grp::${parentId}::${effType}`;
        const baseLabel = GROUP_LABELS[effType] || GRAPH_TYPE_META[effType]?.label || "Group";

        // Sort children highest-signal first so pagination surfaces key findings first
        const sortedEdges = [...bucketEdges].sort((a, b) => {
          const na = nodeMap.get(a.data.target)?.data;
          const nb = nodeMap.get(b.data.target)?.data;
          const diff = computeNodeSignalScore(nb) - computeNodeSignalScore(na);
          if (diff !== 0) return diff;
          return String(na?.label || "").localeCompare(String(nb?.label || ""));
        });

        const explicitLimit = expandedPages?.[groupId];
        const effectiveLimit =
          !paginateLargeGroups || explicitLimit === Infinity
            ? sortedEdges.length
            : Math.min(sortedEdges.length, explicitLimit || pageSize);
        const visibleBucket = sortedEdges.slice(0, effectiveLimit);
        const remainingCount = sortedEdges.length - visibleBucket.length;

        const gData = {
          id: groupId,
          label: `${baseLabel} (${sortedEdges.length})`,
          type: "group",
          effType: "group",
          groupCategory: effType,
          isGroup: true,
          totalChildren: sortedEdges.length,
          visibleChildren: visibleBucket.length,
          childCount: sortedEdges.length,
          description: `${sortedEdges.length} ${baseLabel.toLowerCase()} grouped under this branch (sorted by signal). Double-click to collapse or expand.`,
          iconUri: getNodeIconUri({ effType: "group", isGroup: true }, isDark),
        };
        addedGroupNodes.push({ data: gData });
        addedGroupEdges.push({
          data: {
            id: `ge::${parentId}->${groupId}`,
            source: parentId,
            target: groupId,
            relationship: `${sortedEdges.length} ${effType === "source" ? "profiles" : "items"}`,
          },
        });
        for (const origEdge of sortedEdges) {
          replacedEdgeIds.add(origEdge.data.id);
        }
        for (const origEdge of visibleBucket) {
          addedGroupEdges.push({
            data: {
              ...origEdge.data,
              id: `ge::${groupId}->${origEdge.data.target}`,
              source: groupId,
            },
          });
        }
        // Hide paginated overflow leaf nodes until "+N more" is clicked
        for (const hiddenEdge of sortedEdges.slice(effectiveLimit)) {
          workingNodes.delete(hiddenEdge.data.target);
        }
        if (remainingCount > 0) {
          const moreId = `more::${groupId}`;
          addedGroupNodes.push({
            data: {
              id: moreId,
              label: `+${remainingCount} more`,
              type: "more",
              effType: "more",
              groupCategory: effType,
              isMoreNode: true,
              groupId,
              remainingCount,
              nextLimit: effectiveLimit + pageSize,
              totalCount: sortedEdges.length,
              description: `Click to reveal ${Math.min(pageSize, remainingCount)} more ${baseLabel.toLowerCase()} (${remainingCount} hidden). Double-click to show all.`,
              iconUri: getNodeIconUri({ effType: "more", isMoreNode: true }, isDark),
            },
          });
          addedGroupEdges.push({
            data: {
              id: `ge::${groupId}->${moreId}`,
              source: groupId,
              target: moreId,
              relationship: "show more",
            },
          });
        }
      }
    }

    if (addedGroupNodes.length > 0) {
      for (const gn of addedGroupNodes) workingNodes.set(gn.data.id, gn);
      workingEdges = [
        ...workingEdges.filter((e) => !replacedEdgeIds.has(e.data.id)),
        ...addedGroupEdges,
      ];
    }
  }

  // Compute child map on working graph for collapse/expand
  const childMap = new Map();
  for (const e of workingEdges) {
    const s = e.data.source;
    const t = e.data.target;
    if (!childMap.has(s)) childMap.set(s, []);
    childMap.get(s).push(t);
  }

  // Find all descendants hidden by any collapsed ancestor
  const hiddenIds = new Set();
  const hiddenCountByCollapsed = new Map();

  for (const cid of collapsedIds || []) {
    if (!workingNodes.has(cid)) continue;
    const stack = [...(childMap.get(cid) || [])];
    const visited = new Set([cid]);
    let count = 0;
    while (stack.length > 0) {
      const cur = stack.pop();
      if (visited.has(cur)) continue;
      visited.add(cur);
      const curNode = workingNodes.get(cur)?.data;
      // Never hide a root node through a cycle back to root
      if (curNode?.isRoot) continue;
      hiddenIds.add(cur);
      if (curNode?.isMoreNode) {
        count += Number(curNode.remainingCount || 0);
      } else {
        count += 1;
      }
      for (const nxt of childMap.get(cur) || []) {
        if (!visited.has(nxt)) stack.push(nxt);
      }
    }
    hiddenCountByCollapsed.set(cid, count);
  }

  const finalNodes = [];
  for (const [nid, nodeObj] of workingNodes.entries()) {
    if (hiddenIds.has(nid)) continue;
    const isCollapsed = collapsedIds?.has(nid) && (hiddenCountByCollapsed.get(nid) || 0) > 0;
    const hiddenCount = hiddenCountByCollapsed.get(nid) || 0;
    const directChildren = (childMap.get(nid) || []).length;
    const baseLabel = nodeObj.data.label || nid;
    const displayLabel = isCollapsed ? `${baseLabel} [+${hiddenCount}]` : baseLabel;
    finalNodes.push({
      ...(nodeObj.position ? { position: nodeObj.position } : {}),
      data: {
        ...nodeObj.data,
        label: displayLabel,
        rawLabel: baseLabel,
        collapsed: isCollapsed,
        hasChildren: directChildren > 0,
        childCount: directChildren,
      },
    });
  }

  const visibleIds = new Set(finalNodes.map((n) => n.data.id));
  const rawFinalEdges = workingEdges.filter(
    (e) => visibleIds.has(e.data.source) && visibleIds.has(e.data.target)
  );

  // Tag secondary cross-links (multiple incoming edges to the same target) so they curve
  // cleanly around orthogonal tree connectors instead of overlapping.
  const targetFirstEdge = new Set();
  const finalEdges = rawFinalEdges.map((e) => {
    const tgt = e.data.target;
    const isCrossLink = !e.data.aiInferred && targetFirstEdge.has(tgt);
    targetFirstEdge.add(tgt);
    return isCrossLink ? { data: { ...e.data, isCrossLink: true } } : e;
  });

  return [...finalNodes, ...finalEdges];
}

/**
 * Compute deterministic, non-overlapping Reingold-Tilford style DFS tidy tree positions.
 */
function computeTidyTreePositions(cy, orientation = "lr") {
  const nodes = cy.nodes().filter((n) => n.style("display") !== "none");
  if (nodes.length === 0) return new Map();

  const nodeIds = new Set(nodes.map((n) => n.id()));
  const edges = cy.edges().filter((e) => nodeIds.has(e.source().id()) && nodeIds.has(e.target().id()));

  const childrenOf = new Map();
  const inDeg = new Map();
  const outDeg = new Map();
  nodes.forEach((n) => {
    const id = n.id();
    childrenOf.set(id, []);
    inDeg.set(id, 0);
    outDeg.set(id, 0);
  });

  edges.forEach((e) => {
    const s = e.source().id();
    const t = e.target().id();
    if (s === t) return;
    childrenOf.get(s).push(t);
    inDeg.set(t, (inDeg.get(t) || 0) + 1);
    outDeg.set(s, (outDeg.get(s) || 0) + 1);
  });

  // Pick roots: explicit isRoot first, then in-degree 0, then highest out-degree
  let roots = nodes.filter((n) => n.data("isRoot")).map((n) => n.id());
  if (roots.length === 0) {
    roots = nodes.filter((n) => (inDeg.get(n.id()) || 0) === 0).map((n) => n.id());
  }
  if (roots.length === 0) {
    const sorted = [...nodeIds].sort((a, b) => (outDeg.get(b) || 0) - (outDeg.get(a) || 0));
    roots = [sorted[0]];
  }

  // Build clean BFS spanning forest so cycles / cross-links don't duplicate nodes
  const visited = new Set();
  const treeChildren = new Map();
  const forestRoots = [];

  const buildSpanningFrom = (startId) => {
    if (visited.has(startId)) return;
    forestRoots.push(startId);
    const queue = [startId];
    visited.add(startId);
    while (queue.length > 0) {
      const u = queue.shift();
      if (!treeChildren.has(u)) treeChildren.set(u, []);
      // Sort children so multi-level sub-trees group nicely alongside leaf groups
      const rawKids = [...(childrenOf.get(u) || [])].sort((a, b) => {
        const oa = outDeg.get(a) || 0;
        const ob = outDeg.get(b) || 0;
        if (ob !== oa) return ob - oa;
        return String(cy.getElementById(a).data("effType") || "").localeCompare(
          String(cy.getElementById(b).data("effType") || "")
        );
      });
      for (const v of rawKids) {
        if (!visited.has(v)) {
          visited.add(v);
          treeChildren.get(u).push(v);
          queue.push(v);
        }
      }
    }
  };

  roots.forEach(buildSpanningFrom);
  // Any disconnected components: prefer in-degree 0, then highest out-degree
  const remaining = [...nodeIds].filter((id) => !visited.has(id)).sort((a, b) => {
    const da = inDeg.get(a) || 0;
    const db = inDeg.get(b) || 0;
    if (da !== db) return da - db;
    return (outDeg.get(b) || 0) - (outDeg.get(a) || 0);
  });
  for (const id of remaining) {
    if (!visited.has(id)) buildSpanningFrom(id);
  }

  // Adaptive spacing tailored for icon + pill label clarity (scales cleanly for 100+ nodes)
  const dense = nodes.length >= 60;
  const levelGap = orientation === "lr" ? (dense ? 275 : 250) : dense ? 160 : 145;
  const siblingGap = orientation === "lr" ? (dense ? 74 : 84) : dense ? 148 : 155;
  const subtreeGap = orientation === "lr" ? (dense ? 42 : 36) : dense ? 56 : 50;

  const positions = new Map();
  let cursor = 0;

  const placeSubtree = (u, depth) => {
    const kids = treeChildren.get(u) || [];
    if (kids.length === 0) {
      const span = cursor;
      cursor += siblingGap;
      positions.set(
        u,
        orientation === "lr"
          ? { x: depth * levelGap, y: span }
          : { x: span, y: depth * levelGap }
      );
      return span;
    }

    const childCenters = [];
    for (let i = 0; i < kids.length; i++) {
      const c = placeSubtree(kids[i], depth + 1);
      childCenters.push(c);
      if (i < kids.length - 1 && (treeChildren.get(kids[i]) || []).length > 0) {
        cursor += subtreeGap;
      }
    }
    const mid = (childCenters[0] + childCenters[childCenters.length - 1]) / 2;
    positions.set(
      u,
      orientation === "lr"
        ? { x: depth * levelGap, y: mid }
        : { x: mid, y: depth * levelGap }
    );
    return mid;
  };

  for (let i = 0; i < forestRoots.length; i++) {
    placeSubtree(forestRoots[i], 0);
    if (i < forestRoots.length - 1) cursor += siblingGap;
  }

  return positions;
}

export function runGraphLayout(cy, layoutName, { pinnedPositions = null, fit = true } = {}) {
  if (!cy || cy.destroyed() || cy.nodes().length === 0) return;

  if (layoutName === "tree-lr" || layoutName === "tree-tb") {
    const posMap = computeTidyTreePositions(cy, layoutName === "tree-lr" ? "lr" : "tb");
    cy.layout({
      name: "preset",
      positions: (node) => {
        if (pinnedPositions && pinnedPositions.has(node.id())) {
          return pinnedPositions.get(node.id());
        }
        return posMap.get(node.id()) || node.position();
      },
      animate: cy.nodes().length <= 160,
      animationDuration: 280,
      fit,
      padding: 48,
    }).run();
    return;
  }

  if (layoutName === "preset") {
    cy.layout({ name: "preset", animate: false, fit, padding: 48 }).run();
    return;
  }

  if (layoutName === "concentric") {
    cy.layout({
      name: "concentric",
      animate: cy.nodes().length <= 160,
      animationDuration: 320,
      padding: 48,
      minNodeSpacing: cy.nodes().length >= 80 ? 44 : 52,
      concentric: (node) => (node.data("isRoot") ? 10 : node.data("isGroup") ? 6 : node.degree() || 1),
      levelWidth: () => 2,
    }).run();
    return;
  }

  if (layoutName === "grid") {
    cy.layout({
      name: "grid",
      animate: cy.nodes().length <= 160,
      animationDuration: 280,
      padding: 44,
      avoidOverlap: true,
      avoidOverlapPadding: 28,
    }).run();
    return;
  }

  // Force cluster (cose)
  cy.layout({
    name: "cose",
    animate: cy.nodes().length <= 140,
    animationDuration: 400,
    padding: 50,
    nodeRepulsion: cy.nodes().length >= 80 ? 12000 : 9500,
    idealEdgeLength: cy.nodes().length >= 80 ? 135 : 120,
    edgeElasticity: 90,
    gravity: 0.25,
    numIter: cy.nodes().length >= 80 ? 400 : 600,
  }).run();
}

/**
 * Apply zoom-adaptive Level-of-Detail (LOD) label visibility so large graphs
 * remain clean when zoomed out and reveal full labels as analysts zoom in.
 */
export function applyZoomLOD(cy, autoLod = true) {
  if (!cy || cy.destroyed()) return;
  const zoom = cy.zoom();
  const visibleNodeCount = cy.nodes().length;
  const hideLeafLabels = autoLod && visibleNodeCount >= 28 && zoom < 0.58;
  const hideEdgeLabels = autoLod && visibleNodeCount >= 20 && zoom < 0.78;

  cy.batch(() => {
    const leafNodes = cy.nodes().filter((n) => !n.data("isRoot") && !n.data("isGroup") && !n.data("isMoreNode"));
    if (hideLeafLabels) leafNodes.addClass("lod-hide-label");
    else leafNodes.removeClass("lod-hide-label");

    const edges = cy.edges();
    if (hideEdgeLabels) edges.addClass("lod-hide-label");
    else edges.removeClass("lod-hide-label");
  });
}

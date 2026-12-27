/**
 * ShadowHorn Tidy Tree & Sub-Tree Graph Engine
 * - Optional automatic category sub-tree grouping (converts 20+ flat leaf spokes
 *   into clean collapsible sub-tree branches like "Accounts (18)", "Subdomains (12)").
 * - Interactive sub-tree collapse/expand (double-click any branch or parent node).
 * - Non-overlapping DFS tidy tree layouts (Left -> Right and Top -> Down) plus
 *   Radial Tree, Force Cluster, Grid, and Preset layouts.
 */

import { GRAPH_TYPE_META, getEffectiveNodeType, getNodeIconUri } from "./graphIcons";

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

/**
 * Transform raw graph elements into display elements with:
 *   - Brand/type SVG iconUri on every node
 *   - Optional category sub-tree grouping for large leaf fans (>= minGroupSize)
 *   - Sub-tree folding for any node ID in collapsedIds
 */
export function buildDisplayGraphElements(
  rawElements,
  isDark,
  { groupedTree = true, collapsedIds = new Set(), minGroupSize = 4 } = {}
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
  for (const e of rawEdges) {
    const s = e.data.source;
    const t = e.data.target;
    if (!nodeMap.has(s) || !nodeMap.has(t)) continue;
    if (!outEdges.has(s)) outEdges.set(s, []);
    outEdges.get(s).push(e);
    inDegree.set(t, (inDegree.get(t) || 0) + 1);
  }

  let workingNodes = new Map(nodeMap);
  let workingEdges = rawEdges.filter((e) => nodeMap.has(e.data.source) && nodeMap.has(e.data.target));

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
        const gData = {
          id: groupId,
          label: `${baseLabel} (${bucketEdges.length})`,
          type: "group",
          effType: "group",
          groupCategory: effType,
          isGroup: true,
          childCount: bucketEdges.length,
          description: `${bucketEdges.length} ${baseLabel.toLowerCase()} grouped under this branch. Double-click to collapse or expand.`,
          iconUri: getNodeIconUri({ effType: "group", isGroup: true }, isDark),
        };
        addedGroupNodes.push({ data: gData });
        addedGroupEdges.push({
          data: {
            id: `ge::${parentId}->${groupId}`,
            source: parentId,
            target: groupId,
            relationship: `${bucketEdges.length} ${effType === "source" ? "profiles" : "items"}`,
          },
        });
        for (const origEdge of bucketEdges) {
          replacedEdgeIds.add(origEdge.data.id);
          addedGroupEdges.push({
            data: {
              ...origEdge.data,
              id: `ge::${groupId}->${origEdge.data.target}`,
              source: groupId,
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
      hiddenIds.add(cur);
      count += 1;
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
  const finalEdges = workingEdges.filter(
    (e) => visibleIds.has(e.data.source) && visibleIds.has(e.data.target)
  );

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
  // Any disconnected components
  for (const id of nodeIds) {
    if (!visited.has(id)) buildSpanningFrom(id);
  }

  // Spacing parameters tailored for icon + pill label clarity
  const levelGap = orientation === "lr" ? 250 : 145;
  const siblingGap = orientation === "lr" ? 84 : 155;
  const subtreeGap = orientation === "lr" ? 36 : 50;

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

export function runGraphLayout(cy, layoutName) {
  if (!cy || cy.destroyed() || cy.nodes().length === 0) return;

  if (layoutName === "tree-lr" || layoutName === "tree-tb") {
    const posMap = computeTidyTreePositions(cy, layoutName === "tree-lr" ? "lr" : "tb");
    cy.layout({
      name: "preset",
      positions: (node) => posMap.get(node.id()) || node.position(),
      animate: true,
      animationDuration: 320,
      fit: true,
      padding: 48,
    }).run();
    return;
  }

  if (layoutName === "preset") {
    cy.layout({ name: "preset", animate: false, fit: true, padding: 48 }).run();
    return;
  }

  if (layoutName === "concentric") {
    cy.layout({
      name: "concentric",
      animate: true,
      animationDuration: 350,
      padding: 48,
      minNodeSpacing: 52,
      concentric: (node) => (node.data("isRoot") ? 10 : node.data("isGroup") ? 6 : node.degree() || 1),
      levelWidth: () => 2,
    }).run();
    return;
  }

  if (layoutName === "grid") {
    cy.layout({
      name: "grid",
      animate: true,
      animationDuration: 300,
      padding: 44,
      avoidOverlap: true,
      avoidOverlapPadding: 28,
    }).run();
    return;
  }

  // Force cluster (cose)
  cy.layout({
    name: "cose",
    animate: true,
    animationDuration: 420,
    padding: 50,
    nodeRepulsion: 9500,
    idealEdgeLength: 120,
    edgeElasticity: 90,
    gravity: 0.25,
    numIter: 600,
  }).run();
}

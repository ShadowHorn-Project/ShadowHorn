/**
 * ShadowHorn Graph Node Icon & Brand Logo Library
 * Generates crisp inline SVG data URIs for every entity type and major OSINT
 * platform so Cytoscape nodes render authentic brand marks & vector icons
 * with zero external requests and clean high-DPI PNG export.
 */

function svgUri(svg) {
  return `data:image/svg+xml;utf8,${encodeURIComponent(svg.trim())}`;
}

function makeIcon(paths, color = "#e4e4e7", viewBox = "0 0 24 24", fill = false) {
  if (fill) {
    return svgUri(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${viewBox}" width="48" height="48" fill="${color}">${paths}</svg>`
    );
  }
  return svgUri(
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${viewBox}" width="48" height="48" fill="none" stroke="${color}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">${paths}</svg>`
  );
}

// Brand logos (clean recognizable vector marks)
const BRAND_SVG = {
  github: (c) =>
    makeIcon(
      `<path d="M12 2C6.48 2 2 6.58 2 12.26c0 4.54 2.87 8.39 6.84 9.75.5.09.68-.22.68-.49 0-.24-.01-.88-.01-1.73-2.78.62-3.37-1.37-3.37-1.37-.45-1.18-1.11-1.5-1.11-1.5-.91-.64.07-.63.07-.63 1 .07 1.53 1.06 1.53 1.06.9 1.57 2.36 1.12 2.94.86.09-.67.35-1.12.63-1.38-2.22-.26-4.56-1.14-4.56-5.07 0-1.12.39-2.03 1.03-2.75-.1-.26-.45-1.3.1-2.71 0 0 .84-.28 2.75 1.05A9.38 9.38 0 0 1 12 6.84c.85 0 1.71.12 2.51.35 1.91-1.33 2.75-1.05 2.75-1.05.55 1.41.2 2.45.1 2.71.64.72 1.03 1.63 1.03 2.75 0 3.94-2.34 4.81-4.57 5.06.36.32.68.94.68 1.9 0 1.37-.01 2.48-.01 2.82 0 .27.18.59.69.49A10.26 10.26 0 0 0 22 12.26C22 6.58 17.52 2 12 2z"/>`,
      c,
      "0 0 24 24",
      true
    ),
  gitlab: (c) =>
    makeIcon(
      `<path d="M22.65 14.39L12 22.13 1.35 14.39a.84.84 0 0 1-.3-.94l1.22-3.78 2.44-7.51a.42.42 0 0 1 .82 0l2.44 7.51h8.06l2.44-7.51a.42.42 0 0 1 .82 0l2.44 7.51 1.22 3.78a.84.84 0 0 1-.3.94z"/>`,
      c,
      "0 0 24 24",
      true
    ),
  twitter: (c) =>
    makeIcon(
      `<path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"/>`,
      c,
      "0 0 24 24",
      true
    ),
  x: (c) => BRAND_SVG.twitter(c),
  reddit: (c) =>
    makeIcon(
      `<circle cx="12" cy="13.5" r="7.5" fill="none" stroke="${c}" stroke-width="1.8"/><circle cx="9.2" cy="13" r="1.2" fill="${c}"/><circle cx="14.8" cy="13" r="1.2" fill="${c}"/><path d="M9.5 16.5c1.2 1 3.8 1 5 0" fill="none" stroke="${c}" stroke-width="1.6" stroke-linecap="round"/><path d="M12 6l1.5-3.2 3 .7" fill="none" stroke="${c}" stroke-width="1.6" stroke-linecap="round"/><circle cx="17.8" cy="3.8" r="1.2" fill="${c}"/>`,
      c,
      "0 0 24 24",
      false
    ),
  linkedin: (c) =>
    makeIcon(
      `<path d="M4.98 3.5C4.98 4.88 3.87 6 2.5 6S0 4.88 0 3.5 1.12 1 2.5 1s2.48 1.12 2.48 2.5zM.5 8h4V22h-4V8zm7.5 0h3.8v1.9h.05c.53-1 1.83-2.05 3.77-2.05 4.03 0 4.78 2.65 4.78 6.1V22h-4v-6.9c0-1.65-.03-3.77-2.3-3.77-2.3 0-2.65 1.8-2.65 3.65V22h-4V8z"/>`,
      c,
      "0 0 24 24",
      true
    ),
  youtube: (c) =>
    makeIcon(
      `<path d="M23 7.5a3 3 0 0 0-2.1-2.1C19 4.9 12 4.9 12 4.9s-7 0-8.9.5A3 3 0 0 0 1 7.5 31.4 31.4 0 0 0 .5 12a31.4 31.4 0 0 0 .5 4.5 3 3 0 0 0 2.1 2.1c1.9.5 8.9.5 8.9.5s7 0 8.9-.5a3 3 0 0 0 2.1-2.1c.4-1.5.5-3 .5-4.5s-.1-3-.5-4.5zM9.75 15.02V8.98L15.5 12l-5.75 3.02z"/>`,
      c,
      "0 0 24 24",
      true
    ),
  instagram: (c) =>
    makeIcon(
      `<rect x="3" y="3" width="18" height="18" rx="5"/><circle cx="12" cy="12" r="4"/><circle cx="17.5" cy="6.5" r="1" fill="${c}"/>`,
      c
    ),
  telegram: (c) =>
    makeIcon(`<path d="M22 2L11 13"/><path d="M22 2l-7 20-4-9-9-4 20-7z"/>`, c),
  discord: (c) =>
    makeIcon(
      `<path d="M9 12h.01M15 12h.01M7.5 7.5c2.8-1 6.2-1 9 0l1.8 8.2c-2.2 1.6-4.2 2-6.3 2s-4.1-.4-6.3-2L7.5 7.5z"/><path d="M8.5 17.5L7 20M15.5 17.5L17 20"/>`,
      c
    ),
  medium: (c) =>
    makeIcon(
      `<circle cx="7" cy="12" r="4.5" fill="${c}"/><ellipse cx="15.2" cy="12" rx="2.4" ry="4.2" fill="${c}"/><ellipse cx="20.2" cy="12" rx="1.1" ry="3.8" fill="${c}"/>`,
      c,
      "0 0 24 24",
      true
    ),
  stackoverflow: (c) =>
    makeIcon(
      `<path d="M5 15v5h14v-5"/><path d="M8 17h8"/><path d="M8.5 13.8l7.6 1.6"/><path d="M9.7 10.4l7.1 3.3"/><path d="M12 7.2l6.1 5"/><path d="M15.5 4.2l4.4 6.5"/>`,
      c
    ),
  twitch: (c) =>
    makeIcon(`<path d="M4 3h17v11l-4 4h-4l-3 3v-3H6V6z"/><path d="M14 8v4M10 8v4"/>`, c),
  steam: (c) =>
    makeIcon(`<circle cx="12" cy="12" r="9"/><circle cx="14.5" cy="9.5" r="2.5"/><circle cx="9" cy="15" r="2"/><path d="M12.7 11.3l-2.3 2.3"/>`, c),
  tiktok: (c) =>
    makeIcon(`<path d="M14 3v12a4 4 0 1 1-3-3.87"/><path d="M14 3a5 5 0 0 0 5 5"/>`, c),
  facebook: (c) =>
    makeIcon(`<path d="M15 3h-3a4 4 0 0 0-4 4v3H5v4h3v7h4v-7h3l1-4h-4V7a1 1 0 0 1 1-1h2V3z"/>`, c),
  docker: (c) =>
    makeIcon(`<rect x="5" y="9" width="3" height="3"/><rect x="9" y="9" width="3" height="3"/><rect x="13" y="9" width="3" height="3"/><rect x="9" y="5" width="3" height="3"/><path d="M2 13h19c-.8 4.2-4 7-9.5 7S3 17.5 2 13z"/>`, c),
  npm: (c) =>
    makeIcon(`<rect x="3" y="7" width="18" height="10" rx="1"/><path d="M7 17v-6h3v6M13 11v6M13 11h4v4h-2"/>`, c),
  pypi: (c) =>
    makeIcon(`<path d="M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z"/><path d="M12 12l8-4.5M12 12v9M12 12L4 7.5"/>`, c),
  hackerone: (c) =>
    makeIcon(`<path d="M7 4v16M17 10v10M7 11l10-4"/>`, c),
  keybase: (c) =>
    makeIcon(`<circle cx="8" cy="14" r="4"/><path d="M11 11l8-8M16 6l2 2M14 8l2 2"/>`, c),
  gravatar: (c) =>
    makeIcon(`<circle cx="12" cy="12" r="8"/><path d="M12 4v8l5.5 3.2"/>`, c),
  hackernews: (c) =>
    makeIcon(`<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M8 7l4 6 4-6M12 13v4"/>`, c),
  devto: (c) =>
    makeIcon(`<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M7 9v6M7 9h2a2 2 0 0 1 0 6H7M13 9h3M13 12h2M13 15h3"/>`, c),
  pinterest: (c) =>
    makeIcon(`<circle cx="12" cy="12" r="9"/><path d="M10 18l1.8-7.5M9.5 13.5a3.5 3.5 0 1 1 5.5 1.2c-.8.8-2.2 1-3 .3"/>`, c),
  vimeo: (c) =>
    makeIcon(`<path d="M4 9c1.5-2 3-3 4.2-2.8 1.2.2 1.4 2.5 2 5.4.6 2.8 1.2 4.2 1.8 4.2.9 0 3.2-2.6 4.5-5.1 1.2-2.4.7-4-1.3-3.5 2.5-3.2 6.8-1.5 5 3.2-1.8 4.7-6.3 9.6-9.2 9.6-2.2 0-3.2-2.2-4.2-6.2C6 10.6 5.2 9.5 4 9z"/>`, c),
};

// Entity type icons
const TYPE_SVG = {
  root: (c) =>
    makeIcon(
      `<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/>`,
      c
    ),
  username: (c) =>
    makeIcon(
      `<circle cx="12" cy="8.5" r="3.5"/><path d="M5.5 19.5a6.5 6.5 0 0 1 13 0"/>`,
      c
    ),
  source: (c) =>
    makeIcon(
      `<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>`,
      c
    ),
  email: (c) =>
    makeIcon(
      `<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/>`,
      c
    ),
  domain: (c) =>
    makeIcon(
      `<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a13 13 0 0 1 0 18a13 13 0 0 1 0-18z"/>`,
      c
    ),
  ip: (c) =>
    makeIcon(
      `<rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><circle cx="7" cy="7" r=".8" fill="${c}"/><circle cx="7" cy="17" r=".8" fill="${c}"/><path d="M12 10v4"/>`,
      c
    ),
  cve: (c) =>
    makeIcon(
      `<path d="M12 2l8 4v6c0 5-3.5 8.8-8 10-4.5-1.2-8-5-8-10V6l8-4z"/><path d="M12 8v4"/><circle cx="12" cy="15.5" r=".8" fill="${c}"/>`,
      c
    ),
  threat_intel: (c) =>
    makeIcon(
      `<path d="M10.3 3.9L1.8 18.2A2 2 0 0 0 3.5 21h17a2 2 0 0 0 1.7-2.8L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4"/><circle cx="12" cy="16.5" r=".8" fill="${c}"/>`,
      c
    ),
  activity: (c) =>
    makeIcon(
      `<polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/>`,
      c
    ),
  location: (c) =>
    makeIcon(
      `<path d="M12 21s-6.5-5.6-6.5-11a6.5 6.5 0 1 1 13 0c0 5.4-6.5 11-6.5 11z"/><circle cx="12" cy="10" r="2.3"/>`,
      c
    ),
  connection: (c) =>
    makeIcon(
      `<rect x="4" y="3" width="16" height="18" rx="1.5"/><path d="M9 8h1M14 8h1M9 12h1M14 12h1M9 16h6"/>`,
      c
    ),
  group: (c) =>
    makeIcon(
      `<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"/>`,
      c
    ),
  more: (c) =>
    makeIcon(
      `<circle cx="12" cy="12" r="9"/><path d="M12 8v8M8 12h8"/>`,
      c
    ),
  entity: (c) => TYPE_SVG.root(c),
};

export const GRAPH_TYPE_META = {
  root: { label: "Target", color: "#f4f4f5", lightColor: "#18181b", bgDark: "#1c1f2b", bgLight: "#f4f4f5" },
  group: { label: "Branch", color: "#94a3b8", lightColor: "#475569", bgDark: "#171a23", bgLight: "#f1f5f9" },
  more: { label: "More", color: "#38bdf8", lightColor: "#0284c7", bgDark: "#10202e", bgLight: "#f0f9ff" },
  username: { label: "Handle", color: "#3b82f6", lightColor: "#2563eb", bgDark: "#131c2e", bgLight: "#eff6ff" },
  source: { label: "Account", color: "#0ea5e9", lightColor: "#0284c7", bgDark: "#10202e", bgLight: "#f0f9ff" },
  email: { label: "Email", color: "#ec4899", lightColor: "#db2777", bgDark: "#261422", bgLight: "#fdf2f8" },
  domain: { label: "Domain", color: "#8b5cf6", lightColor: "#7c3aed", bgDark: "#1c172e", bgLight: "#f5f3ff" },
  ip: { label: "IP", color: "#6366f1", lightColor: "#4f46e5", bgDark: "#171930", bgLight: "#eef2ff" },
  cve: { label: "CVE", color: "#ef4444", lightColor: "#dc2626", bgDark: "#2a1316", bgLight: "#fef2f2" },
  threat_intel: { label: "Threat", color: "#f97316", lightColor: "#ea580c", bgDark: "#291a12", bgLight: "#fff7ed" },
  activity: { label: "Port / Svc", color: "#64748b", lightColor: "#475569", bgDark: "#171b22", bgLight: "#f8fafc" },
  location: { label: "Location", color: "#10b981", lightColor: "#059669", bgDark: "#11241d", bgLight: "#ecfdf5" },
  connection: { label: "Org / ASN", color: "#14b8a6", lightColor: "#0d9488", bgDark: "#112324", bgLight: "#f0fdfa" },
  entity: { label: "Entity", color: "#f4f4f5", lightColor: "#18181b", bgDark: "#1c1f2b", bgLight: "#f4f4f5" },
};

const BRAND_COLORS = {
  github: { dark: "#f4f4f5", light: "#18181b" },
  gitlab: { dark: "#fb923c", light: "#ea580c" },
  twitter: { dark: "#e4e4e7", light: "#18181b" },
  x: { dark: "#e4e4e7", light: "#18181b" },
  reddit: { dark: "#fb923c", light: "#ea580c" },
  linkedin: { dark: "#60a5fa", light: "#1d4ed8" },
  youtube: { dark: "#f87171", light: "#dc2626" },
  instagram: { dark: "#f472b6", light: "#db2777" },
  telegram: { dark: "#38bdf8", light: "#0284c7" },
  discord: { dark: "#818cf8", light: "#4f46e5" },
  medium: { dark: "#e4e4e7", light: "#18181b" },
  stackoverflow: { dark: "#fbbf24", light: "#d97706" },
  twitch: { dark: "#a78bfa", light: "#7c3aed" },
  steam: { dark: "#60a5fa", light: "#1d4ed8" },
  tiktok: { dark: "#e4e4e7", light: "#18181b" },
  facebook: { dark: "#60a5fa", light: "#2563eb" },
  docker: { dark: "#38bdf8", light: "#0284c7" },
  npm: { dark: "#f87171", light: "#dc2626" },
  pypi: { dark: "#60a5fa", light: "#2563eb" },
  hackerone: { dark: "#34d399", light: "#059669" },
  keybase: { dark: "#fb923c", light: "#ea580c" },
  gravatar: { dark: "#60a5fa", light: "#2563eb" },
  hackernews: { dark: "#fb923c", light: "#ea580c" },
  devto: { dark: "#e4e4e7", light: "#18181b" },
  pinterest: { dark: "#f87171", light: "#dc2626" },
  vimeo: { dark: "#38bdf8", light: "#0284c7" },
};

const ICON_CACHE = new Map();

export function detectBrandKey(nodeData) {
  if (!nodeData) return null;
  const hay = `${nodeData.platform || ""} ${nodeData.label || ""} ${nodeData.url || ""}`.toLowerCase();
  if (hay.includes("github.com") || /\bgithub\b/.test(hay)) return "github";
  if (hay.includes("gitlab.com") || /\bgitlab\b/.test(hay)) return "gitlab";
  if (hay.includes("twitter.com") || hay.includes("x.com/") || /\btwitter\b/.test(hay)) return "twitter";
  if (hay.includes("reddit.com") || /\breddit\b/.test(hay)) return "reddit";
  if (hay.includes("linkedin.com") || /\blinkedin\b/.test(hay)) return "linkedin";
  if (hay.includes("youtube.com") || /\byoutube\b/.test(hay)) return "youtube";
  if (hay.includes("instagram.com") || /\binstagram\b/.test(hay)) return "instagram";
  if (hay.includes("t.me/") || /\btelegram\b/.test(hay)) return "telegram";
  if (hay.includes("discord.") || /\bdiscord\b/.test(hay)) return "discord";
  if (hay.includes("medium.com") || /\bmedium\b/.test(hay)) return "medium";
  if (hay.includes("stackoverflow.com") || hay.includes("stack overflow")) return "stackoverflow";
  if (hay.includes("twitch.tv") || /\btwitch\b/.test(hay)) return "twitch";
  if (hay.includes("steamcommunity.com") || /\bsteam\b/.test(hay)) return "steam";
  if (hay.includes("tiktok.com") || /\btiktok\b/.test(hay)) return "tiktok";
  if (hay.includes("facebook.com") || /\bfacebook\b/.test(hay)) return "facebook";
  if (hay.includes("docker.com") || /\bdocker\b/.test(hay)) return "docker";
  if (hay.includes("npmjs.com") || /\bnpm\b/.test(hay)) return "npm";
  if (hay.includes("pypi.org") || /\bpypi\b/.test(hay)) return "pypi";
  if (hay.includes("hackerone.com") || /\bhackerone\b/.test(hay)) return "hackerone";
  if (hay.includes("keybase.io") || /\bkeybase\b/.test(hay)) return "keybase";
  if (hay.includes("gravatar.com") || /\bgravatar\b/.test(hay)) return "gravatar";
  if (hay.includes("news.ycombinator.com") || hay.includes("hacker news") || hay.includes("hackernews")) return "hackernews";
  if (hay.includes("dev.to") || /\bdev\.to\b/.test(hay)) return "devto";
  if (hay.includes("pinterest.com") || /\bpinterest\b/.test(hay)) return "pinterest";
  if (hay.includes("vimeo.com") || /\bvimeo\b/.test(hay)) return "vimeo";
  return null;
}

const CORRELATION_TYPE_ALIASES = {
  user: "username",
  repository: "source",
  post: "activity",
  interest: "connection",
  timeline: "activity",
  threat_intel_hub: "threat_intel",
};

export function getEffectiveNodeType(nodeData) {
  if (!nodeData) return "activity";
  if (nodeData.isMoreNode || nodeData.type === "more") return "more";
  if (nodeData.isGroup || nodeData.type === "group") return "group";
  if (nodeData.isRoot || nodeData.type === "entity") return "root";
  const rawVal = String(nodeData.fullIoc || nodeData.label || "").trim();
  if (nodeData.type === "cve" || nodeData.ioc_type === "cve" || /^CVE-\d{4}-\d{4,}$/i.test(rawVal)) {
    return "cve";
  }
  if (nodeData.ioc_type === "ip") return "ip";
  if (nodeData.ioc_type === "domain") return "domain";
  if (nodeData.ioc_type === "hash" || nodeData.ioc_type === "url") return "threat_intel";
  const mapped = CORRELATION_TYPE_ALIASES[nodeData.type] || nodeData.type;
  return GRAPH_TYPE_META[mapped] ? mapped : "activity";
}

export function getNodeIconUri(nodeData, isDark = true) {
  const effType = nodeData?.effType || getEffectiveNodeType(nodeData);
  const brand = effType === "source" || effType === "username" ? detectBrandKey(nodeData) : null;
  const cacheKey = `${isDark ? "d" : "l"}:${brand || effType}`;
  if (ICON_CACHE.has(cacheKey)) return ICON_CACHE.get(cacheKey);

  let uri;
  if (brand && BRAND_SVG[brand]) {
    const bc = BRAND_COLORS[brand] || { dark: "#e4e4e7", light: "#18181b" };
    uri = BRAND_SVG[brand](isDark ? bc.dark : bc.light);
  } else {
    const meta = GRAPH_TYPE_META[effType] || GRAPH_TYPE_META.activity;
    const fn = TYPE_SVG[effType] || TYPE_SVG.activity;
    uri = fn(isDark ? meta.color : meta.lightColor);
  }
  ICON_CACHE.set(cacheKey, uri);
  return uri;
}

export function buildGraphStylesheet(isDark, isTreeMode = true) {
  const labelColor = isDark ? "#e4e4e7" : "#18181b";
  const labelBg = isDark ? "#0b0c10" : "#f8f8fa";
  const edgeColor = isDark ? "#323644" : "#cbd5e1";
  const edgeTextColor = isDark ? "#9ca3af" : "#64748b";

  const typeRules = Object.entries(GRAPH_TYPE_META).map(([key, meta]) => ({
    selector: `node[effType = "${key}"]`,
    style: {
      "border-color": isDark ? meta.color : meta.lightColor,
      "background-color": isDark ? meta.bgDark : meta.bgLight,
    },
  }));

  return [
    {
      selector: "node",
      style: {
        "background-color": isDark ? "#16181f" : "#ffffff",
        "background-image": "data(iconUri)",
        "background-fit": "none",
        "background-width": "54%",
        "background-height": "54%",
        "background-position-x": "50%",
        "background-position-y": "50%",
        "border-width": 2,
        "border-color": isDark ? "#52525b" : "#a1a1aa",
        label: "data(label)",
        color: labelColor,
        "font-family": "Inter, system-ui, sans-serif",
        "font-size": "11px",
        "font-weight": 500,
        "text-valign": "bottom",
        "text-halign": "center",
        "text-margin-y": 7,
        "text-max-width": "130px",
        "text-wrap": "ellipsis",
        "text-background-color": labelBg,
        "text-background-opacity": 0.88,
        "text-background-padding": "3px",
        "text-background-shape": "roundrectangle",
        width: 38,
        height: 38,
      },
    },
    ...typeRules,
    {
      selector: "node[effType = \"group\"]",
      style: {
        shape: "round-rectangle",
        width: 40,
        height: 32,
        "border-width": 1.5,
        "border-style": "solid",
        "font-size": "11px",
        "font-weight": 600,
      },
    },
    {
      selector: "node[?isRoot]",
      style: {
        width: 52,
        height: 52,
        "border-width": 3,
        "font-size": "12.5px",
        "font-weight": 600,
        "background-width": "56%",
        "background-height": "56%",
      },
    },
    {
      selector: "node[?collapsed]",
      style: {
        "border-style": "dashed",
        "border-width": 2.5,
      },
    },
    {
      selector: "node[?isMoreNode]",
      style: {
        shape: "round-rectangle",
        width: 34,
        height: 26,
        "border-style": "dashed",
        "border-width": 1.5,
        "border-color": isDark ? "#38bdf8" : "#0284c7",
        "background-color": isDark ? "#10202e" : "#e0f2fe",
        color: isDark ? "#7dd3fc" : "#0369a1",
        "font-size": "10.5px",
        "font-weight": 600,
      },
    },
    {
      selector: "edge",
      style: {
        width: 1.4,
        "line-color": edgeColor,
        "target-arrow-color": edgeColor,
        "target-arrow-shape": "triangle",
        "arrow-scale": 0.68,
        "curve-style": isTreeMode ? "taxi" : "bezier",
        "taxi-direction": isTreeMode ? "auto" : undefined,
        "taxi-turn": 24,
        "taxi-turn-min-distance": 14,
        label: "data(relationship)",
        "font-family": "JetBrains Mono, monospace",
        "font-size": "8.5px",
        color: edgeTextColor,
        "text-rotation": isTreeMode ? "none" : "autorotate",
        "text-margin-y": -7,
        "text-background-color": labelBg,
        "text-background-opacity": 0.85,
        "text-background-padding": "2px",
        "text-background-shape": "roundrectangle",
        "text-opacity": 0.82,
      },
    },
    {
      selector: "edge[?isCrossLink]",
      style: {
        "curve-style": "unbundled-bezier",
        "control-point-distances": [36],
        "control-point-weights": [0.5],
        "line-style": "dotted",
        "line-color": isDark ? "#475569" : "#94a3b8",
        "target-arrow-color": isDark ? "#475569" : "#94a3b8",
        width: 1.3,
        opacity: 0.72,
      },
    },
    {
      selector: "edge[?aiInferred]",
      style: {
        "curve-style": "unbundled-bezier",
        "control-point-distances": [-40],
        "control-point-weights": [0.5],
        "line-style": "dashed",
        "line-color": "#8b5cf6",
        "target-arrow-color": "#8b5cf6",
        width: 2,
        color: "#a78bfa",
        "text-opacity": 0.95,
      },
    },
    {
      selector: "node.lod-hide-label",
      style: {
        "text-opacity": 0,
        "text-background-opacity": 0,
      },
    },
    {
      selector: "edge.lod-hide-label",
      style: {
        "text-opacity": 0,
        "text-background-opacity": 0,
      },
    },
    {
      selector: "node[?isRoot], node[?isGroup], node[?isMoreNode]",
      style: {
        "text-opacity": 1,
        "text-background-opacity": 0.88,
      },
    },
    {
      selector: "node.hovered",
      style: {
        "text-opacity": 1,
        "text-background-opacity": 0.96,
        "z-index": 999,
        "border-width": 3,
      },
    },
    {
      selector: "node:selected",
      style: {
        "border-width": 3.5,
        "overlay-color": "#3b82f6",
        "overlay-opacity": 0.14,
        "overlay-padding": 5,
        "text-opacity": 1,
        "text-background-opacity": 0.96,
        "z-index": 999,
      },
    },
    { selector: ".dimmed", style: { opacity: 0.16 } },
    { selector: ".focus-dimmed", style: { opacity: 0.08, "text-opacity": 0, "text-background-opacity": 0 } },
    {
      selector: ".highlighted",
      style: {
        opacity: 1,
        "line-color": "#3b82f6",
        "target-arrow-color": "#3b82f6",
        width: 2.2,
        "text-opacity": 1,
        "text-background-opacity": 0.92,
      },
    },
  ];
}

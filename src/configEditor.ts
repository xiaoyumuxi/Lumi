import type { EditorDecoration, EditorDiagnostic } from "nsh/base";

export type ConfigLanguageChoice = "auto" | "yaml" | "json" | "toml" | "ini" | "uri" | "plain";
export type ResolvedConfigLanguage = Exclude<ConfigLanguageChoice, "auto">;

export const CONFIG_LANGUAGE_ITEMS: { value: ConfigLanguageChoice; title: string }[] = [
  { value: "auto", title: "自动识别" },
  { value: "yaml", title: "YAML" },
  { value: "json", title: "JSON" },
  { value: "toml", title: "TOML" },
  { value: "ini", title: "INI / Conf" },
  { value: "uri", title: "节点 URI" },
  { value: "plain", title: "纯文本" },
];

export const CONFIG_LANGUAGE_LABELS: Record<ResolvedConfigLanguage, string> = {
  yaml: "YAML",
  json: "JSON",
  toml: "TOML",
  ini: "INI",
  uri: "URI",
  plain: "TEXT",
};

const NODE_URI_LINE = /^(vless|vmess|trojan|ss|ssr|hysteria2|hy2|tuic|anytls|wireguard|socks5?):\/\//i;

/** Detect the best syntax highlighting language from content and optional format hint. */
export function detectConfigLanguage(text: string, hint?: "Clash" | "sing-box"): ResolvedConfigLanguage {
  const trimmed = text.trimStart();
  if (!trimmed) {
    return hint === "sing-box" ? "json" : "yaml";
  }

  // Strip leading comments (// or /* ... */) when checking JSON / JSONC.
  const withoutLeadingComments = trimmed.replace(/^(?:\s*(?:\/\/[^\n]*|\/\*[\s\S]*?\*\/))+/, "").trimStart();
  if (withoutLeadingComments.startsWith("{") || withoutLeadingComments.startsWith("[")) {
    // Distinguish INI/TOML section header `[General]` from JSON array `["a"]` / `[{...}]`.
    if (withoutLeadingComments.startsWith("[") && /^\[[A-Za-z0-9_.\s-]+\]\s*(?:\r?\n|$)/.test(withoutLeadingComments)) {
      const sample = withoutLeadingComments.slice(0, 1200);
      if (/^[A-Za-z0-9_.-]+\s*=\s*(?:"|'|\[|\{|true|false|\d)/m.test(sample)) {
        return "toml";
      }
      return "ini";
    }
    return "json";
  }

  const lines = trimmed.split(/\r?\n/, 20).map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  if (lines.length > 0 && lines.every((l) => NODE_URI_LINE.test(l))) {
    return "uri";
  }

  if (/^\[[A-Za-z0-9_.\s-]+\]\s*$/m.test(trimmed.slice(0, 1200))) {
    const sample = trimmed.slice(0, 1200);
    if (/^[A-Za-z0-9_.-]+\s*=\s*(?:"|'|\[|\{|true|false|\d)/m.test(sample)) {
      return "toml";
    }
    return "ini";
  }

  if (hint === "sing-box") return "json";
  return "yaml";
}

export function resolveConfigLanguage(
  choice: ConfigLanguageChoice,
  text: string,
  hint?: "Clash" | "sing-box",
): ResolvedConfigLanguage {
  return choice === "auto" ? detectConfigLanguage(text, hint) : choice;
}

/** Map our config language to nsh's built-in syntect language identifier. */
export function toEditorSyntaxLanguage(lang: ResolvedConfigLanguage): string | null {
  switch (lang) {
    case "yaml":
      return "yaml";
    case "json":
      return "json";
    case "toml":
      return "toml";
    case "ini":
      return "ini";
    case "uri":
    case "plain":
      return null;
  }
}

/** Convert a 0-based UTF-16 offset into an EditorPosition. */
function offsetToPos(text: string, offset: number): { line: number; column: number } {
  const clamped = Math.max(0, Math.min(offset, text.length));
  let line = 0;
  let lastBreak = -1;
  for (let i = 0; i < clamped; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
      lastBreak = i;
    }
  }
  return { line, column: clamped - lastBreak - 1 };
}

/**
 * Strip JSONC `//` and `/* ... *\/` comments while preserving exact line/column
 * offsets (replacing comment chars with spaces) and returning their ranges for highlighting.
 */
function scanJsonComments(text: string): {
  stripped: string;
  commentDecorations: EditorDecoration[];
  unclosedCommentOffset: number | null;
} {
  let out = "";
  const commentDecorations: EditorDecoration[] = [];
  let inString = false;
  let escaped = false;
  let i = 0;
  const n = text.length;

  while (i < n) {
    const ch = text[i];
    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      i++;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i++;
      continue;
    }
    if (ch === "/" && i + 1 < n && text[i + 1] === "/") {
      const start = i;
      while (i < n && text[i] !== "\n") {
        out += " ";
        i++;
      }
      commentDecorations.push({
        range: { start: offsetToPos(text, start), end: offsetToPos(text, i) },
        token: "comment",
      });
      continue;
    }
    if (ch === "/" && i + 1 < n && text[i + 1] === "*") {
      const start = i;
      i += 2;
      out += "  ";
      let closed = false;
      while (i < n) {
        if (text[i] === "*" && i + 1 < n && text[i + 1] === "/") {
          out += "  ";
          i += 2;
          closed = true;
          break;
        }
        out += text[i] === "\n" ? "\n" : " ";
        i++;
      }
      commentDecorations.push({
        range: { start: offsetToPos(text, start), end: offsetToPos(text, i) },
        token: "comment",
      });
      if (!closed) {
        return { stripped: out, commentDecorations, unclosedCommentOffset: start };
      }
      continue;
    }
    out += ch;
    i++;
  }
  return { stripped: out, commentDecorations, unclosedCommentOffset: null };
}

/** Build custom syntax decorations for node share URIs (`vless://`, `hysteria2://`, etc.). */
function buildUriDecorations(text: string): EditorDecoration[] {
  const decs: EditorDecoration[] = [];
  const lines = text.split("\n");
  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const line = lines[lineIdx];
    const trimmed = line.trim();
    if (!trimmed) continue;
    const indent = line.length - line.trimStart().length;
    if (trimmed.startsWith("#") || trimmed.startsWith("//")) {
      decs.push({
        range: { start: { line: lineIdx, column: indent }, end: { line: lineIdx, column: line.length } },
        token: "comment",
      });
      continue;
    }
    const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)/.exec(trimmed);
    if (!schemeMatch) continue;

    const schemeEnd = indent + schemeMatch[1].length;
    decs.push({
      range: { start: { line: lineIdx, column: indent }, end: { line: lineIdx, column: schemeEnd } },
      token: "keyword",
    });

    const hashIdx = line.indexOf("#", schemeEnd);
    const bodyEnd = hashIdx >= 0 ? hashIdx : line.length;
    if (hashIdx >= 0) {
      decs.push({
        range: { start: { line: lineIdx, column: hashIdx }, end: { line: lineIdx, column: line.length } },
        token: "comment",
      });
    }

    const qIdx = line.indexOf("?", schemeEnd);
    const authorityEnd = qIdx >= 0 && qIdx < bodyEnd ? qIdx : bodyEnd;
    const atIdx = line.indexOf("@", schemeEnd);
    const hostStart = atIdx >= 0 && atIdx < authorityEnd ? atIdx + 1 : schemeEnd;
    if (atIdx >= 0 && atIdx < authorityEnd) {
      decs.push({
        range: { start: { line: lineIdx, column: schemeEnd }, end: { line: lineIdx, column: atIdx } },
        token: "string",
      });
    }

    const authority = line.slice(hostStart, authorityEnd);
    const portMatch = /:(\d+)(?:\/|$)/.exec(authority);
    if (portMatch) {
      const hostEnd = hostStart + portMatch.index;
      if (hostEnd > hostStart) {
        decs.push({
          range: { start: { line: lineIdx, column: hostStart }, end: { line: lineIdx, column: hostEnd } },
          token: "title",
        });
      }
      const portStart = hostEnd + 1;
      decs.push({
        range: {
          start: { line: lineIdx, column: portStart },
          end: { line: lineIdx, column: portStart + portMatch[1].length },
        },
        token: "number",
      });
    } else if (authorityEnd > hostStart) {
      decs.push({
        range: { start: { line: lineIdx, column: hostStart }, end: { line: lineIdx, column: authorityEnd } },
        token: "title",
      });
    }

    if (qIdx >= 0 && qIdx < bodyEnd) {
      let pos = qIdx + 1;
      while (pos < bodyEnd) {
        const amp = line.indexOf("&", pos);
        const segEnd = amp >= 0 && amp < bodyEnd ? amp : bodyEnd;
        const eq = line.indexOf("=", pos);
        if (eq > pos && eq < segEnd) {
          decs.push({
            range: { start: { line: lineIdx, column: pos }, end: { line: lineIdx, column: eq } },
            token: "attr",
          });
          decs.push({
            range: { start: { line: lineIdx, column: eq + 1 }, end: { line: lineIdx, column: segEnd } },
            token: "string",
          });
        } else if (segEnd > pos) {
          decs.push({
            range: { start: { line: lineIdx, column: pos }, end: { line: lineIdx, column: segEnd } },
            token: "attr",
          });
        }
        pos = segEnd + 1;
      }
    }
  }
  return decs;
}

export interface ConfigAnalysis {
  language: ResolvedConfigLanguage;
  decorations: EditorDecoration[];
  diagnostics: EditorDiagnostic[];
  statusText: string;
  hasError: boolean;
}

/** Validate JSON/JSONC, YAML, or URI text and return syntax decorations + live diagnostics. */
export function analyzeConfigText(text: string, lang: ResolvedConfigLanguage): ConfigAnalysis {
  if (!text.trim()) {
    return {
      language: lang,
      decorations: [],
      diagnostics: [],
      statusText: `${CONFIG_LANGUAGE_LABELS[lang]} · 空配置`,
      hasError: false,
    };
  }

  if (lang === "json") {
    const { stripped, commentDecorations, unclosedCommentOffset } = scanJsonComments(text);
    if (unclosedCommentOffset !== null) {
      const start = offsetToPos(text, unclosedCommentOffset);
      return {
        language: lang,
        decorations: commentDecorations,
        diagnostics: [
          {
            range: { start, end: { line: start.line, column: start.column + 2 } },
            severity: "error",
            message: "块注释 /* 未闭合",
            source: "JSON",
          },
        ],
        statusText: `第 ${start.line + 1} 行：块注释未闭合`,
        hasError: true,
      };
    }
    try {
      JSON.parse(stripped);
      return {
        language: lang,
        decorations: commentDecorations,
        diagnostics: [],
        statusText: commentDecorations.length > 0 ? "JSONC 语法正常" : "JSON 语法正常",
        hasError: false,
      };
    } catch (err: any) {
      const msg = String(err?.message ?? err ?? "JSON 语法错误");
      const pos = extractJsonErrorPos(stripped, msg);
      return {
        language: lang,
        decorations: commentDecorations,
        diagnostics: [
          {
            range: { start: pos, end: { line: pos.line, column: pos.column + 1 } },
            severity: "error",
            message: msg,
            source: "JSON",
          },
        ],
        statusText: `第 ${pos.line + 1} 行第 ${pos.column + 1} 列：${msg}`,
        hasError: true,
      };
    }
  }

  if (lang === "yaml") {
    const diagnostics = validateYamlLight(text);
    const hasError = diagnostics.some((d) => (d.severity ?? "error") === "error");
    return {
      language: lang,
      decorations: [],
      diagnostics,
      statusText:
        diagnostics.length === 0
          ? "YAML 检查通过"
          : `第 ${diagnostics[0].range.start.line + 1} 行：${diagnostics[0].message}`,
      hasError,
    };
  }

  if (lang === "uri") {
    const decorations = buildUriDecorations(text);
    const diagnostics: EditorDiagnostic[] = [];
    let validCount = 0;
    const lines = text.split("\n");
    for (let i = 0; i < lines.length; i++) {
      const t = lines[i].trim();
      if (!t || t.startsWith("#") || t.startsWith("//")) continue;
      if (NODE_URI_LINE.test(t)) {
        validCount++;
      } else {
        const indent = lines[i].length - lines[i].trimStart().length;
        diagnostics.push({
          range: { start: { line: i, column: indent }, end: { line: i, column: lines[i].length } },
          severity: "warning",
          message: "未识别的节点协议前缀",
          source: "URI",
        });
      }
    }
    return {
      language: lang,
      decorations,
      diagnostics,
      statusText:
        diagnostics.length > 0
          ? `检测到 ${validCount} 条节点链接，${diagnostics.length} 行待核对`
          : `检测到 ${validCount} 条节点链接`,
      hasError: false,
    };
  }

  return {
    language: lang,
    decorations: [],
    diagnostics: [],
    statusText: `${CONFIG_LANGUAGE_LABELS[lang]} 高亮已启用`,
    hasError: false,
  };
}

function extractJsonErrorPos(text: string, msg: string): { line: number; column: number } {
  const lc = /line\s+(\d+)\s+column\s+(\d+)/i.exec(msg);
  if (lc) {
    return { line: Math.max(0, Number(lc[1]) - 1), column: Math.max(0, Number(lc[2]) - 1) };
  }
  const posMatch = /position\s+(\d+)/i.exec(msg);
  if (posMatch) {
    return offsetToPos(text, Number(posMatch[1]));
  }
  // QuickJS often reports errors without byte offset; scan for common causes (trailing comma / unclosed bracket).
  const trailingComma = /,\s*([}\]])/.exec(text);
  if (trailingComma && trailingComma.index !== undefined) {
    return offsetToPos(text, trailingComma.index);
  }
  return { line: 0, column: 0 };
}

function validateYamlLight(text: string): EditorDiagnostic[] {
  const diags: EditorDiagnostic[] = [];
  const lines = text.split("\n");
  let inBlockScalarIndent: number | null = null;

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].replace(/\r$/, "");
    const trimmed = raw.trim();

    if (inBlockScalarIndent !== null) {
      if (!trimmed) continue;
      const curIndent = raw.length - raw.trimStart().length;
      if (curIndent > inBlockScalarIndent) continue;
      inBlockScalarIndent = null;
    }

    if (!trimmed || trimmed.startsWith("#")) continue;

    // 1. YAML forbids tab characters in leading indentation.
    const leadMatch = /^([ \t]+)/.exec(raw);
    if (leadMatch && leadMatch[1].includes("\t")) {
      const tabCol = leadMatch[1].indexOf("\t");
      diags.push({
        range: { start: { line: i, column: tabCol }, end: { line: i, column: tabCol + 1 } },
        severity: "error",
        message: "YAML 不允许使用 Tab 缩进，请改为空格（或点击格式化）",
        source: "YAML",
      });
      if (diags.length >= 20) break;
      continue;
    }

    // Detect YAML block scalar (`|` or `>`).
    if (/:\s*[|>][+-]?\d*\s*(?:#.*)?$/.test(raw)) {
      inBlockScalarIndent = raw.length - raw.trimStart().length;
      continue;
    }

    // 2. Check unclosed single/double quotes on single-line mappings/items.
    let quote: '"' | "'" | null = null;
    let quoteCol = 0;
    let escaped = false;
    for (let c = 0; c < raw.length; c++) {
      const ch = raw[c];
      if (quote === '"') {
        if (escaped) {
          escaped = false;
        } else if (ch === "\\") {
          escaped = true;
        } else if (ch === '"') {
          quote = null;
        }
      } else if (quote === "'") {
        if (ch === "'") {
          if (c + 1 < raw.length && raw[c + 1] === "'") {
            c++;
          } else {
            quote = null;
          }
        }
      } else {
        if (ch === "#" && (c === 0 || raw[c - 1] === " ")) {
          break;
        }
        if (ch === '"' || ch === "'") {
          quote = ch;
          quoteCol = c;
        }
      }
    }
    if (quote !== null) {
      diags.push({
        range: { start: { line: i, column: quoteCol }, end: { line: i, column: raw.length } },
        severity: "warning",
        message: `引号 ${quote} 可能未闭合`,
        source: "YAML",
      });
      if (diags.length >= 20) break;
    }
  }
  return diags;
}

/** Format JSON (pretty 2-space) or normalize YAML indentation (tabs -> 2 spaces, trim trailing spaces). */
export function formatConfigText(
  text: string,
  lang: ResolvedConfigLanguage,
): { ok: true; value: string; note: string } | { ok: false; error: string } {
  if (lang === "json") {
    const { stripped, commentDecorations, unclosedCommentOffset } = scanJsonComments(text);
    if (unclosedCommentOffset !== null) {
      return { ok: false, error: "块注释未闭合，无法格式化 JSON" };
    }
    if (commentDecorations.length > 0) {
      return { ok: false, error: "当前 JSON 包含注释，直接格式化会丢失注释，已取消" };
    }
    try {
      const parsed = JSON.parse(stripped);
      return { ok: true, value: JSON.stringify(parsed, null, 2) + "\n", note: "已格式化 JSON" };
    } catch (err: any) {
      return { ok: false, error: `JSON 语法错误，无法格式化：${err?.message ?? err}` };
    }
  }
  if (lang === "yaml") {
    const formatted = text
      .split(/\r?\n/)
      .map((line) => {
        const leading = /^([ \t]*)/.exec(line)?.[1] ?? "";
        const rest = line.slice(leading.length).replace(/[ \t]+$/, "");
        return leading.replace(/\t/g, "  ") + rest;
      })
      .join("\n");
    return { ok: true, value: formatted, note: "已规范 YAML 缩进与行尾空格" };
  }
  return { ok: false, error: `当前格式 (${CONFIG_LANGUAGE_LABELS[lang]}) 暂不支持自动格式化` };
}

export function formatConfigMetrics(text: string): string {
  const lines = text ? text.split("\n").length : 0;
  const bytes = text.length;
  const size = bytes >= 1024 ? `${(bytes / 1024).toFixed(1)} KB` : `${bytes} B`;
  return `${lines} 行 · ${size}`;
}

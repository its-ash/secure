import { createHighlighter, type Highlighter } from "shiki";

const BUNDLED_LANGS = [
  "sql",
  "javascript",
  "typescript",
  "python",
  "bash",
  "c",
  "yaml",
  "json",
  "http",
  "xml",
  "dockerfile",
  "hcl",
  "powershell",
  "html",
  "graphql",
] as const;

type BundledLang = (typeof BUNDLED_LANGS)[number];
type HighlightLang = BundledLang | "plaintext";

const LANG_ALIASES: Record<string, HighlightLang> = {
  js: "javascript",
  ts: "typescript",
  tsx: "typescript",
  jsx: "javascript",
  sh: "bash",
  zsh: "bash",
  shell: "bash",
  yml: "yaml",
  terraform: "hcl",
  tf: "hcl",
  rego: "hcl",
  ps1: "powershell",
  pwsh: "powershell",
  txt: "plaintext",
  text: "plaintext",
  plaintext: "plaintext",
  sigma: "yaml",
  yara: "c",
  asm: "plaintext",
  nasm: "plaintext",
  cypher: "sql",
  kql: "sql",
  spl: "sql",
  ebpf: "c",
};

const globalForShiki = globalThis as unknown as {
  __secMasteryHighlighterPromise?: Promise<Highlighter>;
};

async function getHighlighterInstance(): Promise<Highlighter> {
  if (!globalForShiki.__secMasteryHighlighterPromise) {
    globalForShiki.__secMasteryHighlighterPromise = createHighlighter({
      themes: ["github-light", "github-dark"],
      langs: [...BUNDLED_LANGS],
    });
  }
  return globalForShiki.__secMasteryHighlighterPromise;
}

function normalizeLang(raw: string): HighlightLang {
  const lower = raw.trim().toLowerCase();
  if ((BUNDLED_LANGS as readonly string[]).includes(lower)) {
    return lower as BundledLang;
  }
  return LANG_ALIASES[lower] ?? "plaintext";
}

export async function highlightCode(code: string, language: string): Promise<string> {
  const highlighter = await getHighlighterInstance();
  const lang = normalizeLang(language);
  try {
    return highlighter.codeToHtml(code, {
      lang,
      themes: {
        light: "github-light",
        dark: "github-dark",
      },
      defaultColor: false,
    });
  } catch {
    return highlighter.codeToHtml(code, {
      lang: "plaintext",
      themes: {
        light: "github-light",
        dark: "github-dark",
      },
      defaultColor: false,
    });
  }
}

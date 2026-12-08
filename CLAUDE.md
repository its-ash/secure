# SecMastery 126 - Cybersecurity Learning Platform

## Stack
- Next.js 16 (App Router, static export `output: 'export'`, `trailingSlash: true`)
- React 19, TypeScript (strict mode)
- Tailwind CSS v4 (`@tailwindcss/postcss`, CSS-first `@theme`, `oklch()`, `light-dark()`)
- Shiki (build-time dual-theme syntax highlighting in Server Components only)
- Lucide React icons, `pnpm` package manager

## Commands
- `make run` - Start local dev server (`pnpm dev`)
- `make start` - Build static export (`out/`), sync to `docs/` with `.nojekyll`
- `make deploy` - Commit to `main` with conventional commit message and push

## Architecture
- `src/types/curriculum.ts` - Core domain types (`Technique`, `Stage`, `RoadmapPhase`)
- `src/data/stages-meta.ts` - 10 stages and 5-phase 10-month roadmap
- `src/data/stages/*.ts` - 11 modular files covering techniques #1 through #126
- `src/data/curriculum.ts` - Aggregated exports and lightweight client search index
- `src/lib/highlight.ts` - Cached Shiki highlighter (server-only)
- `src/lib/progress.tsx` - Client-side `localStorage` mastery/bookmark/step persistence

## Conventions
- Keep Shiki highlighting strictly inside Server Components; pass pre-rendered HTML strings to client wrappers.
- Never pass full technique deep objects into client components; pass lightweight projections.
- Use CSS `light-dark()` tokens with `<meta name="color-scheme">` rather than `dark:` utility sprawl.
- Use native `<dialog>` and `<details>` primitives where applicable.
- Do not add `.env` to `.gitignore`.

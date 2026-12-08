# SecMastery 121 - Cybersecurity Learning Platform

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
- `src/data/stages-meta.ts` - 9 stages and 4-phase 8-month roadmap
- `src/data/stages/*.ts` - 10 modular files covering techniques #1 through #121
- `src/data/curriculum.ts` - Aggregated exports and lightweight client search index
- `src/lib/highlight.ts` - Cached Shiki highlighter (server-only)
- `src/lib/progress.tsx` - Client-side `localStorage` mastery/bookmark/step persistence

## Conventions
- Keep Shiki highlighting strictly inside Server Components; pass pre-rendered HTML strings to client wrappers.
- Never pass full 121-technique deep objects into client components; pass lightweight projections.
- Use CSS `light-dark()` tokens with `<meta name="color-scheme">` rather than `dark:` utility sprawl.
- Use native `<dialog>` and `<details>` primitives where applicable.
- Do not add `.env` to `.gitignore`.

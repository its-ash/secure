import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

const ROOT = process.cwd();
const SRC_DIR = join(ROOT, "src");

function walk(dir) {
  const results = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      results.push(...walk(full));
    } else if (full.endsWith(".ts") || full.endsWith(".tsx") || full.endsWith(".css")) {
      results.push(full);
    }
  }
  return results;
}

const files = walk(SRC_DIR);
const textErrors = [];

for (const file of files) {
  const content = readFileSync(file, "utf8");
  if (content.includes("\u2014")) {
    textErrors.push(`Em-dash found in ${file}`);
  }
  if (/\b(TODO|TBD|Lorem Ipsum)\b/.test(content)) {
    textErrors.push(`Placeholder marker found in ${file}`);
  }
}

if (textErrors.length > 0) {
  console.error("Static text errors:\n" + textErrors.join("\n"));
  process.exit(1);
}

const { STAGES } = await import("../src/data/stages-meta.ts");
const { stage1aTechniques } = await import("../src/data/stages/stage-1a.ts");
const { stage1bTechniques } = await import("../src/data/stages/stage-1b.ts");
const { stage2Techniques } = await import("../src/data/stages/stage-2.ts");
const { stage3Techniques } = await import("../src/data/stages/stage-3.ts");
const { stage4Techniques } = await import("../src/data/stages/stage-4.ts");
const { stage5Techniques } = await import("../src/data/stages/stage-5.ts");
const { stage6Techniques } = await import("../src/data/stages/stage-6.ts");
const { stage7Techniques } = await import("../src/data/stages/stage-7.ts");
const { stage8Techniques } = await import("../src/data/stages/stage-8.ts");
const { stage9Techniques } = await import("../src/data/stages/stage-9.ts");
const { stage10Techniques } = await import("../src/data/stages/stage-10.ts");

const ALL_TECHNIQUES = [
  ...stage1aTechniques,
  ...stage1bTechniques,
  ...stage2Techniques,
  ...stage3Techniques,
  ...stage4Techniques,
  ...stage5Techniques,
  ...stage6Techniques,
  ...stage7Techniques,
  ...stage8Techniques,
  ...stage9Techniques,
  ...stage10Techniques,
].sort((a, b) => a.id - b.id);

// Optional filter: `node scripts/validate-curriculum.mjs stage-3` checks only that stage file.
const FILE_FILTER = process.argv[2];
const FILE_MAP = {
  "stage-1a": stage1aTechniques,
  "stage-1b": stage1bTechniques,
  "stage-2": stage2Techniques,
  "stage-3": stage3Techniques,
  "stage-4": stage4Techniques,
  "stage-5": stage5Techniques,
  "stage-6": stage6Techniques,
  "stage-7": stage7Techniques,
  "stage-8": stage8Techniques,
  "stage-9": stage9Techniques,
  "stage-10": stage10Techniques,
};
if (FILE_FILTER && !FILE_MAP[FILE_FILTER]) {
  console.error(`Unknown stage file "${FILE_FILTER}". Use one of: ${Object.keys(FILE_MAP).join(", ")}`);
  process.exit(1);
}
const TECHNIQUES = FILE_FILTER ? FILE_MAP[FILE_FILTER] : ALL_TECHNIQUES;

const MIN = {
  subtopics: 4,
  caveats: 3,
  edgeCases: 3,
  walkthrough: 4,
  verificationSteps: 4,
  tools: 3,
  detection: 3,
  codeLines: 6,
};
const codeLines = (code) => code.split("\n").filter((line) => line.trim()).length;
const isBlank = (v) => typeof v !== "string" || !v.trim();

const schemaErrors = [];

if (STAGES.length !== 10) {
  schemaErrors.push(`Expected 10 stages, got ${STAGES.length}`);
}

const MAX_ID = ALL_TECHNIQUES.length;

if (ALL_TECHNIQUES.length < 1) {
  schemaErrors.push("No techniques loaded");
}

const slugSet = new Set();

ALL_TECHNIQUES.forEach((t, idx) => {
  if (t.id !== idx + 1) {
    schemaErrors.push(`Expected technique id ${idx + 1}, got ${t.id}`);
  }
});

TECHNIQUES.forEach((t) => {
  if (!/^\d{2,3}-[a-z0-9-]+$/.test(t.slug)) {
    schemaErrors.push(`Invalid slug format for #${t.id}: ${t.slug}`);
  }
  if (slugSet.has(t.slug)) {
    schemaErrors.push(`Duplicate slug: ${t.slug}`);
  }
  slugSet.add(t.slug);

  const counts = {
    subtopics: t.subtopics?.length ?? 0,
    caveats: t.caveats?.length ?? 0,
    edgeCases: t.edgeCases?.length ?? 0,
    walkthrough: t.practicalExample?.walkthrough?.length ?? 0,
    verificationSteps: t.handsOnPractice?.verificationSteps?.length ?? 0,
    tools: t.handsOnPractice?.tools?.length ?? 0,
    detection: t.detection?.length ?? 0,
  };
  for (const [key, count] of Object.entries(counts)) {
    if (count < MIN[key]) schemaErrors.push(`#${t.id} has ${count} ${key} (min ${MIN[key]})`);
  }
  for (const [key, snippet] of [
    ["vulnerableOrAttack", t.practicalExample?.vulnerableOrAttack],
    ["hardenedOrDefense", t.practicalExample?.hardenedOrDefense],
  ]) {
    if (!snippet || isBlank(snippet.code)) {
      schemaErrors.push(`#${t.id} missing ${key} code`);
      continue;
    }
    if (codeLines(snippet.code) < MIN.codeLines) {
      schemaErrors.push(`#${t.id} ${key} has ${codeLines(snippet.code)} code lines (min ${MIN.codeLines})`);
    }
    for (const field of ["language", "filename", "annotation"]) {
      if (isBlank(snippet[field])) schemaErrors.push(`#${t.id} ${key} missing ${field}`);
    }
  }
  for (const d of t.detection ?? []) {
    if (isBlank(d.source) || isBlank(d.signal)) schemaErrors.push(`#${t.id} has an empty detection entry`);
  }
  for (const e of t.edgeCases ?? []) {
    if (isBlank(e.title) || isBlank(e.scenario) || isBlank(e.mitigation)) {
      schemaErrors.push(`#${t.id} has an incomplete edge case`);
    }
  }
  for (const c of t.caveats ?? []) {
    if (isBlank(c.title) || isBlank(c.detail)) schemaErrors.push(`#${t.id} has an incomplete caveat`);
  }
  for (const relId of t.relatedIds) {
    if (relId < 1 || relId > MAX_ID || relId === t.id) {
      schemaErrors.push(`#${t.id} has invalid relatedId: ${relId}`);
    }
  }
});

if (schemaErrors.length > 0) {
  console.error("Curriculum schema errors:\n" + schemaErrors.join("\n"));
  process.exit(1);
}

const { PLAYBOOK_ANATOMY, REAL_WORLD_CASES, ROLE_GUIDE, STAGE_GUIDES, STUDY_LOOP } =
  await import("../src/data/learning.ts");

const learningErrors = [];

const techniqueById = new Map(ALL_TECHNIQUES.map((t) => [t.id, t]));
const stageIds = new Set(STAGES.map((s) => s.id));

if (PLAYBOOK_ANATOMY.length < 6) {
  learningErrors.push(`PLAYBOOK_ANATOMY has ${PLAYBOOK_ANATOMY.length} parts (min 6)`);
}
if (STUDY_LOOP.length < 3) {
  learningErrors.push(`STUDY_LOOP has ${STUDY_LOOP.length} steps (min 3)`);
}
if (ROLE_GUIDE.length !== 3) {
  learningErrors.push(`ROLE_GUIDE has ${ROLE_GUIDE.length} roles (expected 3)`);
}
for (const part of [...PLAYBOOK_ANATOMY, ...STUDY_LOOP]) {
  if (isBlank(part.title) || isBlank(part.detail)) {
    learningErrors.push(`Incomplete learning entry: ${part.title || "(untitled)"}`);
  }
}
for (const role of ROLE_GUIDE) {
  if (isBlank(role.role) || isBlank(role.meaning) || isBlank(role.useItFor)) {
    learningErrors.push(`Incomplete role guide entry: ${role.role || "(unnamed)"}`);
  }
}

const guidedStages = new Set();
for (const guide of STAGE_GUIDES) {
  if (!stageIds.has(guide.stageId)) {
    learningErrors.push(`Stage guide references unknown stage ${guide.stageId}`);
  }
  if (guidedStages.has(guide.stageId)) {
    learningErrors.push(`Duplicate stage guide for stage ${guide.stageId}`);
  }
  guidedStages.add(guide.stageId);
  for (const key of ["implement", "prevent", "detect"]) {
    if (guide[key].length < 3) {
      learningErrors.push(`Stage ${guide.stageId} has ${guide[key].length} ${key} items (min 3)`);
    }
    for (const item of guide[key]) {
      if (isBlank(item)) learningErrors.push(`Stage ${guide.stageId} has an empty ${key} item`);
    }
  }
  if (isBlank(guide.threatInOneLine)) {
    learningErrors.push(`Stage ${guide.stageId} is missing threatInOneLine`);
  }
  if (isBlank(guide.misconception?.title) || isBlank(guide.misconception?.detail)) {
    learningErrors.push(`Stage ${guide.stageId} has an incomplete misconception`);
  }
}
for (const id of stageIds) {
  if (!guidedStages.has(id)) learningErrors.push(`Stage ${id} has no study guide`);
}

const caseIds = new Set();
for (const incident of REAL_WORLD_CASES) {
  if (caseIds.has(incident.id)) {
    learningErrors.push(`Duplicate real-world case id: ${incident.id}`);
  }
  caseIds.add(incident.id);
  if (!stageIds.has(incident.stageId)) {
    learningErrors.push(`Case "${incident.id}" references unknown stage ${incident.stageId}`);
  }
  if (!Number.isInteger(incident.year) || incident.year < 1990 || incident.year > 2030) {
    learningErrors.push(`Case "${incident.id}" has an implausible year: ${incident.year}`);
  }
  for (const field of ["title", "whatHappened", "rootCause", "lesson"]) {
    if (isBlank(incident[field])) {
      learningErrors.push(`Case "${incident.id}" is missing ${field}`);
    }
  }
  if (incident.techniqueIds.length < 1) {
    learningErrors.push(`Case "${incident.id}" references no techniques`);
  }
  let sameStage = 0;
  for (const techId of incident.techniqueIds) {
    const technique = techniqueById.get(techId);
    if (!technique) {
      learningErrors.push(`Case "${incident.id}" references unknown technique #${techId}`);
      continue;
    }
    if (technique.stageId === incident.stageId) sameStage += 1;
  }
  if (incident.techniqueIds.length > 0 && sameStage === 0) {
    learningErrors.push(
      `Case "${incident.id}" is filed under stage ${incident.stageId} but links no technique from that stage`,
    );
  }
}

const coveredStages = new Set(REAL_WORLD_CASES.map((c) => c.stageId));
for (const id of stageIds) {
  if (!coveredStages.has(id)) learningErrors.push(`Stage ${id} has no real-world case`);
}

if (learningErrors.length > 0) {
  console.error("Learning content errors:\n" + learningErrors.join("\n"));
  process.exit(1);
}

console.log(
  `Validation passed${FILE_FILTER ? ` for ${FILE_FILTER}` : ""}: ${TECHNIQUES.length} techniques checked, 0 em-dashes, 0 placeholders.`,
);

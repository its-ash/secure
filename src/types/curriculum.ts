export type TechniqueType = "Offensive" | "Defensive" | "Both";
export type Difficulty = "Foundation" | "Intermediate" | "Advanced" | "Expert";

export interface InstantExamples {
  small: string;
  tricky: string;
}

export interface Subtopic {
  title: string;
  explanation: string;
  keyMechanism: string;
  example: string;
}

export interface CodeSnippet {
  language: string;
  filename: string;
  code: string;
  annotation: string;
}

export interface PracticalExample {
  title: string;
  scenario: string;
  vulnerableOrAttack: CodeSnippet;
  hardenedOrDefense: CodeSnippet;
  walkthrough: string[];
}

export interface Caveat {
  title: string;
  detail: string;
  example: string;
}

export interface EdgeCase {
  title: string;
  scenario: string;
  mitigation: string;
  example: string;
}

export interface DetectionSignal {
  source: string;
  signal: string;
  example: string;
}

export interface HandsOnPractice {
  labIdea: string;
  tools: string[];
  verificationSteps: string[];
}

export interface Technique {
  id: number;
  slug: string;
  stageId: number;
  title: string;
  type: TechniqueType;
  difficulty: Difficulty;
  summary: string;
  mentalModel: string;
  instantExamples: InstantExamples;
  standards: string[];
  subtopics: Subtopic[];
  practicalExample: PracticalExample;
  caveats: Caveat[];
  edgeCases: EdgeCase[];
  detection?: DetectionSignal[];
  handsOnPractice: HandsOnPractice;
  relatedIds: number[];
}

export interface Stage {
  id: number;
  slug: string;
  shortTitle: string;
  title: string;
  overview: string;
  contextNote: string;
  quickExample: string;
  techniqueRange: [number, number];
  keyFrameworks: string[];
}

export interface RoadmapPhase {
  id: string;
  months: string;
  title: string;
  stageIds: number[];
  summary: string;
  quickExample: string;
  goals: string[];
  freeLabs: Array<{ name: string; focus: string }>;
  milestoneDeliverable: string;
}

export interface CatalogItem {
  id: number;
  slug: string;
  stageId: number;
  title: string;
  type: TechniqueType;
  difficulty: Difficulty;
  summary: string;
  quickExample: string;
  standards: string[];
  tools: string[];
  subtopicTitles: string[];
}

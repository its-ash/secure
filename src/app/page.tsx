import { getCatalogItems, ROADMAP_TOTAL_MONTHS, STAGES } from "@/data/curriculum";
import { HomeShowcase } from "@/components/HomeShowcase";
import { CatalogExplorer } from "@/components/CatalogExplorer";

export default function HomePage() {
  const catalogItems = getCatalogItems();

  return (
    <div className="w-full">
      <HomeShowcase items={catalogItems} stages={STAGES} roadmapMonths={ROADMAP_TOTAL_MONTHS} />

      <div
        id="catalog"
        className="mx-auto max-w-[1440px] scroll-mt-24 px-4 py-12 sm:px-8 sm:py-16"
      >
        <CatalogExplorer items={catalogItems} stages={STAGES} />
      </div>
    </div>
  );
}

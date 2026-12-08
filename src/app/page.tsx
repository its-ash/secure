import { getCatalogItems, STAGES } from "@/data/curriculum";
import { HomeShowcase } from "@/components/HomeShowcase";
import { CatalogExplorer } from "@/components/CatalogExplorer";

export default function HomePage() {
  const catalogItems = getCatalogItems();

  return (
    <div className="w-full">
      <HomeShowcase items={catalogItems} stages={STAGES} />

      <div
        id="catalog"
        className="mx-auto max-w-7xl scroll-mt-24 px-4 py-12 sm:px-6 sm:py-16 lg:px-8"
      >
        <CatalogExplorer items={catalogItems} stages={STAGES} />
      </div>
    </div>
  );
}

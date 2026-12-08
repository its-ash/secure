import type { Metadata } from "next";
import {
  DM_Sans,
  JetBrains_Mono,
  Plus_Jakarta_Sans,
  Source_Serif_4,
} from "next/font/google";
import "@/app/globals.css";
import { ProgressProvider } from "@/lib/progress";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { getCatalogItems } from "@/data/curriculum";

const plusJakarta = Plus_Jakarta_Sans({
  subsets: ["latin"],
  weight: ["600", "700", "800"],
  variable: "--font-plus-jakarta",
  display: "swap",
});

const dmSans = DM_Sans({
  subsets: ["latin"],
  weight: ["400", "500", "600", "700"],
  variable: "--font-dm-sans",
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  weight: ["400", "500", "600"],
  variable: "--font-jetbrains-mono",
  display: "swap",
});

const sourceSerif = Source_Serif_4({
  subsets: ["latin"],
  weight: ["400", "500", "600", "700"],
  style: ["normal", "italic"],
  variable: "--font-source-serif",
  display: "swap",
  preload: false,
});

export const metadata: Metadata = {
  title: {
    default: "SecMastery 121 - Cybersecurity Learning Reference",
    template: "%s | SecMastery 121",
  },
  description:
    "Clean, reader-first 9-stage, 121-technique cybersecurity curriculum covering web/API security, binary defenses, AD/Zero Trust, cloud/K8s, supply chain, PQC, DFIR, and AI/MCP defense.",
};

const INIT_PREFS_SCRIPT = `(function(){try{var m=document.querySelector('meta[name="color-scheme"]');var s=localStorage.getItem("color-scheme");if(m&&(s==="light"||s==="dark")){m.content=s;}var r=localStorage.getItem("sec-reader-prefs-v1");if(r){var p=JSON.parse(r);var d=document.documentElement.dataset;if(p&&(p.scale==="compact"||p.scale==="comfortable"||p.scale==="large")){d.readerScale=p.scale;}if(p&&p.font==="serif"){d.readerFont="serif";}if(p&&p.measure==="comfortable"){d.readerMeasure="comfortable";}}}catch(e){}})();`;

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  const searchItems = getCatalogItems();

  return (
    <html
      lang="en"
      className={`${plusJakarta.variable} ${dmSans.variable} ${jetbrainsMono.variable} ${sourceSerif.variable}`}
      suppressHydrationWarning
    >
      <head>
        <meta name="color-scheme" content="light dark" suppressHydrationWarning />
        <script dangerouslySetInnerHTML={{ __html: INIT_PREFS_SCRIPT }} />
      </head>
      <body className="flex min-h-dvh flex-col bg-canvas text-foreground antialiased">
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-full focus:border focus:border-border-ink focus:bg-pop-yellow focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-on-pop"
        >
          Skip to main content
        </a>
        <ProgressProvider>
          <SiteHeader searchItems={searchItems} />
          <main id="main-content" tabIndex={-1} className="w-full flex-1 outline-none">
            {children}
          </main>
          <SiteFooter />
        </ProgressProvider>
      </body>
    </html>
  );
}

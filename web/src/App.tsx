import { lazy, Suspense, useEffect } from "react";
import Receipt from "./Receipt";
import Site from "./Site";

// the analyst portal is a separate, laptop-first app; citizens never download it
const Portal = lazy(() => import("./Portal"));

// pages that must never reach a search index: the analyst desk and every shared signed answer
function NoIndex({ children }: { children: React.ReactNode }) {
  useEffect(() => {
    const m = document.createElement("meta");
    m.name = "robots";
    m.content = "noindex, nofollow";
    document.head.appendChild(m);
    return () => { m.remove(); };
  }, []);
  return <>{children}</>;
}

export default function App() {
  if (location.pathname.startsWith("/analyst")) {
    return <NoIndex><Suspense fallback={<div className="boot">CheckAm Intel</div>}><Portal /></Suspense></NoIndex>;
  }
  const rc = location.pathname.match(/^\/v\/(C-[0-9a-f]{8,16})\/?$/);
  if (rc) return <NoIndex><Receipt id={rc[1]} /></NoIndex>;
  return <Site />;
}

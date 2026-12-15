import { lazy, StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Toaster } from "sonner";
import { ApiError } from "./lib/api";
import { useTheme } from "./lib/hooks";
import { Shell } from "./components/shell";
import { Empty } from "./components/common";
import { TooltipProvider } from "./components/ui/tooltip";
import "./index.css";

const Overview = lazy(() => import("./pages/overview"));
const Live = lazy(() => import("./pages/live"));
const Sources = lazy(() => import("./pages/sources"));
const SourceDetail = lazy(() => import("./pages/source-detail"));
const Explorer = lazy(() => import("./pages/explorer"));
const Rpki = lazy(() => import("./pages/rpki"));
const ObjectPage = lazy(() => import("./pages/object"));
const Guide = lazy(() => import("./pages/guide"));
const PrefixLists = lazy(() => import("./pages/prefix-lists"));
const About = lazy(() => import("./pages/about"));

const client = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 2000,
      refetchOnWindowFocus: false,
      // Requests the daemon answered will answer the same way again; only outages are worth retrying.
      retry: (n, e) => e instanceof ApiError && e.unreachable && n < 1,
    },
  },
});

function App() {
  const { resolved } = useTheme();
  return (
    <>
      <Routes>
        <Route element={<Shell />}>
          <Route index element={<Overview />} />
          <Route path="live" element={<Live />} />
          <Route path="sources" element={<Sources />} />
          <Route path="sources/:name" element={<SourceDetail />} />
          <Route path="explorer" element={<Explorer />} />
          <Route path="rpki" element={<Rpki />} />
          <Route path="explorer/object/:source/:cls/:pk" element={<ObjectPage />} />
          <Route path="guide" element={<Guide />} />
          <Route path="prefix-lists" element={<PrefixLists />} />
          <Route path="about" element={<About />} />
          <Route path="*" element={<Empty title="No such page" className="h-full">Use the navigation to get back to a page.</Empty>} />
        </Route>
      </Routes>
      <Toaster theme={resolved} position="bottom-right" toastOptions={{ style: { fontFamily: "inherit", fontSize: "0.8125rem" } }} />
    </>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={client}>
      <TooltipProvider delayDuration={300}>
        <BrowserRouter>
          <App />
        </BrowserRouter>
      </TooltipProvider>
    </QueryClientProvider>
  </StrictMode>,
);

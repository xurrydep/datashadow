import { useState } from "react";
import { Layout, type PageId } from "./components/Layout";
import { DashboardPage } from "./pages/DashboardPage";
import { NewAnalysisPage } from "./pages/NewAnalysisPage";
import { RecentScansPage } from "./pages/RecentScansPage";
import { ReportsPage } from "./pages/ReportsPage";
import { CleaningHistoryPage } from "./pages/CleaningHistoryPage";
import { SettingsPage } from "./pages/SettingsPage";

const PAGE_TITLES: Record<PageId, { title: string; subtitle: string }> = {
  dashboard: {
    title: "Dashboard",
    subtitle: "Genel gizlilik durumu ve son işlemler.",
  },
  "new-analysis": {
    title: "Yeni Analiz",
    subtitle: "Bir dosyayı yerel olarak inceleyin. Dosya dışarı yüklenmez.",
  },
  "recent-scans": {
    title: "Son Taramalar",
    subtitle: "Daha önce analiz edilen dosyalar.",
  },
  reports: {
    title: "Raporlar",
    subtitle: "Analiz raporlarını dışa aktarın.",
  },
  "cleaning-history": {
    title: "Temizleme Geçmişi",
    subtitle: "Temizleme işlemlerinin kayıtları.",
  },
  settings: {
    title: "Ayarlar",
    subtitle: "Uygulama ve analiz tercihleri.",
  },
};

export default function App() {
  const [activePage, setActivePage] = useState<PageId>("new-analysis");
  const meta = PAGE_TITLES[activePage];

  return (
    <Layout
      activePage={activePage}
      onNavigate={setActivePage}
      title={meta.title}
      subtitle={meta.subtitle}
    >
      {activePage === "dashboard" && <DashboardPage onNavigate={setActivePage} />}
      {activePage === "new-analysis" && <NewAnalysisPage />}
      {activePage === "recent-scans" && <RecentScansPage />}
      {activePage === "reports" && <ReportsPage />}
      {activePage === "cleaning-history" && <CleaningHistoryPage />}
      {activePage === "settings" && <SettingsPage />}
    </Layout>
  );
}

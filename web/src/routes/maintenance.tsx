import { MaintenanceActions } from "../components/maintenance/MaintenanceActions";
import { PanelUpdate } from "../components/maintenance/PanelUpdate";
import { PendingChanges } from "../components/maintenance/PendingChanges";

export function MaintenancePage() {
  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <p className="eyebrow">Sistem</p>
          <h1>Maintenance</h1>
          <p className="page-description">Terapkan draft konfigurasi, lalu aksi pemeliharaan Unbound, blocklist, log dan statistik, reset, dan reboot.</p>
        </div>
      </div>
      <PendingChanges />
      <PanelUpdate />
      <MaintenanceActions />
    </div>
  );
}

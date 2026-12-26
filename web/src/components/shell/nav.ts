import {
  Activity,
  BarChart3,
  BookOpenCheck,
  Database,
  FileInput,
  Gauge,
  Globe2,
  History,
  Home,
  Inbox,
  ListFilter,
  Network,
  Radar,
  Search,
  Settings2,
  Shield,
  ShieldBan,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  UserCog,
  Users,
  Wrench,
  type LucideIcon,
} from "lucide-react";

export interface NavItem {
  label: string;
  icon: LucideIcon;
  to?: string;
  disabled?: boolean;
}

export interface NavGroup {
  label: string;
  items: NavItem[];
}

export const navGroups: NavGroup[] = [
  {
    label: "Ringkasan",
    items: [{ label: "Dashboard", icon: Home, to: "/" }],
  },
  {
    label: "Proteksi",
    items: [
      { label: "Whitelist", icon: ListFilter, to: "/whitelist" },
      { label: "Blacklist", icon: ShieldBan, to: "/blacklist" },
      { label: "Sumber Blocklist", icon: BookOpenCheck, to: "/blocklist/sources" },
      { label: "DB Trust+", icon: Database, to: "/trust" },
    ],
  },
  {
    label: "Jaringan",
    items: [
      { label: "Clients", icon: Users, disabled: true },
      { label: "Lamanlabuh", icon: Globe2, to: "/lamanlabuh" },
      { label: "Forwarder", icon: Network, disabled: true },
      { label: "Resolver", icon: Radar, disabled: true },
      { label: "Hosts", icon: Inbox, disabled: true },
    ],
  },
  {
    label: "Monitor",
    items: [
      { label: "Statistik", icon: BarChart3, disabled: true },
      { label: "Permintaan", icon: Terminal, disabled: true },
      { label: "Inspector", icon: Search, disabled: true },
      { label: "Aktivitas", icon: Activity, disabled: true },
      { label: "Grafik", icon: Gauge, disabled: true },
    ],
  },
  {
    label: "Sistem",
    items: [
      { label: "Opsi", icon: SlidersHorizontal, disabled: true },
      { label: "Maintenance", icon: Wrench, disabled: true },
      { label: "Keamanan", icon: ShieldCheck, disabled: true },
      { label: "Pengguna", icon: UserCog, disabled: true },
      { label: "Audit", icon: Shield, disabled: true },
      { label: "Impor", icon: FileInput, disabled: true },
      { label: "Akun", icon: Settings2, to: "/account" },
    ],
  },
];

export const historyIcon = History;

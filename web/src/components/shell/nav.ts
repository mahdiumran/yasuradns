import {
  Activity,
  BarChart3,
  BookOpen,
  BookOpenCheck,
  Database,
  Gauge,
  HeartPulse,
  FileInput,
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
      { label: "Clients", icon: Users, to: "/clients" },
      { label: "Lamanlabuh", icon: Globe2, to: "/lamanlabuh" },
      { label: "Forwarder", icon: Network, to: "/forwarder" },
      { label: "Resolver", icon: Radar, to: "/resolver" },
      { label: "SmartDNS", icon: Gauge, to: "/smartdns" },
      { label: "Hosts", icon: Inbox, to: "/hosts" },
    ],
  },
  {
    label: "Monitor",
    items: [
      { label: "Statistik", icon: BarChart3, to: "/statistics" },
      { label: "Permintaan", icon: Terminal, to: "/requests" },
      { label: "Upstream SmartDNS", icon: HeartPulse, to: "/smartdns-upstream" },
      { label: "Inspector", icon: Search, to: "/inspector" },
      { label: "Aktivitas", icon: Activity, to: "/activity" },
    ],
  },
  {
    label: "Sistem",
    items: [
      { label: "Opsi", icon: SlidersHorizontal, to: "/options", disabled: false },
      { label: "Maintenance", icon: Wrench, to: "/maintenance" },
      { label: "Keamanan", icon: ShieldCheck, to: "/security" },
      { label: "Pengguna", icon: UserCog, to: "/users" },
      { label: "Audit", icon: Shield, to: "/audit" },
      { label: "Impor", icon: FileInput, to: "/import" },
      { label: "Akun", icon: Settings2, to: "/account" },
      { label: "Dokumentasi", icon: BookOpen, to: "/docs" },
    ],
  },
];

export const historyIcon = History;

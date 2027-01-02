import {
  Rocket,
  Database,
  Package,
  Shield,
  ShieldAlert,
  FileText,
  Users,
  Key,
  UserCheck,
  Building2,
  Settings,
  RefreshCw,
  Activity,
  LayoutDashboard,
  HardDrive,
  Wrench,
  Lock,
  LogIn,
  Trash2,
  FileCheck,
  ShieldCheck,
  Bug,
  Clock,
  Gavel,
  Code,
  TrendingUp,
  Award,
  Boxes,
  MapPin,
  Workflow,
} from "lucide-react";

// Navigation is grouped by the job people come to do, most frequent first:
// find and ship artifacts, act on security findings, prove compliance,
// manage who has access, and run the installation. Screen IDs are also URL
// paths and license screen codes, so moving an item never changes them.
//
// Who sees each screen is decided in features/access/screenAccess.js, by the
// role capabilities the API reports; groups with no screen left are hidden.
//
// The builds screen is a view of Artifacts, not an item of its own.
export const menuItemOf = (screenId) => (screenId === "builds" ? "artifacts" : screenId);

export const NAV_ITEMS = [
  { id: "overview", icon: LayoutDashboard, label: "Overview" },

  // ===== ARTIFACTS =====
  { id: "repositories", icon: Database, label: "Repositories" },
  { id: "artifacts", icon: Package, label: "Artifacts" },
  { id: "lifecycles", icon: Rocket, label: "Lifecycles" },

  // ===== SECURITY =====
  {
    id: "security",
    icon: Shield,
    label: "Security",
    isParent: true,
    children: [
      { id: "findings", icon: Bug, label: "Findings" },
      { id: "security-scan", icon: ShieldAlert, label: "Scan results" },
      { id: "policy-editor", icon: Code, label: "Security policies" },
      { id: "artifact-signing", icon: FileCheck, label: "Artifact Signing" },
      { id: "security-tools", icon: Wrench, label: "Scanners" },
      { id: "encryption-policies", icon: Lock, label: "Encryption & Backups" },
    ],
  },

  // ===== COMPLIANCE =====
  {
    id: "governance",
    icon: ShieldCheck,
    label: "Compliance",
    isParent: true,
    children: [
      { id: "compliance-dashboard", icon: LayoutDashboard, label: "Compliance Dashboard" },
      { id: "products", icon: Boxes, label: "Products" },
      { id: "cra-reporting", icon: ShieldAlert, label: "CRA Reporting" },
      { id: "evidence-export", icon: Database, label: "Evidence Export" },
      { id: "storage-report", icon: MapPin, label: "Where Our Files Are" },
      { id: "data-retention", icon: Clock, label: "Data Retention Policies" },
      { id: "legal-holds", icon: Gavel, label: "Legal Holds" },
      { id: "data-erasure", icon: Trash2, label: "Data Erasure" },
      { id: "compliance-audit", icon: FileText, label: "Compliance Audit Logs" },
      { id: "automation-scheduler", icon: Activity, label: "Automation Scheduler" },
    ],
  },

  // ===== ACCESS =====
  {
    id: "access",
    icon: Users,
    label: "Access",
    isParent: true,
    children: [
      { id: "users", icon: Users, label: "Users" },
      { id: "roles", icon: UserCheck, label: "Roles & Permissions" },
      { id: "api-keys", icon: Key, label: "API Keys" },
      { id: "ci-trust", icon: Workflow, label: "CI Sign-in" },
      { id: "sso-config", icon: LogIn, label: "SSO Configuration" },
      { id: "scim-provisioning", icon: UserCheck, label: "User Sync (SCIM)" },
    ],
  },

  // ===== ADMINISTRATION =====
  {
    id: "settings",
    icon: Settings,
    label: "Administration",
    isParent: true,
    children: [
      { id: "tenant-settings", icon: Building2, label: "Tenant Settings" },
      { id: "audit-logs", icon: FileText, label: "Audit Logs" },
      { id: "replication", icon: RefreshCw, label: "Replication" },
      { id: "cache", icon: HardDrive, label: "Cache Management" },
      { id: "air-gapped-mode", icon: Package, label: "Transfer Bundles" },
    ],
  },

  // ===== SUPER ADMIN (PLATFORM OPERATOR - HIDDEN BY DEFAULT) =====
  {
    id: "super-admin",
    icon: Shield,
    label: "Platform Admin",
    isParent: true,
    requiresSuperAdmin: true, // Only shown to super admins
    children: [
      { id: "super-admin-overview", icon: LayoutDashboard, label: "Platform Overview" },
      { id: "super-admin-tenants", icon: Building2, label: "Tenants" },
      { id: "license-management", icon: Award, label: "License" },
      { id: "usage-dashboard", icon: TrendingUp, label: "Usage" },
      { id: "super-admin-security", icon: Lock, label: "Administrators" },
      { id: "super-admin-infrastructure", icon: HardDrive, label: "Infrastructure" },
      { id: "super-admin-storage", icon: Database, label: "Storage" },
      { id: "super-admin-audit", icon: FileText, label: "Activity & Audit Logs" },
    ],
  },
];

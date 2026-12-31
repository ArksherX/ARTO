export interface NavItem {
  to: string;
  label: string;
  end?: boolean; // exact match (pillar landing route)
}

// Only pages that work are listed. Unfinished ones keep their route (see App.tsx) and join the menu when done.
// Top bar: pillars + global Approvals/Settings (merged, not per-pillar).
export const topNav: NavItem[] = [
  { to: "/overview", label: "Overview", end: true },
  { to: "/tessera", label: "Tessera" },
  { to: "/vestigia", label: "Vestigia" },
  { to: "/verityflux", label: "VerityFlux" },
  { to: "/approvals", label: "Approvals", end: true },
];

export const tesseraNav: NavItem[] = [
  { to: "/tessera", label: "Dashboard", end: true },
  { to: "/tessera/agents", label: "Agent Registry" },
  { to: "/tessera/tokens", label: "Issue a token" },
  { to: "/tessera/gatekeeper", label: "Check a token" },
  { to: "/tessera/revocation", label: "Revocation" },
];

export const vestigiaNav: NavItem[] = [
  { to: "/vestigia", label: "Dashboard", end: true },
  { to: "/vestigia/stats", label: "Statistics" },
  { to: "/vestigia/audit", label: "Audit Trail" },
  { to: "/vestigia/killswitch", label: "Stop an agent" },
  { to: "/vestigia/playbooks", label: "Playbooks" },
];

export const verityfluxNav: NavItem[] = [
  { to: "/verityflux", label: "Firewall Activity", end: true },
  { to: "/verityflux/soc", label: "SOC Command" },
  { to: "/verityflux/incidents", label: "Incidents" },
  { to: "/verityflux/agents", label: "Agent Monitoring" },
  { to: "/verityflux/runtime", label: "Runtime" },
];

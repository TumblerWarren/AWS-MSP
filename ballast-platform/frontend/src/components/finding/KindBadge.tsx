import { PackageSearch, GitBranchPlus } from "lucide-react";
import { STATE_AHEAD_KIND, UNMANAGED_KIND, kindBadge } from "../../utils/findingsFilter";

/** Badge for findings that are not a plain change to a managed resource. Renders nothing for plain drift. */
export function KindBadge({ kind }: { kind: string }) {
  const label = kindBadge(kind);
  if (!label) return null;
  const Icon = kind === UNMANAGED_KIND ? PackageSearch : GitBranchPlus;
  const title =
    kind === UNMANAGED_KIND
      ? "A live AWS resource that no Terraform state manages"
      : kind === STATE_AHEAD_KIND
        ? "The state and AWS have this resource, but the default branch no longer declares it"
        : undefined;
  return (
    <span className={`console-kind-badge ${kind === UNMANAGED_KIND ? "unmanaged" : "state-ahead"}`} title={title}>
      <Icon aria-hidden="true" />
      {label}
    </span>
  );
}

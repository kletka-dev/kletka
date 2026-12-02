# kletka

Kletka is a self hostable MicroVM platform.

## VM network policy

The chart installs CiliumNetworkPolicies that govern VM egress (`vms.networkPolicy`):

- `mode: blocklist` (default): VMs may reach everything on the internet except `deniedCIDRs`.
- `mode: allowlist`: VMs may only reach cluster DNS, `allowedCIDRs`, and `allowedDomains`.

Domains can only be allowed, never denied: Cilium does not support FQDN deny rules. To block domains, use `allowlist` mode and simply don't list them. Entries without `*` match a domain exactly; entries with `*` use Cilium `matchPattern` semantics (`*.example.com` matches subdomains but not `example.com` itself).

The lists only apply to VMs; the image builder keeps unrestricted egress so it can build guest images.


using System.Text;
using Microsoft.Extensions.Logging;
using SecureTunnel.GatewayAgent.Models;
using SecureTunnel.GatewayAgent.Validation;

namespace SecureTunnel.GatewayAgent.Firewall;

public sealed class FirewallRuleGenerator : IFirewallRuleGenerator
{
    private static readonly System.Text.RegularExpressions.Regex SafeInterfaceName = new(@"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,14}\z");

    private readonly ILogger<FirewallRuleGenerator> _logger;

    public FirewallRuleGenerator(ILogger<FirewallRuleGenerator> logger)
    {
        _logger = logger;
    }

    public Task<FirewallGenerationResult> GenerateAsync(
        GatewayConfiguration configuration,
        IReadOnlyList<Peer> peers,
        IReadOnlyList<ProtectedResource> resources,
        IReadOnlyList<AccessPolicy> policies,
        FirewallGenerationOptions options,
        CancellationToken cancellationToken = default)
    {
        var validation = new ValidationResult();
        var effectiveRules = ComputeEffectiveRules(peers, resources, policies, validation);
        ValidateRenderInputs(configuration, effectiveRules, validation);
        // Never interpolate unvalidated text into an nft script, not even for review output.
        var rendered = validation.IsValid ? Render(configuration, effectiveRules) : string.Empty;

        if (!validation.IsValid)
        {
            return Task.FromResult(new FirewallGenerationResult
            {
                Success = false,
                DryRun = options.DryRun,
                RenderedForReview = rendered,
                ValidationIssues = validation.Issues,
                EffectiveRules = effectiveRules
            });
        }

        var outputPath = options.OutputPath ?? configuration.FirewallRulesetPath;

        if (options.DryRun)
        {
            return Task.FromResult(new FirewallGenerationResult
            {
                Success = true,
                DryRun = true,
                RenderedForReview = rendered,
                ValidationIssues = validation.Issues,
                EffectiveRules = effectiveRules
            });
        }

        if (File.Exists(outputPath) && !options.Force)
        {
            var issues = new List<ValidationIssue>(validation.Issues)
            {
                new("output.path", ValidationSeverity.Error,
                    $"'{outputPath}' already exists. Refusing to overwrite the active firewall ruleset.",
                    "Re-run with --force, or use the Configuration Apply flow instead of writing directly.")
            };
            return Task.FromResult(new FirewallGenerationResult
            {
                Success = false,
                DryRun = false,
                RenderedForReview = rendered,
                ValidationIssues = issues,
                EffectiveRules = effectiveRules
            });
        }

        try
        {
            var directory = Path.GetDirectoryName(outputPath);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            Security.SecureFile.WriteAllTextAsync(outputPath, rendered, cancellationToken).GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to write firewall ruleset to {Path}", outputPath);
            var issues = new List<ValidationIssue>(validation.Issues)
            {
                new("output.path", ValidationSeverity.Error, $"Failed to write ruleset file: {ex.Message}")
            };
            return Task.FromResult(new FirewallGenerationResult
            {
                Success = false,
                DryRun = false,
                RenderedForReview = rendered,
                ValidationIssues = issues,
                EffectiveRules = effectiveRules
            });
        }

        _logger.LogInformation("Wrote firewall ruleset ({RuleCount} effective rule(s)) to {Path}", effectiveRules.Count, outputPath);

        return Task.FromResult(new FirewallGenerationResult
        {
            Success = true,
            DryRun = false,
            WrittenPath = outputPath,
            RenderedForReview = rendered,
            ValidationIssues = validation.Issues,
            EffectiveRules = effectiveRules
        });
    }

    /// <summary>
    /// Filters to Active Peer + Enabled Resource + Enabled Policy (see docs/firewall-model.md
    /// 第三節 for why non-matching combinations are silently excluded rather than treated as
    /// errors), then defensively re-checks for duplicate/conflicting combinations - primary
    /// enforcement is Firewall/JsonFilePolicyRepository's duplicate-permission check, this is
    /// defense-in-depth for callers that construct a list directly (see
    /// WireGuard/WireGuardConfigGenerator.ValidatePeerSet for the same pattern).
    /// </summary>
    private static List<EffectiveAccessRule> ComputeEffectiveRules(
        IReadOnlyList<Peer> peers,
        IReadOnlyList<ProtectedResource> resources,
        IReadOnlyList<AccessPolicy> policies,
        ValidationResult validation)
    {
        var activePeers = peers.Where(p => p.Status == PeerStatus.Active).ToDictionary(p => p.PeerId, StringComparer.Ordinal);
        var enabledResources = resources.Where(r => r.Enabled).ToDictionary(r => r.ResourceId, StringComparer.Ordinal);

        var rules = new List<EffectiveAccessRule>();
        foreach (var policy in policies)
        {
            if (!policy.Enabled)
            {
                continue;
            }

            if (!activePeers.TryGetValue(policy.PeerId, out var peer))
            {
                continue; // unknown or non-Active peer: excluded, not an error (see docs/firewall-model.md)
            }

            if (!enabledResources.TryGetValue(policy.ResourceId, out var resource))
            {
                continue; // unknown or disabled resource: excluded, not an error
            }

            rules.Add(new EffectiveAccessRule(policy.RuleId, peer.PeerId, peer.AssignedVpnIp, resource.ResourceId, resource.Destination, resource.Protocol, resource.Port, resource.PortEnd));
        }

        // Deterministic order: never depend on registry file order or dictionary iteration order.
        rules.Sort((a, b) =>
        {
            var cmp = string.CompareOrdinal(a.PeerVpnIp, b.PeerVpnIp);
            if (cmp != 0) return cmp;
            cmp = string.CompareOrdinal(a.Destination, b.Destination);
            if (cmp != 0) return cmp;
            return a.Port.CompareTo(b.Port);
        });

        var seen = new HashSet<(string, string, Protocol, int, int?)>();
        foreach (var rule in rules)
        {
            var key = (rule.PeerVpnIp, rule.Destination, rule.Protocol, rule.Port, rule.PortEnd);
            if (!seen.Add(key))
            {
                validation.AddError("policies", $"Duplicate effective rule for peer VPN IP {rule.PeerVpnIp} -> {rule.Destination} {rule.Protocol}/{rule.Port} (rule '{rule.RuleId}').");
            }
        }

        return rules;
    }

    /// <summary>
    /// Everything interpolated into the nft script is re-checked here: registries can reach this point through a
    /// hand edit, a restore or a rollback snapshot without passing the "add" command validators.
    /// </summary>
    private static void ValidateRenderInputs(GatewayConfiguration config, IReadOnlyList<EffectiveAccessRule> rules, ValidationResult validation)
    {
        if (!SafeInterfaceName.IsMatch(config.WireGuard.InterfaceName ?? string.Empty))
        {
            validation.AddError("wireGuard.interfaceName", "Interface name contains characters that are unsafe in a firewall ruleset.");
        }

        if (!Ipv4NetworkUtils.TryParseCidr(config.Network.VpnCidr, out _, out _) ||
            config.Network.ProtectedNetworks.Any(n => !Ipv4NetworkUtils.TryParseCidr(n.Cidr, out _, out _)))
        {
            validation.AddError("network", "network.vpnCidr and every protected network must be canonical IPv4 CIDRs.");
        }

        foreach (var rule in rules)
        {
            var destinationOk = rule.Destination.Contains('/')
                ? Ipv4NetworkUtils.TryParseCidr(rule.Destination, out _, out _)
                : Ipv4NetworkUtils.TryParseIp(rule.Destination, out _);
            var portsOk = rule.Port is >= 1 and <= 65535 && (rule.PortEnd is null || (rule.PortEnd >= rule.Port && rule.PortEnd <= 65535));
            if (!destinationOk || !portsOk || !Ipv4NetworkUtils.TryParseIp(rule.PeerVpnIp, out _) ||
                HasControlCharacters(rule.PeerId) || HasControlCharacters(rule.ResourceId) || HasControlCharacters(rule.RuleId))
            {
                validation.AddError("policies", $"Rule '{Printable(rule.RuleId)}' has a peer address, destination, port or id that is not safe to apply.");
            }
        }
    }

    private static bool HasControlCharacters(string value) => value.Any(char.IsControl);

    private static string Printable(string value) => new(value.Where(c => !char.IsControl(c)).ToArray());

    /// <summary>A single host and a single port: matchable with one hashed set lookup.</summary>
    private static bool IsExact(EffectiveAccessRule rule) =>
        (rule.PortEnd is null || rule.PortEnd == rule.Port) &&
        (!rule.Destination.Contains('/') || rule.Destination.EndsWith("/32", StringComparison.Ordinal));

    private static string Host(string destination) => destination.Split('/')[0];

    private static string PeerChainName(string vpnIp) => "peer_" + vpnIp.Replace('.', '_');

    /// <summary>
    /// Layout (cost per packet does not grow with the number of policies): exact host+port rules are elements of one
    /// hashed set; CIDR/port-range rules live in a small per-peer chain selected through a verdict map, so a packet
    /// only ever walks its own peer's range rules.
    /// </summary>
    private static string Render(GatewayConfiguration config, IReadOnlyList<EffectiveAccessRule> rules)
    {
        var wg = config.WireGuard.InterfaceName;
        var exact = rules.Where(IsExact).ToList();
        var ranged = rules.Where(r => !IsExact(r)).GroupBy(r => r.PeerVpnIp, StringComparer.Ordinal).ToList();

        var sb = new StringBuilder();
        sb.AppendLine("#!/usr/sbin/nft -f");
        sb.AppendLine("# Managed by SecureTunnel Gateway Agent. Do not edit manually;");
        sb.AppendLine("# use `securetunnel-gateway resource|policy|firewall` commands and regenerate.");
        sb.AppendLine("# Table ownership: SecureTunnel Gateway owns ONLY `table inet securetunnel`.");
        sb.AppendLine("# It never touches any other nftables table on this host.");
        sb.AppendLine();
        sb.AppendLine("# `nft -f` MERGES into an existing table, which would keep revoked rules alive. Declaring,");
        sb.AppendLine("# deleting and redefining the table in one file replaces it atomically (one transaction).");
        sb.AppendLine("table inet securetunnel");
        sb.AppendLine("delete table inet securetunnel");
        sb.AppendLine();
        sb.AppendLine("table inet securetunnel {");
        sb.AppendLine("    set allowed_flows {");
        sb.AppendLine("        type ipv4_addr . ipv4_addr . inet_proto . inet_service");
        if (exact.Count > 0)
        {
            sb.AppendLine("        elements = {");
            for (var i = 0; i < exact.Count; i++)
            {
                var rule = exact[i];
                sb.AppendLine($"            # peer:{rule.PeerId} -> resource:{rule.ResourceId} (rule:{rule.RuleId})");
                sb.AppendLine($"            {rule.PeerVpnIp} . {Host(rule.Destination)} . {ProtocolName(rule)} . {rule.Port}{(i < exact.Count - 1 ? "," : string.Empty)}");
            }

            sb.AppendLine("        }");
        }

        sb.AppendLine("    }");
        sb.AppendLine();

        foreach (var peer in ranged)
        {
            sb.AppendLine($"    chain {PeerChainName(peer.Key)} {{");
            foreach (var rule in peer)
            {
                sb.AppendLine($"        # peer:{rule.PeerId} -> resource:{rule.ResourceId} (rule:{rule.RuleId})");
                sb.AppendLine($"        {RenderMatch(rule)} accept");
            }

            sb.AppendLine("    }");
            sb.AppendLine();
        }

        if (ranged.Count > 0)
        {
            sb.AppendLine("    map peer_ranges {");
            sb.AppendLine("        type ipv4_addr : verdict");
            sb.AppendLine($"        elements = {{ {string.Join(", ", ranged.Select(p => $"{p.Key} : jump {PeerChainName(p.Key)}"))} }}");
            sb.AppendLine("    }");
            sb.AppendLine();
        }

        sb.AppendLine("    # VPN Peer -> Protected Resource authorization decision.");
        sb.AppendLine("    chain securetunnel_vpn_access {");
        if (rules.Count == 0)
        {
            sb.AppendLine("        # No effective rules (no Active peer has an enabled policy to an enabled");
            sb.AppendLine("        # resource). Everything falls through to the default deny.");
        }

        sb.AppendLine("        ip saddr . ip daddr . meta l4proto . th dport @allowed_flows accept");
        if (ranged.Count > 0)
        {
            sb.AppendLine("        ip saddr vmap @peer_ranges");
        }

        sb.AppendLine("    }");
        sb.AppendLine();
        sb.AppendLine("    chain forward {");
        sb.AppendLine("        type filter hook forward priority 0; policy drop;");
        sb.AppendLine();
        sb.AppendLine("        # Return traffic towards peers.");
        sb.AppendLine($"        oifname \"{wg}\" ct state established,related accept");
        sb.AppendLine($"        iifname \"{wg}\" ct state related accept");
        sb.AppendLine("        # Every packet FROM a peer is re-authorized, so revocation also cuts established flows.");
        sb.AppendLine("        # Only the VPN interface qualifies: a VPN source address arriving elsewhere is spoofed.");
        sb.AppendLine("        # This is evaluated on the pre-NAT source (postrouting runs after forward).");
        sb.AppendLine($"        iifname \"{wg}\" jump securetunnel_vpn_access");
        sb.AppendLine("    }");
        sb.AppendLine();
        sb.AppendLine("    # Services on the Gateway host itself are protected resources too: peers need a policy.");
        sb.AppendLine("    chain securetunnel_vpn_input {");
        sb.AppendLine("        ct direction reply ct state established,related accept");
        sb.AppendLine("        icmp type echo-request accept");
        sb.AppendLine("        jump securetunnel_vpn_access");
        sb.AppendLine("        drop");
        sb.AppendLine("    }");
        sb.AppendLine();
        sb.AppendLine("    chain input {");
        // Default chain policy (accept) is left implicit: only traffic arriving on the VPN interface is filtered.
        sb.AppendLine("        type filter hook input priority 0;");
        sb.AppendLine($"        iifname \"{wg}\" jump securetunnel_vpn_input");
        sb.AppendLine("    }");
        sb.AppendLine();
        sb.AppendLine("    chain postrouting {");
        sb.AppendLine("        type nat hook postrouting priority 100;");
        sb.AppendLine();

        var protectedNetworks = config.Network.ProtectedNetworks;
        if (!string.Equals(config.Routing.Mode, "nat", StringComparison.OrdinalIgnoreCase) || protectedNetworks.Count == 0)
        {
            sb.AppendLine("        # No NAT rules generated (routing.mode is not \"nat\", or no protected");
            sb.AppendLine("        # networks are configured).");
        }
        else
        {
            sb.AppendLine("        # SNAT/MASQUERADE scoped to VPN -> protected network only - never a");
            sb.AppendLine("        # blanket masquerade of all forwarded traffic. See docs/network-topology.md.");
            foreach (var net in protectedNetworks)
            {
                sb.AppendLine($"        ip saddr {config.Network.VpnCidr} ip daddr {net.Cidr} masquerade");
            }
        }

        sb.AppendLine("    }");
        sb.AppendLine("}");

        return sb.ToString();
    }

    private static string ProtocolName(EffectiveAccessRule rule) => rule.Protocol == Protocol.Tcp ? "tcp" : "udp";

    private static string RenderMatch(EffectiveAccessRule rule)
    {
        var dport = rule.PortEnd is { } end ? $"{rule.Port}-{end}" : rule.Port.ToString();
        return $"ip saddr {rule.PeerVpnIp} ip daddr {rule.Destination} {ProtocolName(rule)} dport {dport}";
    }
}

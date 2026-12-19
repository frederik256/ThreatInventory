using System.Text.Json;

namespace ThreatInventory.Core.Intelligence;

internal enum CpeAssessment { NotApplicable, Applicable, Unknown }

internal static class CpeApplicability
{
    private readonly record struct Outcome(CpeAssessment Truth, CpeAssessment Target);

    internal static CpeAssessment Assess(JsonElement configurations, CpeDesktopIdentity target)
    {
        if (configurations.ValueKind != JsonValueKind.Array || configurations.GetArrayLength() == 0)
            return CpeAssessment.Unknown;
        var result = CpeAssessment.NotApplicable;
        var budget = 4096;
        foreach (var configuration in configurations.EnumerateArray())
        {
            result = Or(result, Evaluate(configuration, target, false, 0, ref budget).Target);
            if (result == CpeAssessment.Applicable)
                break;
            if (budget <= 0)
                return CpeAssessment.Unknown;
        }
        return result;
    }

    internal static bool MightContainCuratedProduct(string criteria)
    {
        var parts = Split(criteria);
        if (parts is null)
            return true;
        return Match(parts[0], "a") != CpeAssessment.NotApplicable &&
            CpeDesktopIdentity.Products.Any(product => Match(parts[1], product.Vendor) != CpeAssessment.NotApplicable &&
                Match(parts[2], product.Product) != CpeAssessment.NotApplicable);
    }

    internal static bool IsNumericVersion(string version) => version.Length is > 0 and <= 80 &&
        version.Split('.').All(part => part.Length != 0 && part.All(char.IsAsciiDigit)) &&
        ProductIdentity.CompareVersions(version, version) == 0;

    private static Outcome Evaluate(JsonElement node, CpeDesktopIdentity target, bool negated, int depth, ref int budget)
    {
        if (node.ValueKind != JsonValueKind.Object || depth >= 16)
            return new(CpeAssessment.Unknown, CpeAssessment.Unknown);
        if (node.TryGetProperty("negate", out var negate))
        {
            if (negate.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                return new(CpeAssessment.Unknown, CpeAssessment.Unknown);
            negated ^= negate.GetBoolean();
        }
        var and = false;
        var explicitOperator = node.TryGetProperty("operator", out var op);
        if (explicitOperator)
        {
            if (op.ValueKind != JsonValueKind.String || op.GetString() is not ("AND" or "OR"))
                return new(CpeAssessment.Unknown, CpeAssessment.Unknown);
            and = op.GetString() == "AND";
        }
        and ^= negated;
        var result = new Outcome(and ? CpeAssessment.Applicable : CpeAssessment.NotApplicable,
            CpeAssessment.NotApplicable);
        var count = 0;
        foreach (var property in new[] { "nodes", "children", "cpeMatch" })
        {
            if (!node.TryGetProperty(property, out var children))
                continue;
            if (children.ValueKind != JsonValueKind.Array || children.GetArrayLength() > 4096)
                return new(CpeAssessment.Unknown, CpeAssessment.Unknown);
            foreach (var child in children.EnumerateArray())
            {
                if (--budget < 0)
                    return new(CpeAssessment.Unknown, CpeAssessment.Unknown);
                count++;
                var next = property == "cpeMatch" ? EvaluateCriterion(child, target, negated)
                    : Evaluate(child, target, negated, depth + 1, ref budget);
                result = and
                    ? new(And(result.Truth, next.Truth),
                        Or(And(result.Target, next.Truth), And(result.Truth, next.Target)))
                    : new(Or(result.Truth, next.Truth), Or(result.Target, next.Target));
            }
        }
        return count == 0 || (!explicitOperator && count != 1)
            ? new(CpeAssessment.Unknown, CpeAssessment.Unknown) : result;
    }

    private static Outcome EvaluateCriterion(JsonElement criterion, CpeDesktopIdentity target, bool negated)
    {
        if (criterion.ValueKind != JsonValueKind.Object ||
            !criterion.TryGetProperty("vulnerable", out var vulnerable) ||
            vulnerable.ValueKind is not (JsonValueKind.True or JsonValueKind.False) ||
            !criterion.TryGetProperty("criteria", out var value) || value.ValueKind != JsonValueKind.String ||
            Split(value.GetString()!) is not { } parts)
            return new(CpeAssessment.Unknown, negated ? CpeAssessment.NotApplicable : CpeAssessment.Unknown);

        var productName = Match(parts[2], target.Product);
        if (target.ProductAlias is { } alias)
            productName = Or(productName, Match(parts[2], alias));
        var product = And(Match(parts[0], "a"), And(Match(parts[1], target.Vendor), productName));
        var truth = CpeAssessment.Unknown;
        if (product == CpeAssessment.Applicable)
        {
            truth = And(Match(parts[3], target.Version), Match(parts[4], target.Update));
            for (var i = 5; i < parts.Length; i++)
                truth = And(truth, Match(parts[i], i == 7 ? target.SoftwareEdition : null));
            foreach (var (bound, minimum, inclusive) in Bounds)
                if (criterion.TryGetProperty(bound, out var limit))
                    truth = And(truth, CheckBound(target.Version, limit, minimum, inclusive));
        }
        return new(negated ? Not(truth) : truth, negated || !vulnerable.GetBoolean()
            ? CpeAssessment.NotApplicable : And(product, truth));
    }

    private static readonly (string Name, bool Minimum, bool Inclusive)[] Bounds =
    [
        ("versionStartIncluding", true, true), ("versionStartExcluding", true, false),
        ("versionEndIncluding", false, true), ("versionEndExcluding", false, false)
    ];

    private static CpeAssessment CheckBound(string version, JsonElement limit, bool minimum, bool inclusive)
    {
        if (limit.ValueKind != JsonValueKind.String ||
            !IsNumericVersion(limit.GetString()!) ||
            ProductIdentity.CompareVersions(version, limit.GetString()!) is not { } order)
            return CpeAssessment.Unknown;
        return (inclusive && order == 0) || (minimum ? order > 0 : order < 0)
            ? CpeAssessment.Applicable : CpeAssessment.NotApplicable;
    }

    private static string[]? Split(string name)
    {
        if (!name.StartsWith("cpe:2.3:", StringComparison.Ordinal) || name.Length > 1024)
            return null;
        var parts = new List<string>();
        var start = 8;
        for (var i = start; i < name.Length; i++)
        {
            if (name[i] == '\\')
            {
                if (++i >= name.Length || !char.IsAscii(name[i]) || char.IsAsciiLetterOrDigit(name[i]) ||
                    char.IsWhiteSpace(name[i]))
                    return null;
            }
            else if (name[i] == ':')
            {
                parts.Add(name[start..i]);
                start = i + 1;
            }
            else if (!char.IsAsciiLetterOrDigit(name[i]) && name[i] is not ('.' or '_' or '-' or '*' or '?'))
                return null;
        }
        parts.Add(name[start..]);
        return parts.Count == 11 && parts.All(part => part.Length > 0) ? parts.ToArray() : null;
    }

    private static CpeAssessment Match(string pattern, string? observed)
    {
        if (pattern == "*")
            return CpeAssessment.Applicable;
        if (observed is null)
            return CpeAssessment.Unknown;
        if (pattern == "-" || observed == "-")
            return pattern == observed ? CpeAssessment.Applicable : CpeAssessment.NotApplicable;
        if (!pattern.Contains('*') && !pattern.Contains('?') && !pattern.Contains('\\'))
            return pattern.Equals(observed, StringComparison.OrdinalIgnoreCase)
                ? CpeAssessment.Applicable : CpeAssessment.NotApplicable;
        Span<bool> matches = stackalloc bool[observed.Length + 1];
        matches.Clear();
        matches[0] = true;
        var sawLiteral = false;
        var sawTrailingWildcard = false;
        for (var i = 0; i < pattern.Length; i++)
        {
            var c = pattern[i];
            if (c == '*')
            {
                sawTrailingWildcard |= sawLiteral;
                for (var j = 1; j < matches.Length; j++)
                    matches[j] |= matches[j - 1];
            }
            else if (c == '?')
            {
                sawTrailingWildcard |= sawLiteral;
                for (var j = matches.Length - 1; j > 0; j--)
                    matches[j] |= matches[j - 1];
            }
            else
            {
                if (sawTrailingWildcard)
                    return CpeAssessment.Unknown;
                sawLiteral = true;
                if (c == '\\')
                    c = pattern[++i];
                for (var j = matches.Length - 1; j > 0; j--)
                    matches[j] = matches[j - 1] && char.ToLowerInvariant(c) == char.ToLowerInvariant(observed[j - 1]);
                matches[0] = false;
            }
        }
        return matches[^1] ? CpeAssessment.Applicable : CpeAssessment.NotApplicable;
    }

    private static CpeAssessment And(CpeAssessment left, CpeAssessment right) => (left, right) switch
    {
        (CpeAssessment.NotApplicable, _) or (_, CpeAssessment.NotApplicable) => CpeAssessment.NotApplicable,
        (CpeAssessment.Unknown, _) or (_, CpeAssessment.Unknown) => CpeAssessment.Unknown,
        _ => CpeAssessment.Applicable
    };

    private static CpeAssessment Or(CpeAssessment left, CpeAssessment right) => Not(And(Not(left), Not(right)));

    private static CpeAssessment Not(CpeAssessment value) => value switch
    {
        CpeAssessment.Applicable => CpeAssessment.NotApplicable,
        CpeAssessment.NotApplicable => CpeAssessment.Applicable,
        _ => CpeAssessment.Unknown
    };
}

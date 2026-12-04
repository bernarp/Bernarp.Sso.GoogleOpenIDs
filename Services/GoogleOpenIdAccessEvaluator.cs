using System.Collections.Frozen;
using System.Net;
using Bernarp.Sso.Abstractions.Enums;
using Bernarp.Sso.Abstractions.Exceptions;
using Bernarp.Sso.Abstractions.GoogleOpenId.Configuration;
using Bernarp.Sso.Abstractions.GoogleOpenId.Models;
using Bernarp.Sso.Abstractions.GoogleOpenId.Services;
using Microsoft.Extensions.Options;

namespace Bernarp.Sso.GoogleOpenId.Services;

/// <summary>
/// Enforces verified email, hosted domain, user allowlist, and optional spreadsheet ID policies
/// using a lock-free cached <see cref="FrozenSet{T}"/> snapshot updated on options change.
/// </summary>
internal sealed class GoogleOpenIdAccessEvaluator : IGoogleOpenIdAccessEvaluator, IDisposable
{
    private sealed record PolicySnapshot(
        bool Enabled,
        bool RequireVerifiedEmail,
        bool EnforceAllowlist,
        FrozenSet<string> AllowedHostedDomains,
        FrozenSet<string> AllowedSubjectIds,
        FrozenSet<string> AllowedEmails,
        FrozenSet<string> AllowedSpreadsheetIds
    );

    private readonly IDisposable? _changeRegistration;
    private volatile PolicySnapshot _snapshot;

    public GoogleOpenIdAccessEvaluator(IOptionsMonitor<GoogleOpenIdOptions> optionsMonitor)
    {
        ArgumentNullException.ThrowIfNull(optionsMonitor);
        _snapshot = BuildSnapshot(optionsMonitor.CurrentValue);
        _changeRegistration = optionsMonitor.OnChange(opts => _snapshot = BuildSnapshot(opts));
    }

    public GoogleOpenIdValidationResult Evaluate(GoogleOpenIdIdentity identity, string? spreadsheetId = null)
    {
        ArgumentNullException.ThrowIfNull(identity);
        var policy = _snapshot;
        if (!policy.Enabled)
        {
            return GoogleOpenIdValidationResult.Failure(
                GoogleOpenIdFailureKind.FeatureDisabled,
                BernarpErrorCodes.GoogleOpenIdDisabled,
                "Google OpenID authentication is disabled by configuration.",
                HttpStatusCode.ServiceUnavailable);
        }
        if (string.IsNullOrWhiteSpace(identity.Email))
        {
            return GoogleOpenIdValidationResult.Failure(
                GoogleOpenIdFailureKind.EmailMissing,
                BernarpErrorCodes.GoogleOpenIdEmailMissing,
                "Google OpenID token does not contain an email address.",
                HttpStatusCode.Forbidden);
        }
        if (policy.RequireVerifiedEmail && !identity.EmailVerified)
        {
            return GoogleOpenIdValidationResult.Failure(
                GoogleOpenIdFailureKind.EmailNotVerified,
                BernarpErrorCodes.GoogleOpenIdEmailNotVerified,
                "Google account email address is not verified.",
                HttpStatusCode.Forbidden);
        }
        if (policy.AllowedHostedDomains.Count > 0 &&
            (string.IsNullOrWhiteSpace(identity.HostedDomain) ||
             !policy.AllowedHostedDomains.Contains(identity.HostedDomain.Trim())))
        {
            return GoogleOpenIdValidationResult.Failure(
                GoogleOpenIdFailureKind.HostedDomainDenied,
                BernarpErrorCodes.GoogleOpenIdHostedDomainDenied,
                "Google Workspace hosted domain is not permitted.",
                HttpStatusCode.Forbidden);
        }
        if (policy.EnforceAllowlist)
        {
            var subjectMatched = policy.AllowedSubjectIds.Contains(identity.Subject.Trim());
            var emailMatched = policy.AllowedEmails.Contains(identity.Email.Trim());
            if (!subjectMatched && !emailMatched)
            {
                return GoogleOpenIdValidationResult.Failure(
                    GoogleOpenIdFailureKind.EmailNotAllowed,
                    BernarpErrorCodes.GoogleOpenIdAccessDenied,
                    $"Google account '{identity.Email}' is not authorized to perform this operation.",
                    HttpStatusCode.Forbidden);
            }
        }
        if (policy.AllowedSpreadsheetIds.Count > 0 &&
            (string.IsNullOrWhiteSpace(spreadsheetId) ||
             !policy.AllowedSpreadsheetIds.Contains(spreadsheetId.Trim())))
        {
            return GoogleOpenIdValidationResult.Failure(
                GoogleOpenIdFailureKind.SpreadsheetNotAllowed,
                BernarpErrorCodes.GoogleOpenIdSpreadsheetDenied,
                "Source Google Spreadsheet is missing or not permitted.",
                HttpStatusCode.Forbidden);
        }
        return GoogleOpenIdValidationResult.Success(identity);
    }

    public void Dispose() => _changeRegistration?.Dispose();

    private static PolicySnapshot BuildSnapshot(GoogleOpenIdOptions opts) => new(
        Enabled: opts.Enabled,
        RequireVerifiedEmail: opts.RequireVerifiedEmail,
        EnforceAllowlist: opts.EnforceAllowlist,
        AllowedHostedDomains: BuildFrozenSet(opts.AllowedHostedDomains, StringComparer.OrdinalIgnoreCase),
        AllowedSubjectIds: BuildFrozenSet(opts.AllowedSubjectIds, StringComparer.Ordinal),
        AllowedEmails: BuildFrozenSet(opts.AllowedEmails, StringComparer.OrdinalIgnoreCase),
        AllowedSpreadsheetIds: BuildFrozenSet(opts.AllowedSpreadsheetIds, StringComparer.Ordinal));

    private static FrozenSet<string> BuildFrozenSet(IEnumerable<string> values, StringComparer comparer) =>
        values
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .Select(v => v.Trim())
            .ToFrozenSet(comparer);
}

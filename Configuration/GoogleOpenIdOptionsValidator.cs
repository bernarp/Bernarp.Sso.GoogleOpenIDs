using Bernarp.Sso.Abstractions.GoogleOpenId.Configuration;
using Microsoft.Extensions.Options;

namespace Bernarp.Sso.GoogleOpenId.Configuration;

/// <summary>
/// Fail-fast startup validator ensuring enabled Google OpenID configurations always declare
/// valid discovery metadata, at least one allowed audience, and a non-empty allowlist when enforced.
/// </summary>
internal sealed class GoogleOpenIdOptionsValidator : IValidateOptions<GoogleOpenIdOptions>
{
    public ValidateOptionsResult Validate(string? name, GoogleOpenIdOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!options.Enabled)
        {
            return ValidateOptionsResult.Success;
        }
        var failures = new List<string>();
        if (!Uri.TryCreate(options.MetadataAddress?.Trim(), UriKind.Absolute, out var metadataUri) ||
            !string.Equals(metadataUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            failures.Add("GoogleOpenId:MetadataAddress must be a valid HTTPS URL.");
        }
        var validAudiences = options.AllowedAudiences
            .Count(a => !string.IsNullOrWhiteSpace(a));
        if (validAudiences == 0)
        {
            failures.Add("GoogleOpenId:AllowedAudiences must contain at least one OAuth Client ID when GoogleOpenId is enabled.");
        }
        if (options.EnforceAllowlist)
        {
            var hasEmails = options.AllowedEmails.Any(e => !string.IsNullOrWhiteSpace(e));
            var hasSubjects = options.AllowedSubjectIds.Any(s => !string.IsNullOrWhiteSpace(s));
            if (!hasEmails && !hasSubjects)
            {
                failures.Add(
                    "GoogleOpenId:AllowedEmails or GoogleOpenId:AllowedSubjectIds must contain at least one entry when EnforceAllowlist is enabled.");
            }
        }
        return failures.Count > 0
            ? ValidateOptionsResult.Fail(failures)
            : ValidateOptionsResult.Success;
    }
}

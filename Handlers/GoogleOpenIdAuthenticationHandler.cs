using System.Diagnostics;
using System.Net;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Bernarp.Sso.Abstractions.Constants;
using Bernarp.Sso.Abstractions.Enums;
using Bernarp.Sso.Abstractions.Exceptions;
using Bernarp.Sso.Abstractions.GoogleOpenId.Configuration;
using Bernarp.Sso.Abstractions.GoogleOpenId.Models;
using Bernarp.Sso.Abstractions.GoogleOpenId.Services;
using Bernarp.Sso.Abstractions.Http;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Bernarp.Sso.GoogleOpenId.Handlers;

/// <summary>
/// ASP.NET Core authentication handler validating Google OpenID Connect Bearer tokens under the
/// <see cref="BernarpAuthenticationSchemes.GoogleOpenId"/> scheme and emitting RFC 7807 challenges.
/// </summary>
internal sealed class GoogleOpenIdAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory loggerFactory,
    UrlEncoder encoder,
    IOptionsMonitor<GoogleOpenIdOptions> googleOptions,
    IGoogleOpenIdTokenValidator tokenValidator,
    IBernarpProblemDetailsWriter problemWriter)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, loggerFactory, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var opts = googleOptions.CurrentValue;
        if (!opts.Enabled)
        {
            var disabled = GoogleOpenIdValidationResult.Failure(
                GoogleOpenIdFailureKind.FeatureDisabled,
                BernarpErrorCodes.GoogleOpenIdDisabled,
                "Google OpenID authentication is disabled by configuration.",
                HttpStatusCode.ServiceUnavailable);
            Context.Items[GoogleOpenIdConstants.ValidationResultItemKey] = disabled;
            LogAuthFailure(disabled);
            return AuthenticateResult.Fail(disabled.FailureReason!);
        }
        if (!Request.Headers.TryGetValue(GoogleOpenIdConstants.AuthorizationHeader, out var authValues))
        {
            return AuthenticateResult.NoResult();
        }
        var rawHeader = authValues.FirstOrDefault();
        if (string.IsNullOrWhiteSpace(rawHeader))
        {
            return FailWith(
                GoogleOpenIdFailureKind.MalformedAuthorizationHeader,
                BernarpErrorCodes.AuthMalformedHeader,
                "Authorization header cannot be empty.",
                HttpStatusCode.Unauthorized);
        }
        if (!rawHeader.StartsWith(GoogleOpenIdConstants.BearerPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return FailWith(
                GoogleOpenIdFailureKind.MalformedAuthorizationHeader,
                BernarpErrorCodes.AuthMalformedHeader,
                "Authorization header must use the Bearer scheme.",
                HttpStatusCode.Unauthorized);
        }
        var token = rawHeader[GoogleOpenIdConstants.BearerPrefix.Length..].Trim();
        if (string.IsNullOrWhiteSpace(token))
        {
            return FailWith(
                GoogleOpenIdFailureKind.MissingToken,
                BernarpErrorCodes.AuthMissingToken,
                "Bearer token is missing.",
                HttpStatusCode.Unauthorized);
        }
        var validation = await tokenValidator.ValidateAsync(token, Context.RequestAborted).ConfigureAwait(false);
        Context.Items[GoogleOpenIdConstants.ValidationResultItemKey] = validation;
        if (!validation.IsSuccess || validation.Identity is null)
        {
            LogAuthFailure(validation);
            return AuthenticateResult.Fail(validation.FailureReason ?? "Google OpenID token validation failed.");
        }
        var identity = validation.Identity;
        Context.Items[GoogleOpenIdConstants.IdentityItemKey] = identity;
        Logger.LogDebug(
            "[GoogleOpenId] Authenticated {Email} (Sub: {Subject}) on {Method} {Path}",
            identity.Email,
            identity.Subject,
            Request.Method,
            Request.Path.Value ?? "/");
        var claims = BuildClaims(identity);
        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, Scheme.Name));
        return AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme.Name));
    }

    protected override async Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        var validation = Context.Items.TryGetValue(GoogleOpenIdConstants.ValidationResultItemKey, out var raw) &&
                         raw is GoogleOpenIdValidationResult res
            ? res
            : GoogleOpenIdValidationResult.Failure(
                GoogleOpenIdFailureKind.MissingToken,
                BernarpErrorCodes.AuthMissingToken,
                "Google OpenID Bearer token is required.",
                HttpStatusCode.Unauthorized);
        var statusCode = validation.StatusCode switch
        {
            HttpStatusCode.ServiceUnavailable => HttpStatusCode.ServiceUnavailable,
            HttpStatusCode.InternalServerError => HttpStatusCode.InternalServerError,
            _ => HttpStatusCode.Unauthorized
        };
        await problemWriter.WriteAsync(
            Context,
            statusCode,
            title: ResolveTitle(validation.FailureKind),
            detail: validation.FailureReason ?? "Google OpenID authentication failed.",
            errorCode: validation.ErrorCode ?? BernarpErrorCodes.AuthInvalidToken,
            ct: Context.RequestAborted).ConfigureAwait(false);
    }

    protected override async Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        var validation = Context.Items.TryGetValue(GoogleOpenIdConstants.ValidationResultItemKey, out var raw) &&
                         raw is GoogleOpenIdValidationResult res
            ? res
            : GoogleOpenIdValidationResult.Failure(
                GoogleOpenIdFailureKind.EmailNotAllowed,
                BernarpErrorCodes.GoogleOpenIdAccessDenied,
                "Your Google account is not authorized to perform this operation.",
                HttpStatusCode.Forbidden);
        await problemWriter.WriteAsync(
            Context,
            HttpStatusCode.Forbidden,
            title: ResolveTitle(validation.FailureKind),
            detail: validation.FailureReason ?? "Access denied.",
            errorCode: validation.ErrorCode ?? BernarpErrorCodes.GoogleOpenIdAccessDenied,
            ct: Context.RequestAborted).ConfigureAwait(false);
    }

    private AuthenticateResult FailWith(
        GoogleOpenIdFailureKind kind,
        string errorCode,
        string reason,
        HttpStatusCode statusCode)
    {
        var result = GoogleOpenIdValidationResult.Failure(kind, errorCode, reason, statusCode);
        Context.Items[GoogleOpenIdConstants.ValidationResultItemKey] = result;
        LogAuthFailure(result);
        return AuthenticateResult.Fail(reason);
    }

    private void LogAuthFailure(GoogleOpenIdValidationResult result)
    {
        Logger.LogWarning(
            "[GoogleOpenId] Authentication failed on {Method} {Path} from {RemoteIp}: {FailureKind} ({ErrorCode})",
            Request.Method,
            Request.Path.Value ?? "/",
            Context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            result.FailureKind,
            result.ErrorCode ?? BernarpErrorCodes.AuthInvalidToken);
    }

    private static List<Claim> BuildClaims(GoogleOpenIdIdentity identity)
    {
        var claims = new List<Claim>(7)
        {
            new(GoogleOpenIdClaimTypes.Subject, identity.Subject),
            new(ClaimTypes.NameIdentifier, identity.Subject),
            new(GoogleOpenIdClaimTypes.EmailVerified, identity.EmailVerified ? "true" : "false")
        };
        if (!string.IsNullOrWhiteSpace(identity.Email))
        {
            claims.Add(new(GoogleOpenIdClaimTypes.Email, identity.Email));
            claims.Add(new(ClaimTypes.Email, identity.Email));
        }
        if (!string.IsNullOrWhiteSpace(identity.Name))
        {
            claims.Add(new(GoogleOpenIdClaimTypes.Name, identity.Name));
            claims.Add(new(ClaimTypes.Name, identity.Name));
        }
        if (!string.IsNullOrWhiteSpace(identity.HostedDomain))
        {
            claims.Add(new(GoogleOpenIdClaimTypes.HostedDomain, identity.HostedDomain));
        }
        if (!string.IsNullOrWhiteSpace(identity.AuthorizedParty))
        {
            claims.Add(new(GoogleOpenIdClaimTypes.AuthorizedParty, identity.AuthorizedParty));
        }
        return claims;
    }

    private static string ResolveTitle(GoogleOpenIdFailureKind kind) => kind switch
    {
        GoogleOpenIdFailureKind.MissingToken => "Missing Authorization Token",
        GoogleOpenIdFailureKind.MalformedAuthorizationHeader => "Malformed Authorization Header",
        GoogleOpenIdFailureKind.InvalidSignature => "Invalid Google OpenID Token",
        GoogleOpenIdFailureKind.TokenExpired => "Google OpenID Token Expired",
        GoogleOpenIdFailureKind.InvalidIssuer => "Invalid Google OpenID Issuer",
        GoogleOpenIdFailureKind.InvalidAudience => "Invalid Google OpenID Audience",
        GoogleOpenIdFailureKind.EmailMissing => "Google Account Email Missing",
        GoogleOpenIdFailureKind.EmailNotVerified => "Google Account Email Not Verified",
        GoogleOpenIdFailureKind.HostedDomainDenied => "Google Workspace Domain Denied",
        GoogleOpenIdFailureKind.EmailNotAllowed => "Google Account Access Denied",
        GoogleOpenIdFailureKind.SpreadsheetNotAllowed => "Spreadsheet Access Denied",
        GoogleOpenIdFailureKind.FeatureDisabled => "Google OpenID Disabled",
        GoogleOpenIdFailureKind.DiscoveryUnavailable => "Google OpenID Provider Unavailable",
        GoogleOpenIdFailureKind.ConfigurationError => "Google OpenID Configuration Error",
        GoogleOpenIdFailureKind.None => "Authentication Error",
        _ => throw new UnreachableException($"Unhandled GoogleOpenIdFailureKind: {kind}")
    };
}

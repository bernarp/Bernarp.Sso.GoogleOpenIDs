using System.Net;
using System.Security.Claims;
using Bernarp.Sso.Abstractions.Constants;
using Bernarp.Sso.Abstractions.Enums;
using Bernarp.Sso.Abstractions.Exceptions;
using Bernarp.Sso.Abstractions.GoogleOpenId.Configuration;
using Bernarp.Sso.Abstractions.GoogleOpenId.Models;
using Bernarp.Sso.Abstractions.GoogleOpenId.Services;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Bernarp.Sso.GoogleOpenId.Services;

/// <summary>
/// Validates Google OpenID Connect ID tokens against Google JWKS keys fetched via OIDC discovery.
/// </summary>
internal sealed class GoogleOpenIdTokenValidator(
    IHttpClientFactory httpClientFactory,
    IOptionsMonitor<GoogleOpenIdOptions> optionsMonitor,
    ILogger<GoogleOpenIdTokenValidator> logger) : IGoogleOpenIdTokenValidator
{
    private static readonly string[] ValidIssuers =
    [
        GoogleOpenIdConstants.IssuerHttps,
        GoogleOpenIdConstants.IssuerLegacy
    ];

    private static readonly string[] ValidAlgorithms =
    [
        SecurityAlgorithms.RsaSha256,
        SecurityAlgorithms.EcdsaSha256
    ];

    private readonly JsonWebTokenHandler _tokenHandler = new() { MapInboundClaims = false };
    private readonly Lock _configSync = new();
    private ConfigurationManager<OpenIdConnectConfiguration>? _configManager;
    private string? _configuredMetadataAddress;
    private int _configuredRefreshHours;

    public async Task<GoogleOpenIdValidationResult> ValidateAsync(string idToken, CancellationToken ct = default)
    {
        var opts = optionsMonitor.CurrentValue;
        if (!opts.Enabled)
        {
            return GoogleOpenIdValidationResult.Failure(
                GoogleOpenIdFailureKind.FeatureDisabled,
                BernarpErrorCodes.GoogleOpenIdDisabled,
                "Google OpenID authentication is disabled by configuration.",
                HttpStatusCode.ServiceUnavailable);
        }
        if (string.IsNullOrWhiteSpace(idToken))
        {
            return GoogleOpenIdValidationResult.Failure(
                GoogleOpenIdFailureKind.MissingToken,
                BernarpErrorCodes.AuthMissingToken,
                "Google OpenID token is missing.",
                HttpStatusCode.Unauthorized);
        }
        var trimmedToken = idToken.Trim();
        if (!_tokenHandler.CanReadToken(trimmedToken))
        {
            return GoogleOpenIdValidationResult.Failure(
                GoogleOpenIdFailureKind.InvalidSignature,
                BernarpErrorCodes.AuthInvalidToken,
                "Google OpenID token is not a valid JWT.",
                HttpStatusCode.Unauthorized);
        }
        var audiences = opts.AllowedAudiences
            .Where(a => !string.IsNullOrWhiteSpace(a))
            .Select(a => a.Trim())
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        if (audiences.Length == 0)
        {
            return GoogleOpenIdValidationResult.Failure(
                GoogleOpenIdFailureKind.ConfigurationError,
                BernarpErrorCodes.ConfigurationError,
                "GoogleOpenId:AllowedAudiences is not configured.",
                HttpStatusCode.InternalServerError);
        }
        ConfigurationManager<OpenIdConnectConfiguration> configManager;
        OpenIdConnectConfiguration oidcConfig;
        try
        {
            configManager = GetOrCreateConfigurationManager(opts);
            oidcConfig = await configManager.GetConfigurationAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "[GoogleOpenId] Failed to retrieve Google OIDC discovery metadata from '{Address}'", opts.MetadataAddress);
            return GoogleOpenIdValidationResult.Failure(
                GoogleOpenIdFailureKind.DiscoveryUnavailable,
                BernarpErrorCodes.GoogleOpenIdDiscoveryFailed,
                "Unable to retrieve Google OpenID Connect signing keys.",
                HttpStatusCode.ServiceUnavailable);
        }
        var validationParameters = new TokenValidationParameters
        {
            ValidateIssuerSigningKey = true,
            IssuerSigningKeys = oidcConfig.SigningKeys,
            ValidateIssuer = true,
            ValidIssuers = ValidIssuers,
            ValidateAudience = true,
            ValidAudiences = audiences,
            ValidateLifetime = true,
            RequireSignedTokens = true,
            RequireExpirationTime = true,
            ValidAlgorithms = ValidAlgorithms,
            ClockSkew = TimeSpan.FromSeconds(Math.Clamp(opts.ClockSkewSeconds, 0, 300))
        };
        var result = await _tokenHandler.ValidateTokenAsync(trimmedToken, validationParameters).ConfigureAwait(false);
        if (!result.IsValid)
        {
            return ClassifyTokenFailure(result.Exception, configManager, opts.MetadataAddress);
        }
        var jwt = result.SecurityToken as JsonWebToken;
        var identity = result.ClaimsIdentity;
        var subject = jwt?.Subject ?? FindClaim(identity, GoogleOpenIdClaimTypes.Subject);
        if (string.IsNullOrWhiteSpace(subject))
        {
            return GoogleOpenIdValidationResult.Failure(
                GoogleOpenIdFailureKind.InvalidSignature,
                BernarpErrorCodes.AuthInvalidToken,
                "Google OpenID token is missing the required 'sub' claim.",
                HttpStatusCode.Unauthorized);
        }
        var email = FindClaim(identity, GoogleOpenIdClaimTypes.Email)?.Trim() ?? string.Empty;
        var emailVerified = TryGetBoolClaim(jwt, identity, GoogleOpenIdClaimTypes.EmailVerified);
        var name = FindClaim(identity, GoogleOpenIdClaimTypes.Name)?.Trim();
        var picture = FindClaim(identity, GoogleOpenIdClaimTypes.Picture)?.Trim();
        var hostedDomain = FindClaim(identity, GoogleOpenIdClaimTypes.HostedDomain)?.Trim();
        var authorizedParty = FindClaim(identity, GoogleOpenIdClaimTypes.AuthorizedParty)?.Trim();
        var audience = jwt?.Audiences.FirstOrDefault()
            ?? FindClaim(identity, GoogleOpenIdClaimTypes.Audience)
            ?? string.Empty;
        var issuer = jwt?.Issuer
            ?? FindClaim(identity, GoogleOpenIdClaimTypes.Issuer)
            ?? string.Empty;
        var issuedAtUtc = jwt is { IssuedAt: var iat } && iat != default
            ? new DateTimeOffset(DateTime.SpecifyKind(iat, DateTimeKind.Utc), TimeSpan.Zero)
            : DateTimeOffset.MinValue;
        var expiresAtUtc = jwt is { ValidTo: var exp } && exp != default
            ? new DateTimeOffset(DateTime.SpecifyKind(exp, DateTimeKind.Utc), TimeSpan.Zero)
            : DateTimeOffset.MinValue;
        return GoogleOpenIdValidationResult.Success(new GoogleOpenIdIdentity(
            Subject: subject.Trim(),
            Email: email,
            EmailVerified: emailVerified,
            Name: name,
            PictureUrl: picture,
            HostedDomain: hostedDomain,
            AuthorizedParty: authorizedParty,
            Audience: audience,
            Issuer: issuer,
            IssuedAtUtc: issuedAtUtc,
            ExpiresAtUtc: expiresAtUtc));
    }

    private ConfigurationManager<OpenIdConnectConfiguration> GetOrCreateConfigurationManager(GoogleOpenIdOptions opts)
    {
        var address = opts.MetadataAddress.Trim();
        var refreshHours = Math.Clamp(opts.MetadataRefreshIntervalHours, 1, 168);
        lock (_configSync)
        {
            if (_configManager is not null &&
                string.Equals(_configuredMetadataAddress, address, StringComparison.OrdinalIgnoreCase) &&
                _configuredRefreshHours == refreshHours)
            {
                return _configManager;
            }
            if (!Uri.TryCreate(address, UriKind.Absolute, out var uri))
            {
                throw new BernarpConfigurationException(
                    "Invalid Google OpenID Metadata Address",
                    $"GoogleOpenId:MetadataAddress '{address}' is not a valid absolute URI.",
                    GoogleOpenIdOptions.SectionName);
            }
            var requireHttps = string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
            var retriever = new FactoryHttpDocumentRetriever(httpClientFactory, requireHttps);
            _configManager = new ConfigurationManager<OpenIdConnectConfiguration>(
                address,
                new OpenIdConnectConfigurationRetriever(),
                retriever)
            {
                AutomaticRefreshInterval = TimeSpan.FromHours(refreshHours),
                RefreshInterval = TimeSpan.FromMinutes(5)
            };
            _configuredMetadataAddress = address;
            _configuredRefreshHours = refreshHours;
            return _configManager;
        }
    }

    private GoogleOpenIdValidationResult ClassifyTokenFailure(
        Exception? exception,
        ConfigurationManager<OpenIdConnectConfiguration> configManager,
        string metadataAddress)
    {
        switch (exception)
        {
            case SecurityTokenExpiredException:
            case SecurityTokenNotYetValidException:
                return GoogleOpenIdValidationResult.Failure(
                    GoogleOpenIdFailureKind.TokenExpired,
                    BernarpErrorCodes.AuthTokenExpired,
                    "Google OpenID token has expired or is not yet active.",
                    HttpStatusCode.Unauthorized);
            case SecurityTokenInvalidAudienceException:
                return GoogleOpenIdValidationResult.Failure(
                    GoogleOpenIdFailureKind.InvalidAudience,
                    BernarpErrorCodes.GoogleOpenIdInvalidAudience,
                    "Google OpenID token audience is not authorized for this application.",
                    HttpStatusCode.Unauthorized);
            case SecurityTokenInvalidIssuerException:
                return GoogleOpenIdValidationResult.Failure(
                    GoogleOpenIdFailureKind.InvalidIssuer,
                    BernarpErrorCodes.GoogleOpenIdInvalidIssuer,
                    "Google OpenID token issuer is invalid.",
                    HttpStatusCode.Unauthorized);
            case SecurityTokenInvalidSignatureException:
                logger.LogWarning(
                    "[GoogleOpenId] Token signature verification failed; requesting OIDC JWKS refresh from '{Address}'",
                    metadataAddress);
                configManager.RequestRefresh();
                return GoogleOpenIdValidationResult.Failure(
                    GoogleOpenIdFailureKind.InvalidSignature,
                    BernarpErrorCodes.AuthInvalidToken,
                    "Google OpenID token signature verification failed.",
                    HttpStatusCode.Unauthorized);
            default:
                return GoogleOpenIdValidationResult.Failure(
                    GoogleOpenIdFailureKind.InvalidSignature,
                    BernarpErrorCodes.AuthInvalidToken,
                    "Google OpenID token validation failed.",
                    HttpStatusCode.Unauthorized);
        }
    }

    private static string? FindClaim(ClaimsIdentity? identity, string claimType) =>
        identity?.FindFirst(claimType)?.Value;

    private static bool TryGetBoolClaim(JsonWebToken? jwt, ClaimsIdentity? identity, string claimType)
    {
        if (jwt is not null && jwt.TryGetPayloadValue<bool>(claimType, out var boolVal))
        {
            return boolVal;
        }
        var raw = FindClaim(identity, claimType);
        return bool.TryParse(raw, out var parsed) && parsed;
    }

    /// <summary>
    /// Creates a fresh <see cref="HttpClient"/> from <see cref="IHttpClientFactory"/> on every OIDC document fetch
    /// to preserve handler pooling and DNS refresh semantics.
    /// </summary>
    private sealed class FactoryHttpDocumentRetriever(
        IHttpClientFactory httpClientFactory,
        bool requireHttps) : IDocumentRetriever
    {
        public async Task<string> GetDocumentAsync(string address, CancellationToken cancel)
        {
            var httpClient = httpClientFactory.CreateClient(GoogleOpenIdConstants.DiscoveryHttpClientName);
            var retriever = new HttpDocumentRetriever(httpClient) { RequireHttps = requireHttps };
            return await retriever.GetDocumentAsync(address, cancel).ConfigureAwait(false);
        }
    }
}

using Bernarp.Sso.Abstractions.Constants;
using Bernarp.Sso.Abstractions.Extensions;
using Bernarp.Sso.Abstractions.GoogleOpenId.Configuration;
using Bernarp.Sso.Abstractions.GoogleOpenId.Services;
using Bernarp.Sso.GoogleOpenId.Authorization;
using Bernarp.Sso.GoogleOpenId.Configuration;
using Bernarp.Sso.GoogleOpenId.Handlers;
using Bernarp.Sso.GoogleOpenId.Middlewares;
using Bernarp.Sso.GoogleOpenId.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Bernarp.Sso.GoogleOpenId.Extensions;

/// <summary>
/// Modular dependency injection and ASP.NET Core pipeline extensions for stateless Google OpenID Connect
/// without coupling the host to PostgreSQL, EF Core, or Bernarp SSO secrets.
/// </summary>
public static class BernarpGoogleOpenIdExtensions
{
    /// <summary>
    /// Registers stateless Google OpenID Connect token validation, policy-enforced allowlist evaluation,
    /// authentication scheme <see cref="BernarpAuthenticationSchemes.GoogleOpenId"/>,
    /// and authorization policy <see cref="BernarpAuthorizationPolicies.GoogleOpenId"/>.
    /// </summary>
    public static IServiceCollection AddBernarpGoogleOpenId(
        this IServiceCollection services,
        IConfiguration configuration,
        string sectionName = GoogleOpenIdOptions.SectionName,
        Action<GoogleOpenIdOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentException.ThrowIfNullOrWhiteSpace(sectionName);
        services.AddBernarpExceptionHandler();
        services.AddHttpContextAccessor();
        var optionsBuilder = services
            .AddOptions<GoogleOpenIdOptions>()
            .Bind(configuration.GetSection(sectionName))
            .ValidateDataAnnotations()
            .ValidateOnStart();
        if (configure is not null)
        {
            optionsBuilder.Configure(configure);
        }
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<GoogleOpenIdOptions>, GoogleOpenIdOptionsValidator>());
        services.AddHttpClient(GoogleOpenIdConstants.DiscoveryHttpClientName, (sp, client) =>
        {
            var opts = sp.GetRequiredService<IOptions<GoogleOpenIdOptions>>().Value;
            client.Timeout = TimeSpan.FromSeconds(Math.Clamp(opts.HttpTimeoutSeconds, 5, 120));
        });
        services.TryAddSingleton<IGoogleOpenIdTokenValidator, GoogleOpenIdTokenValidator>();
        services.TryAddSingleton<IGoogleOpenIdAccessEvaluator, GoogleOpenIdAccessEvaluator>();
        services.TryAddSingleton<IGoogleOpenIdContextAccessor, GoogleOpenIdContextAccessor>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IAuthorizationHandler, GoogleOpenIdAccessAuthorizationHandler>());
        services.AddAuthentication()
            .AddScheme<AuthenticationSchemeOptions, GoogleOpenIdAuthenticationHandler>(
                BernarpAuthenticationSchemes.GoogleOpenId,
                _ => { });
        services.AddAuthorizationBuilder()
            .AddPolicy(BernarpAuthorizationPolicies.GoogleOpenId, policy =>
            {
                policy.AddAuthenticationSchemes(BernarpAuthenticationSchemes.GoogleOpenId);
                policy.RequireAuthenticatedUser();
                policy.AddRequirements(new GoogleOpenIdAccessRequirement());
            });
        return services;
    }

    /// <summary>
    /// Adds <see cref="GoogleOpenIdMiddleware"/> to populate <see cref="IGoogleOpenIdContextAccessor"/>
    /// and structured logging scopes. Call after <c>UseAuthorization()</c>.
    /// </summary>
    public static IApplicationBuilder UseBernarpGoogleOpenId(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.UseMiddleware<GoogleOpenIdMiddleware>();
    }
}

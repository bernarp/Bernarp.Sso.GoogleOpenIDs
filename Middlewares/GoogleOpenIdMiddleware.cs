using Bernarp.Sso.Abstractions.Constants;
using Bernarp.Sso.Abstractions.GoogleOpenId.Services;
using Bernarp.Sso.Abstractions.Http;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Bernarp.Sso.GoogleOpenId.Middlewares;

/// <summary>
/// Populates <see cref="IGoogleOpenIdContextAccessor"/> and structured logging scopes for requests
/// authenticated and authorized under the Google OpenID Connect scheme.
/// Register after <c>UseAuthorization()</c>.
/// </summary>
internal sealed class GoogleOpenIdMiddleware(
    RequestDelegate next,
    IGoogleOpenIdContextAccessor contextAccessor,
    ILogger<GoogleOpenIdMiddleware> logger)
{
    public async Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var identity = context.GetGoogleOpenIdIdentity();
        if (identity is null)
        {
            await next(context).ConfigureAwait(false);
            return;
        }
        var previousIdentity = contextAccessor.Current;
        contextAccessor.Current = identity;
        using var logScope = logger.BeginScope(new Dictionary<string, object?>(2)
        {
            [GoogleOpenIdConstants.LogProperties.GoogleSubject] = identity.Subject,
            [GoogleOpenIdConstants.LogProperties.GoogleEmail] = identity.Email
        });
        try
        {
            await next(context).ConfigureAwait(false);
        }
        finally
        {
            contextAccessor.Current = previousIdentity;
        }
    }
}

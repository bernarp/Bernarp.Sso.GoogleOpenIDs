using Bernarp.Sso.Abstractions.Constants;
using Bernarp.Sso.Abstractions.GoogleOpenId.Services;
using Bernarp.Sso.Abstractions.Http;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Bernarp.Sso.GoogleOpenId.Authorization;

/// <summary>
/// Authorization requirement enforcing Google OpenID allowlists, verified email, hosted domain, and spreadsheet policies.
/// </summary>
internal sealed class GoogleOpenIdAccessRequirement : IAuthorizationRequirement;

/// <summary>
/// Evaluates <see cref="IGoogleOpenIdAccessEvaluator"/> directly inside ASP.NET Core authorization
/// so protected endpoints cannot bypass allowlist checks regardless of middleware ordering.
/// </summary>
internal sealed class GoogleOpenIdAccessAuthorizationHandler(
    IGoogleOpenIdAccessEvaluator accessEvaluator,
    IHttpContextAccessor httpContextAccessor,
    ILogger<GoogleOpenIdAccessAuthorizationHandler> logger)
    : AuthorizationHandler<GoogleOpenIdAccessRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        GoogleOpenIdAccessRequirement requirement)
    {
        var httpContext = context.Resource as HttpContext ?? httpContextAccessor.HttpContext;
        var identity = httpContext?.GetGoogleOpenIdIdentity();
        if (httpContext is null || identity is null)
        {
            return Task.CompletedTask;
        }
        var spreadsheetId = httpContext.Request.Headers[GoogleOpenIdConstants.SpreadsheetIdHeader].FirstOrDefault();
        var accessResult = accessEvaluator.Evaluate(identity, spreadsheetId);
        if (!accessResult.IsSuccess)
        {
            httpContext.Items[GoogleOpenIdConstants.ValidationResultItemKey] = accessResult;
            logger.LogWarning(
                "[GoogleOpenId] Access denied for {Email} (Sub: {Subject}) on {Method} {Path}: {ErrorCode} ({Reason})",
                identity.Email,
                identity.Subject,
                httpContext.Request.Method,
                httpContext.Request.Path.Value ?? "/",
                accessResult.ErrorCode,
                accessResult.FailureReason);
            context.Fail(new AuthorizationFailureReason(this, accessResult.FailureReason ?? "Access denied."));
            return Task.CompletedTask;
        }
        context.Succeed(requirement);
        return Task.CompletedTask;
    }
}

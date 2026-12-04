using Bernarp.Sso.Abstractions.GoogleOpenId.Models;
using Bernarp.Sso.Abstractions.GoogleOpenId.Services;

namespace Bernarp.Sso.GoogleOpenId.Services;

/// <summary>
/// Async-flow-scoped store holding the active verified <see cref="GoogleOpenIdIdentity"/>.
/// </summary>
internal sealed class GoogleOpenIdContextAccessor : IGoogleOpenIdContextAccessor
{
    private static readonly AsyncLocal<IdentityHolder?> Holder = new();

    public GoogleOpenIdIdentity? Current
    {
        get => Holder.Value?.Identity;
        set
        {
            var current = Holder.Value;
            if (current is not null)
            {
                current.Identity = null;
            }
            if (value is not null)
            {
                Holder.Value = new IdentityHolder { Identity = value };
            }
        }
    }

    private sealed class IdentityHolder
    {
        public GoogleOpenIdIdentity? Identity;
    }
}

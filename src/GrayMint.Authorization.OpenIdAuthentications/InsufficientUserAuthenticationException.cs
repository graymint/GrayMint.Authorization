using System.Globalization;
using System.Net;
using System.Security.Authentication;

namespace GrayMint.Authorization.OpenIdAuthentications;

// The person's proof is short of what the request needs (AuthenticationRequirement): RFC 9470's
// insufficient_user_authentication. What it needs is in Data too, by the challenge's own names, for a browser
// application: a header of another origin's answer may not reach its script.
public sealed class InsufficientUserAuthenticationException : AuthenticationException
{
    public const string AcrValuesKey = "acr_values";
    public const string MaxAgeKey = "max_age";

    public string? Acr { get; }
    public TimeSpan? MaxAge { get; }

    public InsufficientUserAuthenticationException(string? acr, TimeSpan? maxAge)
        : base("The request needs a more recent or a stronger proof of the person.")
    {
        Validate(acr, maxAge);
        Acr = acr;
        MaxAge = maxAge;
        Data["HttpStatusCode"] = (int)HttpStatusCode.Unauthorized;
        if (acr != null)
            Data[AcrValuesKey] = acr;

        if (maxAge != null)
            Data[MaxAgeKey] = GetMaxAgeSeconds(maxAge.Value);
    }

    // in whole seconds, as the protocol counts it
    public static string GetMaxAgeSeconds(TimeSpan maxAge)
    {
        return ((long)maxAge.TotalSeconds).ToString(CultureInfo.InvariantCulture);
    }

    // A requirement that no token could meet, or that the challenge couldn't say, is the service's own error: one level
    // by one name a header can carry, and no time before now.
    internal static void Validate(string? acr, TimeSpan? maxAge)
    {
        if (acr != null && (acr.Length == 0 || acr.Any(x => x is <= ' ' or > '~' or '"' or '\\')))
            throw new InvalidOperationException($"An authentication requirement asks for one level by name, not '{acr}'.");

        if (maxAge < TimeSpan.Zero)
            throw new InvalidOperationException("An authentication requirement's MaxAge is no time before now.");
    }
}

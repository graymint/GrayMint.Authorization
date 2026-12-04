using System.Globalization;
using System.Security.Claims;
using Microsoft.IdentityModel.JsonWebTokens;

namespace GrayMint.Authorization.OpenIdAuthentications;

// What a request needs of its person's proof at the provider, as RFC 9470 has a service ask it: a level (acr) and a
// recent time (max_age). Read from the claims the provider wrote into the access token, of the principal's own
// identity, the one its authentication gave it and the endpoint acts for: never another identity's level or time. A
// token without them, such as one of the service's own machines, doesn't meet a requirement that asks for them. It is
// no check of who the caller is: the endpoint's own authorization is, and a requirement of nothing is met by anyone.
public sealed class AuthenticationRequirement
{
    // the level to ask for, one name such as "mfa"; null asks none
    public string? Acr { get; init; }

    // how long ago the person may have proved who they are, at most; null asks no time
    public TimeSpan? MaxAge { get; init; }

    // The provider whose word counts (its tokens' issuer), where a service takes tokens of several: another's "mfa" may
    // mean something else. Null takes any provider's.
    public string? Issuer { get; init; }

    // Throws InsufficientUserAuthenticationException, which the step-up challenge answers
    // (UseGrayMintStepUpChallenge): the application then asks the provider for this, and calls again.
    public void Ensure(ClaimsPrincipal user, DateTimeOffset now)
    {
        if (!IsMetBy(user, now))
            throw new InsufficientUserAuthenticationException(Acr, MaxAge);
    }

    public bool IsMetBy(ClaimsPrincipal user, DateTimeOffset now)
    {
        InsufficientUserAuthenticationException.Validate(Acr, MaxAge);
        return Acr == null && MaxAge == null && Issuer == null ||
               user.Identity is ClaimsIdentity { IsAuthenticated: true } identity && IsMetBy(identity, now);
    }

    // The provider's clock and this service's may be apart by the skew a token's own times are given: a proof the
    // provider took as fresh enough would be refused here again, and the person asked once more, without end. A proof
    // further in the future than that is no proof of now.
    private bool IsMetBy(ClaimsIdentity identity, DateTimeOffset now)
    {
        if (Issuer != null && identity.FindFirst(JwtRegisteredClaimNames.Iss)?.Value != Issuer)
            return false;

        return (Acr == null || Meets(identity.FindFirst(JwtRegisteredClaimNames.Acr)?.Value, Acr)) &&
               (MaxAge == null || ReadAuthenticationTime(identity) is { } time &&
                   time - now <= OpenIdAuthenticationExtension.ClockSkew &&
                   now - time - OpenIdAuthenticationExtension.ClockSkew <= MaxAge.Value);
    }

    private static bool Meets(string? acr, string required)
    {
        return acr != null &&
               (acr == required || GetStrength(required) > 0 && GetStrength(acr) >= GetStrength(required));
    }

    // The levels by strength, each meeting those below it: two factors of any kind, then a phishing-resistant proof
    // (OpenID's Extended Authentication Profile). A level of another name has none, and is met by itself alone.
    private static int GetStrength(string acr)
    {
        return acr switch {
            "mfa" => 1,
            "phr" => 2,
            _ => 0
        };
    }

    private static DateTimeOffset? ReadAuthenticationTime(ClaimsIdentity identity)
    {
        return long.TryParse(identity.FindFirst(JwtRegisteredClaimNames.AuthTime)?.Value, NumberStyles.None,
                   CultureInfo.InvariantCulture, out var seconds) &&
               seconds <= DateTimeOffset.MaxValue.ToUnixTimeSeconds()
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : null;
    }
}

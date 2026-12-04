using System.Runtime.CompilerServices;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace GrayMint.Authorization.Test.OpenIdAuthenticationTest.Helper;

// A scheme of another kind beside the providers', as a service's own tokens have (GrayMint's): it signs with a key
// of its own, under an issuer no provider has, and counts the requests it is handed.
public static class TestOtherScheme
{
    public const string Name = "Other";
    public const string Issuer = "https://own.service.test/";
    public const string Audience = "own.service";

    private static readonly SymmetricSecurityKey Key = new(new byte[32] {
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
        17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32
    });

    public static void Add(AuthenticationBuilder builder, StrongBox<int> calls)
    {
        builder.AddJwtBearer(Name, bearer => {
            bearer.TokenValidationParameters = new TokenValidationParameters {
                ValidIssuer = Issuer,
                ValidAudience = Audience,
                IssuerSigningKey = Key,
                ValidateIssuerSigningKey = true
            };
            bearer.Events = new JwtBearerEvents {
                OnMessageReceived = _ => {
                    Interlocked.Increment(ref calls.Value);
                    return Task.CompletedTask;
                }
            };
        });
    }

    // a token of the service's own, for the person it names
    public static string CreateToken(string subject)
    {
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor {
            Issuer = Issuer,
            Audience = Audience,
            Subject = new ClaimsIdentity([new Claim(JwtRegisteredClaimNames.Sub, subject)]),
            Expires = DateTime.UtcNow.AddMinutes(10),
            SigningCredentials = new SigningCredentials(Key, SecurityAlgorithms.HmacSha256)
        });
    }
}

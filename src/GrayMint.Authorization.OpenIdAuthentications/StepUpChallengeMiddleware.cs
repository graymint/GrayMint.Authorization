using System.Net.Mime;
using GrayMint.Common.ApiClients;
using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;

namespace GrayMint.Authorization.OpenIdAuthentications;

// Answers a request whose person's proof is short of what it needs as RFC 9470 has it: 401 with the challenge
// (insufficient_user_authentication, and the acr_values and max_age to ask the provider for), and GrayMint's error in
// the body, which carries them too. A routine answer, so nothing is logged.
internal sealed class StepUpChallengeMiddleware(RequestDelegate next)
{
    // What an action may have said of the body it meant to send, or of keeping it, which isn't the challenge's: no cache
    // keeps a challenge, which the next token meets. What was said of the request, such as the CORS headers a browser
    // application reads the answer by, stays.
    private static readonly IReadOnlyList<string> RepresentationHeaders = [
        HeaderNames.ContentLength, HeaderNames.ContentEncoding, HeaderNames.ContentRange, HeaderNames.ContentLanguage,
        HeaderNames.ContentLocation, HeaderNames.ContentDisposition, HeaderNames.ETag, HeaderNames.LastModified,
        HeaderNames.Expires, HeaderNames.Age, "Content-Digest", "Repr-Digest"
    ];

    public async Task Invoke(HttpContext context)
    {
        try {
            await next(context);
        }
        catch (InsufficientUserAuthenticationException ex) when (!context.Response.HasStarted) {
            var headers = context.Response.Headers;
            foreach (var name in RepresentationHeaders)
                headers.Remove(name);

            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            headers.CacheControl = "no-store";
            headers.WWWAuthenticate = GetChallenge(ex);
            context.Response.ContentType = MediaTypeNames.Application.Json;
            await context.Response.WriteAsync(ex.ToApiError().ToJson(), context.RequestAborted);
        }
    }

    private static string GetChallenge(InsufficientUserAuthenticationException ex)
    {
        var parameters = new List<string> {
            $"error={Quote("insufficient_user_authentication")}",
            $"error_description={Quote(ex.Message)}"
        };

        if (ex.Acr != null)
            parameters.Add($"{InsufficientUserAuthenticationException.AcrValuesKey}={Quote(ex.Acr)}");

        if (ex.MaxAge != null)
            parameters.Add(
                $"{InsufficientUserAuthenticationException.MaxAgeKey}={Quote(InsufficientUserAuthenticationException.GetMaxAgeSeconds(ex.MaxAge.Value))}");

        return "Bearer " + string.Join(", ", parameters);
    }

    // a quoted string of RFC 9110, whose quote and backslash are escaped
    private static string Quote(string value)
    {
        return "\"" + value.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
    }
}

using GrayMint.Authorization.Authentications.Controllers.Controllers;
using GrayMint.Authorization.Authentications.Controllers.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace GrayMint.Authorization.Authentications.Controllers;

public static class AuthenticationControllerExtension
{
    /// <summary>
    /// Serves the sign-in endpoints (<c>api/authentication</c>), for an app whose people sign in through it. No other
    /// call adds them: an app without this one has none. Call it once, with the options if any.
    /// </summary>
    public static IServiceCollection AddGrayMintAuthenticationController(this IServiceCollection services,
        AuthenticationControllerOptions? options = null)
    {
        options ??= new AuthenticationControllerOptions();
        services.AddSingleton(Options.Create(options));
        services.AddScoped<AuthenticationService>();

        // the controller, which is internal, among this app's own: on its part manager, which AddMvcCore and
        // AddControllers share whatever their order, and in DI, for an app whose controllers come from there
        // (AddControllersAsServices registers only the controllers known when it is called)
        services.AddMvcCore().ConfigureApplicationPartManager(manager => {
            if (!manager.FeatureProviders.OfType<AuthenticationControllerFeatureProvider>().Any())
                manager.FeatureProviders.Add(new AuthenticationControllerFeatureProvider());
        });
        services.TryAddTransient<AuthenticationController>();

        // without the endpoints the service's settings rule out: Google's sign-in, a user's own API key
        services.AddOptions<MvcOptions>()
            .Configure<IOptions<GrayMintAuthenticationOptions>>((mvcOptions, authenticationOptions) =>
                mvcOptions.Conventions.Add(new AuthenticationActionConvention(authenticationOptions.Value)));

        return services;
    }
}

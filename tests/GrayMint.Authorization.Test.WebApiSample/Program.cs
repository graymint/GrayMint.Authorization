using GrayMint.Authorization.Authentications.Controllers;
using GrayMint.Authorization.RoleManagement.ResourceProviders;
using GrayMint.Authorization.RoleManagement.RoleProviders.Dtos;
using GrayMint.Authorization.Test.ItemServices;
using GrayMint.Authorization.Test.ItemServices.Persistence;
using GrayMint.Authorization.Test.WebApiSample.Security;
using GrayMint.Common.AspNetCore;
using GrayMint.Common.OpenApi;
using Microsoft.EntityFrameworkCore;
using System.Reflection;

namespace GrayMint.Authorization.Test.WebApiSample;

public class Program
{
    public static async Task Main(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);
        var services = builder.Services;

        // options
        var appOptions = builder.Configuration.GetSection("App").Get<AppOptions>() ??
                         throw new Exception("Could not load AppOptions.");

        services.Configure<AppOptions>(builder.Configuration.GetSection("App"));

        // the sign-in endpoints asked for before MVC is set up, for the test of that order
        if (appOptions.SignIn == SignInRegistration.BeforeMvc)
            services.AddGrayMintAuthenticationController();

        // common services
        services
            .AddGrayMintCommonServices(new RegisterServicesOptions())
            .AddGrayMintOpenApi();

        if (appOptions.UseControllersAsServices)
            services.AddControllers().AddControllersAsServices();

        // authentication, and the sign-in endpoints, which an app asks for on its own
        builder.AddGrayMintCommonAuthorizationForApp(
            GmRole.GetAll(typeof(Roles)));

        if (appOptions.SignIn == SignInRegistration.AfterMvc)
            services.AddGrayMintAuthenticationController();

        // nested resource controller. MUST be after role provider
        if (appOptions.UseResourceProvider)
            services.AddGrayMintResourceProvider(new ResourceProviderOptions(), dbOptionsAction: null);

        if (builder.Configuration["IgnoreDb"] != "1") {
            // Authentication DbContext
            builder.Services.AddGrayMintCommonProviderDb(options =>
                options.UseSqlServer(builder.Configuration.GetConnectionString("AppDatabase")));

            // Resource Provider DbContext
            if (appOptions.UseResourceProvider)
                services.AddGrayMintResourceProviderDb(options =>
                    options.UseSqlServer(builder.Configuration.GetConnectionString("AppDatabase")));

            // Database
            services.AddDbContext<AppDbContext>(options =>
                options.UseSqlServer(builder.Configuration.GetConnectionString("AppDatabase")));
        }

        services.AddItemServices();

        var webApp = builder.Build();

        // the build's OpenAPI tool runs this start-up only to read the endpoints: no database
        if (Assembly.GetEntryAssembly()?.GetName().Name == "GetDocument.Insider")
            return;

        webApp.UseGrayMintCommonServices(new UseServicesOptions());
        webApp.UseGrayMintOpenApi(new UseOpenApiOptions { RedirectRootToUi = true });
        webApp.UseStaticFiles(new StaticFileOptions());
        // Database first: EnsureCreated creates the database itself on a fresh machine, and the
        // authorization providers below only create their own tables (they cannot create the db).
        await webApp.Services.UseGrayMintDatabaseCommand<AppDbContext>(args, CancellationToken.None);
        await webApp.UseGrayMintCommonAuthorizationForApp(CancellationToken.None);
        if (appOptions.UseResourceProvider)
            await webApp.Services.UseGrayMintResourceProvider(CancellationToken.None);

        await GrayMintApp.RunAsync(webApp, args);
    }
}
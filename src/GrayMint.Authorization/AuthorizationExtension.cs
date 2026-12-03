using GrayMint.Authorization.Authentications;
using GrayMint.Authorization.RoleManagement.RoleAuthorizations;
using GrayMint.Authorization.RoleManagement.RoleProviders;
using GrayMint.Authorization.RoleManagement.RoleProviders.Dtos;
using GrayMint.Authorization.RoleManagement.TeamControllers;
using GrayMint.Authorization.UserManagement.UserProviders;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace GrayMint.Authorization;

public static class AuthorizationExtension
{
    extension(WebApplicationBuilder builder)
    {
        public WebApplicationBuilder AddGrayMintCommonAuthorizationForApp(IReadOnlyList<GmRole> roles,
            string authenticationOptionsSectionName = "Auth",
            string teamControllerOptionsSectionName = "TeamController",
            bool? isProduction = null)
        {
            isProduction ??= builder.Environment.IsProduction();
            var authenticationOptions =
                builder.Configuration.GetSection(authenticationOptionsSectionName).Get<GrayMintAuthenticationOptions>()
                ?? throw new ArgumentException(
                    $"Could not read auth configuration from {authenticationOptionsSectionName}",
                    nameof(authenticationOptionsSectionName));

            builder.Services.AddGrayMintCommonAuthorizationForApp(
                roles,
                authenticationOptions,
                builder.Configuration.GetSection(teamControllerOptionsSectionName).Get<TeamControllerOptions>(),
                isProduction.Value);

            return builder;
        }

        public WebApplicationBuilder AddGrayMintCommonAuthorizationForApp(IReadOnlyList<GmRole> roles,
            Action<DbContextOptionsBuilder> dbOptionsAction,
            string authenticationOptionsSectionName = "Auth",
            string teamControllerOptionsSectionName = "TeamController",
            bool? isProduction = null)
        {
            builder.AddGrayMintCommonAuthorizationForApp(
                roles: roles,
                authenticationOptionsSectionName: authenticationOptionsSectionName,
                teamControllerOptionsSectionName: teamControllerOptionsSectionName,
                isProduction: isProduction);

            builder.Services.AddGrayMintCommonProviderDb(dbOptionsAction);
            return builder;
        }
    }

    extension(IServiceCollection services)
    {
        public IServiceCollection AddGrayMintCommonAuthorizationForApp(IReadOnlyList<GmRole> roles,
            Action<DbContextOptionsBuilder> dbOptionsAction,
            GrayMintAuthenticationOptions authenticationOptions,
            TeamControllerOptions? teamControllerOptions,
            bool isProduction)
        {
            return services
                .AddGrayMintCommonAuthorizationForApp(roles, authenticationOptions, teamControllerOptions, isProduction)
                .AddGrayMintCommonProviderDb(dbOptionsAction);
        }

        public IServiceCollection AddGrayMintCommonAuthorizationForApp(IReadOnlyList<GmRole> roles,
            GrayMintAuthenticationOptions authenticationOptions,
            TeamControllerOptions? teamControllerOptions,
            bool isProduction)
        {
            // token checking; the sign-in endpoints are the app's own call (AddGrayMintAuthenticationController)
            services
                .AddAuthentication()
                .AddGrayMintAuthentication(authenticationOptions, isProduction);

            services
                .AddGrayMintRoleAuthorization()
                .AddAuthorization(options => {
                    var policyBuilder = new AuthorizationPolicyBuilder();
                    policyBuilder.RequireAuthenticatedUser();
                    policyBuilder.AddAuthenticationSchemes(GrayMintAuthenticationDefaults.AuthenticationScheme);

                    var defaultPolicy = policyBuilder.Build();
                    options.AddPolicy("DefaultPolicy", defaultPolicy);
                    options.DefaultPolicy = defaultPolicy;
                });

            // users; their cache and the roles' follow the configured CacheTimeout, so a change made by another
            // process reaches this one within twice it (an answer worked out from a cached copy is cached anew)
            services
                .AddGrayMintUserProvider(new UserProviderOptions { CacheTimeout = authenticationOptions.CacheTimeout });

            services
                .AddGrayMintTeamController(teamControllerOptions)
                .AddGrayMintRoleProvider(
                    new RoleProviderOptions {
                        Roles = roles,
                        CacheTimeout = authenticationOptions.CacheTimeout
                    });

            return services;
        }

        public IServiceCollection AddGrayMintCommonProviderDb(Action<DbContextOptionsBuilder> dbOptionsAction)
        {
            services
                .AddGrayMintUserProviderDb(dbOptionsAction)
                .AddGrayMintRoleProviderDb(dbOptionsAction);

            return services;
        }
    }

    public static async Task UseGrayMintCommonAuthorizationForApp(this WebApplication webApplication,
        CancellationToken cancellationToken)
    {
        webApplication.UseAuthentication();
        webApplication.UseAuthorization();
        await webApplication.Services.UseGrayMintUserProvider(cancellationToken);
        await webApplication.Services.UseGrayMintRoleProvider(cancellationToken);
    }
}
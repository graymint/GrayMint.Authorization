using System.Net.Http.Headers;
using System.Security.Claims;
using GrayMint.Authorization.Abstractions;
using GrayMint.Authorization.Authentications;
using GrayMint.Authorization.RoleManagement.ResourceProviders;
using GrayMint.Authorization.RoleManagement.ResourceProviders.Dtos;
using GrayMint.Authorization.RoleManagement.RoleProviders.Dtos;
using GrayMint.Authorization.Test.ItemServices.Persistence;
using GrayMint.Authorization.Test.WebApiSample;
using GrayMint.Authorization.Test.WebApiSample.Client;
using GrayMint.Authorization.UserManagement.Abstractions;
using GrayMint.Authorization.UserManagement.UserProviders;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using ApiKey = GrayMint.Authorization.Test.WebApiSample.Client.ApiKey;
using RefreshTokenType = GrayMint.Authorization.Test.WebApiSample.Client.RefreshTokenType;

namespace GrayMint.Authorization.Test.WebApiSampleTest.Helper;

public class TestInit : IDisposable
{
    // Tests default to a private in-memory SQLite database: isolated per TestInit and fully
    // self-contained, so no SQL Server is required (CI runners have none). Developer-only
    // override: create a gitignored testsettings.local.json next to this test project with
    // { "UseSqlite": false } to run against the real database from appsettings.json.
    private static readonly bool UseSqlite = TestSettings.UseSqlite;
    private readonly SqliteConnection? _sqliteConnection;
    private readonly CancellationToken _cancellationToken;
    private App? _app;
    private ApiKey? _systemAdminApiKey;
    public WebApplicationFactory<Program> WebApp { get; }
    public HttpClient HttpClient { get; set; }
    public IServiceScope Scope { get; }

    public App App =>
        _app ?? throw new InvalidOperationException("This test made no app, as it was created without a system admin.");

    public int AppId => App.AppId;
    public string AppResourceId => App.AppId.ToString();
    public static string RootResourceId => AuthorizationConstants.RootResourceId;
    public IResourceProvider ResourceProvider => Scope.ServiceProvider.GetRequiredService<IResourceProvider>();
    public IUserProvider UserProvider => Scope.ServiceProvider.GetRequiredService<IUserProvider>();

    public GrayMintAuthenticationOptions AuthenticationOptions =>
        WebApp.Services.GetRequiredService<IOptions<GrayMintAuthenticationOptions>>().Value;

    public AppsClient AppsClient => new(HttpClient);
    public ItemsClient ItemsClient => new(HttpClient);
    public TeamClient TeamClient => new(HttpClient);
    public CustomersClient CustomerClient => new(HttpClient);
    public AuthenticationClient AuthenticationClient => new(HttpClient);

    public ApiKey SystemAdminApiKey =>
        _systemAdminApiKey ??
        throw new InvalidOperationException("This test made no system admin, as it was created without one.");

    private TestInit(Dictionary<string, string?> appSettings, string environment, bool useResourceProvider,
        HandedOutUsers? handedOutUsers, CancellationToken cancellationToken)
    {
        _cancellationToken = cancellationToken;

        // IgnoreDb tells the sample's Program to skip its SqlServer registrations; every context
        // is then re-registered below on the shared SQLite connection.
        if (UseSqlite) {
            appSettings["IgnoreDb"] = "1";
            _sqliteConnection = new SqliteConnection("DataSource=:memory:");
            _sqliteConnection.Open();
        }

        // Application
        WebApp = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder => {
                foreach (var appSetting in appSettings)
                    builder.UseSetting(appSetting.Key, appSetting.Value);

                builder.UseEnvironment(environment);
                builder.ConfigureServices(services => {
                    if (_sqliteConnection == null)
                        return;

                    services.AddGrayMintCommonProviderDb(options => options.UseSqlite(_sqliteConnection));
                    if (useResourceProvider)
                        services.AddGrayMintResourceProviderDb(options => options.UseSqlite(_sqliteConnection));
                    services.AddDbContext<AppDbContext>(options => options.UseSqlite(_sqliteConnection));
                });

                if (handedOutUsers != null)
                    builder.ConfigureTestServices(services => {
                        services.AddScoped<UserProvider>();
                        services.AddScoped<IUserProvider>(serviceProvider =>
                            new RecordingUserProvider(serviceProvider.GetRequiredService<UserProvider>(), handedOutUsers));
                    });
            });

        // Client
        HttpClient = WebApp.CreateClient(new WebApplicationFactoryClientOptions {
            AllowAutoRedirect = false
        });

        // Create System user
        Scope = WebApp.Services.CreateScope();
    }

    private async Task Init()
    {
        _systemAdminApiKey = await TeamClient.CreateSystemApiKeyAsync(
            Convert.ToBase64String(AuthenticationOptions.Secret), _cancellationToken);

        SetApiKey(_systemAdminApiKey);
        _app = await AppsClient.CreateAppAsync(new AppCreateRequest { AppName = Guid.NewGuid().ToString() },
            _cancellationToken);
    }

    public async Task<ApiKey> AddNewBot(GmRole gmRole, bool setAsCurrent = true, object? resourceId = null)
    {
        var oldAuthorization = HttpClient.DefaultRequestHeaders.Authorization;
        HttpClient.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue(SystemAdminApiKey.AccessToken.Scheme, SystemAdminApiKey.AccessToken.Value);

        var botResourceId = resourceId?.ToString() ?? (gmRole.IsRoot ? RootResourceId : AppResourceId);
        var apiKey = await TeamClient.AddNewBotAsync(botResourceId, gmRole.RoleId,
            new TeamAddBotParam { Name = Guid.NewGuid().ToString() }, _cancellationToken);

        HttpClient.DefaultRequestHeaders.Authorization = setAsCurrent
            ? new AuthenticationHeaderValue(apiKey.AccessToken.Scheme, apiKey.AccessToken.Value)
            : oldAuthorization;

        return apiKey;
    }

    public async Task<TeamUserRole> AddNewUser(GmRole gmRole)
    {
        var resourceId = gmRole.IsRoot ? RootResourceId : AppResourceId;
        var teamUserRole = await TeamClient.AddUserByEmailAsync(resourceId, gmRole.RoleId, NewEmail(),
            cancellationToken: _cancellationToken);

        return teamUserRole;
    }

    public async Task<string> CreateUnregisteredUserIdToken(
        string? email = null, IReadOnlyList<Claim>? claims = null, bool isEmailVerified = true)
    {
        email ??= NewEmail();

        var claimsIdentity = new ClaimsIdentity();
        claimsIdentity.AddClaim(new Claim(JwtRegisteredClaimNames.Email, email));
        claimsIdentity.AddClaim(new Claim(GrayMintClaimTypes.EmailVerified, isEmailVerified ? "true" : "false"));
        if (claims != null) claimsIdentity.AddClaims(claims);

        var grayMintAuthentication = Scope.ServiceProvider.GetRequiredService<GrayMintAuthentication>();
        var token = await grayMintAuthentication.CreateIdToken(claimsIdentity);
        return token.Value;
    }

    public async Task<ApiKey> SignUpNewUser(string? email = null, IReadOnlyList<Claim>? claims = null,
        bool setAsCurrent = true, RefreshTokenType refreshTokenType = RefreshTokenType.None)
    {
        var idToken = await CreateUnregisteredUserIdToken(email, claims);
        var apiKey = await AuthenticationClient.SignUpAsync(
            new SignUpRequest { IdToken = idToken, RefreshTokenType = refreshTokenType }, _cancellationToken);

        if (setAsCurrent) SetApiKey(apiKey);
        return apiKey;
    }

    public void SetApiKey(ApiKey apiKey)
    {
        HttpClient.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue(apiKey.AccessToken.Scheme, apiKey.AccessToken.Value);
    }

    // the cache's live entries; those a clear cancels leave it a moment later, so they are dropped first
    public int CountCacheEntries()
    {
        var memoryCache = (MemoryCache)WebApp.Services.GetRequiredService<IMemoryCache>();
        memoryCache.Compact(0);
        return memoryCache.Count;
    }

    // createSystemAdmin: false leaves the app without a caller, App, or SystemAdminApiKey;
    // handedOutUsers: the user provider keeps there each user it hands out
    public static async Task<TestInit> Create(Dictionary<string, string?>? appSettings = null,
        string environment = "Development", bool allowUserMultiRole = false,
        bool useResourceProvider = false, bool createSystemAdmin = true, HandedOutUsers? handedOutUsers = null,
        CancellationToken cancellationToken = default)
    {
        appSettings ??= new Dictionary<string, string?>();
        appSettings["TeamController:AllowUserMultiRole"] = allowUserMultiRole.ToString();
        appSettings["App:UseResourceProvider"] = useResourceProvider.ToString();
        var testInit = new TestInit(appSettings, environment, useResourceProvider, handedOutUsers, cancellationToken);
        if (!createSystemAdmin)
            return testInit;

        await testInit.Init();

        // add app as the resource
        if (useResourceProvider)
            await testInit.ResourceProvider.Add(new Resource { ResourceId = testInit.AppId.ToString() },
                cancellationToken);

        return testInit;
    }

    public static string NewEmail()
    {
        return $"{Guid.NewGuid()}@local";
    }

    public void Dispose()
    {
        Scope.Dispose();
        HttpClient.Dispose();
        WebApp.Dispose();
        _sqliteConnection?.Dispose();
    }
}
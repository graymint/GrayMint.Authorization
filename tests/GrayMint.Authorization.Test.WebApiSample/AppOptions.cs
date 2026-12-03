namespace GrayMint.Authorization.Test.WebApiSample;

public class AppOptions
{
    public bool UseResourceProvider { get; set; } = true;

    // where the sign-in endpoints are added: after MVC is set up, as the README shows, before it, or not at all; the
    // tests try each
    public SignInRegistration SignIn { get; set; } = SignInRegistration.AfterMvc;

    // controllers from DI, set up before the sign-in controller is added, the order that needs it in DI too
    public bool UseControllersAsServices { get; set; }
}

public enum SignInRegistration
{
    AfterMvc,
    BeforeMvc,
    None
}

using System.Reflection;
using GrayMint.Authorization.Authentications.Controllers.Controllers;
using Microsoft.AspNetCore.Mvc.ApplicationParts;
using Microsoft.AspNetCore.Mvc.Controllers;

namespace GrayMint.Authorization.Authentications.Controllers;

// Puts the internal AuthenticationController among an app's controllers, where MVC's own discovery leaves it out
internal sealed class AuthenticationControllerFeatureProvider : IApplicationFeatureProvider<ControllerFeature>
{
    public void PopulateFeature(IEnumerable<ApplicationPart> parts, ControllerFeature feature)
    {
        var controller = typeof(AuthenticationController).GetTypeInfo();
        if (!feature.Controllers.Contains(controller))
            feature.Controllers.Add(controller);
    }
}

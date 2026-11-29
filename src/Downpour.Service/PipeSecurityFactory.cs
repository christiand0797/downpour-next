using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using Downpour.Core;

namespace Downpour.Service;

internal static class PipeSecurityFactory
{
    public static PipeSecurity CreateCurrentUserReadSecurity()
    {
        var security = new PipeSecurity();
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var currentUser = WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("The current Windows identity has no user SID; refusing to create a broadly accessible telemetry pipe.");
        security.AddAccessRule(new PipeAccessRule(system, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(
            currentUser,
            PipeAccessRights.ReadWrite | PipeAccessRights.ReadAttributes | PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize,
            AccessControlType.Allow));
        var problems = Validate(security);
        if (problems.Count > 0)
            throw new InvalidOperationException("Refusing to create a named pipe with a widened ACL: " + string.Join(" ", problems));
        return security;
    }

    /// <summary>Every pipe uses this factory, so this is the one place a broad ACE can be stopped before it is applied.</summary>
    internal static IReadOnlyList<string> Validate(PipeSecurity security)
    {
        ArgumentNullException.ThrowIfNull(security);
        var principals = security.GetAccessRules(true, false, typeof(SecurityIdentifier))
            .OfType<PipeAccessRule>()
            .Where(rule => rule.AccessControlType == AccessControlType.Allow)
            .Select(rule => new AclPrincipal(rule.IdentityReference.Value, rule.IdentityReference.Value))
            .ToArray();
        return ServiceIdentityPolicy.ValidatePipeAcl(principals);
    }
}

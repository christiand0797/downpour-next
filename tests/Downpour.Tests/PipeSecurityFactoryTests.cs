using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using Downpour.Service;

namespace Downpour.Tests;

public sealed class PipeSecurityFactoryTests
{
    [Fact]
    public void CreatedAclPassesTheIdentityPolicy()
    {
        var security = PipeSecurityFactory.CreateCurrentUserReadSecurity();
        Assert.Empty(PipeSecurityFactory.Validate(security));
    }

    [Fact]
    public void BroadLocalGroupsAreRefusedBySid()
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            PipeAccessRights.ReadData, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
            PipeAccessRights.ReadData, AccessControlType.Allow));

        var problems = PipeSecurityFactory.Validate(security);

        Assert.Contains(problems, problem => problem.Contains("S-1-5-11"));
        Assert.Contains(problems, problem => problem.Contains("S-1-5-32-545"));
        Assert.Contains(problems, problem => problem.Contains("broad local group"));
    }

    [Fact]
    public void DenyRuleDoesNotCountAsGrantedAccess()
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            PipeAccessRights.ReadData, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User!, PipeAccessRights.ReadData, AccessControlType.Allow));

        Assert.Empty(PipeSecurityFactory.Validate(security));
    }
}

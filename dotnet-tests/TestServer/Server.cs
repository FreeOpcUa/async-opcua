using Common;
using Microsoft.Extensions.Logging;
using Opc.Ua;
using Opc.Ua.Server;

namespace TestServer;

public class TestServer : ReverseConnectServer
{
    TestNodeManager custom = null!;

    public TestServer(ITelemetryContext telemetry) : base(telemetry)
    {
        // Node managers are created by factories during startup. Constructing one and
        // passing it to MasterNodeManager compiles, but startup rejects it.
#pragma warning disable CS0618, UA0031
        AddNodeManager(new TestNodeManagerFactory(this));
#pragma warning restore CS0618, UA0031
    }

#pragma warning disable CS0618, UA0031
    private sealed class TestNodeManagerFactory(TestServer owner) : INodeManagerFactory
    {
        public ArrayOf<string> NamespacesUris => [TestNodeManager.NamespaceUri];

        public INodeManager Create(IServerInternal server, ApplicationConfiguration configuration)
        {
            owner.custom = new TestNodeManager(server);
            return owner.custom;
        }
    }
#pragma warning restore CS0618, UA0031

    public TestNodeManager NodeManager => custom;

    protected override void OnServerStarted(IServerInternal server)
    {
        ArgumentNullException.ThrowIfNull(server);

        base.OnServerStarted(server);

        // request notifications when the user identity is changed. all valid users are accepted by default.
        // This event is obsolete, but still raised for tokens that no registered
        // IUserTokenAuthenticator handles, and a server started with
        // ApplicationInstance.StartAsync registers none.
        // Untrusted client certificates are accepted by AutoAcceptUntrustedCertificates in
        // the configuration file.
#pragma warning disable CS0618
        server.SessionManager.ImpersonateUser += new ImpersonateEventHandler(ImpersonateUser);
#pragma warning restore CS0618
    }

    private void ImpersonateUser(ISession _, ImpersonateEventArgs args)
    {
        // The token's Password is still encrypted, the handler holds the decrypted one.
        var handler = args.UserIdentityTokenHandler;
        if (handler is UserNameIdentityTokenHandler userName)
        {
            if (userName.UserName != "test"
                || userName.DecryptedPassword is not { } password
                || !password.AsSpan().SequenceEqual("pass"u8))
            {
                throw ServiceResultException.Create(StatusCodes.BadIdentityTokenRejected,
                    "Incorrect username or password");
            }
        }
        else if (handler.Token is AnonymousIdentityToken)
        {
            if (args.EndpointDescription.SecurityPolicyUri != SecurityPolicies.None)
            {
                throw ServiceResultException.Create(StatusCodes.BadIdentityTokenRejected,
                    "Anonymous token not permitted");
            }
        }
        else
        {
            throw ServiceResultException.Create(StatusCodes.BadIdentityTokenRejected,
                "Unsupported identity token");
        }

        args.Identity = new UserIdentity();
    }
}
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

    // TODO: Remove this override once async-opcua supports EncryptedSecret user tokens.
    //
    // The RSA-DH profiles list RSA-OAEP-SHA2-256 as the asymmetric encryption algorithm, so
    // user tokens could be encrypted with RSA-OAEP as for the RSA policies. The .NET SDK
    // instead treats RSA-DH like ECC: it sets no asymmetric encryption algorithm, and only
    // accepts user tokens as an EncryptedSecret with an ephemeral Diffie-Hellman key, sent
    // in the AdditionalHeader of CreateSession/ActivateSession. async-opcua cannot do that
    // yet, so on RSA-DH endpoints user tokens are encrypted under Basic256Sha256 instead,
    // which a UserTokenPolicy may name for itself (Part 4, 7.42).
    public override ArrayOf<UserTokenPolicy> GetUserTokenPolicies(
        ApplicationConfiguration configuration,
        EndpointDescription description)
    {
        var policies = base.GetUserTokenPolicies(configuration, description);
        if (description.SecurityPolicyUri != SecurityPolicies.RSA_DH_AesGcm)
        {
            return policies;
        }

        var result = new List<UserTokenPolicy>();
        foreach (var policy in policies)
        {
            if (policy.TokenType != UserTokenType.Anonymous
                && string.IsNullOrEmpty(policy.SecurityPolicyUri))
            {
                var clone = (UserTokenPolicy)policy.Clone();
                clone.SecurityPolicyUri = SecurityPolicies.Basic256Sha256;
                // Policy IDs must be unique across the server's endpoints.
                clone.PolicyId = $"{clone.PolicyId}_basic256sha256";
                result.Add(clone);
            }
            else
            {
                result.Add(policy);
            }
        }
        return result;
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
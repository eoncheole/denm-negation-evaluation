package artery.networking;

simple SecurityEntity like ISecurityEntity
{
    parameters:
        string decapAuditDirectory = default("");
        @class(SecurityEntity);
        string runtimeModule;
        string positionModule;

        string CryptoBackend = default("Null");
        string CertificateProvider = default("Null");
        string CertificateValidator = default("NullOk");
        string SignService = default("dummy");
        bool requireRealVerification = default(false);
        string VerifyService = default("dummy");
}

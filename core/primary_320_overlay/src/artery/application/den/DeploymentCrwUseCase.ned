package artery.application.den;
simple DeploymentCrwUseCase like UseCase
{
    @class(den::DeploymentCrwUseCase);
    string role = default("source");
    string mode = default("base");
    string sourceMode = default("ongoing");
    double sourceStart @unit(s) = default(5s);
    double peerStart @unit(s) = default(41s);
    double resolution @unit(s) = default(60s);
    double repetitionInterval @unit(s) = default(1s);
    double updateInterval @unit(s) = default(360s);
    int currentSequence = default(0);
}

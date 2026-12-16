package artery.application.den;

simple StationaryVehicleUseCase like SuspendableUseCase
{
    @class(den::StationaryVehicleUseCase);

    int eventCauseCode = default(94);
    double speedThreshold @unit(mps) = default(0.5mps);
    double stationaryDuration @unit(s) = default(1s);
    double detectionBlockingInterval @unit(s) = default(1s);



    double terminationTime @unit(s) = default(0s);

    double silentAfter @unit(s) = default(0s);




    bool actionIdFollowsPseudonym = default(false);







    bool malfunctionStuckBroadcast = default(false);
}

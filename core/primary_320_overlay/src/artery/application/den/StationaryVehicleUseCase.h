/*
 * Artery V2X Simulation Framework
 * StationaryVehicleUseCase - DENM source for a stopped (broken-down) vehicle Z.
 * Licensed under GPLv2, see COPYING file for detailed license and warranty terms.
 */

#ifndef ARTERY_STATIONARYVEHICLEUSECASE_H
#define ARTERY_STATIONARYVEHICLEUSECASE_H

#include "artery/application/den/SuspendableUseCase.h"
#include <vanetza/asn1/denm.hpp>
#include <vanetza/units/velocity.hpp>
#include <vanetza/units/angle.hpp>
#include <boost/optional.hpp>
#include <omnetpp/simtime.h>

namespace artery
{
namespace den
{










class StationaryVehicleUseCase : public SuspendableUseCase
{
public:
    void check() override;
    void indicate(const artery::DenmObject&) override {}
    void handleStoryboardTrigger(const StoryboardSignal&) override {}

protected:
    void initialize(int) override;

    bool checkConditions();
    bool checkStationary();

    vanetza::asn1::Denm createMessage();
    vanetza::asn1::Denm createTerminationMessage();
    vanetza::btp::DataRequestB createRequest();

private:
    vanetza::units::Velocity mSpeedThreshold;
    omnetpp::SimTime mStationaryDuration;
    boost::optional<omnetpp::SimTime> mStationarySince;
    ActionID_t mPersistentActionID;
    bool mActionIDInitialized = false;
    bool mActionIdFollowsPseudonym = false;







    omnetpp::SimTime mTerminationTime;




    long mTerminationDetectionTime = -1;
    boost::optional<vanetza::asn1::Denm> mCancellation;
    long mPersistentDetectionTime = 0;
    long mPersistentReferenceTime = 0;









    bool mMalfunctionStuckBroadcast = false;
    bool mEventPositionFrozen = false;
    vanetza::units::GeoAngle mFrozenLatitude;
    vanetza::units::GeoAngle mFrozenLongitude;
    long mFrozenEventLat = 0;
    long mFrozenEventLon = 0;
};

}
}

#endif

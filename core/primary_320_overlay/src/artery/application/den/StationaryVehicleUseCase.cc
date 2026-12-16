/*
 * Artery V2X Simulation Framework
 * StationaryVehicleUseCase - DENM source for a stopped (broken-down) vehicle Z.
 * Licensed under GPLv2, see COPYING file for detailed license and warranty terms.
 */

#include "artery/application/DenService.h"
#include "artery/application/Timer.h"
#include "artery/application/den/StationaryVehicleUseCase.h"
#include "artery/application/VehicleDataProvider.h"
#include <vanetza/asn1/its/StationaryVehicleSubCauseCode.h>
#include <vanetza/asn1/its/LocationContainer.h>
#include <vanetza/btp/data_request.hpp>
#include <vanetza/units/velocity.hpp>

namespace artery
{
namespace den
{

Define_Module(StationaryVehicleUseCase)

void StationaryVehicleUseCase::initialize(int stage)
{
    SuspendableUseCase::initialize(stage);
    if (stage == 0)
    {
        using boost::units::si::meter_per_second;
        mSpeedThreshold = par("speedThreshold").doubleValue() * meter_per_second;
        mStationaryDuration = par("stationaryDuration");
        mTerminationTime = par("terminationTime");
        mActionIdFollowsPseudonym = par("actionIdFollowsPseudonym").boolValue();
        mMalfunctionStuckBroadcast = par("malfunctionStuckBroadcast").boolValue();
    }
}

void StationaryVehicleUseCase::check()
{
    const omnetpp::SimTime silentAfter = par("silentAfter");
    if (silentAfter > omnetpp::SimTime::ZERO && omnetpp::simTime() >= silentAfter) { return; }







    const bool terminating = mActionIDInitialized &&
        mTerminationTime > omnetpp::SimTime::ZERO &&
        omnetpp::simTime() >= mTerminationTime;

    if (terminating && mService->getMemory()->corrected() && mTerminationDetectionTime < 0) {
        mTerminationDetectionTime = countTaiMilliseconds(mService->getTimer()->getCurrentTime());
    }





    const bool stuckReplay = mMalfunctionStuckBroadcast && mActionIDInitialized && !terminating;

    if (!isDetectionBlocked() && (terminating || checkConditions() || stuckReplay))
    {
        blockDetection();
        auto message = terminating ? createTerminationMessage() : createMessage();
        auto request = createRequest();
        mService->sendDenm(std::move(message), request);

        EV_INFO << (terminating
                ? "[StationaryZ] sent GENUINE termination (isCancellation) DENM actionID="
                : "[StationaryZ] sent stationaryVehicle DENM actionID=")
                << mPersistentActionID.originatingStationID << ":"
                << mPersistentActionID.sequenceNumber << "\n";
    }
}

bool StationaryVehicleUseCase::checkConditions()
{
    return checkStationary();
}

bool StationaryVehicleUseCase::checkStationary()
{
    const bool slow = mVdp->speed() <= mSpeedThreshold;
    if (!slow) {
        mStationarySince = boost::none;
        return false;
    }

    const auto now = omnetpp::simTime();
    if (!mStationarySince) {
        mStationarySince = now;
    }
    return (now - *mStationarySince) >= mStationaryDuration;
}

vanetza::asn1::Denm StationaryVehicleUseCase::createMessage()
{
    auto msg = createMessageSkeleton();









    if (mActionIdFollowsPseudonym && mActionIDInitialized &&
        msg->denm.management.actionID.originatingStationID != mPersistentActionID.originatingStationID) {
        mActionIDInitialized = false;
    }
    if (!mActionIDInitialized) {
        mPersistentActionID.originatingStationID =
            msg->denm.management.actionID.originatingStationID;
        mPersistentActionID.sequenceNumber =
            msg->denm.management.actionID.sequenceNumber;
        asn_INTEGER2long(&msg->denm.management.detectionTime, &mPersistentDetectionTime);
        asn_INTEGER2long(&msg->denm.management.referenceTime, &mPersistentReferenceTime);



        mFrozenEventLon = msg->denm.management.eventPosition.longitude;
        mFrozenEventLat = msg->denm.management.eventPosition.latitude;
        mFrozenLatitude = mVdp->latitude();
        mFrozenLongitude = mVdp->longitude();
        mEventPositionFrozen = true;
        mActionIDInitialized = true;
    } else {
        msg->denm.management.actionID.originatingStationID =
            mPersistentActionID.originatingStationID;
        msg->denm.management.actionID.sequenceNumber =
            mPersistentActionID.sequenceNumber;
        asn_long2INTEGER(&msg->denm.management.detectionTime, mPersistentDetectionTime);
        asn_long2INTEGER(&msg->denm.management.referenceTime, mPersistentReferenceTime);
    }



    if (mMalfunctionStuckBroadcast && mEventPositionFrozen) {
        msg->denm.management.eventPosition.longitude = mFrozenEventLon;
        msg->denm.management.eventPosition.latitude = mFrozenEventLat;
    }

    msg->denm.management.relevanceDistance =
        vanetza::asn1::allocate<RelevanceDistance_t>();
    *msg->denm.management.relevanceDistance =
        RelevanceDistance_lessThan500m;

    msg->denm.management.relevanceTrafficDirection =
        vanetza::asn1::allocate<RelevanceTrafficDirection_t>();
    *msg->denm.management.relevanceTrafficDirection =
        RelevanceTrafficDirection_allTrafficDirections;

    msg->denm.management.validityDuration =
        vanetza::asn1::allocate<ValidityDuration_t>();




    *msg->denm.management.validityDuration = 600;

    msg->denm.management.stationType =
        StationType_unknown;

    msg->denm.situation =
        vanetza::asn1::allocate<SituationContainer_t>();
    msg->denm.situation->informationQuality = 1;
    msg->denm.situation->eventType.causeCode =
        par("eventCauseCode").intValue();
    msg->denm.situation->eventType.subCauseCode =
        par("eventCauseCode").intValue() == 94 ? StationaryVehicleSubCauseCode_vehicleBreakdown : 0;

    return msg;
}

vanetza::asn1::Denm StationaryVehicleUseCase::createTerminationMessage()
{
    const bool corrected = mService->getMemory()->corrected();
    if (corrected && mCancellation) { return *mCancellation; }
    auto msg = createMessageSkeleton();



    msg->denm.management.actionID.originatingStationID =
        mPersistentActionID.originatingStationID;
    msg->denm.management.actionID.sequenceNumber =
        mPersistentActionID.sequenceNumber;
    if (corrected) {

        const auto now = countTaiMilliseconds(mService->getTimer()->getCurrentTime());
        asn_long2INTEGER(&msg->denm.management.detectionTime, mTerminationDetectionTime);
        asn_long2INTEGER(&msg->denm.management.referenceTime, now);
    } else {
        asn_long2INTEGER(&msg->denm.management.detectionTime, mPersistentDetectionTime);
    }



    msg->denm.management.termination = vanetza::asn1::allocate<Termination_t>();
    *msg->denm.management.termination = Termination_isCancellation;




    if (msg->denm.location) {
        vanetza::asn1::free(asn_DEF_LocationContainer, msg->denm.location);
        msg->denm.location = nullptr;
    }

    if (corrected) { mCancellation = msg; }
    return msg;
}

vanetza::btp::DataRequestB StationaryVehicleUseCase::createRequest()
{
    namespace geonet = vanetza::geonet;
    using vanetza::units::si::meter;

    vanetza::btp::DataRequestB request;









    request.gn.traffic_class.tc_id(1);
    request.gn.maximum_lifetime =
        geonet::Lifetime { geonet::Lifetime::Base::One_Second, 2 };

    geonet::Area destination;
    geonet::Circle destination_shape;
    destination_shape.r = 500.0 * meter;
    destination.shape = destination_shape;




    if (mMalfunctionStuckBroadcast && mEventPositionFrozen) {
        destination.position.latitude = mFrozenLatitude;
        destination.position.longitude = mFrozenLongitude;
    } else {
        destination.position.latitude = mVdp->latitude();
        destination.position.longitude = mVdp->longitude();
    }
    request.gn.destination = destination;

    return request;
}

}
}

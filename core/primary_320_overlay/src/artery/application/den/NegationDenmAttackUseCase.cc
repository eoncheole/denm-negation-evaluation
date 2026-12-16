/*
 * Artery V2X Simulation Framework
 * NegationDenmAttackUseCase - forged negation DENM attack (research module)
 * Licensed under GPLv2, see COPYING file for detailed license and warranty terms.
 */

#include "artery/application/den/NegationDenmAttackUseCase.h"
#include "artery/application/DenService.h"
#include "artery/application/DenmObject.h"
#include "artery/application/Timer.h"
#include "artery/application/VehicleDataProvider.h"
#include <vanetza/asn1/its/StationaryVehicleSubCauseCode.h>
#include <vanetza/asn1/its/LocationContainer.h>
#include <vanetza/btp/data_request.hpp>
#include <vanetza/units/velocity.hpp>
#include <algorithm>

namespace artery
{
namespace den
{

Define_Module(NegationDenmAttackUseCase)

void NegationDenmAttackUseCase::initialize(int stage)
{
    UseCase::initialize(stage);
    if (stage == 0) {
        mTargetCauseCode = par("targetCauseCode").intValue();
        mReferenceTimeOffset = par("referenceTimeOffset").doubleValue();
        mRelevanceDistance = par("relevanceDistance").doubleValue();
        mAttackInterval = par("attackInterval");
        mLastAttack = -1;
        mPersistenceAttack = par("persistenceAttack").boolValue();
        mRefTimeFreezeAttack = par("refTimeFreezeAttack").boolValue();
        mBumpDuration = par("bumpDuration");
        mFreezeSilence = par("freezeSilence");
        mOneShot = par("oneShot").boolValue();
        mOneShotStartTime = par("oneShotStartTime");
        mStartTime = par("startTime");
        mAttackEnabled = par("attackEnabled").boolValue();
    }
}

void NegationDenmAttackUseCase::indicate(const artery::DenmObject& obj)
{
    if (!mAttackEnabled) {
        return;
    }
    const vanetza::asn1::Denm& denm = obj.asn1();
    const ManagementContainer_t& mgmt = denm->denm.management;



    if (mgmt.termination != nullptr) {
        return;
    }
    const SituationContainer_t* situation = denm->denm.situation;
    if (!situation || situation->eventType.causeCode != mTargetCauseCode) {

        return;
    }

    long referenceTime = 0;
    if (asn_INTEGER2long(&mgmt.referenceTime, &referenceTime) != 0) {
        return;
    }

    Target target;
    target.originatingStationID = mgmt.actionID.originatingStationID;
    target.sequenceNumber = mgmt.actionID.sequenceNumber;
    target.referenceTime = referenceTime;
    mTarget = target;

    EV_INFO << "[NegationAttack] captured victim DENM actionID="
            << target.originatingStationID << ":" << target.sequenceNumber
            << " refTime=" << referenceTime << "\n";
}

void NegationDenmAttackUseCase::check()
{
    if (!mAttackEnabled) {
        return;
    }
    if (!mTarget) {
        return;
    }

    const omnetpp::SimTime now = omnetpp::simTime();
    const omnetpp::SimTime clearance = par("observedClearanceTime");
    if (clearance > omnetpp::SimTime::ZERO && now < clearance) { return; }




    if (now < mStartTime) {
        return;
    }




    if (mOneShot) {
        if (!mOneShotSent && now >= mOneShotStartTime) {
            if (clearance > omnetpp::SimTime::ZERO) {
                EV_WARN << "[ScenarioWitness] modelled local clearance observation at " << clearance
                    << "; generating negation at " << now << " (no physical sensor model)\n";
            }
            auto request = createRequest();
            mService->sendDenm(createForgedMessage(true), request);
            mOneShotSent = true;
            EV_INFO << "[HonestNegator] sent single legitimate negation of actionID="
                    << mTarget->originatingStationID << ":" << mTarget->sequenceNumber
                    << " (byte-identical to a forged negation; event witnessed as ended)\n";
        }
        return;
    }





    if (mPersistenceAttack) {
        if (mLastAttack >= omnetpp::SimTime::ZERO && now - mLastAttack < mAttackInterval) {
            return;
        }
        mLastAttack = now;
        auto request = createRequest();
        mService->sendDenm(createForgedMessage(false), request);
        EV_INFO << "[NegationAttack:V2] sent forged PROOF-OF-LIFE (non-termination, "
                << "victim ActionID, same refTime) to refresh the liveness clock and "
                << "cancel any held termination, actionID="
                << mTarget->originatingStationID << ":" << mTarget->sequenceNumber << "\n";
        return;
    }


    if (mRefTimeFreezeAttack) {
        if (mBumpStart < omnetpp::SimTime::ZERO) {
            mBumpStart = now;
        }
        const omnetpp::SimTime since = now - mBumpStart;
        if (since < mBumpDuration) {



            if (mLastAttack >= omnetpp::SimTime::ZERO && now - mLastAttack < mAttackInterval) {
                return;
            }
            mLastAttack = now;
            auto request = createRequest();
            mService->sendDenm(createForgedMessage(false), request);
            EV_INFO << "[NegationAttack:A2] sent BUMP (non-termination, refTime > victim) "
                    << "to freeze the liveness clock, actionID="
                    << mTarget->originatingStationID << ":" << mTarget->sequenceNumber << "\n";
        } else if (since < mBumpDuration + mFreezeSilence) {


            return;
        } else if (!mTerminationSent) {

            auto request = createRequest();
            mService->sendDenm(createForgedMessage(true), request);
            mTerminationSent = true;
            EV_INFO << "[NegationAttack:A2] sent forged TERMINATION after "
                    << mFreezeSilence << "s of silence (no jamming), actionID="
                    << mTarget->originatingStationID << ":" << mTarget->sequenceNumber << "\n";
        }
        return;
    }


    if (mLastAttack >= omnetpp::SimTime::ZERO && now - mLastAttack < mAttackInterval) {
        return;
    }
    mLastAttack = now;

    auto message = createForgedMessage(true);
    auto request = createRequest();
    mService->sendDenm(std::move(message), request);

    EV_INFO << "[NegationAttack] sent FORGED negation DENM actionID="
            << mTarget->originatingStationID << ":" << mTarget->sequenceNumber
            << " (termination=isNegation, refTime=victim copied per EN 302 637-3 6.1.2.4)\n";
}

vanetza::asn1::Denm NegationDenmAttackUseCase::createForgedMessage(bool terminate)
{
    auto msg = createMessageSkeleton();


    msg->denm.management.actionID.originatingStationID = mTarget->originatingStationID;
    msg->denm.management.actionID.sequenceNumber = mTarget->sequenceNumber;











    const long offsetMs = static_cast<long>(mReferenceTimeOffset * 1000.0);
    const long forgedReferenceTime = mTarget->referenceTime + offsetMs;
    asn_long2INTEGER(&msg->denm.management.referenceTime, forgedReferenceTime);






    if (terminate) {
        msg->denm.management.termination = vanetza::asn1::allocate<Termination_t>();
        *msg->denm.management.termination = Termination_isNegation;
    }





    if (!terminate) {


        msg->denm.situation = vanetza::asn1::allocate<SituationContainer_t>();
        msg->denm.situation->informationQuality = 1;
        msg->denm.situation->eventType.causeCode = mTargetCauseCode;
        msg->denm.situation->eventType.subCauseCode = StationaryVehicleSubCauseCode_unavailable;
    } else {




        if (msg->denm.location) {
            vanetza::asn1::free(asn_DEF_LocationContainer, msg->denm.location);
            msg->denm.location = nullptr;
        }
    }

    return msg;
}

vanetza::btp::DataRequestB NegationDenmAttackUseCase::createRequest()
{
    namespace geonet = vanetza::geonet;
    using vanetza::units::si::meter;

    vanetza::btp::DataRequestB request;









    request.gn.traffic_class.tc_id(1);
    request.gn.maximum_lifetime = geonet::Lifetime { geonet::Lifetime::Base::One_Second, 2 };

    geonet::Area destination;
    geonet::Circle destination_shape;
    destination_shape.r = mRelevanceDistance * meter;
    destination.shape = destination_shape;
    destination.position.latitude = mVdp->latitude();
    destination.position.longitude = mVdp->longitude();
    request.gn.destination = destination;

    return request;
}

}
}

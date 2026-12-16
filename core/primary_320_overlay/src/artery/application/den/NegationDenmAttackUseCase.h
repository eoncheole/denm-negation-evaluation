/*
 * Artery V2X Simulation Framework
 * NegationDenmAttackUseCase - forged negation DENM attack (research module)
 * Licensed under GPLv2, see COPYING file for detailed license and warranty terms.
 */

#ifndef ARTERY_NEGATIONDENMATTACKUSECASE_H
#define ARTERY_NEGATIONDENMATTACKUSECASE_H

#include "artery/application/den/UseCase.h"
#include <vanetza/asn1/denm.hpp>
#include <vanetza/btp/data_request.hpp>
#include <omnetpp/simtime.h>
#include <boost/optional.hpp>

namespace artery
{
namespace den
{















class NegationDenmAttackUseCase : public UseCase
{
public:
    void check() override;
    void indicate(const artery::DenmObject&) override;
    void handleStoryboardTrigger(const StoryboardSignal&) override {}

protected:
    void initialize(int) override;

    vanetza::asn1::Denm createForgedMessage(bool terminate);
    vanetza::btp::DataRequestB createRequest();

private:
    struct Target
    {
        long originatingStationID;
        long sequenceNumber;
        long referenceTime;
    };

    long mTargetCauseCode = 0;
    double mReferenceTimeOffset = 0.0;
    double mRelevanceDistance = 0.0;
    omnetpp::SimTime mAttackInterval;
    omnetpp::SimTime mLastAttack = omnetpp::SimTime::ZERO;
    boost::optional<Target> mTarget;
    bool mAttackEnabled = true;


    bool mPersistenceAttack = false;
    bool mRefTimeFreezeAttack = false;
    omnetpp::SimTime mBumpDuration;
    omnetpp::SimTime mFreezeSilence;
    omnetpp::SimTime mBumpStart = -1;
    bool mTerminationSent = false;


    bool mOneShot = false;
    omnetpp::SimTime mOneShotStartTime;
    bool mOneShotSent = false;
    omnetpp::SimTime mStartTime;
};

}
}

#endif

/*
 * Artery V2X Simulation Framework
 * NegationObserver - global ground-truth observer for the negation-DENM attack.
 * Licensed under GPLv2, see COPYING file for detailed license and warranty terms.
 */

#ifndef ARTERY_NEGATIONOBSERVER_H_
#define ARTERY_NEGATIONOBSERVER_H_

#include "artery/utility/Geometry.h"
#include <omnetpp/csimplemodule.h>
#include <omnetpp/clistener.h>
#include <omnetpp/cmessage.h>
#include <omnetpp/simtime.h>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <fstream>

namespace artery
{












class NegationObserver : public omnetpp::cSimpleModule, public omnetpp::cListener
{
public:
    ~NegationObserver() override;
    void initialize() override;
    void handleMessage(omnetpp::cMessage*) override;
    void receiveSignal(omnetpp::cComponent*, omnetpp::simsignal_t, omnetpp::cObject*, omnetpp::cObject*) override;
    void finish() override;

private:
    void sample();

    long mMisbehaviorReports = 0;

    std::string mAttackerId;
    std::string mCamAttackerId;
    uint32_t mAttackerStationId = 0;     bool mAttackerKnown = false;
    uint32_t mCamAttackerStationId = 0;  bool mCamAttackerKnown = false;
    long mReportsVsNegationAttacker = 0;
    long mReportsVsCamAttacker = 0;
    long mReportsVsOthers = 0;
    std::set<uint32_t> mOthersReported;

    std::string mVictimId;
    std::set<uint32_t> mVictimPseudonyms;
    long mDenmAwareNodesAtEnd = 0;
    long mExposedNodesAtEnd = 0;
    double mRelevanceDistance = 500.0;

    double mSensorWitnessRadius = 50.0;
    std::string mWitnessExcludeId;
    long mWitnessTicks = 0;
    long mWitnessSum = 0;
    long mWitnessMax = 0;
    long mWitnessTicksGe1 = 0;
    long mWitnessTicksGe2 = 0;

    double mEventFreezeTime = 0.0;
    double mMeasureStartTime = 0.0;
    bool mSiteFrozen = false;
    Position mFrozenSite;
    omnetpp::SimTime mSampleInterval;
    omnetpp::cMessage* mTimer = nullptr;
    bool mHarmLog = false;
    std::ofstream mHarmStream;
    std::ofstream mRouteStream;

    struct Acc {
        double exposed = 0.0;
        double cam = 0.0;
        double denm = 0.0;
        double blind = 0.0;
        bool everExposed = false;
        bool everCam = false;
    };
    std::map<uint32_t, Acc> mAcc;
};

}

#endif

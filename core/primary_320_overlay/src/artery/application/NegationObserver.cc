/*
 * Artery V2X Simulation Framework
 * NegationObserver - global ground-truth observer for the negation-DENM attack.
 * Licensed under GPLv2, see COPYING file for detailed license and warranty terms.
 */

#include "artery/application/NegationObserver.h"
#include "artery/application/DenService.h"
#include "artery/application/misbehavior/report/Report.h"
#include "artery/application/misbehavior/report/MisbehaviorReportObject.h"
#include "artery/utility/Geometry.h"
#include <cstring>
#include <iomanip>
#include "traci/Core.h"
#include "traci/API.h"

using namespace omnetpp;

namespace artery
{

Define_Module(NegationObserver)

namespace {




const omnetpp::simsignal_t reportSignal = omnetpp::cComponent::registerSignal("newMisbehaviorReport");
}

NegationObserver::~NegationObserver()
{
    cancelAndDelete(mTimer);
    if (mHarmStream.is_open()) { mHarmStream.close(); }
}

void NegationObserver::initialize()
{
    mVictimId = par("victimId").stdstringValue();
    mAttackerId = par("attackerId").stdstringValue();
    mCamAttackerId = par("camAttackerId").stdstringValue();
    mRelevanceDistance = par("relevanceDistance").doubleValue();
    mSensorWitnessRadius = par("sensorWitnessRadius").doubleValue();
    mWitnessExcludeId = par("witnessExcludeId").stdstringValue();
    mEventFreezeTime = par("eventFreezeTime").doubleValue();
    mMeasureStartTime = par("measureStartTime").doubleValue();
    if (mMeasureStartTime <= 0.0) { mMeasureStartTime = mEventFreezeTime; }
    mSampleInterval = par("sampleInterval");
    mHarmLog = par("harmLog").boolValue();
    if (mHarmLog) {
        mHarmStream.open(par("harmLogFile").stdstringValue());
        if (!mHarmStream) { throw cRuntimeError("Cannot open harm log"); }
        mHarmStream << "t,nodeId,node_x,node_y,victim_x,victim_y,dist,cam,denm\n";
    }
    if (par("routeLog").boolValue()) {
        mRouteStream.open(par("routeLogFile").stdstringValue());
        if (!mRouteStream) { throw cRuntimeError("Cannot open evaluation route log"); }
        mRouteStream << std::setprecision(17);
        mRouteStream << "t,traciId,module,stationId,role,edge,lane,routeIndex,lanePos,odometer,speed,x,y,cam,denm,route\n";
    }

    getSimulation()->getSystemModule()->subscribe(reportSignal, this);
    mTimer = new cMessage("negObsSample");
    scheduleAt(simTime() + mSampleInterval, mTimer);
}

void NegationObserver::handleMessage(cMessage* msg)
{
    if (msg == mTimer) {
        sample();
        scheduleAt(simTime() + mSampleInterval, mTimer);
    }
}

void NegationObserver::receiveSignal(cComponent*, simsignal_t signal, cObject* obj, cObject*)
{
    if (signal != reportSignal) {
        return;
    }
    ++mMisbehaviorReports;


    auto* reportObject = dynamic_cast<MisbehaviorReportObject*>(obj);
    if (!reportObject) {
        return;
    }
    Report report(*reportObject->shared_ptr());
    if (!report.successfullyParsed || !report.reportedMessage) {
        return;
    }
    const uint32_t reported = (*report.reportedMessage)->header.stationID;
    if (mAttackerKnown && reported == mAttackerStationId) {
        ++mReportsVsNegationAttacker;
    } else if (mCamAttackerKnown && reported == mCamAttackerStationId) {
        ++mReportsVsCamAttacker;
    } else {
        ++mReportsVsOthers;
        mOthersReported.insert(reported);
    }
}


static DenService* denServiceOf(cModule* node)
{
    cModule* middleware = node->getSubmodule("middleware");
    if (!middleware) {
        return nullptr;
    }
    return dynamic_cast<DenService*>(middleware->getSubmodule("DenService"));
}

void NegationObserver::sample()
{
    cModule* sys = getSystemModule();


    DenService* victim = nullptr;
    for (cModule::SubmoduleIterator it(sys); !it.end(); ++it) {
        cModule* m = *it;
        if (std::strcmp(m->getName(), "node") != 0) {
            continue;
        }
        DenService* den = denServiceOf(m);
        if (!den) {
            continue;
        }
        const std::string tid = den->egoTraciId();
        if (tid == mVictimId) {
            victim = den;
        } else if (!mAttackerKnown && tid == mAttackerId) {
            mAttackerStationId = den->egoStationId();
            mAttackerKnown = true;
        } else if (!mCamAttackerKnown && tid == mCamAttackerId) {
            mCamAttackerStationId = den->egoStationId();
            mCamAttackerKnown = true;
        }
    }
    if (!victim) {
        return;
    }
    const uint32_t zid = victim->egoStationId();



    mVictimPseudonyms.insert(zid);





    if (mEventFreezeTime > 0.0 && simTime().dbl() >= mEventFreezeTime && !mSiteFrozen) {
        mFrozenSite = victim->egoPosition();
        mSiteFrozen = true;
    }
    const Position zpos = mSiteFrozen ? mFrozenSite : victim->egoPosition();
    const double dt = mSampleInterval.dbl();


    long exposedThisSample = 0, denmAwareThisSample = 0, witnessThisSample = 0;
    for (cModule::SubmoduleIterator it(sys); !it.end(); ++it) {
        cModule* m = *it;
        if (std::strcmp(m->getName(), "node") != 0) {
            continue;
        }
        DenService* den = denServiceOf(m);
        if (den && mRouteStream.is_open()) {

            auto api = check_and_cast<::traci::Core*>(sys->getSubmodule("traci")->getSubmodule("core"))->getAPI();
            const auto id = den->egoTraciId();
            const auto xy = api->vehicle.getPosition(id);
            const auto role = id == mVictimId ? "originator" :
                (id == mAttackerId || id == mCamAttackerId ? "attacker" : "honest");
            bool cam = false, warning = false;
            for (auto pid : mVictimPseudonyms) {
                cam = cam || den->awareViaCam(pid); warning = warning || den->awareViaDenm(pid);
            }
            mRouteStream << simTime().dbl() << ',' << id << ',' << den->getFullPath() << ','
                << den->egoStationId() << ',' << role << ',' << api->vehicle.getRoadID(id) << ','
                << api->vehicle.getLaneID(id) << ',' << api->vehicle.getRouteIndex(id) << ','
                << api->vehicle.getLanePosition(id) << ',' << api->vehicle.getDistance(id) << ','
                << api->vehicle.getSpeed(id) << ',' << xy.x << ',' << xy.y << ',' << cam << ',' << warning << ',';
            for (const auto& edge : api->vehicle.getRoute(id)) { mRouteStream << edge << ' '; }
            mRouteStream << '\n';
        }
        if (!den || den == victim) {
            continue;
        }
        const double dist = distance(den->egoPosition(), zpos).value();
        if (dist <= mSensorWitnessRadius &&
            (mWitnessExcludeId.empty() || den->egoTraciId() != mWitnessExcludeId)) {






            ++witnessThisSample;
        }
        if (dist > mRelevanceDistance) {
            continue;
        }
        Acc& a = mAcc[den->egoStationId()];
        a.exposed += dt;
        a.everExposed = true;
        bool cam = false, denm = false;
        for (uint32_t pid : mVictimPseudonyms) {
            if (!cam && den->awareViaCam(pid)) { cam = true; }
            if (!denm && den->awareViaDenm(pid)) { denm = true; }
            if (cam && denm) { break; }
        }
        if (cam) { a.cam += dt; a.everCam = true; }
        if (denm) { a.denm += dt; }
        if (!cam && !denm) { a.blind += dt; }
        ++exposedThisSample;
        if (denm) { ++denmAwareThisSample; }
        if (mHarmLog) {
            const Position npos = den->egoPosition();
            mHarmStream << simTime().dbl() << ',' << den->egoStationId() << ','
                        << npos.x.value() << ',' << npos.y.value() << ','
                        << zpos.x.value() << ',' << zpos.y.value() << ','
                        << dist << ',' << (cam ? 1 : 0) << ',' << (denm ? 1 : 0) << '\n';
        }
    }


    mExposedNodesAtEnd = exposedThisSample;
    mDenmAwareNodesAtEnd = denmAwareThisSample;





    if (mEventFreezeTime <= 0.0 || simTime().dbl() >= mMeasureStartTime) {
        ++mWitnessTicks;
        mWitnessSum += witnessThisSample;
        if (witnessThisSample > mWitnessMax) { mWitnessMax = witnessThisSample; }
        if (witnessThisSample >= 1) { ++mWitnessTicksGe1; }
        if (witnessThisSample >= 2) { ++mWitnessTicksGe2; }
    }
}

void NegationObserver::finish()
{
    double exposed = 0.0, cam = 0.0, denm = 0.0, blind = 0.0;
    long exposedNodes = 0, camNodes = 0, blindNodes = 0;
    for (const auto& kv : mAcc) {
        const Acc& a = kv.second;
        exposed += a.exposed;
        cam += a.cam;
        denm += a.denm;
        blind += a.blind;
        if (a.everExposed) { ++exposedNodes; }
        if (a.everCam) { ++camNodes; }
        if (a.blind > 0.0) { ++blindNodes; }
    }
    recordScalar("obsExposedTime", exposed);
    recordScalar("obsCamAwareTime", cam);
    recordScalar("obsDenmAwareTime", denm);
    recordScalar("obsBlindTime", blind);
    recordScalar("obsBlindFraction", exposed > 0.0 ? blind / exposed : 0.0);
    recordScalar("obsExposedNodes", exposedNodes);
    recordScalar("obsCamAwareNodes", camNodes);
    recordScalar("obsBlindNodes", blindNodes);
    recordScalar("obsDenmAwareNodesAtEnd", mDenmAwareNodesAtEnd);
    recordScalar("obsExposedNodesAtEnd", mExposedNodesAtEnd);
    recordScalar("obsSensorWitnessRadius", mSensorWitnessRadius);
    recordScalar("obsSensorWitnessTicks", mWitnessTicks);
    recordScalar("obsSensorWitnessMax", mWitnessMax);
    recordScalar("obsSensorWitnessMeanPerTick", mWitnessTicks > 0 ? static_cast<double>(mWitnessSum) / mWitnessTicks : 0.0);
    recordScalar("obsSensorWitnessFracGe1", mWitnessTicks > 0 ? static_cast<double>(mWitnessTicksGe1) / mWitnessTicks : 0.0);
    recordScalar("obsSensorWitnessFracGe2", mWitnessTicks > 0 ? static_cast<double>(mWitnessTicksGe2) / mWitnessTicks : 0.0);
    recordScalar("misbehaviorReportsTotal", mMisbehaviorReports);
    recordScalar("reportsVsNegationAttacker", mReportsVsNegationAttacker);
    recordScalar("reportsVsCamAttacker", mReportsVsCamAttacker);
    recordScalar("reportsVsHonestOthers", mReportsVsOthers);
    recordScalar("honestNodesReported", static_cast<long>(mOthersReported.size()));
}

}

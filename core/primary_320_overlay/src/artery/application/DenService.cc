/*
 * Artery V2X Simulation Framework
 * Copyright 2016-2017 Raphael Riebl
 * Licensed under GPLv2, see COPYING file for detailed license and warranty terms.
 */

#include "artery/application/Asn1PacketVisitor.h"
#include "artery/application/DenmObject.h"
#include "artery/application/DenService.h"
#include <iomanip>
#include "artery/application/den/Receiver.h"
#include "artery/application/Timer.h"
#include "artery/application/StoryboardSignal.h"
#include "artery/application/VehicleDataProvider.h"
#include "artery/application/den/CauseCode.h"
#include "artery/application/LocalDynamicMap.h"
#include "artery/utility/FilterRules.h"
#include "artery/utility/Identity.h"
#include <vanetza/asn1/cam.hpp>
#include <omnetpp/checkandcast.h>
#include <omnetpp/ccomponenttype.h>
#include <omnetpp/cxmlelement.h>
#include <vanetza/asn1/denm.hpp>
#include <vanetza/btp/ports.hpp>
#include <algorithm>
#include "artery/application/DeploymentAudit.h"

using namespace omnetpp;

namespace artery
{

Define_Module(DenService)

static const simsignal_t denmDeferredSignal = cComponent::registerSignal("DenmDeferred");
static const simsignal_t denmAcceptedSignal = cComponent::registerSignal("DenmAccepted");
static const simsignal_t denmExpiredSignal = cComponent::registerSignal("DenmExpired");
static const simsignal_t denmSecurityRejectedSignal = cComponent::registerSignal("DenmSecurityRejected");
static const simsignal_t denmReceivedSignal = cComponent::registerSignal("DenmReceived");
static const simsignal_t denmSentSignal = cComponent::registerSignal("DenmSent");
static const simsignal_t storyboardSignal = cComponent::registerSignal("StoryboardSignal");

static const simsignal_t denmForgedEraseSignal = cComponent::registerSignal("DenmForgedErase");
static const simsignal_t denmInfoGapSignal = cComponent::registerSignal("DenmInfoGap");
static const simsignal_t denmOriginalGapSignal = cComponent::registerSignal("DenmOriginalGap");
static const simsignal_t denmLivenessRefreshSignal = cComponent::registerSignal("DenmLivenessRefresh");

DenService::DenService() :
    mTimer(nullptr), mSequenceNumber(0)
{
}

void DenService::initialize()
{
    ItsG5BaseService::initialize();
    mTimer = &getFacilities().get_const<Timer>();
    mMemory.reset(new artery::den::Memory(*mTimer));
    mMemory->setRejectForgedTermination(par("rejectForgedTermination").boolValue());
    mMemory->setLivenessCheck(par("livenessCheck").boolValue());
    mMemory->setLivenessThreshold(par("livenessThreshold"));
    mMemory->setLivenessExemptOriginator(par("livenessExemptOriginator").boolValue());
    {
        const std::string rxModel = par("receiverModel").stringValue();
        if (rxModel == "text-v231") {
            mMemory->setReceiverModel(artery::den::ReceiverModel::TextV231);
        } else if (rxModel == "figure-v231") {
            mMemory->setReceiverModel(artery::den::ReceiverModel::FigureV231);
        } else if (rxModel == "text") {
            mMemory->setReceiverModel(artery::den::ReceiverModel::Text);
        } else if (rxModel == "figure") {
            mMemory->setReceiverModel(artery::den::ReceiverModel::Figure);
        } else if (rxModel == "delete") {
            mMemory->setReceiverModel(artery::den::ReceiverModel::Delete);
        } else {
            error("Unknown DENM receiverModel: %s", rxModel.c_str());
        }
    }
    mRequireDenmSecurity = par("requireDenmSecurity").boolValue();
    if (mMemory->corrected() && par("rejectForgedTermination").boolValue()) {
        error("originator-only rejection is a legacy policy; use livenessCheck for v231 models");
    }
    if (par("livenessThreshold").doubleValue() < 0) { error("livenessThreshold must be nonnegative"); }



    mMemory->setLivenessRefreshCallback([this](omnetpp::SimTime d, bool fromOriginator) {
        emit(denmLivenessRefreshSignal, d.dbl());
        if (!fromOriginator) {
            ++mLivenessRefreshForged;
        }
    });
    mLocalDynamicMap = &getFacilities().get_const<LocalDynamicMap>();

    subscribe(storyboardSignal);
    initUseCases();
}

void DenService::initUseCases()
{
    omnetpp::cXMLElement* useCases = par("useCases").xmlValue();
    for (omnetpp::cXMLElement* useCaseElement : useCases->getChildrenByTagName("usecase")) {
        omnetpp::cModuleType* useCaseType = omnetpp::cModuleType::get(useCaseElement->getAttribute("type"));
        omnetpp::cXMLElement* filter = useCaseElement->getFirstChildWithTag("filters");

        bool useCaseApplicable = true;
        if (filter) {
            artery::FilterRules rules(getRNG(0), getFacilities().get_const<artery::Identity>());
            useCaseApplicable = rules.applyFilterConfig(*filter);
        }

        if (useCaseApplicable) {
            const char* useCaseName = useCaseElement->getAttribute("name") ?
                useCaseElement->getAttribute("name") : useCaseType->getName();
            omnetpp::cModule* module = useCaseType->create(useCaseName, this);

            module->buildInside();
            den::UseCase* useCase = dynamic_cast<den::UseCase*>(module);
            if (useCase) {
                mUseCases.push_front(useCase);
            }
        }
    }
}

void DenService::receiveSignal(cComponent*, simsignal_t signal, cObject* obj, cObject*)
{
    if (signal == storyboardSignal) {
        StoryboardSignal* storyboardSignalObj = check_and_cast<StoryboardSignal*>(obj);
        for (auto use_case : mUseCases) {
            use_case->handleStoryboardTrigger(*storyboardSignalObj);
        }
    }
}

void DenService::indicate(const vanetza::btp::DataIndication& indication, std::unique_ptr<vanetza::UpPacket> packet)
{
    Asn1PacketVisitor<vanetza::asn1::Denm> visitor;
    const vanetza::asn1::Denm* denm = boost::apply_visitor(visitor, *packet);
    const auto egoStationID = getFacilities().get_const<Identity>().application;

    if (denm && (*denm)->header.stationID != egoStationID) {
        DenmObject obj = visitor.shared_wrapper;

        emit(denmReceivedSignal, &obj);
        audit("diagnostic", obj);
        const auto* previous = mMemory->find(den::ActionID(obj.asn1()->denm.management.actionID));
        const auto& arrival = obj.asn1()->denm.management;
        const auto timeValue = [](const INTEGER_t& time) { long value = 0; asn_INTEGER2long(&time, &value); return value; };
        const bool older = previous && (timeValue(arrival.referenceTime) < timeValue((*previous->message)->denm.management.referenceTime) ||
            timeValue(arrival.detectionTime) < timeValue((*previous->message)->denm.management.detectionTime));
        const den::ReceptionResult result = mMemory->corrected() ?
            den::receiveAndNotify(*mMemory, obj, indication, mRequireDenmSecurity,
                [this](const DenmObject& accepted) { notifyAccepted(accepted); },
                [this]() { notifyExpired(); }) :
            mMemory->received(obj);
        notifyExpired();
        if (mMemory->corrected()) {
            const char* stage = den::accepted(result) ? "accepted_immediate" :
                result == den::ReceptionResult::SecurityRejected ? "security_rejected" :
                result == den::ReceptionResult::DeferredForged ? "deferred" :
                result == den::ReceptionResult::Ignored ? "ignored_repeat_or_pending" :
                mMemory->expired(obj) ? "discarded_expired" : older ? "discarded_time_order" : "discarded_other";
            audit(stage, obj);
        }
        if (result == den::ReceptionResult::SecurityRejected) {
            ++mSecurityRejected;
            emit(denmSecurityRejectedSignal, &obj);
        }
        if (mMemory->corrected() && result == den::ReceptionResult::DeferredForged) {
            emit(denmDeferredSignal, &obj);
        }
        mDenmStorePeakEntries = std::max(mDenmStorePeakEntries, mMemory->size());


        const ManagementContainer_t& mgmt = (*denm)->denm.management;
        const SituationContainer_t* situation = (*denm)->denm.situation;
        const bool isStationary = situation &&
            situation->eventType.causeCode == par("warningCauseCode").intValue();
        const long signer = (*denm)->header.stationID;
        const bool signerIsOriginator =
            (signer == static_cast<long>(mgmt.actionID.originatingStationID));
        const auto key = std::make_pair(
            static_cast<uint32_t>(mgmt.actionID.originatingStationID),
            static_cast<uint16_t>(mgmt.actionID.sequenceNumber));

        if (mgmt.termination != nullptr && !signerIsOriginator) {
            ++mForgedNegationReceived;
        }








        if (mgmt.termination == nullptr && signerIsOriginator) {
            auto prev = mLastOriginalRx.find(key);
            if (prev != mLastOriginalRx.end()) {
                emit(denmOriginalGapSignal, (simTime() - prev->second).dbl());
            }
            mLastOriginalRx[key] = simTime();
        }

        switch (result) {
            case den::ReceptionResult::Inserted:
            case den::ReceptionResult::Updated:



                if (result == den::ReceptionResult::Updated && !signerIsOriginator) {
                    ++mForgedRefTimeBump;
                }
                if (isStationary && signerIsOriginator) {
                    mVictimDenmEverReceived = true;
                    if (!mVictimKnown) {
                        mVictimKnown = true;
                        mVictimStationId = static_cast<uint32_t>(mgmt.actionID.originatingStationID);
                        mLastSampleTime = omnetpp::simTime();
                    }
                    auto pending = mForgedErasePending.find(key);
                    if (pending != mForgedErasePending.end()) {
                        const omnetpp::SimTime gap = simTime() - pending->second;
                        mForgedErasePending.erase(pending);
                        ++mInfoGapCount;
                        mInfoGapTotal += gap;
                        if (gap > mInfoGapMax) {
                            mInfoGapMax = gap;
                        }
                        emit(denmInfoGapSignal, gap.dbl());
                    }
                }
                break;
            case den::ReceptionResult::ErasedForged:
                ++mForgedErasures;
                closeGenuineHold(key);
                if (!mMemory->corrected()) { emit(denmForgedEraseSignal, 1L); }




                if (mVictimKnown && key.first == mVictimStationId) {
                    mForgedErasePending[key] = simTime();
                }
                break;
            case den::ReceptionResult::ErasedGenuine:
                ++mGenuineTerminations;


                mGenuineHoldStart.emplace(key, simTime());
                closeGenuineHold(key);
                break;
            case den::ReceptionResult::RejectedForged:
                ++mForgedNegationRejected;
                break;
            case den::ReceptionResult::DeferredForged:
                ++mForgedNegationDeferred;
                break;
            case den::ReceptionResult::DeferredGenuine:
                ++mGenuineTerminationDeferred;



                mGenuineHoldStart.emplace(key, simTime());
                break;
            case den::ReceptionResult::Discarded:




                if (isStationary && signerIsOriginator) {
                    ++mGenuineRepeatDiscarded;
                }
                break;
            default:
                break;
        }

        if (!mMemory->corrected()) {

            for (auto use_case : mUseCases) { use_case->indicate(obj); }
        }
    }
}


void DenService::audit(const char* stage, const DenmObject& obj)
{
    if (std::string(stage) == "diagnostic") deployment::packet(this, "decoded_rx", obj.asn1());
    const auto directory = par("receptionAuditDirectory").stdstringValue();
    if (directory.empty()) { return; }
    if (!mReceptionAudit.is_open()) {
        mReceptionAudit.open(directory + "/receiver-" + std::to_string(getId()) + ".csv");
        if (!mReceptionAudit) { throw omnetpp::cRuntimeError("Cannot open receiver audit"); }
        mReceptionAudit << std::setprecision(17);
        mReceptionAudit << "t,module,stage,originator,sequence,sender,reference,detection,termination,active,pending,warningChanged,warning,model,secure,liveness,state,stableServiceOrder,protocolVersion,messageID,causeCode,validityDuration\n";
    }
    const auto& m = obj.asn1()->denm.management;
    const den::ActionID id(m.actionID);
    const auto* entry = mMemory->find(id);
    const bool active = entry && entry->state == den::DenmState::Active && entry->expiry() >= mTimer->getCurrentTime();
    const bool warning = awareViaDenm(m.actionID.originatingStationID);
    const auto key = id.station_id;
    const bool changed = mAuditWarnings[key] != warning;
    mAuditWarnings[key] = warning;
    long ref = 0, det = 0;
    asn_INTEGER2long(&m.referenceTime, &ref); asn_INTEGER2long(&m.detectionTime, &det);
    mReceptionAudit << simTime().dbl() << ',' << getFullPath() << ',' << stage << ','
        << id.station_id << ',' << id.sequence_number << ',' << obj.asn1()->header.stationID << ','
        << ref << ',' << det << ',' << (m.termination ? *m.termination : -1) << ','
        << active << ',' << (entry && entry->pending_message) << ',' << changed << ',' << warning << ','
        << par("receiverModel").stdstringValue() << ',' << mRequireDenmSecurity << ','
        << par("livenessCheck").boolValue() << ','
        << (entry && entry->expiry() >= mTimer->getCurrentTime() ? static_cast<int>(entry->state) : -1) << ','
        << getParentModule()->par("stableServiceOrder").boolValue() << ','
        << obj.asn1()->header.protocolVersion << ',' << obj.asn1()->header.messageID << ','
        << (obj.asn1()->denm.situation ? obj.asn1()->denm.situation->eventType.causeCode : -1) << ','
        << (m.validityDuration ? *m.validityDuration : -1) << '\n';
}

void DenService::notifyAccepted(const DenmObject& obj)
{
    ++mAcceptedEvents;
    DenmObject notification(obj.shared_ptr());
    emit(denmAcceptedSignal, &notification);
    for (auto use_case : mUseCases) { use_case->indicate(obj); }
}

void DenService::notifyExpired()
{
    for (const auto& expired : mMemory->takeExpired()) {
        DenmObject obj(expired.message);
        emit(denmExpiredSignal, &obj);
        audit("expired", obj);
        for (auto use_case : mUseCases) { use_case->expire(expired.action_id()); }
    }
}

void DenService::trigger()
{


    for (const auto& matured : mMemory->evaluatePendingTerminations()) {
        if (matured.forged) {
            ++mTerminationMaturedForged;
        } else {
            ++mTerminationMaturedGenuine;
        }
        if (matured.message) {
            DenmObject obj(matured.message);
            notifyAccepted(obj);
            audit("accepted_matured", obj);
            if (mVictimKnown && matured.action_id.station_id == mVictimStationId) {
                mForgedErasePending[std::make_pair(matured.action_id.station_id, matured.action_id.sequence_number)] = simTime();
            }
        }
        closeGenuineHold(std::make_pair(matured.action_id.station_id, matured.action_id.sequence_number));
    }

    mMemory->drop();
    notifyExpired();

    for (auto use_case : mUseCases) {
        use_case->check();
    }





    if (mVictimKnown) {
        accumulateAwareness(omnetpp::simTime());
        sampleAwarenessState();
    }
}



void DenService::accumulateAwareness(omnetpp::SimTime t)
{
    if (mLastSampleTime >= omnetpp::SimTime::ZERO) {
        const omnetpp::SimTime dt = t - mLastSampleTime;
        mExposedTime += dt;
        if (mPrevCamAware) {
            mCamAwareTime += dt;
        }
        if (mPrevDenmAware) {
            mDenmAwareTime += dt;
        }
        if (!mPrevCamAware && !mPrevDenmAware) {
            mBlindTime += dt;
            mBlindSpeedSum += mPrevSpeed * dt.dbl();
        }
    }
    mLastSampleTime = t;
}



void DenService::sampleAwarenessState()
{
    const uint32_t zid = mVictimStationId;
    const bool camAware = mLocalDynamicMap &&
        mLocalDynamicMap->count([zid](const vanetza::asn1::Cam& cam) {
            return cam->header.stationID == zid;
        }) > 0;

    bool denmAware = false;
    for (const auto& rec : mMemory->messages(static_cast<den::CauseCode>(par("warningCauseCode").intValue()))) {
        if (mMemory->corrected() && rec.expiry() < mTimer->getCurrentTime()) { continue; }
        if (rec.action_id().station_id == zid && rec.state == den::DenmState::Active) { denmAware = true; break; }
    }
    const auto* vdp = getFacilities().get_const_ptr<VehicleDataProvider>();
    const double speed = vdp ? vdp->speed().value() : 0.0;
    if (camAware) {
        mEverCamAwareOfVictim = true;
    }
    if (!camAware && !denmAware && speed > mMaxBlindSpeed) {
        mMaxBlindSpeed = speed;
    }
    mPrevCamAware = camAware;
    mPrevDenmAware = denmAware;
    mPrevSpeed = speed;
}

void DenService::closeGenuineHold(const std::pair<uint32_t, uint16_t>& key)
{
    auto held = mGenuineHoldStart.find(key);
    if (held == mGenuineHoldStart.end()) {
        return;
    }
    const double duration = (simTime() - held->second).dbl();
    mGenuineHoldStart.erase(held);
    ++mGenuineHoldClosed;
    mGenuineHoldTotal += duration;
    mGenuineHoldMax = std::max(mGenuineHoldMax, duration);
}

void DenService::finish()
{

    if (mVictimKnown) {
        accumulateAwareness(omnetpp::simTime());
    }

    bool active = false;
    long stationaryActive = 0;
    for (const auto& rec : mMemory->messages(static_cast<den::CauseCode>(par("warningCauseCode").intValue()))) {
        if (mMemory->corrected() && rec.expiry() < mTimer->getCurrentTime()) { continue; }
        if (rec.state != den::DenmState::Active) { continue; }
        ++stationaryActive;
        if (mVictimKnown && rec.action_id().station_id == mVictimStationId) { active = true; }
    }



    long holdCensored = 0;
    double holdCensoredTime = 0.0;
    for (const auto& held : mGenuineHoldStart) {
        ++holdCensored;
        holdCensoredTime += (simTime() - held.second).dbl();
    }
    recordScalar("denmAcceptedEvents", mAcceptedEvents);
    recordScalar("denmSecurityRejected", mSecurityRejected);

    recordScalar(mMemory->corrected() ? "thirdPartyTerminationAccepted" : "forgedNegationErasures", mForgedErasures);
    recordScalar(mMemory->corrected() ? "thirdPartyTerminationReceived" : "forgedNegationReceived", mForgedNegationReceived);
    recordScalar(mMemory->corrected() ? "thirdPartyTerminationRejected" : "forgedNegationRejected", mForgedNegationRejected);
    recordScalar(mMemory->corrected() ? "thirdPartyNegationDeferred" : "forgedNegationDeferred", mForgedNegationDeferred);
    recordScalar(mMemory->corrected() ? "originatorTerminationDeferred" : "genuineTerminationDeferred", mGenuineTerminationDeferred);
    recordScalar(mMemory->corrected() ? "thirdPartyNegationMatured" : "terminationMaturedForged", mTerminationMaturedForged);
    recordScalar(mMemory->corrected() ? "originatorTerminationMatured" : "terminationMaturedGenuine", mTerminationMaturedGenuine);
    recordScalar(mMemory->corrected() ? "thirdPartyLivenessRefresh" : "livenessRefreshForged", mLivenessRefreshForged);
    recordScalar("genuineTerminationHoldClosed", mGenuineHoldClosed);
    recordScalar("genuineTerminationHoldTotal", mGenuineHoldTotal);
    recordScalar("genuineTerminationHoldMax", mGenuineHoldMax);
    recordScalar("genuineTerminationHoldCensored", holdCensored);
    recordScalar("genuineTerminationHoldCensoredTime", holdCensoredTime);
    recordScalar("terminationPendingAtEnd", static_cast<double>(mMemory->pendingTerminations()));
    recordScalar("stationaryEventsActiveAtEnd", stationaryActive);
    recordScalar(mMemory->corrected() ? "thirdPartyUpdateAccepted" : "forgedRefTimeBump", mForgedRefTimeBump);
    recordScalar(mMemory->corrected() ? "originatorMessageDiscarded" : "genuineRepeatDiscarded", mGenuineRepeatDiscarded);
    recordScalar(mMemory->corrected() ? "originatorTerminationAccepted" : "genuineTerminations", mGenuineTerminations);
    recordScalar("denmStorePeakEntries", static_cast<double>(mDenmStorePeakEntries));
    recordScalar("victimDenmEverReceived", mVictimDenmEverReceived ? 1 : 0);
    recordScalar("victimDenmActiveAtEnd", active ? 1 : 0);
    recordScalar("infoGapRecoveredCount", mInfoGapCount);
    recordScalar("infoGapRecoveredTotal", mInfoGapTotal.dbl());
    recordScalar("infoGapRecoveredMax", mInfoGapMax.dbl());


    long unrecovered = 0;
    double unrecoveredTime = 0.0;
    for (const auto& kv : mForgedErasePending) {
        ++unrecovered;
        unrecoveredTime += (simTime() - kv.second).dbl();
    }
    recordScalar("infoGapUnrecoveredCount", unrecovered);
    recordScalar("infoGapUnrecoveredTime", unrecoveredTime);


    recordScalar("victimExposedTime", mExposedTime.dbl());
    recordScalar("camAwareOfVictimTime", mCamAwareTime.dbl());
    recordScalar("denmAwareOfVictimTime", mDenmAwareTime.dbl());
    recordScalar("blindToVictimTime", mBlindTime.dbl());
    recordScalar("everCamAwareOfVictim", mEverCamAwareOfVictim ? 1 : 0);
    recordScalar("blindApproachSpeedMean", mBlindTime > omnetpp::SimTime::ZERO ? mBlindSpeedSum / mBlindTime.dbl() : 0.0);
    recordScalar("blindApproachSpeedMax", mMaxBlindSpeed);

    ItsG5BaseService::finish();
}

uint32_t DenService::egoStationId()
{
    return getFacilities().get_const<Identity>().application;
}

std::string DenService::egoTraciId()
{
    return getFacilities().get_const<Identity>().traci;
}

Position DenService::egoPosition()
{
    return getFacilities().get_const<VehicleDataProvider>().position();
}

bool DenService::awareViaDenm(uint32_t victimStationId) const
{
    for (const auto& rec : mMemory->messages(static_cast<den::CauseCode>(par("warningCauseCode").intValue()))) {
        if (mMemory->corrected() && rec.expiry() < mTimer->getCurrentTime()) { continue; }
        if (rec.action_id().station_id == victimStationId && rec.state == den::DenmState::Active) {
            return true;
        }
    }
    return false;
}

bool DenService::awareViaCam(uint32_t victimStationId) const
{
    if (!mLocalDynamicMap) {
        return false;
    }
    return mLocalDynamicMap->count([victimStationId](const vanetza::asn1::Cam& cam) {
        return cam->header.stationID == victimStationId;
    }) > 0;
}

ActionID_t DenService::requestActionID()
{
    ActionID_t id;
    id.originatingStationID = getFacilities().get_const<Identity>().application;
    id.sequenceNumber = ++mSequenceNumber;
    return id;
}

const Timer* DenService::getTimer() const
{
    return mTimer;
}

std::shared_ptr<const den::Memory> DenService::getMemory() const
{
    return mMemory;
}

void DenService::sendDenm(vanetza::asn1::Denm&& message, vanetza::btp::DataRequestB& request)
{
    fillRequest(request);
    DenmObject obj { std::move(message) };
    emit(denmSentSignal, &obj);
    audit("sent", obj);

    using namespace vanetza;
    using DenmConvertible = vanetza::convertible::byte_buffer_impl<vanetza::asn1::Denm>;
    std::unique_ptr<geonet::DownPacket> payload { new geonet::DownPacket };
    std::unique_ptr<vanetza::convertible::byte_buffer> denm { new DenmConvertible { obj.shared_ptr() } };
    payload->layer(OsiLayer::Application) = vanetza::ByteBufferConvertible { std::move(denm) };
    this->request(request, std::move(payload));
}

void DenService::fillRequest(vanetza::btp::DataRequestB& request)
{
    using namespace vanetza;

    request.destination_port = btp::ports::DENM;
    request.gn.its_aid = aid::DEN;
    request.gn.transport_type = geonet::TransportType::GBC;
    request.gn.communication_profile = geonet::CommunicationProfile::ITS_G5;
}

}
